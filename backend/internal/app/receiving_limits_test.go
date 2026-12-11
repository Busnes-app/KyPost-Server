//go:build linux

package app

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A full mailbox refuses at RCPT and at DATA with exit 9 (452 4.2.2) and
// stores nothing; others still receive. Growth inside the drive reserve exits
// 10 (452 4.3.1) from both commands. Both are temporary: senders retry.
func TestNativeReceivingQuotaAndDriveReserve(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "measures the local drive; on Postgres the server holds the data")
	r, created := receivingFixture(t)
	ctx := context.Background()
	for _, address := range []string{"one@example.test", "two@example.test"} {
		if err := r.bind(ctx, "raced", "", address); err != nil {
			t.Fatal(err)
		}
	}
	a, _, err := r.life.NativeAssignment(created[0].NativeMailboxIssuer, created[0].SSOSub)
	if err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.OpenExisting(filepath.Join(r.stateDir, "users", created[0].ID, "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("From: test@outside.test\r\nSubject: quota filler\r\n\r\n")
	for used := int64(0); used < a.Limits.PayloadBytes; {
		size := min(a.Limits.MessageBytes, a.Limits.PayloadBytes-used)
		if _, err := store.Append(ctx, "INBOX", bytes.NewReader(append(prefix, bytes.Repeat([]byte("x"), int(size)-len(prefix))...)), false); err != nil {
			t.Fatal(err)
		}
		used += size
	}
	_ = store.Close()
	if err := r.bind(ctx, "full", "", "one@example.test"); receivingExit(err) != 9 || !errors.Is(err, errMailboxFull) {
		t.Fatalf("RCPT to a full mailbox: %v", err)
	}
	if err := r.accept(ctx, "raced", "", bytes.NewReader([]byte("From: a@outside.test\r\n\r\nraced\r\n"))); receivingExit(err) != 9 {
		t.Fatalf("DATA to a full mailbox: %v", err)
	}
	if d, err := r.holding.Get(ctx, receivingGateway, "raced"); err != nil || d.State != "staged" || len(d.Raw) != 0 {
		t.Fatalf("refused DATA stored bytes: %+v %v", d, err)
	}
	if err := r.bind(ctx, "other", "", "two@example.test"); err != nil {
		t.Fatalf("a full mailbox blocked another: %v", err)
	}

	defer func(orig func(string) (uint64, uint64, error)) { fsutil.DiskSpace = orig }(fsutil.DiskSpace)
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 10 << 30, 100 << 30, nil }
	if err := r.bind(ctx, "reserve", "", "two@example.test"); receivingExit(err) != 10 || !errors.Is(err, fsutil.ErrDriveReserve) {
		t.Fatalf("RCPT inside the reserve: %v", err)
	}
	if err := r.accept(ctx, "other", "", bytes.NewReader([]byte("From: a@outside.test\r\n\r\nreserve\r\n"))); receivingExit(err) != 10 {
		t.Fatalf("DATA inside the reserve: %v", err)
	}
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 11 << 30, 100 << 30, nil }
	if err := r.accept(ctx, "other", "", bytes.NewReader([]byte("From: a@outside.test\r\n\r\nreserve\r\n"))); err != nil {
		t.Fatalf("DATA above the reserve: %v", err)
	}
	if receivingExit(errMailboxMessageLimit) != 1 || receivingExit(&receivingCommandError{err: errMailboxFull, code: 9}) != 9 {
		t.Fatal("exit mapping")
	}
}

// Hosted pickup: mail for a full mailbox waits in R2 (neither imported nor
// quarantined) while others' mail flows; inside the drive reserve fetching stops.
func TestCloudflareContinuousQuotaAndDriveReserve(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "measures the local drive; on Postgres the server holds the data")
	e := cfFixture(t)
	ctx := context.Background()
	e.cycle(t)
	u := e.users[0]
	a, _, err := e.r.life.NativeAssignment(u.NativeMailboxIssuer, u.SSOSub)
	if err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.OpenExisting(filepath.Join(e.r.stateDir, "users", u.ID, "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("From: test@outside.test\r\nSubject: quota filler\r\n\r\n")
	for used := int64(0); used < a.Limits.PayloadBytes; {
		size := min(a.Limits.MessageBytes, a.Limits.PayloadBytes-used)
		if _, err := store.Append(ctx, "Archive", bytes.NewReader(append(prefix, bytes.Repeat([]byte("x"), int(size)-len(prefix))...)), false); err != nil {
			t.Fatal(err)
		}
		used += size
	}
	_ = store.Close()
	full := e.w.capture("one@example.test", "a@outside.test", "full", nil)
	e.w.capture("two@example.test", "a@outside.test", "fine", nil)
	e.cycle(t)
	if got := cfFolder(t, e.r, e.users[1], "INBOX"); len(got) != 1 || got[0] != "fine" {
		t.Fatalf("a full mailbox held up another: %v", got)
	}
	if _, kept := e.w.object(full); !kept || len(cfFolder(t, e.r, u, "INBOX")) != 0 {
		t.Fatal("mail for a full mailbox left R2 or was stored")
	}
	if d, err := e.r.holding.Get(ctx, cfGateway, full); err == nil && d.State == "quarantined" {
		t.Fatal("mail for a full mailbox quarantined")
	}
	if s := cfStatus(t, e); s.State == "error" {
		t.Fatalf("a full mailbox stopped pickup: %+v", s)
	}

	defer func(orig func(string) (uint64, uint64, error)) { fsutil.DiskSpace = orig }(fsutil.DiskSpace)
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 10 << 30, 100 << 30, nil }
	e.clock.advance(time.Hour)
	waits := e.w.capture("two@example.test", "a@outside.test", "waits", nil)
	e.cycle(t)
	if _, kept := e.w.object(waits); !kept || len(cfFolder(t, e.r, e.users[1], "INBOX")) != 1 {
		t.Fatal("mail taken inside the drive reserve")
	}
}

// Accepted mail still waiting to import counts against the quota, so
// parallel deliveries cannot overfill a mailbox and sit stuck in the shared
// receiving buffer: past the quota they are refused at DATA, then at RCPT.
func TestNativeReceivingQuotaCountsHeldMail(t *testing.T) {
	r, created := receivingFixture(t)
	ctx := context.Background()
	a, _, err := r.life.NativeAssignment(created[0].NativeMailboxIssuer, created[0].SSOSub)
	if err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.OpenExisting(filepath.Join(r.stateDir, "users", created[0].ID, "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("From: test@outside.test\r\nSubject: filler\r\n\r\n")
	message := func(size int) []byte {
		return append(bytes.Clone(prefix), bytes.Repeat([]byte("x"), size-len(prefix))...)
	}
	for used := int64(0); used < a.Limits.PayloadBytes-7<<20; {
		size := min(a.Limits.MessageBytes, a.Limits.PayloadBytes-7<<20-used)
		if _, err := store.Append(ctx, "INBOX", bytes.NewReader(message(int(size))), false); err != nil {
			t.Fatal(err)
		}
		used += size
	}
	_ = store.Close()
	for _, id := range []string{"p1", "p2"} {
		if err := r.bind(ctx, id, "", "one@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	// 7 MiB left: two parallel 4 MiB messages, one fits. Each accept is its
	// own receiver process, so no in-process lock can serialize them.
	results := make(chan error, 2)
	for _, id := range []string{"p1", "p2"} {
		other := separateReceiver(t, r)
		go func() { results <- other.accept(ctx, id, "", bytes.NewReader(message(4<<20))) }()
	}
	accepted, refused := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			accepted++
		case receivingExit(err) == 9:
			refused++
		default:
			t.Fatal(err)
		}
	}
	if accepted != 1 || refused != 1 {
		t.Fatalf("accepted %d, refused %d", accepted, refused)
	}
	// 3 MiB left counting the held 4 MiB: less than one largest (5 MiB)
	// message, so RCPT refuses this recipient alone.
	if err := r.bind(ctx, "p3", "", "one@example.test"); receivingExit(err) != 9 {
		t.Fatalf("RCPT without room for a largest message: %v", err)
	}
	if err := r.bind(ctx, "p3", "", "two@example.test"); err != nil {
		t.Fatalf("another recipient of the same transaction: %v", err)
	}
}

// A message permanent storage would refuse (a header field over the 128 KiB
// metadata limit, which a caller bypassing Maddy can submit) is refused at
// DATA with exit 11 (554 5.6.0), and one already accepted by an older build
// is quarantined on import instead of retrying forever in the shared buffer.
func TestNativeReceivingRefusesUnimportableMessage(t *testing.T) {
	r, _ := receivingFixture(t)
	ctx := context.Background()
	raw := []byte("From: a@outside.test\r\nSubject: " + strings.Repeat("x", 129<<10) + "\r\n\r\nbody\r\n")
	if err := r.bind(ctx, "huge-subject", "", "one@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := r.accept(ctx, "huge-subject", "", bytes.NewReader(raw)); receivingExit(err) != 11 {
		t.Fatalf("DATA with an unstorable header: %v", err)
	}
	if d, err := r.holding.Get(ctx, receivingGateway, "huge-subject"); err != nil || d.State != "staged" || len(d.Raw) != 0 {
		t.Fatalf("refused DATA stored bytes: %+v %v", d, err)
	}

	// As an older build accepted it: straight into holding, past commitAccept.
	if err := r.bind(ctx, "stuck", "", "one@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := r.holding.Accept(ctx, receivingGateway, "stuck", "", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if err := r.importDelivery(ctx, "stuck"); !errors.Is(err, ingress.ErrRoute) {
		t.Fatalf("import of an unimportable delivery: %v", err)
	}
	if d, err := r.holding.Get(ctx, receivingGateway, "stuck"); err != nil || d.State != "quarantined" {
		t.Fatalf("unimportable delivery not quarantined: state=%s err=%v", d.State, err)
	}
}

// separateReceiver opens r's stores again, as another receiver process would.
func separateReceiver(t *testing.T, r *receivingRuntime) *receivingRuntime {
	t.Helper()
	accounts, err := users.OpenExisting(context.Background(), r.configDir)
	if err != nil {
		t.Fatal(err)
	}
	holding, err := ingress.OpenExisting(filepath.Join(r.stateDir, "receiving"), receivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holding.Close() })
	domains := sso.NewNativeDomainStore(r.configDir)
	domains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := domains.Read()
		return []string{d.RecordValue()}, err
	})
	return &receivingRuntime{gateway: r.gateway, configDir: r.configDir, stateDir: r.stateDir, accounts: accounts, life: sso.NewLifecycleStore(r.configDir), domains: domains, holding: holding, senders: ingress.FileSenders(filepath.Join(r.stateDir, "receiving"))}
}
