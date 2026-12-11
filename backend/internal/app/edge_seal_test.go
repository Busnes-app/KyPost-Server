//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
)

// testOrgKeys gives every org one fixed (zero) data key for the test, in place of vol.OrgKey's
// PostgreSQL documents table, and installs the import-side opener useObjectBodies would.
func testOrgKeys(t *testing.T) {
	t.Helper()
	aead := func(string) cipher.AEAD {
		block, _ := aes.NewCipher(make([]byte, 32))
		a, _ := cipher.NewGCMWithRandomNonce(block)
		return a
	}
	seal, open := sealOrg, openOrg
	sealOrg = func(_ context.Context, _, _, _, org string, aad, plain []byte) ([]byte, error) {
		return aead(org).Seal(nil, nil, plain, aad), nil
	}
	openOrg = func(_ context.Context, _, _, _, org string, aad, sealed []byte) ([]byte, error) {
		return aead(org).Open(nil, nil, sealed, aad)
	}
	remove := ingress.InstallOrgOpener(func(ctx context.Context, owner mailbox.Owner, aad, raw []byte) ([]byte, error) {
		return openOrg(ctx, "", owner.Issuer, owner.Subject, "", aad, raw)
	})
	// Multi mode refuses to store mail without a seal: an explicit no-op one, so owners
	// without a key take the org path, unless the test installed its own first.
	unseal := mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	})
	t.Cleanup(func() { unseal(); remove(); sealOrg, openOrg = seal, open })
}

// Multi mode seals at the edge (edge-seal design): accept writes one copy per bound
// mailbox, to the owner's key for one (who has a key) and under the org key for two
// (keyless), and never the received bytes. One's mailbox stores its copy byte for byte;
// two's is opened at import. A seal that fails refuses the accept and writes nothing.
func TestEdgeSealMultiAccept(t *testing.T) {
	id, err := pgpmailtest.GenerateIdentity("One", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var failing atomic.Bool
	// Installed before the fixture, so it is this seal and not testOrgKeys' no-op.
	t.Cleanup(mailbox.InstallSeal(func(ctx context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if failing.Load() {
			return nil, nil, nil, errors.New("owner unreadable")
		}
		if owner.Subject != "one" {
			return raw, nil, func() {}, nil // no usable key
		}
		if !mailbox.IsArrivalSeal(ctx) {
			t.Error("hosted edge did not identify the arrival seal")
		}
		checkedReceipt(t, raw, "edge", owner.Mailbox)
		sealed, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
		return sealed, nil, func() {}, err
	}))
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	ctx := context.Background()
	const marker = "edge-marker-5f1a"
	raw := []byte("From: " + tlsSender + "\r\nTo: one@example.test\r\nSubject: " + marker + "\r\n\r\n" + marker + " body\r\n")
	for _, address := range []string{"one@example.test", "two@example.test"} {
		if err := r.bind(ctx, "edge", tlsSender, address); err != nil {
			t.Fatal(err)
		}
	}
	failing.Store(true)
	if err := r.accept(ctx, "edge", tlsSender, bytes.NewReader(raw)); err == nil {
		t.Fatal("accept succeeded without a seal")
	}
	if d, err := r.holding.Get(ctx, receivingGateway, "edge"); err != nil || d.State != "staged" || d.Copies != nil {
		t.Fatalf("a failed seal wrote: %v %v", d.State, err)
	}
	failing.Store(false)
	if err := r.accept(ctx, "edge", tlsSender, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	d, err := r.holding.Get(ctx, receivingGateway, "edge")
	if err != nil || d.State != "pending" || d.Raw != nil || len(d.Copies) != 2 {
		t.Fatalf("buffer holds %v raw=%d copies=%d %v", d.State, len(d.Raw), len(d.Copies), err)
	}
	one, two := assignment(t, r, created[0]).Owner.Mailbox, assignment(t, r, created[1]).Owner.Mailbox
	if c := d.Copies[one]; c.Kind != ingress.CopyOwner || !bytes.Contains(c.Raw, []byte("BEGIN PGP MESSAGE")) {
		t.Fatalf("one's copy is %s", c.Kind)
	}
	if c := d.Copies[two]; c.Kind != ingress.CopyOrg {
		t.Fatalf("two's copy is %s", c.Kind)
	}
	for m, c := range d.Copies {
		if bytes.Contains(c.Raw, []byte(marker)) || bytes.Contains(c.Raw, []byte(receipt.HeaderName)) {
			t.Fatalf("%s's copy holds the plaintext", m)
		}
	}
	pass(t, r, "w")
	if s := stateOf(t, r, receivingGateway, "edge"); s != "archived" {
		t.Fatalf("delivery is %s", s)
	}
	a := assignment(t, r, created[0])
	s, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	list, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("one's inbox %v %v", list, err)
	}
	if got, err := s.Raw(ctx, "INBOX", list[0].ID); err != nil || !bytes.Equal(got, d.Copies[one].Raw) {
		t.Fatalf("one's copy was not stored as sealed at the edge: %v", err)
	}
	if got := inbox(t, r, created[1]); len(got) != 1 || got[0] != marker {
		t.Fatalf("two's inbox %v", got)
	}
}

// A keyless owner's copy is the message plus a GCM nonce and tag, but the mailbox stores
// the message: one just under the mailbox's limit is accepted and imports, never refused
// for the overhead or stranded by the importer's size check.
func TestEdgeSealKeylessNearTheLimitImports(t *testing.T) {
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	ctx := context.Background()
	limit := assignment(t, r, created[1]).Limits.MessageBytes
	head := "From: " + tlsSender + "\r\nTo: two@example.test\r\nSubject: near the limit\r\n\r\n"
	raw := []byte(head + strings.Repeat("a", int(limit)-len(head)-10))
	if err := r.bind(ctx, "big", tlsSender, "two@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := r.accept(ctx, "big", tlsSender, bytes.NewReader(raw)); err != nil {
		t.Fatalf("a keyless message within the limit: %v", err)
	}
	pass(t, r, "w")
	if s := stateOf(t, r, receivingGateway, "big"); s != "archived" {
		t.Fatalf("delivery is %s, want imported", s)
	}
	if got := inbox(t, r, created[1]); len(got) != 1 {
		t.Fatalf("two's inbox %v", got)
	}
}

// Each key hold ends once its copy is sealed: a delivery to many keyed owners holds at
// most one at a time (in table mode a hold is a database session of a small pool).
func TestEdgeSealHoldsOneKeyAtATime(t *testing.T) {
	id, err := pgpmailtest.GenerateIdentity("One", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var live, most atomic.Int32
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		n := live.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		sealed, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
		return sealed, nil, func() { live.Add(-1) }, err
	}))
	r, _ := importFixture(t, receivingOrgA, receivingOrgB)
	deliver(t, r, "holds", "one@example.test", "two@example.test")
	if most.Load() != 1 || live.Load() != 0 {
		t.Fatalf("%d holds at once, %d left live", most.Load(), live.Load())
	}
}

// Quota admission at DATA counts the sealed copy, which the importer stores, not the
// received bytes. RCPT found room for a whole message; by DATA other mail has left room
// for the message but not for its armored copy (about 1.37 times larger), so DATA
// refuses with the mailbox-full exit 9 instead of accepting mail that cannot import.
func TestEdgeSealQuotaCountsTheCopy(t *testing.T) {
	id, err := pgpmailtest.GenerateIdentity("One", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		sealed, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
		return sealed, nil, func() {}, err
	}))
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	ctx := context.Background()
	a := assignment(t, r, created[0])
	noise := make([]byte, a.Limits.MessageBytes/2) // random, so the seal cannot compress it
	_, _ = rand.Read(noise)
	raw := []byte("From: " + tlsSender + "\r\nTo: one@example.test\r\nSubject: big\r\n\r\n" + base64.StdEncoding.EncodeToString(noise) + "\r\n")
	if err := r.bind(ctx, "big", tlsSender, "one@example.test"); err != nil {
		t.Fatal(err)
	}
	// Leave room for raw plus 64 KiB: enough for the message, not for its copy.
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("From: test@outside.test\r\nSubject: quota filler\r\n\r\n")
	for used, target := int64(0), a.Limits.PayloadBytes-int64(len(raw))-64<<10; used < target; {
		size := min(a.Limits.MessageBytes, target-used)
		if _, err := store.Append(ctx, "INBOX", bytes.NewReader(append(prefix, bytes.Repeat([]byte("x"), int(size)-len(prefix))...)), false); err != nil {
			t.Fatal(err)
		}
		used += size
	}
	_ = store.Close()
	err = r.accept(ctx, "big", tlsSender, bytes.NewReader(raw))
	if receivingExit(err) != 9 || !errors.Is(err, errMailboxFull) {
		t.Fatalf("a copy past the quota: %v, want exit 9", err)
	}
	if s := stateOf(t, r, receivingGateway, "big"); s != "staged" {
		t.Fatalf("delivery is %s", s)
	}
}
