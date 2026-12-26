package sso

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const heldOrg = "1a2b3c4d-0000-4000-8000-00000000000a"

// A queued send of an org-bound owner is held, never claimed or quarantined, while the
// org is not served, and with no gate at all; it stays queued for the resume (tenancy
// design "Org status": queued sends are held, not sent).
func TestNativeOutboundHoldsANotServedOrg(t *testing.T) {
	ctx := context.Background()
	sender, _, _ := outboundFixture(t)
	hostedDomainsFixture(t, sender.ConfigDir)
	hostedDesired(t, NewLifecycleStore(sender.ConfigDir), "two", "two@example.test", "two@example.test", 1)
	u, err := NewLifecycleStore(sender.ConfigDir).AllocateNativeAccount(ctx, sender.StateRoot, nativeIssuer, "two", sender.Domains, sender.Accounts, nativeLimits, heldOrg)
	if err != nil || u.OrgID != heldOrg {
		t.Fatal(u.OrgID, err)
	}
	_, err = mailmsg.SaveDomainRelay(ctx, filepath.Join(sender.ConfigDir, "native-relay.json"), sender.keyPath(), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 1, Username: "operator", Password: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	ledger, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	sender.SendLedger = ledger
	a := sendadmit.Admitter{Store: ledger, Tenancy: cache, LocalDomains: []string{"example.test"}}
	sender.Admission = a.AdmitFrom
	// Scanning on: the pay gate must refuse before the scanner ever sees the mail.
	sender.Safety = ledger
	var scans atomic.Int32
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		scans.Add(1)
		_, _ = io.WriteString(w, `{"score":0,"action":"no action","is_skipped":false,"symbols":{}}`)
	}))
	defer scanner.Close()
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", scanner.URL+"/checkv2")
	apply := func(status string, rev int64) {
		if err := tenancy.ApplyOrg(ctx, cache, suitedir.Org{ID: heldOrg, Status: status, Revision: rev, Enabled: true, Quotas: json.RawMessage(`{}`)}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	apply("active", 0)
	sender.Orgs = &tenancy.Gate{DB: cache}
	job := heldJob(u)
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	// Without the encryption check nothing of a member's is queued but what the server writes.
	if err := sender.Queue(ctx, u.ID, id, job); !errors.Is(err, ErrNativeProvisioning) {
		t.Fatalf("queued unchecked: %v", err)
	}
	refused := errors.New("refused")
	sender.CheckEncryption = func(_ context.Context, got mailbox.OutboundJob) error {
		if len(got.Deliveries) != 1 {
			t.Errorf("checked %+v", got)
		}
		return refused
	}
	if err := sender.Queue(ctx, u.ID, id, job); !errors.Is(err, refused) {
		t.Fatalf("queued a refused job: %v", err)
	}
	sender.CheckEncryption = func(context.Context, mailbox.OutboundJob) error { return nil }
	sender.Sealed = func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil }
	if err = sender.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	// A sealed calendar send (docs/calendar-sealed-send.md): its job expires with the payload.
	sealedJob := heldJob(u)
	sealedJob.ExpiresAt = time.Now().Add(time.Hour).Unix()
	sealedID, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Queue(ctx, u.ID, sealedID, sealedJob); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Exec(`DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	queued := func(when string) {
		t.Helper()
		statuses, _, err := sender.Status(ctx, u.ID, id)
		if err != nil || len(statuses) != 1 || statuses[0].State != "queued" || statuses[0].Attempts != 0 {
			t.Fatalf("%s: the held job changed: %+v %v", when, statuses, err)
		}
	}
	var nilGate *tenancy.Gate
	for name, gate := range map[string]interface {
		Serve(context.Context, string) error
	}{
		"no gate":    nil,
		"nil gate":   nilGate,
		"no cache":   &tenancy.Gate{},
		"not cached": &tenancy.Gate{DB: cache},
	} {
		sender.Orgs = gate
		if _, err := sender.Submit(ctx, u.ID, id, 0); !errors.Is(err, ErrNativeOutboundHeld) {
			t.Fatalf("%s: Submit %v, want held", name, err)
		}
		queued(name)
	}
	sender.Orgs = &tenancy.Gate{DB: cache}
	for i, status := range []string{"suspended", "deletion_scheduled"} {
		apply(status, int64(i+1))
		if _, err := sender.Submit(ctx, u.ID, id, 0); !errors.Is(err, ErrNativeOutboundHeld) {
			t.Fatalf("%s: Submit %v, want held", status, err)
		}
		if err := sender.Recover(ctx, u.ID, id); err != nil {
			t.Fatalf("%s: Recover %v; a held job is not an error", status, err)
		}
		queued(status)
	}
	// Paused delivery doesn't keep a sealed send past its expiry: the sweep's Expire ends and
	// compacts the held job, so nothing readable stays while the org is suspended.
	if _, err := sender.Submit(ctx, u.ID, sealedID, 0); !errors.Is(err, ErrNativeOutboundHeld) {
		t.Fatalf("sealed job: Submit %v, want held", err)
	}
	if _, done, err := sender.Expire(ctx, u.ID, sealedID, time.Unix(sealedJob.ExpiresAt, 0)); !done || err != nil {
		t.Fatalf("held sealed job not expired: %v %v", done, err)
	}
	if statuses, _, err := sender.Status(ctx, u.ID, sealedID); err != nil || len(statuses) != 1 || statuses[0].State != "failed" {
		t.Fatalf("held sealed job after expiry: %+v %v", statuses, err)
	}
	box, key, err := sender.openStorage(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	expired, _, _, err := box.ReadOutbound(ctx, key, sealedID)
	box.Close()
	if err != nil || expired.Deliveries[0].Raw != nil || expired.Deliveries[0].Recipients != nil {
		t.Fatalf("expired sealed job still readable: %+v %v", expired, err)
	}
	// Resumed: the job is claimed again (the closed port then refuses it).
	apply("active", 3)
	// Served, but the app is off for the sender: held the same way.
	if _, err := sender.Accounts.SetPaused(u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Submit(ctx, u.ID, id, 0); !errors.Is(err, ErrNativeOutboundHeld) {
		t.Fatalf("app off: Submit %v, want held", err)
	}
	queued("app off")
	if _, err := sender.Accounts.SetPaused(u.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Submit(ctx, u.ID, id, 0); errors.Is(err, ErrNativeOutboundHeld) {
		t.Fatal("an active org's send is still held")
	}
	statuses, _, err := sender.Status(ctx, u.ID, id)
	if err != nil || len(statuses) != 1 || statuses[0].Attempts != 1 {
		t.Fatalf("resumed send was not attempted: %+v %v", statuses, err)
	}
	// Every retry rechecks payment independently of the original quota charge.
	externalJob := heldJob(u)
	externalJob.Deliveries[0].Recipients = []string{"outside@elsewhere.test"}
	externalID, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	scanned := scans.Load()
	if err := sender.Queue(ctx, u.ID, externalID, externalJob); err == nil {
		t.Fatal("trial queued outside mail")
	}
	if scans.Load() != scanned {
		t.Fatal("unpaid outside mail reached the scanner")
	}
	now := time.Now()
	if err := tenancy.ApplyOrg(ctx, cache, suitedir.Org{ID: heldOrg, Status: "active", Enabled: true, Revision: 4}, now, tenancy.ExternalSend{State: "ramp", Since: now.Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := sender.Queue(ctx, u.ID, externalID, externalJob); err != nil {
		t.Fatal(err)
	}
	apply("active", 5) // A missing grant on a later revision revokes outside sending.
	scanned = scans.Load()
	if _, err := sender.Submit(ctx, u.ID, externalID, 0); !errors.Is(err, ErrNativeOutboundHeld) {
		t.Fatalf("revoked queued external send: %v", err)
	}
	if scans.Load() != scanned {
		t.Fatal("a revoked retry reached the scanner")
	}
	statuses, _, err = sender.Status(ctx, u.ID, externalID)
	if err != nil || len(statuses) != 1 || statuses[0].Attempts != 0 {
		t.Fatal("payment refusal claimed delivery", statuses, err)
	}
}

func heldJob(u users.User) mailbox.OutboundJob {
	return mailbox.OutboundJob{From: "two@example.test", NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"recipient@example.test"}, Raw: []byte("From: two@example.test\r\nTo: recipient@example.test\r\nSubject: held\r\n\r\nmessage\r\n")}}}
}
