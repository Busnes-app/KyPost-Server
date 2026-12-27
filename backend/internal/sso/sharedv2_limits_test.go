package sso_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A changed quota reaches the mailboxes that exist, primary, extra and half prepared, also
// after a pass that ended between its two writes. Before and after it directory events and
// disabling a mailbox work, whichever of the two limits their caller has.
func TestConfiguredLimitsReachExistingMailboxesShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	e.Mount(t)
	ctx := t.Context()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const iss, org = "https://identity.example.test", "1a2b3c4d-0000-4000-8000-000000000001"
	cfgDir, stateDir := os.Getenv("CONFIG_DIR"), os.Getenv("STATE_DIR")
	accounts, err := users.OpenExisting(ctx, cfgDir)
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	defer st.Close()
	td, err := tenancy.Open(stateDir, true)
	ck(err)
	defer td.Close()
	ck(tenancy.ApplyOrg(ctx, td, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "test-1"}, time.Now()))
	domains := sso.NewNativeDomainStore(cfgDir)
	domains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := domains.Read()
		return []string{d.RecordValue()}, err
	})
	_, err = domains.Configure(ctx, "example.test", iss)
	ck(err)
	life := sso.NewLifecycleStore(cfgDir)
	settings := sso.SSOSettings{Enabled: true, IssuerURL: iss, ClientID: "kypost", ClientSecret: "receiving-suite-secret-32-bytes!!"}
	previous := sso.SetTransport(ssotest.SuiteEmailDomains(t, iss, settings.ClientID, settings.ClientSecret, "example.test"))
	defer sso.SetTransport(previous)
	ck(sso.NewStoreWithState(cfgDir, stateDir).Save(settings))
	defer mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	})()

	before := mailbox.Limits{MessageBytes: 5 << 20, PayloadBytes: 32 << 20, Records: 10000}
	after := mailbox.Limits{MessageBytes: 6 << 20, PayloadBytes: 64 << 20, Records: 20000}
	apply := func(sub string, revision int, active bool) {
		t.Helper()
		raw := fmt.Appendf(nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":%t,"emails":[{"value":"%s@signin.test","type":"work","primary":true},{"value":"%s@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"%d\""}}`, sub, sub, sub, active, sub, sub, revision)
		var res sso.DirectoryUser
		ck(json.Unmarshal(raw, &res))
		ev := syncauth.Event{ID: fmt.Sprintf("%s-%d", sub, revision), Type: "user.updated", At: time.Now()}
		_, err := life.ApplyDirectoryUser(iss, ev, res, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil })
		ck(err)
		ck(tenancy.BindSubject(ctx, td, iss, sub, org))
	}
	allocate := func(sub string, limits mailbox.Limits) users.User {
		t.Helper()
		u, err := life.AllocateNativeAccount(ctx, stateDir, iss, sub, domains, accounts, limits, org)
		ck(err)
		return u
	}
	deliver := func(u users.User, box, id string) {
		t.Helper()
		a, err := life.AdmitNativeMailbox(ctx, stateDir, iss, u.ID, box, accounts)
		ck(err)
		s, err := mailbox.OpenExisting(filepath.Join(a.Dir(stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		ck(err)
		defer s.Close()
		_, err = s.Import(ctx, mailbox.Receipt{Gateway: "gw", Delivery: id, Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
			strings.NewReader("From: a@example.org\r\nTo: "+a.Address+"\r\nSubject: "+id+"\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nhello\r\n"))
		ck(err)
	}
	at := func(l mailbox.Limits) (ledger, boxes int64) {
		t.Helper()
		return e.Int(t, `SELECT count(*) FROM kypost_native_authority.mailboxes WHERE message_bytes = $1 AND payload_bytes = $2 AND records = $3`, l.MessageBytes, l.PayloadBytes, l.Records),
			e.Int(t, `SELECT count(*) FROM kypost_mail.mailboxes WHERE message_bytes_limit = $1 AND payload_bytes_limit = $2 AND records_limit = $3`, l.MessageBytes, l.PayloadBytes, l.Records)
	}

	var people []users.User
	for _, sub := range []string{"s1", "s2"} {
		apply(sub, 1, true)
		people = append(people, allocate(sub, before))
		ck(tenancy.BindUserAccount(ctx, td, stateDir, people[len(people)-1].ID, org, "staff"))
	}
	extra, err := life.CreateNativeMailbox(ctx, stateDir, people[0].ID, "sales@example.test")
	ck(err)
	// s3 has the storage and the account, not yet the document; s4 the storage alone.
	cut := errors.New("ended")
	for sub, step := range map[string]string{"s3": "account", "s4": "storage"} {
		apply(sub, 1, true)
		restore := sso.SetAllocationStepForTest(func(s string) error {
			if s == step {
				return cut
			}
			return nil
		})
		_, err := life.AllocateNativeAccount(ctx, stateDir, iss, sub, domains, accounts, before, org)
		restore()
		if !errors.Is(err, cut) {
			t.Fatalf("%s: %v", sub, err)
		}
	}
	if ledger, boxes := at(before); ledger != 5 || boxes != 5 {
		t.Fatalf("before: %d in the ledger, %d mailboxes", ledger, boxes)
	}

	// The quota has changed, no pass has run yet: an update, and a colleague switched off.
	apply("s1", 2, true)
	allocate("s1", after)
	deliver(people[0], people[0].ID, "early")
	apply("s2", 2, false)
	if a, err := life.DisableNativeMailboxContext(ctx, stateDir, iss, "s2", people[1].ID, "example.test", after, accounts); err != nil || a.Status != "applied" || a.DesiredActive {
		t.Fatalf("switched off before the pass: %+v, %v", a, err)
	}

	// The first pass ends between the writes of every mailbox; the next one goes on.
	restore := sso.SetLimitsStepForTest(func() error { return cut })
	n, err := life.ConvergeNativeLimits(ctx, after)
	restore()
	if n != 0 || !errors.Is(err, cut) {
		t.Fatalf("a pass cut short: %d, %v", n, err)
	}
	if n, err := life.ConvergeNativeLimits(ctx, after); n != 5 || err != nil {
		t.Fatalf("the next pass: %d, %v", n, err)
	}
	if ledger, boxes := at(after); ledger != 5 || boxes != 5 {
		t.Fatalf("after: %d in the ledger, %d mailboxes", ledger, boxes)
	}
	if n, err := life.ConvergeNativeLimits(ctx, after); n != 0 || err != nil {
		t.Fatalf("a pass with nothing to do: %d, %v", n, err)
	}

	deliver(people[0], people[0].ID, "late")
	deliver(people[0], extra.ID, "extra")
	allocate("s3", before)
	allocate("s4", before)
	apply("s2", 3, true)
	allocate("s2", before)
	deliver(people[1], people[1].ID, "back")
	apply("s1", 3, false)
	if a, err := life.DisableNativeMailboxContext(ctx, stateDir, iss, "s1", people[0].ID, "example.test", before, accounts); err != nil || a.Status != "applied" || a.DesiredActive {
		t.Fatalf("switched off after the pass: %+v, %v", a, err)
	}
	if ledger, boxes := at(after); ledger != 5 || boxes != 5 {
		t.Fatalf("at the end: %d in the ledger, %d mailboxes", ledger, boxes)
	}
}
