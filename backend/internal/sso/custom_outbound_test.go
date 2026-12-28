//go:build linux

package sso

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// fakeSending grants a send from one domain to one organisation, or fails with err.
type fakeSending struct {
	domain, org string
	grant       CustomerGrant
	err         error
	asked       []string
	// again answers the question asked after the fences, nil like the first.
	again func(ctx context.Context) (CustomerGrant, error)
}

func (f *fakeSending) SendGrant(ctx context.Context, domain, org string) (CustomerGrant, error) {
	f.asked = append(f.asked, domain+" "+org)
	if f.again != nil && len(f.asked)%2 == 0 {
		return f.again(ctx)
	}
	if domain != f.domain || org != f.org {
		return CustomerGrant{}, ErrCustomerDomainGone
	}
	if errors.Is(f.err, ErrCustomerDomainWaits) {
		return CustomerGrant{Scope: f.grant.Scope}, f.err
	}
	return f.grant, f.err
}

type customOutbound struct {
	NativeOutbound
	u     users.User
	life  *LifecycleStore
	doms  *fakeDomains
	fake  *fakeSending
	clock time.Time
}

// customOutboundFixture has a member of heldOrg who holds info@acme.example, on the
// organisation's own domain, beside two@example.test on the platform's.
func customOutboundFixture(t *testing.T) *customOutbound {
	t.Helper()
	ctx := t.Context()
	s, _, _ := outboundFixture(t)
	hostedDomainsFixture(t, s.ConfigDir)
	f := &customOutbound{life: NewLifecycleStore(s.ConfigDir), clock: time.Now()}
	hostedDesired(t, f.life, "two", "two@example.test", "two@example.test", 1)
	var err error
	if f.u, err = f.life.AllocateNativeAccount(ctx, s.StateRoot, nativeIssuer, "two", s.Domains, s.Accounts, nativeLimits, heldOrg); err != nil {
		t.Fatal(err)
	}
	// Nothing listens there, so an attempt that is let through fails without the network.
	if _, err = mailmsg.SaveDomainRelay(ctx, filepath.Join(s.ConfigDir, "native-relay.json"), s.keyPath(), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 1, Username: "operator", Password: "test-only"}); err != nil {
		t.Fatal(err)
	}
	s.CheckEncryption = func(context.Context, mailbox.OutboundJob) error { return nil }
	s.Admission = func(context.Context, string, users.User, []string, string, config.SendQuota, time.Time) (time.Duration, error) {
		return 0, nil
	}
	if s.SendLedger, err = state.New(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.SendLedger.Close() })
	s.Sealed = func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil }
	s.Orgs = &servedOrgs{}
	s.Now = func() time.Time { return f.clock }
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	f.doms = &fakeDomains{live: map[string]CustomDomain{}, orgs: map[string]string{"two": heldOrg}}
	f.doms.bind("acme.example", scopeA, heldOrg, "holder")
	f.life.Custom = f.doms
	if _, err = f.life.AddNativeAlias(addressFixture{life: f.life}.holder(ctx, "info@acme.example"), s.StateRoot, f.u.ID, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	key, _, err := mailmsg.NewHostedDKIM(mailmsg.HostedDKIMOwner{Issuer: nativeIssuer, Cell: "c1", Org: heldOrg, Binding: "b1", Domain: "acme.example", Label: "l", Suffix: "dkim.test", Selector: "k2", Generation: 1, State: mailmsg.DKIMActive}, make([]byte, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.fake = &fakeSending{domain: "acme.example", org: heldOrg, grant: CustomerGrant{Binding: "b1", Scope: scopeA, Key: key, Until: time.Now().Add(time.Hour)}}
	s.Customers = f.fake
	f.NativeOutbound = s
	return f
}

func (f *customOutbound) job(from string) mailbox.OutboundJob {
	raw := []byte("From: " + from + "\r\nTo: recipient@example.net\r\nSubject: retained\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nmessage\r\n")
	job := heldJob(f.u)
	job.From, job.Sent = from, raw
	job.Deliveries = []mailbox.OutboundDelivery{{Recipients: []string{"recipient@example.net"}, Raw: raw}}
	return job
}

// authority is what withAuthority gives for a message from that address.
func (f *customOutbound) authority(t *testing.T, from string) (x NativeAddress, relay mailmsg.DomainRelay, until time.Time, unproven, err error) {
	t.Helper()
	err = f.withAuthority(t.Context(), f.u.ID, from, nil, func(ctx context.Context, _ users.User, _ NativeAssignment, address NativeAddress, _ DirectoryState, r mailmsg.DomainRelay, relayErr error, _ map[string]bool, _ *mailbox.Store, _ []byte, u error) error {
		x, relay, unproven = address, r, u
		until, _ = ctx.Deadline()
		return relayErr
	})
	return x, relay, until, unproven, err
}

const customID = "00000001-0000-4000-8000-000000000000"

// due makes the next attempt possible now and returns the pause it had left.
func (f *customOutbound) due(t *testing.T, id string) time.Duration {
	t.Helper()
	a, _, err := f.life.NativeMailboxAssignment(f.u.ID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.Dir(f.StateRoot), "mailbox", "mailbox.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(path, dbbackend.Options{})
	}
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var next int64
	if err := db.QueryRow("SELECT next_attempt FROM outbox_deliveries WHERE job=?", id).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE outbox_deliveries SET next_attempt=0 WHERE job=?", id); err != nil {
		t.Fatal(err)
	}
	return time.Until(time.Unix(next, 0))
}

func (f *customOutbound) state(t *testing.T) string {
	t.Helper()
	statuses, _, err := f.Status(t.Context(), f.u.ID, customID)
	if err != nil || len(statuses) != 1 {
		t.Fatal(statuses, err)
	}
	return statuses[0].State
}

// A message from an organisation's own domain is sent with that domain's key alone, and only
// for the organisation the domain is bound to.
func TestCustomDomainAuthority(t *testing.T) {
	f := customOutboundFixture(t)
	for _, from := range []string{"info@acme.example", "info+shop@acme.example"} {
		x, relay, _, unproven, err := f.authority(t, from)
		if err != nil || unproven != nil {
			t.Fatal(from, err, unproven)
		}
		if x.Address != from || x.Mailbox != f.u.ID || x.State != "active" {
			t.Errorf("%s: sends as %+v", from, x)
		}
		if !relay.Signs() || !relay.Sends("acme.example") || relay.Sends("example.test") || len(relay.DKIM) != 1 || relay.DKIM[0].Domain != "acme.example" {
			t.Errorf("%s: relay for %v with %d keys", from, relay.Domains, len(relay.DKIM))
		}
	}
	if got := f.fake.asked[0]; got != "acme.example "+heldOrg {
		t.Errorf("asked for %q", got)
	}
	// Nothing goes out past the proof.
	f.fake.grant.Until = time.Now().Add(5 * time.Second)
	if _, _, until, _, err := f.authority(t, "info@acme.example"); err != nil || until.After(f.fake.grant.Until) {
		t.Errorf("the send may last until %v, the grant until %v (%v)", until, f.fake.grant.Until, err)
	}
	f.fake.grant.Until = time.Now().Add(-time.Second)
	if err := f.Queue(t.Context(), f.u.ID, customID, f.job("info@acme.example")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a grant that ran out: %v", err)
	}
	f.fake.grant.Until = time.Now().Add(time.Hour)

	// The platform's own domains never ask, a retired one included.
	f.fake.asked = nil
	if _, relay, _, _, err := f.authority(t, "two@example.test"); err != nil || !relay.Sends("example.test") || len(f.fake.asked) != 0 {
		t.Errorf("a platform address: %v, asked %v", err, f.fake.asked)
	}
	if _, err := f.Domains.ConfigureDomain(t.Context(), "old.test", nativeIssuer); err != nil {
		t.Fatal(err)
	}
	if err := f.Domains.RetireDomain(t.Context(), "old.test", f.StateRoot, f.keyPath()); err != nil {
		t.Fatal(err)
	}
	if err := f.Queue(t.Context(), f.u.ID, customID, f.job("two@old.test")); !errors.Is(err, ErrNativeOutboundStale) || len(f.fake.asked) != 0 {
		t.Errorf("a retired platform domain: %v, asked %v", err, f.fake.asked)
	}
	// A name the ledger doesn't hold isn't an address, and neither is one of another binding.
	if x, _, _, _, err := f.authority(t, "boss@acme.example"); err != nil || x.Address != "" {
		t.Errorf("an unknown name: %+v %v", x, err)
	}
	if err := f.Queue(t.Context(), f.u.ID, customID, f.job("boss@acme.example")); !errors.Is(err, ErrNativeOutboundStale) {
		t.Errorf("an unknown name was queued: %v", err)
	}
	f.fake.grant.Scope = scopeB
	if err := f.Queue(t.Context(), f.u.ID, customID, f.job("info@acme.example")); !errors.Is(err, ErrNativeOutboundStale) {
		t.Errorf("the address of an earlier binding was queued: %v", err)
	}
	f.fake.grant.Scope = scopeA

	// A hosted cell holds everything until its relay profile signs, a customer's mail too.
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	if _, relay, _, _, err := f.authority(t, "info@acme.example"); !errors.Is(err, mailmsg.ErrDomainRelay) || relay.Binding != "b1" {
		t.Errorf("with an unsigned relay profile: binding %q, %v", relay.Binding, err)
	}
	t.Setenv("KYPOST_TENANCY", "")

	f.fake.org = orgB
	if _, _, _, _, err := f.authority(t, "info@acme.example"); !errors.Is(err, ErrCustomerDomainGone) {
		t.Errorf("another organisation's domain: %v", err)
	}
	f.fake.org = heldOrg
	down := errors.New("database is locked")
	f.fake.err = down
	if _, _, _, _, err := f.authority(t, "info@acme.example"); !errors.Is(err, down) {
		t.Errorf("an unreadable grant: %v", err)
	}
	f.Customers = nil
	if _, _, _, _, err := f.authority(t, "info@acme.example"); !errors.Is(err, ErrNativeOutboundStale) || errors.Is(err, ErrCustomerDomainGone) {
		t.Errorf("without customers' domains: %v", err)
	}
	// Where a cell has them switched off, only names that never were the platform's wait.
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	if _, _, _, _, err := f.authority(t, "info@acme.example"); !errors.Is(err, ErrCustomerDomainWaits) {
		t.Errorf("switched off on a cell: %v", err)
	}
	if _, _, _, _, err := f.authority(t, "two@old.test"); !errors.Is(err, ErrNativeOutboundStale) {
		t.Errorf("a retired platform domain on a cell: %v", err)
	}
	t.Setenv("KYPOST_TENANCY", "")
	if ok, err := f.Stored(t.Context(), f.u.ID, customID); err != nil || ok {
		t.Errorf("a refused message was stored: %v %v", ok, err)
	}
}

// While the domain can't send, nothing new is taken, and what is queued waits five days and
// then comes back.
func TestCustomDomainWaits(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
		t.Fatal(err)
	}
	// A message whose age can't be told is never given up for its age.
	if got := f.queuedFor(ctx, f.u.ID, "00000009-0000-4000-8000-000000000000", f.clock); got != 0 {
		t.Errorf("an unknown message had waited %v", got)
	}
	f.fake.err = ErrCustomerDomainWaits
	const other = "00000002-0000-4000-8000-000000000000"
	if err := f.Queue(ctx, f.u.ID, other, f.job("info@acme.example")); !errors.Is(err, ErrCustomerDomainWaits) {
		t.Fatal("taken while the domain waits", err)
	}
	if ok, err := f.Stored(ctx, f.u.ID, other); err != nil || ok {
		t.Fatal("stored while the domain waits", err)
	}
	expect := func(what, state string, notices int) {
		t.Helper()
		if err := f.Recover(ctx, f.u.ID, customID); err != nil {
			t.Fatal(what, err)
		}
		if got := f.state(t); got != state {
			t.Errorf("%s: %s, want %s", what, got, state)
		}
		if got := folderTexts(t, f.NativeOutbound, f.u.ID, "INBOX"); len(got) != notices {
			t.Errorf("%s: %d notices, want %d", what, len(got), notices)
		}
	}
	// The pause grows with the age, from 30 seconds to 8 minutes.
	paused := func(what string, want time.Duration) {
		t.Helper()
		if got := f.due(t, customID); got > want+5*time.Second || got < want-20*time.Second {
			t.Errorf("%s: paused for %v, want %v", what, got, want)
		}
	}
	queued := f.clock
	expect("at first", "queued", 0)
	paused("at first", 30*time.Second)
	f.clock = queued.Add(8 * time.Minute)
	expect("after 8 minutes", "queued", 0)
	paused("after 8 minutes", 4*time.Minute)
	f.fake.err = errors.New("can't ask")
	if err := f.Recover(ctx, f.u.ID, customID); !errors.Is(err, errCustomerUnknown) {
		t.Fatal(err)
	}
	paused("while nobody can tell", 4*time.Minute)
	f.fake.err = ErrCustomerDomainWaits
	f.clock = queued.Add(customerDomainWait - time.Minute)
	expect("almost five days later", "queued", 0)
	paused("almost five days later", 8*time.Minute)
	f.clock = f.clock.Add(2 * time.Minute)
	f.Orgs.(*servedOrgs).err = errors.New("suspended")
	expect("five days later, the organisation suspended", "queued", 0)
	f.Orgs.(*servedOrgs).err = nil
	expect("five days later", "failed", 1)
	if got := folderTexts(t, f.NativeOutbound, f.u.ID, "INBOX")[0]; !strings.Contains(got, "couldn't send for five days") || !strings.Contains(got, "recipient@example.net") {
		t.Errorf("the notice is\n%s", got)
	}
	if got := folderTexts(t, f.NativeOutbound, f.u.ID, "Drafts"); len(got) != 1 {
		t.Errorf("%d drafts, want the message back", len(got))
	}
}

// Whether the domain may send can't be asked at all, before the claim or after it: the message is
// tried again, and after the same five days it goes back to its sender.
func TestCustomDomainUnanswered(t *testing.T) {
	down := errors.New("the domain key is unreadable")
	for name, fail := range map[string]func(f *customOutbound){
		"at the claim": func(f *customOutbound) { f.fake.err = down },
		"after the fences": func(f *customOutbound) {
			f.fake.again = func(context.Context) (CustomerGrant, error) { return CustomerGrant{}, down }
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := customOutboundFixture(t)
			if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
				t.Fatal(err)
			}
			f.fake.asked = nil
			fail(f)
			if err := f.Recover(ctx, f.u.ID, customID); !errors.Is(err, down) || f.state(t) != "queued" {
				t.Errorf("at first: %s, %v", f.state(t), err)
			}
			// Another message, since the first one's next attempt has to wait for real.
			f = customOutboundFixture(t)
			if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
				t.Fatal(err)
			}
			f.fake.asked = nil
			fail(f)
			f.clock = f.clock.Add(customerDomainWait + time.Minute)
			if err := f.Recover(ctx, f.u.ID, customID); err != nil || f.state(t) != "failed" {
				t.Errorf("five days later: %s, %v", f.state(t), err)
			}
			if got := folderTexts(t, f.NativeOutbound, f.u.ID, "Drafts"); len(got) != 1 {
				t.Errorf("%d drafts, want the message back", len(got))
			}
		})
	}
}

// Switching customers' domains off loses no queued mail: it waits, and comes back in the end.
func TestCustomDomainsSwitchedOff(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
		t.Fatal(err)
	}
	f.Customers = nil
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	for _, want := range []string{"queued", "failed"} {
		if err := f.Recover(ctx, f.u.ID, customID); err != nil || f.state(t) != want {
			t.Errorf("%s, want %s (%v)", f.state(t), want, err)
		}
		f.due(t, customID)
		f.clock = f.clock.Add(customerDomainWait + time.Minute)
	}
	if got := folderTexts(t, f.NativeOutbound, f.u.ID, "Drafts"); len(got) != 1 {
		t.Errorf("%d drafts, want the message back", len(got))
	}
}

// The domain is asked about once more when the fences are gone, before anything leaves. A
// changed answer stops the message, which costs it no attempt.
func TestCustomDomainAskedAgain(t *testing.T) {
	down := errors.New("database is locked")
	for name, tc := range map[string]struct {
		change func(g *CustomerGrant) error
		want   error
	}{
		"nothing":            {},
		"staff stopped it":   {func(*CustomerGrant) error { return ErrCustomerDomainWaits }, ErrCustomerDomainWaits},
		"taken away":         {func(*CustomerGrant) error { return ErrCustomerDomainGone }, ErrCustomerDomainGone},
		"store unreadable":   {func(*CustomerGrant) error { return down }, down},
		"another binding":    {func(g *CustomerGrant) error { g.Binding = "b2"; return nil }, ErrNativeOutboundHeld},
		"another key":        {func(g *CustomerGrant) error { g.Key.Private = []byte("other"); return nil }, ErrNativeOutboundHeld},
		"the evidence is up": {func(g *CustomerGrant) error { g.Until = time.Now(); return nil }, ErrNativeOutboundHeld},
	} {
		t.Run(name, func(t *testing.T) {
			f := customOutboundFixture(t)
			sent := 0
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { sent++; return "id", nil })
			t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
			f.fake.again = func(context.Context) (CustomerGrant, error) {
				g := f.fake.grant
				if tc.change != nil {
					if err := tc.change(&g); err != nil {
						return CustomerGrant{}, err
					}
				}
				return g, nil
			}
			expect := func(what string, result NativeOutboundResult, err error, state string) {
				t.Helper()
				if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) || result.NotStored || result.Deliveries != 1 {
					t.Errorf("%s: %+v, %v, want %v", what, result, err, tc.want)
				}
				if statuses, _, err := f.Status(t.Context(), f.u.ID, customID); err != nil || len(statuses) != 1 || statuses[0].State != state || state == "queued" && statuses[0].Attempts != 0 {
					t.Errorf("%s: %+v, %v, want %s", what, statuses, err, state)
				}
			}
			if tc.want == nil {
				result, err := f.Send(t.Context(), f.u.ID, customID, f.job("info@acme.example"))
				expect("sent", result, err, "accepted")
				if sent != 1 || len(f.fake.asked) != 2 {
					t.Errorf("%d sent, asked %d times", sent, len(f.fake.asked))
				}
				return
			}
			result, err := f.Send(t.Context(), f.u.ID, customID, f.job("info@acme.example"))
			expect("sent", result, err, "queued")
			// The worker's attempt asks the same.
			const other = "00000002-0000-4000-8000-000000000000"
			f.fake.asked = nil
			if err := f.Queue(t.Context(), f.u.ID, other, f.job("info@acme.example")); err != nil {
				t.Fatal(err)
			}
			f.fake.asked = nil
			if _, err := f.Submit(t.Context(), f.u.ID, other, 0); !errors.Is(err, tc.want) {
				t.Errorf("tried again: %v, want %v", err, tc.want)
			}
			if sent != 0 {
				t.Errorf("%d messages left", sent)
			}
		})
	}
	// A caller who hung up doesn't stop what is stored, and the platform's mail asks nobody.
	f := customOutboundFixture(t)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	f.fake.again = func(ctx context.Context) (CustomerGrant, error) { return f.fake.grant, ctx.Err() }
	f.fake.asked = []string{""}
	c := nativeOutboundClaim{from: "info@acme.example", orgID: heldOrg, relay: mailmsg.DomainRelay{Binding: "b1"}}
	if err := f.checkCustomer(gone, c); err != nil {
		t.Error("the caller hung up:", err)
	}
	f.Customers = nil
	if err := f.checkCustomer(gone, nativeOutboundClaim{from: "two@example.test"}); err != nil {
		t.Error("the platform's mail:", err)
	}
}

// An address given to somebody else ends its queued mail although the domain waits too.
func TestCustomDomainWaitsKeepsStaleChecks(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.ReleaseNativeAlias(addressFixture{life: f.life}.holder(ctx, "info@acme.example"), f.StateRoot, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	f.fake.err = ErrCustomerDomainWaits
	if err := f.Recover(ctx, f.u.ID, customID); !errors.Is(err, ErrNativeOutboundStale) || f.state(t) != "quarantined" {
		t.Errorf("%v, %s", err, f.state(t))
	}
}

// A new domain's cap is asked before a message is stored and at every attempt. Mail over it
// waits like for any other quota, and the platform's addresses never count there.
func TestCustomDomainFirstWeekCap(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	f.fake.grant.NewDomain = "acme.example"
	var asked []string
	var refuse error
	f.Admission = func(_ context.Context, _ string, _ users.User, _ []string, newDomain string, _ config.SendQuota, _ time.Time) (time.Duration, error) {
		asked = append(asked, newDomain)
		return time.Hour, refuse
	}
	if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
		t.Fatal(err)
	}
	refuse = state.ErrNewDomainQuota
	if err := f.Recover(ctx, f.u.ID, customID); err != nil && !errors.Is(err, state.ErrSendQuota) {
		t.Fatal(err)
	}
	if got := f.state(t); got != "queued" {
		t.Errorf("over the cap: %s", got)
	}
	if got := f.due(t, customID); got < 10*time.Second {
		t.Errorf("over the cap, tried again after %v", got)
	}
	const other = "00000002-0000-4000-8000-000000000000"
	if err := f.Queue(ctx, f.u.ID, other, f.job("info@acme.example")); !errors.Is(err, state.ErrNewDomainQuota) {
		t.Error("taken over the cap:", err)
	}
	if ok, err := f.Stored(ctx, f.u.ID, other); err != nil || ok {
		t.Error("stored over the cap", err)
	}
	refuse = nil
	if err := f.Queue(ctx, f.u.ID, other, f.job("two@example.test")); err != nil {
		t.Fatal(err)
	}
	if want := []string{"acme.example", "acme.example", "acme.example", ""}; !slices.Equal(asked, want) {
		t.Errorf("counted under %q, want %q", asked, want)
	}
}

// Once the domain isn't the organisation's any more, queued mail comes back at once.
// Waiting mail does not keep newer mail of the same mailbox out of the worker's passes, which take
// the oldest messages that are due, up to a limit.
func TestCustomDomainWaitsHoldsNothingUp(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	id := func(i int) string { return fmt.Sprintf("%08d-0000-4000-8000-000000000000", i) }
	const waiting, limit = 6, 5
	for i := range waiting {
		if err := f.Queue(ctx, f.u.ID, id(i+1), f.job("info@acme.example")); err != nil {
			t.Fatal(err)
		}
	}
	platform := id(waiting + 1)
	if err := f.Queue(ctx, f.u.ID, platform, f.job("two@example.test")); err != nil {
		t.Fatal(err)
	}
	f.fake.err = ErrCustomerDomainWaits
	pass := func() []string {
		ids, err := f.Pending(ctx, f.u.ID, limit)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	first := pass()
	if len(first) != limit || slices.Contains(first, platform) {
		t.Fatalf("%d due at first", len(first))
	}
	for _, id := range first {
		if err := f.Recover(ctx, f.u.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	if got := pass(); len(got) != 2 || !slices.Contains(got, platform) {
		t.Errorf("due in the next pass: %v", got)
	}
}

func TestCustomDomainGone(t *testing.T) {
	ctx := t.Context()
	f := customOutboundFixture(t)
	if err := f.Queue(ctx, f.u.ID, customID, f.job("info@acme.example")); err != nil {
		t.Fatal(err)
	}
	f.fake.org = orgB
	if err := f.Recover(ctx, f.u.ID, customID); err != nil {
		t.Fatal(err)
	}
	got := folderTexts(t, f.NativeOutbound, f.u.ID, "INBOX")
	if f.state(t) != "failed" || len(got) != 1 || !strings.Contains(got[0], "isn't your organisation's any more") {
		t.Errorf("%s, notices:\n%s", f.state(t), strings.Join(got, "\n---\n"))
	}
	if got := folderTexts(t, f.NativeOutbound, f.u.ID, "Drafts"); len(got) != 1 {
		t.Errorf("%d drafts, want the message back", len(got))
	}
}

// The key of an address on a customer's domain is that of the account that gets its mail.
func TestNativeKeyAddressCustom(t *testing.T) {
	f, d := customFixture(t)
	f.add(t, "one", "info@acme.example")
	f.add(t, "one", "old@acme.example")
	if _, err := f.life.ReleaseNativeAlias(f.holder(t.Context(), "old@acme.example"), f.root, "old@acme.example"); err != nil {
		t.Fatal(err)
	}
	one, two := f.ids["one"], f.ids["two"]
	expect := func(cases map[string]KeyAddress) {
		t.Helper()
		for address, want := range cases {
			got, err := f.life.NativeKeyAddress(t.Context(), address)
			if err != nil || got != want {
				t.Errorf("%s: %+v %v, want %+v", address, got, err, want)
			}
			// The same account the mail goes to.
			if x, tagged, err := f.life.NativeAddressFor(address); err != nil || (x.State == "active") != (got.State == KeyAddressHeld) || got.State == KeyAddressHeld && (x.Mailbox != got.Mailbox || tagged != got.Tagged) {
				t.Errorf("%s: mail goes to %+v (tagged %v, %v), the key is of %+v", address, x, tagged, err, got)
			}
		}
	}
	expect(map[string]KeyAddress{
		"info@acme.example":       {State: KeyAddressHeld, Address: "info@acme.example", Mailbox: one, User: one},
		"info+x@acme.example":     {State: KeyAddressHeld, Address: "info@acme.example", Tagged: true, Mailbox: one, User: one},
		"old@acme.example":        {State: KeyAddressOff, Address: "old@acme.example"},
		"postmaster@acme.example": {State: KeyAddressHeld, Address: "two@example.test", Mailbox: two, User: two},
		"abuse+x@acme.example":    {State: KeyAddressHeld, Address: "two@example.test", Tagged: true, Mailbox: two, User: two},
		"nobody@acme.example":     {},
		"info@other.example":      {},
	})
	// An address somebody holds comes before the account holder, until it is given up.
	f.add(t, "one", "postmaster@acme.example")
	expect(map[string]KeyAddress{
		"postmaster@acme.example": {State: KeyAddressHeld, Address: "postmaster@acme.example", Mailbox: one, User: one},
	})
	if _, err := f.life.ReleaseNativeAlias(f.holder(t.Context(), "postmaster@acme.example"), f.root, "postmaster@acme.example"); err != nil {
		t.Fatal(err)
	}
	expect(map[string]KeyAddress{
		"postmaster@acme.example": {State: KeyAddressHeld, Address: "two@example.test", Mailbox: two, User: two},
	})
	// The next owner of the domain never gets a key of the last one's people.
	d.bind("acme.example", scopeB, orgB, "")
	expect(map[string]KeyAddress{"info@acme.example": {}, "postmaster@acme.example": {}})
	d.err = errors.New("database is locked")
	if _, err := f.life.NativeKeyAddress(t.Context(), "info@acme.example"); !errors.Is(err, d.err) {
		t.Errorf("unreadable domains: %v", err)
	}
}

// What bounces or draws complaints counts for the domain it was sent from, on both ways out;
// mail from the platform's own addresses counts for no customer's domain.
func TestCustomDomainFeedback(t *testing.T) {
	saved := sesRecordRetries
	sesRecordRetries = []time.Duration{0, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { sesRecordRetries = saved })
	for _, mode := range []string{"relay", "direct"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := customOutboundFixture(t)
			feedback := &unboundOnce{Store: f.SendLedger}
			f.Feedback = feedback
			relay := mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 1, Username: "operator", Password: "test-only"}
			if mode == "direct" {
				relay = mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "mail.example.test", SourceIP: "8.8.4.4", FeedbackDomain: "feedback.example.test"}
			}
			if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(f.ConfigDir, "native-relay.json"), f.keyPath(), relay); err != nil {
				t.Fatal(err)
			}
			sends := 0
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) {
				sends++
				return "ses-" + strings.Repeat("0", sends), nil
			})
			mailmsg.SetDirectTransportForTest(func(string, []string, []byte) error { sends++; return nil })
			t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil); mailmsg.SetDirectTransportForTest(nil) })
			paused := func() bool {
				t.Helper()
				// 50 recipients, 2 of them bounced: only what is bound to the domain is over 2 %.
				err := f.SendLedger.DomainRefusal(ctx, "acme.example", time.Now())
				if err != nil && !errors.Is(err, state.ErrSendPaused) {
					t.Fatal(err)
				}
				return err != nil
			}
			now := time.Now().Unix()
			if err := f.SendLedger.RecordSESMessage(ctx, "earlier", f.u.ID, heldOrg, 49, now); err != nil {
				t.Fatal(err)
			}
			if err := f.SendLedger.BindDomainMessage(ctx, "earlier", "acme.example"); err != nil {
				t.Fatal(err)
			}
			for _, a := range []string{"x@example.org", "y@example.org"} {
				if _, err := f.SendLedger.RecordSESEvent(ctx, "e:"+a, f.u.ID, "earlier", state.SESHard, a, now); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.Send(ctx, f.u.ID, "00000003-0000-4000-8000-000000000000", f.job("two@example.test")); err != nil || sends != 1 {
				t.Fatal(sends, err)
			}
			if paused() || feedback.calls != 0 {
				t.Fatalf("the platform's mail counts for the domain (%d bound)", feedback.calls)
			}
			// Not bound at the first try: a direct send doesn't leave, a relayed one is bound again.
			feedback.fails = 1
			_, err := f.Send(ctx, f.u.ID, customID, f.job("info@acme.example"))
			if mode == "direct" {
				if err == nil || sends != 1 || paused() {
					t.Fatalf("sent although it could not be bound: %d %v", sends, err)
				}
				_, err = f.Send(ctx, f.u.ID, "00000004-0000-4000-8000-000000000000", f.job("info@acme.example"))
			}
			if err != nil || sends != 2 {
				t.Fatal(sends, err)
			}
			if !paused() {
				t.Error("the domain's message doesn't count for it")
			}
		})
	}
}

// unboundOnce fails the first fails attempts to count a message for its domain.
type unboundOnce struct {
	*state.Store
	fails, calls int
}

func (f *unboundOnce) BindDomainMessage(ctx context.Context, messageID, domain string) error {
	f.calls++
	if f.fails > 0 {
		f.fails--
		return errors.New("transient")
	}
	return f.Store.BindDomainMessage(ctx, messageID, domain)
}

func (f *unboundOnce) RecordDomainMessage(ctx context.Context, messageID, userID, orgID, domain string, recipients int, now int64) error {
	if domain != "" {
		f.calls++
		if f.fails > 0 {
			f.fails--
			return errors.New("transient")
		}
	}
	return f.Store.RecordDomainMessage(ctx, messageID, userID, orgID, domain, recipients, now)
}

// Our own gateway does not hold the domain yet: the message waits without using up an attempt, and
// goes back after the usual five days. Every other temporary refusal is an ordinary retry.
func TestCustomDomainNotListedAtTheGateway(t *testing.T) {
	const own, platform = "info@acme.example", "two@example.test"
	unlisted := &textproto.Error{Code: 450, Msg: "4.7.1 <info@acme.example>: Sender address rejected: KY-DOMAIN-NOT-LISTED"}
	sender := func(answer error) error { return errors.Join(mailmsg.ErrSMTPSenderRefused, answer) } // at MAIL FROM
	for name, tc := range map[string]struct {
		from, mode string
		answer     error
		waits      bool
	}{
		"not listed":          {own, "", sender(unlisted), true},
		"after MAIL FROM":     {own, "", unlisted, false},
		"another 450":         {own, "", sender(&textproto.Error{Code: 450, Msg: "4.7.1 try again later"}), false},
		"another code":        {own, "", sender(&textproto.Error{Code: 451, Msg: unlisted.Msg}), false},
		"the platform's mail": {platform, "", sender(unlisted), false},
		"a recipient's MX":    {own, "direct", sender(unlisted), false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := customOutboundFixture(t)
			if tc.mode == "direct" {
				f.Feedback = f.SendLedger
				if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(f.ConfigDir, "native-relay.json"), f.keyPath(), mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "mail.example.test", SourceIP: "8.8.4.4", FeedbackDomain: "feedback.example.test"}); err != nil {
					t.Fatal(err)
				}
			}
			tries := 0
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) {
				tries++
				return "", fmt.Errorf("relay: %w", tc.answer)
			})
			mailmsg.SetDirectTransportForTest(func(string, []string, []byte) error { tries++; return fmt.Errorf("mx: %w", tc.answer) })
			t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil); mailmsg.SetDirectTransportForTest(nil) })
			result, err := f.Send(ctx, f.u.ID, customID, f.job(tc.from))
			want, attempts := "retryable", 1
			if tc.waits {
				want, attempts = "queued", 0
			}
			if errors.Is(err, ErrCustomerDomainWaits) != tc.waits || result.Accepted || result.NotStored || tries != 1 {
				t.Errorf("%+v, %v after %d tries", result, err, tries)
			}
			if statuses, _, err := f.Status(ctx, f.u.ID, customID); err != nil || len(statuses) != 1 || statuses[0].State != want || statuses[0].Attempts != attempts {
				t.Errorf("%+v, %v, want %s with %d attempts", statuses, err, want, attempts)
			}
			if !tc.waits {
				return
			}
			// Every try asks again whether the domain is still the organisation's.
			f.due(t, customID)
			f.fake.org = orgB
			if err := f.Recover(ctx, f.u.ID, customID); err != nil || f.state(t) != "failed" || tries != 1 {
				t.Errorf("the domain is gone: %v, %s after %d tries", err, f.state(t), tries)
			}
			f.fake.org = heldOrg
			const early, late = "00000002-0000-4000-8000-000000000000", "00000003-0000-4000-8000-000000000000"
			for _, id := range []string{early, late} {
				if err := f.Queue(ctx, f.u.ID, id, f.job(own)); err != nil {
					t.Fatal(err)
				}
			}
			for _, step := range []struct {
				id, state string
				after     time.Duration
				drafts    int
			}{{early, "queued", customerDomainWait - time.Minute, 1}, {late, "failed", customerDomainWait + time.Minute, 2}} {
				f.clock = time.Now().Add(step.after)
				if err := f.Recover(ctx, f.u.ID, step.id); err != nil {
					t.Fatal(err)
				}
				statuses, _, err := f.Status(ctx, f.u.ID, step.id)
				if err != nil || len(statuses) != 1 || statuses[0].State != step.state {
					t.Errorf("after %v: %+v, %v, want %s", step.after, statuses, err, step.state)
				}
				if got := folderTexts(t, f.NativeOutbound, f.u.ID, "Drafts"); len(got) != step.drafts {
					t.Errorf("after %v: %d drafts, want %d", step.after, len(got), step.drafts)
				}
			}
			if tries != 3 {
				t.Errorf("%d tries, want 3", tries)
			}
		})
	}
}
