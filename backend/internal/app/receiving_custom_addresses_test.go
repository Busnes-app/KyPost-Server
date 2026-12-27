//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// customAddresses is importFixture ("one" in org A, "two" in org B) where org A holds
// acme.example and müller.example with "one" as its account holder, and "one" has info@ on
// both. apply lists the domains in another state.
func customAddresses(t *testing.T) (r *receivingRuntime, created []users.User, apply func(state string)) {
	t.Helper()
	r, created = importFixture(t, receivingOrgA, receivingOrgB)
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", tlsStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
	now := time.Now().Truncate(time.Second)
	listed := []tenancy.MailDomain{}
	revision := 0
	apply = func(state string) {
		t.Helper()
		listed = listed[:0]
		for i, domain := range []string{"acme.example", "xn--mller-kva.example"} {
			d := domainBinding(i+1, domain, state, now)
			d.Revision += int64(revision)
			listed = append(listed, d)
		}
		revision += 10
		if err := tenancy.ApplyMailDomains(t.Context(), r.tenancy, sso.HoldDomains(r.configDir), []string{"test-1"}, listed, now); err != nil {
			t.Fatal(err)
		}
	}
	customDomainsAt(t, r, &now, func() ([]tenancy.MailDomain, error) { return listed, nil })
	apply(tenancy.DomainVerified)
	var held int64
	if err := r.tenancy.QueryRow(`SELECT revision FROM orgs WHERE id = ?`, receivingOrgA).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.SetHolder(t.Context(), r.tenancy, sso.HoldDomains(r.configDir), receivingOrgA, created[0].SSOSub, held); err != nil {
		t.Fatal(err)
	}
	r.life.Custom = processor.LedgerDomains(r.tenancy, sso.NewStore(r.configDir))
	holder := sso.WithAccountHolder(t.Context(), sso.AccountHolder{Org: receivingOrgA, Issuer: created[0].SSOIssuer, Subject: created[0].SSOSub})
	for _, address := range []string{"info@acme.example", "info@xn--mller-kva.example"} {
		if _, err := r.life.AddNativeAlias(holder, r.stateDir, assignment(t, r, created[0]).Owner.Mailbox, address); err != nil {
			t.Fatal(err)
		}
	}
	return r, created, apply
}

func TestHostedBindCustomAddresses(t *testing.T) {
	r, _, apply := customAddresses(t)
	for recipient, want := range map[string]int{
		"info@acme.example":                0,
		"Info@ACME.example":                0,
		"info+shop@acme.example":           0,
		"postmaster@acme.example":          0, // the account holder's
		"abuse@acme.example":               0,
		"info@müller.example":              0, // as Maddy hands it over
		"info@xn--mller-kva.example":       0,
		"nobody@acme.example":              3, // no catch-all
		"nobody+info@acme.example":         3,
		"one@acme.example":                 3, // a mailbox's name on the platform is none here
		"info@sub.acme.example":            18,
		"info@acme.example.":               3,
		"one@example.test":                 0,
		"info@example.test":                3,
		"postmaster@xn--mller-kva.example": 0,
	} {
		if got := bindExit(r, "rcpt-"+recipient, recipient, probeSource); got != want {
			t.Errorf("%s: exit %d, want %d", recipient, got, want)
		}
	}
	// The ledger's key is no address from outside.
	x, err := r.life.NativeAddress("info@acme.example")
	if err != nil || x.Scope() == "" {
		t.Fatalf("%+v, %v", x, err)
	}
	if got := bindExit(r, "rcpt-key", x.Key(), probeSource); got == 0 {
		t.Error("a ledger key was accepted as a recipient")
	}

	// The ledger row stands, but the organisation that holds the domain is another one.
	give := func(org string) {
		t.Helper()
		if _, err := r.tenancy.Exec(`UPDATE mail_domains SET org_id = ? WHERE domain = 'acme.example'`, org); err != nil {
			t.Fatal(err)
		}
	}
	give(receivingOrgB)
	if got := bindExit(r, "foreign", "info@acme.example", probeSource); got != 3 {
		t.Errorf("mail for one organisation's domain routed into another: exit %d", got)
	}
	give(receivingOrgA)

	for _, c := range []struct {
		state string
		want  int
	}{{tenancy.DomainLapsed, 0}, {tenancy.DomainVerified, 0}, {tenancy.DomainPending, 19}, {tenancy.DomainVerified, 0}, {tenancy.DomainReleasing, 18}} {
		apply(c.state)
		if got := bindExit(r, "state-"+c.state, "info@acme.example", probeSource); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.state, got, c.want)
		}
	}
}

// A delivery for an address on a customer's domain is bound to the ledger's key, imported once
// into the holder's mailbox, and nothing outside the ledger shows the key.
func TestHostedCustomAddressDelivery(t *testing.T) {
	r, created, _ := customAddresses(t)
	ctx := t.Context()
	deliver(t, r, "mixed", "info+shop@acme.example", "info@müller.example", "two@example.test")
	d, err := r.holding.Get(ctx, r.gatewayID(), "mixed")
	if err != nil {
		t.Fatal(err)
	}
	var bound []string
	for _, b := range d.Bindings {
		bound = append(bound, sso.VisibleAddress(b.Address))
		if strings.HasPrefix(b.Address, "info@") && b.Address == sso.VisibleAddress(b.Address) {
			t.Errorf("bound to %s, not to the ledger's key", b.Address)
		}
	}
	slices.Sort(bound)
	if want := []string{"info@acme.example", "info@xn--mller-kva.example", "two@example.test"}; !slices.Equal(bound, want) {
		t.Fatalf("bound to %q", bound)
	}
	for list, ok := range map[string]bool{
		"info+shop@acme.example\ninfo@müller.example\ntwo@example.test":   true,
		"info@acme.example\ninfo@xn--mller-kva.example\ntwo@example.test": true,
		"info@acme.example\ntwo@example.test":                             false,
		"nobody@acme.example\ninfo@müller.example\ntwo@example.test":      false,
		"info@example.test\ninfo@müller.example\ntwo@example.test":        false,
	} {
		if err := r.checkAcceptedRecipients(ctx, d, list); (err == nil) != ok {
			t.Errorf("accepted recipients %q: %v", list, err)
		}
	}

	var seen []string
	rspamd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		seen = q.Header.Values("Rcpt")
		_, _ = w.Write([]byte(`{"action":"no action","score":0,"required_score":15}`))
	}))
	defer rspamd.Close()
	_, _ = scanReceivingSpam(ctx, []byte("From: a@b.test\r\n\r\nx"), d, "192.0.2.2", "mx.b.test", rspamd.URL)
	slices.Sort(seen)
	if !slices.Equal(seen, bound) {
		t.Errorf("the spam filter was told %q", seen)
	}

	// The receipt in the member's copy names the address the sender wrote to.
	own := assignment(t, r, created[0])
	clean := []byte("Subject: x\r\n\r\nx")
	stamps, err := r.stampCopies(ctx, d, clean, map[string]sso.NativeAssignment{own.Owner.Mailbox: own}, r.receiptProvenance(ctx, clean, ingress.Authentication{}, ""))
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := receipt.VerifyLocal(filepath.Join(r.stateDir, "receiving", "receipt-signer"), stamps[own.Owner.Mailbox],
		receipt.Binding{Cell: "install", OwnerID: own.UserID(), MailboxID: own.Owner.Mailbox, CopyID: receipt.CopyID(d.Gateway, d.ID, own.Owner.Mailbox)})
	if err != nil || !strings.HasPrefix(stamp.Recipient, "info@") || stamp.Recipient != sso.VisibleAddress(stamp.Recipient) {
		t.Errorf("receipt for %q, %v", stamp.Recipient, err)
	}

	pass(t, r, "worker")
	for i := range created {
		if got := inbox(t, r, created[i]); !slices.Equal(got, []string{"mixed"}) {
			t.Errorf("member %d has %q", i, got)
		}
	}
	if got := stateOf(t, r, r.gatewayID(), "mixed"); got != "archived" && got != "gone" {
		t.Errorf("delivery %s after its import", got)
	}
}

// Mail accepted before the domain was removed is kept, but reaches nobody's inbox by itself.
func TestHostedCustomAddressRemovedBeforeImport(t *testing.T) {
	r, created, apply := customAddresses(t)
	deliver(t, r, "late", "info@acme.example")
	apply(tenancy.DomainRemoved)
	if err := r.life.ReconcileNativeAddresses(t.Context()); err != nil {
		t.Fatal(err)
	}
	pass(t, r, "worker")
	if got := inbox(t, r, created[0]); len(got) != 0 {
		t.Fatalf("inbox %q", got)
	}
	if s := stateOf(t, r, r.gatewayID(), "late"); s != "quarantined" {
		t.Fatalf("the delivery is %s", s)
	}
	held, err := r.life.QuarantinedDeliveries(t.Context(), r.holding, 0)
	if err != nil || len(held) != 1 || len(held[0].Recipients) != 1 {
		t.Fatalf("staff see %+v, %v", held, err)
	}
	// Whose mailbox it is, but not the address: that is the account holder's to see.
	if x := held[0].Recipients[0]; x.Address != "" || !x.CustomDomain || x.Mailbox != assignment(t, r, created[0]).Owner.Mailbox {
		t.Fatalf("staff see %+v", x)
	}
}

// A domain that may not receive any more between RCPT and the message's end refuses the message.
func TestHostedCustomDomainEndsBeforeTheMessage(t *testing.T) {
	r, _, apply := customAddresses(t)
	if err := r.bind(t.Context(), "cut", tlsSender, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	accept := func() error { return r.accept(t.Context(), "cut", tlsSender, strings.NewReader("Subject: x\r\n\r\nx")) }
	apply(tenancy.DomainPending)
	if err := accept(); !errors.Is(err, errDomainPending) {
		t.Fatalf("pending: %v", err)
	}
	apply(tenancy.DomainVerified)
	if err := accept(); err != nil {
		t.Fatal(err)
	}
}

// passDomain gives acme.example to org B under a new binding, as a poll does, before any pass of
// the ledger.
func passDomain(t *testing.T, r *receivingRuntime) {
	t.Helper()
	if _, err := r.tenancy.Exec(`UPDATE mail_domains SET org_id = ?, scope = ? WHERE domain = 'acme.example'`, receivingOrgB, "99999999-9999-4999-8999-999999999999"); err != nil {
		t.Fatal(err)
	}
}

const plainMessage = "Subject: x\r\n\r\nx"

// The domain passes to another organisation between RCPT and the message's end: nothing
// reaches the former one, the mail for postmaster@ included.
func TestHostedCustomDomainPassesBeforeTheMessage(t *testing.T) {
	r, created, _ := customAddresses(t)
	for _, name := range []string{"info", "postmaster"} {
		if err := r.bind(t.Context(), name, tlsSender, name+"@acme.example"); err != nil {
			t.Fatal(err)
		}
	}
	passDomain(t, r)
	// The new organisation has no account holder, as KyIdentity says.
	if _, err := r.tenancy.Exec(`UPDATE orgs SET holder = '', holder_revision = revision WHERE id = ?`, receivingOrgB); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"info", "postmaster"} {
		if err := r.acceptWithRecipients(t.Context(), name, tlsSender, strings.NewReader(plainMessage), name+"@acme.example"); !errors.Is(err, ingress.ErrRoute) {
			t.Errorf("%s: %v", name, err)
		}
		// Past the check before the fence, which the domain passed a moment too early.
		d, err := r.holding.GetMetadata(t.Context(), r.gatewayID(), name)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.commitAccept(t.Context(), d, tlsSender, name+"@acme.example", []byte(plainMessage), []sso.NativeDomain{}, ingress.ScanUnknown, receipt.Payload{}); !errors.Is(err, ingress.ErrRoute) {
			t.Errorf("%s under the fence: %v", name, err)
		}
	}
	// The binding alone refuses too, where the gateway does not name the recipients again.
	if err := r.accept(t.Context(), "info", tlsSender, strings.NewReader(plainMessage)); !errors.Is(err, ingress.ErrRoute) {
		t.Errorf("without recipients: %v", err)
	}
	pass(t, r, "worker")
	for i := range created {
		if got := inbox(t, r, created[i]); len(got) != 0 {
			t.Errorf("member %d has %q", i, got)
		}
	}
}

// The mailbox's owner is no longer in the organisation that holds the domain.
func TestHostedCustomAddressOwnerMovesBeforeTheMessage(t *testing.T) {
	r, _, _ := customAddresses(t)
	if err := r.bind(t.Context(), "moved", tlsSender, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tenancy.Exec(`UPDATE mail_domains SET org_id = ? WHERE domain = 'acme.example'`, receivingOrgB); err != nil {
		t.Fatal(err)
	}
	if err := r.accept(t.Context(), "moved", tlsSender, strings.NewReader(plainMessage)); !errors.Is(err, ingress.ErrRoute) {
		t.Fatal(err)
	}
}

// Mail accepted for one organisation and not yet imported when the domain passes to another one
// waits in quarantine, also before the ledger's pass has seen the change. The same for the
// mail of its postmaster@ and abuse@, once somebody else is the account holder too.
func TestHostedCustomDomainPassesBeforeImport(t *testing.T) {
	r, created, _ := customAddresses(t)
	names := []string{"info", "postmaster", "abuse"}
	check := func(what, state string, names ...string) {
		t.Helper()
		pass(t, r, "worker")
		for i := range created {
			if got := inbox(t, r, created[i]); len(got) != 0 {
				t.Errorf("%s: member %d has %q", what, i, got)
			}
		}
		for _, name := range names {
			if s := stateOf(t, r, r.gatewayID(), what+name); s != state {
				t.Errorf("%s: the delivery for %s is %s", what, name, s)
			}
		}
	}
	for _, name := range names {
		deliver(t, r, "passed "+name, name+"@acme.example")
	}
	passDomain(t, r)
	check("passed ", "quarantined", names...)
	deliver(t, r, "holder postmaster", "postmaster@xn--mller-kva.example")
	if _, err := r.tenancy.Exec(`UPDATE orgs SET holder = 'somebody-else' WHERE id = ?`, receivingOrgA); err != nil {
		t.Fatal(err)
	}
	check("holder ", "quarantined", "postmaster")
}

// Mail for postmaster@ and abuse@ reaches the account holder. It waits while a new revision of
// the organisation has not named one yet, and reaches nobody once KyIdentity names none.
func TestHostedCustomDomainHolderMail(t *testing.T) {
	r, created, _ := customAddresses(t)
	var revision int64
	if err := r.tenancy.QueryRow(`SELECT revision FROM orgs WHERE id = ?`, receivingOrgA).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	// As a poll does it: the new revision first, its account holder after it.
	next := func() {
		t.Helper()
		revision++
		if _, err := r.tenancy.Exec(`UPDATE orgs SET revision = ? WHERE id = ?`, revision, receivingOrgA); err != nil {
			t.Fatal(err)
		}
	}
	name := func(holder string) {
		t.Helper()
		if err := tenancy.SetHolder(t.Context(), r.tenancy, sso.HoldDomains(r.configDir), receivingOrgA, holder, revision); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, want ...string) {
		t.Helper()
		pass(t, r, "worker")
		if got := inbox(t, r, created[0]); !slices.Equal(got, want) {
			t.Errorf("%s: inbox %q, want %q", what, got, want)
		}
	}
	deliver(t, r, "both", "postmaster@acme.example", "abuse@müller.example", "one@example.test")
	if err := r.bind(t.Context(), "cut", tlsSender, "postmaster@acme.example"); err != nil {
		t.Fatal(err)
	}
	next()
	if err := r.accept(t.Context(), "cut", tlsSender, strings.NewReader(plainMessage)); err == nil || errors.Is(err, ingress.ErrRoute) {
		t.Errorf("a message whose holder is not known yet: %v, want a refusal for now", err)
	}
	if got := bindExit(r, "early", "postmaster@acme.example", probeSource); got != 1 {
		t.Errorf("a recipient whose holder is not known yet: exit %d, want 1 (try again later)", got)
	}
	expect("not named yet")
	if s := stateOf(t, r, r.gatewayID(), "both"); s == "quarantined" {
		t.Error("mail whose holder is not known yet was quarantined")
	}
	name(created[0].SSOSub)
	expect("named again", "both")

	deliver(t, r, "none", "postmaster@acme.example")
	next()
	name("")
	expect("nobody any more", "both")
	if s := stateOf(t, r, r.gatewayID(), "none"); s != "quarantined" {
		t.Errorf("mail for an organisation without an account holder is %s", s)
	}
	held, err := r.life.QuarantinedDeliveries(t.Context(), r.holding, 0)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := json.Marshal(held); err != nil || len(held) != 1 || !strings.Contains(string(out), `"address":"","customDomain":true`) || strings.Contains(string(out), "one@example.test") {
		t.Errorf("staff see %s %v", out, err)
	}
}

// A domain or its account holder passes on only when no message is being written for the former
// one. A read that changes nothing waits for none.
func TestHostedCustomDomainWaitsForTheImport(t *testing.T) {
	r, created, apply := customAddresses(t)
	apply(tenancy.DomainVerified)
	soon := func() context.Context {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	list := func(ctx context.Context, state string, revision int64) error {
		var listed []tenancy.MailDomain
		for i, domain := range []string{"acme.example", "xn--mller-kva.example"} {
			d := domainBinding(i+1, domain, state, time.Now())
			d.Revision += revision
			listed = append(listed, d)
		}
		return tenancy.ApplyMailDomains(ctx, r.tenancy, sso.HoldDomains(r.configDir), []string{"test-1"}, listed, time.Now())
	}
	var held int64
	if err := r.tenancy.QueryRow(`SELECT revision FROM orgs WHERE id = ?`, receivingOrgA).Scan(&held); err != nil {
		t.Fatal(err)
	}
	holder := func(ctx context.Context, subject string) error {
		return tenancy.SetHolder(ctx, r.tenancy, sso.HoldDomains(r.configDir), receivingOrgA, subject, held)
	}
	err := r.withAuthority(t.Context(), true, []string{assignment(t, r, created[0]).Owner.Mailbox}, nil, nil, func(context.Context, map[string]sso.NativeAssignment) error {
		if err := list(soon(), tenancy.DomainRemoved, 100); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the domains went meanwhile: %v", err)
		}
		if err := holder(soon(), "somebody-else"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("another holder meanwhile: %v", err)
		}
		return errors.Join(list(t.Context(), tenancy.DomainVerified, 10), holder(t.Context(), created[0].SSOSub))
	})
	if err != nil {
		t.Fatal("nothing changed and yet it waited", err)
	}
	if now, err := tenancy.AccountHolder(t.Context(), r.tenancy, receivingOrgA); err != nil || now != created[0].SSOSub {
		t.Errorf("holder %q %v", now, err)
	}
	if err := errors.Join(list(t.Context(), tenancy.DomainRemoved, 100), holder(t.Context(), "somebody-else")); err != nil {
		t.Fatal(err)
	}
	if live, _, err := tenancy.LiveMailDomains(t.Context(), r.tenancy, ""); err != nil || len(live) != 0 {
		t.Errorf("still live: %+v %v", live, err)
	}
}

// Customers' domains are turned off: a message whose recipient was bound before is put off, and
// one accepted before waits until they are on again.
func TestHostedCustomDomainsTurnedOff(t *testing.T) {
	r, created, _ := customAddresses(t)
	if err := r.bind(t.Context(), "staged", tlsSender, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	if err := r.bind(t.Context(), "staged holder", tlsSender, "postmaster@acme.example"); err != nil {
		t.Fatal(err)
	}
	deliver(t, r, "accepted", "info@acme.example")
	deliver(t, r, "holder", "abuse@acme.example")
	domains, custom := r.customDomains, r.life.Custom
	r.customDomains, r.life.Custom = nil, nil
	for _, id := range []string{"staged", "staged holder"} {
		if err := r.accept(t.Context(), id, tlsSender, strings.NewReader(plainMessage)); !errors.Is(err, errDomainCopyOld) {
			t.Errorf("%s: %v", id, err)
		}
	}
	pass(t, r, "worker")
	for _, id := range []string{"accepted", "holder"} {
		if s := stateOf(t, r, r.gatewayID(), id); s != "pending" || len(inbox(t, r, created[0])) != 0 {
			t.Errorf("%s decided without knowing: %s", id, s)
		}
	}
	r.customDomains, r.life.Custom = domains, custom
	pass(t, r, "worker")
	got := inbox(t, r, created[0])
	if slices.Sort(got); !slices.Equal(got, []string{"accepted", "holder"}) {
		t.Errorf("inbox %q", got)
	}
}

// The domains can't be read: neither the message nor the import is decided.
func TestHostedCustomDomainsUnreadable(t *testing.T) {
	r, created, _ := customAddresses(t)
	if err := r.bind(t.Context(), "staged", tlsSender, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	deliver(t, r, "accepted", "info@acme.example")
	real := r.life.Custom
	r.life.Custom = unreadableDomains{}
	if err := r.accept(t.Context(), "staged", tlsSender, strings.NewReader(plainMessage)); err == nil || errors.Is(err, ingress.ErrRoute) {
		t.Errorf("staged: %v", err)
	}
	pass(t, r, "worker")
	if s := stateOf(t, r, r.gatewayID(), "accepted"); s == "quarantined" || len(inbox(t, r, created[0])) != 0 {
		t.Errorf("decided without knowing: %s", s)
	}
	r.life.Custom = real
	pass(t, r, "worker")
	if got := inbox(t, r, created[0]); !slices.Equal(got, []string{"accepted"}) {
		t.Errorf("inbox %q", got)
	}
}

type unreadableDomains struct{}

func (unreadableDomains) Live(context.Context, string) (map[string]sso.CustomDomain, error) {
	return nil, errors.New("down")
}
func (unreadableDomains) Dormant(context.Context) (map[string]bool, error) {
	return nil, errors.New("down")
}
func (unreadableDomains) SubjectOrg(context.Context, string, string) (string, error) {
	return "", errors.New("down")
}

// An own domain's mail is never signed for Calendar as mail from outside.
func TestCustomDomainIsNotSignedAsOutside(t *testing.T) {
	r, _, apply := customAddresses(t)
	answers := func(when string, want map[string]string) {
		t.Helper()
		for from, code := range want {
			if got := r.ownDomain(t.Context(), from); got != code {
				t.Errorf("%s, %s: %q, want %q", when, from, got, code)
			}
		}
	}
	answers("bound", map[string]string{"info@acme.example": unsignedOwnDomain, "x@müller.example": unsignedOwnDomain, "x@guests.test": "", "x@foo_bar.example": "", "x@ab--cd.example": "", "x@example.test": unsignedOwnDomain})
	apply(tenancy.DomainRemoved)
	answers("removed", map[string]string{"info@acme.example": "", "x@example.test": unsignedOwnDomain})
	if err := r.tenancy.Close(); err != nil {
		t.Fatal(err)
	}
	answers("store away", map[string]string{"info@acme.example": unsignedNoDomainList})
}

// The account holder's mail needs both: the customer's domain, and the platform's, which their
// own address is on.
func TestHostedCustomDomainHolderKeyNeedsBothDomains(t *testing.T) {
	r, created, _ := customAddresses(t)
	for _, domain := range []string{"acme.example", "xn--mller-kva.example"} {
		x, _, err := r.life.NativeAddressFor("abuse@" + domain)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := r.customDomains.keyDomain(t.Context(), x.Key()); err != nil || got != domain {
			t.Errorf("%s: %q %v", domain, got, err)
		}
		proofs, err := r.verifyDomains(t.Context(), []string{x.Key(), "info@" + domain + "." + sso.HolderScope(x.Key()) + ".invalid"})
		if err != nil || len(proofs) != 1 || proofs[0].Domain != "example.test" {
			t.Errorf("%s: proofs %+v %v", domain, proofs, err)
		}
	}
	x, _, err := r.life.NativeAddressFor("abuse@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{assignment(t, r, created[0]).Owner.Mailbox}
	check := func() error {
		return r.withAuthority(t.Context(), true, ids, []string{x.Key()}, nil, func(context.Context, map[string]sso.NativeAssignment) error { return nil })
	}
	if err := check(); err != nil {
		t.Error(err)
	}
	// A fresh challenge ends the platform domain's proof.
	if _, err := r.domains.ConfigureDomain(t.Context(), "example.test", created[0].SSOIssuer); err != nil {
		t.Fatal(err)
	}
	if err := check(); !errors.Is(err, sso.ErrNativeDomain) {
		t.Errorf("the platform's domain is not proven: %v", err)
	}
}

// An import that failed for another reason does not take the account holder's mail for retired.
func TestHostedCustomDomainHolderBindingRetires(t *testing.T) {
	r, created, _ := customAddresses(t)
	x, _, err := r.life.NativeAddressFor("abuse@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	own := assignment(t, r, created[0]).Owner
	b := ingress.Binding{Address: x.Key(), Issuer: own.Issuer, Subject: own.Subject, Mailbox: own.Mailbox, Generation: x.Generation}
	if r.bindingsRetired(t.Context(), []ingress.Binding{b}) {
		t.Error("retired while the holder has the address")
	}
	b.Generation++
	if !r.bindingsRetired(t.Context(), []ingress.Binding{b}) {
		t.Error("stands with another generation")
	}
}
