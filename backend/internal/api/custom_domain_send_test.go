//go:build linux

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

const acmeBinding = "00000000-0000-4000-8000-000000000001"

// hostedRuleFixture is a rule fixture with customers' domains on and a relay that signs, as a
// hosted cell needs.
func hostedRuleFixture(t *testing.T) *ruleFixture {
	t.Helper()
	fx := newRuleFixture(t)
	ownDomains(t, fx.orgFixture)
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	must1(mailmsg.SaveDomainRelay(t.Context(), filepath.Join(fx.srv.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"),
		mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p", SignRelay: true}))
	return fx
}

// domainSendFixture is a rule fixture whose fx.a holds info@acme.example, on org A's own
// domain, and writes from it. The domain can't send yet: nothing is known of its keys.
func domainSendFixture(t *testing.T) *ruleFixture {
	t.Helper()
	fx := hostedRuleFixture(t)
	fx.srv.cells = []string{testCell}
	t.Setenv(config.DKIMSuffixEnv, "dkim.mail.example")
	t.Setenv(config.DomainResolverEnv, "127.0.0.1:1")
	fx.srv.domainKey = must1(cryptutil.LoadOrCreateKey(filepath.Join(config.SecretDir(), tenancy.DomainKeyFile)))
	must1(fx.srv.ssoLifecycle.AddNativeAlias(fx.domainHolder(t.Context(), "info@acme.example"), fx.srv.stateDir, fx.a.ID, "info@acme.example"))
	fx.from = "info@acme.example"
	return fx
}

func (fx *ruleFixture) exec(q string, args ...any) {
	fx.t.Helper()
	must1(fx.srv.tenancy.Exec(q, args...))
}

// domainReady stores what the keeper would have found of acme.example: a key in use, three
// delegated selectors, an enforced policy and a paid organisation.
func (fx *ruleFixture) domainReady() {
	fx.t.Helper()
	const label, suffix = "l1", "dkim.mail.example"
	now := time.Now().Unix()
	fx.exec(`UPDATE orgs SET home_region = ?, external_send_revision = revision, external_send = 'ramp', external_send_since = ? WHERE id = ?`, testCell, now-60, orgA)
	fx.exec(`INSERT INTO mail_domain_labels(binding_id, org_id, label, suffix, created_at, told, held, put_at, cleared_at, checked_at, proof_ok_at, proof_missed_at, report_seq, send_since, dmarc_at, dmarc_ok_at)
 VALUES(?, ?, ?, ?, ?, 1, '', ?, 0, ?, ?, 0, 1, ?, ?, ?)`, acmeBinding, orgA, label, suffix, now, now, now, now, now, now, now)
	dir, _ := fx.srv.ssoStore.Load().SuiteDirectory()
	for i, selector := range []string{"k1", "k2", "k3"} {
		state, sealed, check, at := "removable", "", "standby", int64(0)
		if i == 0 {
			state, check, at = mailmsg.DKIMActive, "ok", now-60
			_, s, err := mailmsg.NewHostedDKIM(mailmsg.HostedDKIMOwner{Issuer: dir.Issuer, Cell: testCell, Org: orgA, Binding: acmeBinding, Domain: "acme.example",
				Label: label, Suffix: suffix, Selector: selector, Generation: 1, State: state}, fx.srv.domainKey, time.Now())
			if err != nil {
				fx.t.Fatal(err)
			}
			sealed = s
		}
		fx.exec(`INSERT INTO mail_domain_keys(binding_id, selector, org_id, generation, state, sealed, published_at, delegation, key_check, checked_at, ok_at, seen_at, cache_seconds, ready_at, created_at, activated_at, keep_until, idle_from, request_id)
 VALUES(?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?, ?, ?, 0, ?, ?, ?, 0, 0, '')`, acmeBinding, selector, orgA, 1-min(i, 1), state, sealed, at, check, now, at, at, at, at, at)
	}
}

// stored tells whether the message an answer is about is in the outbox. A refusal may name an
// ID that was never stored.
func (fx *ruleFixture) stored(w *httptest.ResponseRecorder) bool {
	fx.t.Helper()
	var out struct{ OutboxID string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.OutboxID == "" {
		return false
	}
	progress, _, err := fx.box.OutboundProgress(fx.t.Context(), out.OutboxID)
	check(fx.orgFixture, err)
	return progress != ""
}

func (fx *ruleFixture) sendOut(from string) *httptest.ResponseRecorder {
	return fx.sendPGP(clientEncryptedSendRequest{From: from, Deliveries: []clientEncryptedDelivery{to(outsider, fx.readable(outsider))}})
}

// A member writes from an address on the organisation's own domain once the domain may send.
// Until then, and when it is no longer the organisation's, nothing is stored and the answer
// says which it is.
func TestSendFromOwnDomain(t *testing.T) {
	fx := domainSendFixture(t)
	refused := func(what, text string) {
		t.Helper()
		w := fx.sendOut(fx.from)
		if fx.stored(w) || w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), text) || strings.Contains(w.Body.String(), "acme") {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	refused("no key yet", "own domain can't send right now")
	fx.domainReady()
	w := fx.sendOut(fx.from)
	if !fx.stored(w) {
		t.Fatalf("ready: %d %s", w.Code, w.Body)
	}
	if job := fx.queued(w, nil); job == nil || job.From != fx.from {
		t.Errorf("queued as %+v", job)
	}
	// Somebody else in the domain's first week used up its day.
	limit := state.OrgSendLimit{OrgID: orgA, NewDomain: "acme.example", ExternalRecipients: state.NewDomainRecipientsPerDay - 1, ExternalMessagesPerHour: 1, ExternalRecipientsPerDay: 1000}
	must1(fx.srv.globalStore.AdmitOrgSend(t.Context(), "native:else", "else", limit.ExternalRecipients, 1000, 1000, limit, time.Now().Unix()))
	if w := fx.sendOut(fx.from); fx.stored(w) || w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "in its first 7 days") {
		t.Errorf("over the first week's cap: %d %s", w.Code, w.Body)
	}
	fx.exec(`UPDATE mail_domain_labels SET send_since = ?`, time.Now().Add(-8*24*time.Hour).Unix())
	if w := fx.sendOut(fx.from); !fx.stored(w) {
		t.Errorf("after the first week: %d %s", w.Code, w.Body)
	}
	fx.exec(`INSERT INTO mail_domain_holds(domain) VALUES('acme.example')`)
	refused("held by staff", "own domain can't send right now")
	fx.exec(`DELETE FROM mail_domain_holds`)
	// Its breaker open: the domain alone stops, the same person's platform address doesn't.
	now := time.Now().Unix()
	// Another member's mail did it, and the organisation as a whole is far below its limit.
	check(fx.orgFixture, fx.srv.globalStore.RecordSESMessage(t.Context(), "m", "a colleague", orgA, 100, now))
	check(fx.orgFixture, fx.srv.globalStore.RecordSESMessage(t.Context(), "platform", "a colleague", orgA, 10000, now))
	check(fx.orgFixture, fx.srv.globalStore.BindDomainMessage(t.Context(), "m", "acme.example"))
	for _, x := range []string{"x@example.org", "y@example.org"} {
		must1(fx.srv.globalStore.RecordSESEvent(t.Context(), "c:"+x, "a colleague", "m", state.SESComplaint, x, now))
	}
	refused("too many complaints", "own domain can't send right now")
	grant := func(breakers *state.Store) (sso.CustomerGrant, error) {
		return processor.DomainSending(fx.srv.tenancy, fx.srv.ssoStore, breakers, fx.srv.cells).SendGrant(t.Context(), "acme.example", orgA)
	}
	if g, err := grant(fx.srv.globalStore); !errors.Is(err, sso.ErrCustomerDomainWaits) || g.Scope == "" || g.Key.Private != nil {
		t.Errorf("paused: scope %q, a key %v, %v", g.Scope, g.Key.Private != nil, err)
	}
	// A breaker that can't be read is a fault, not a closed one.
	unread := must1(state.New(t.TempDir()))
	_ = unread.Close()
	if g, err := grant(unread); err == nil || errors.Is(err, sso.ErrCustomerDomainWaits) || errors.Is(err, sso.ErrCustomerDomainGone) || g.Key.Private != nil {
		t.Errorf("unreadable breakers: a key %v, %v", g.Key.Private != nil, err)
	}
	fx.from = hostedAddress(fx.orgFixture, fx.a.User, "")
	if w := fx.sendOut(fx.from); !fx.stored(w) {
		t.Errorf("from the platform's address: %d %s", w.Code, w.Body)
	}
	fx.from = "info@acme.example"
	check(fx.orgFixture, fx.srv.globalStore.LiftSendPause(t.Context(), state.DomainPauseKey("acme.example"), "staff", now))
	if w := fx.sendOut(fx.from); !fx.stored(w) {
		t.Errorf("after the lift: %d %s", w.Code, w.Body)
	}
	// Another organisation had the domain before, and its mail opened the breaker.
	check(fx.orgFixture, fx.srv.globalStore.RecordSESMessage(t.Context(), "old", "a stranger", orgB, 100, now))
	check(fx.orgFixture, fx.srv.globalStore.BindDomainMessage(t.Context(), "old", "acme.example"))
	for _, x := range []string{"x@example.org", "y@example.org"} {
		must1(fx.srv.globalStore.RecordSESEvent(t.Context(), "old:"+x, "a stranger", "old", state.SESComplaint, x, now))
	}
	refused("paused under an earlier holder", "own domain can't send right now")
	check(fx.orgFixture, fx.srv.globalStore.LiftSendPause(t.Context(), state.DomainPauseKey("acme.example"), "staff", now))
	if w := fx.sendPGP(clientEncryptedSendRequest{From: "other@acme.example", Deliveries: []clientEncryptedDelivery{to(outsider, fx.readable(outsider))}}); fx.stored(w) || w.Code != http.StatusForbidden {
		t.Errorf("an address nobody holds: %d %s", w.Code, w.Body)
	}
	// Calendar mail goes from the platform's addresses only.
	primary := sso.NativeAssignment{Address: "a@example.test", Owner: mailbox.Owner{Mailbox: fx.a.ID}}
	if _, f := fx.srv.nativeITIPMailbox(t.Context(), fx.a.ID, primary, fx.from); f == nil || f.code != "no_mailbox" {
		t.Errorf("calendar mail from there: %+v", f)
	}
	t.Setenv(config.CustomDomainsEnv, "false")
	refused("customers' domains are off", "own domain can't send right now")
}

// A scheduled message waits for the domain, and goes back to Drafts with that reason.
func TestScheduledMailWaitsForOwnDomain(t *testing.T) {
	fx := domainSendFixture(t)
	f := &nativeScheduled{s: fx.srv, u: must1(fx.srv.users.Get(fx.a.ID)), box: fx.box, key: fx.key}
	at := sendTime()
	id := f.schedule(t, "/api/mail/send", map[string]any{"to": outsider, "from": fx.from, "subject": "later", "body": "b", "sendAt": at.Format(time.RFC3339)}, nil)
	fx.srv.sweepScheduledSends(t.Context(), clockAt(at))
	if row := scheduledRow(t, fx.srv, id); row.Status != "scheduled" && row.Status != "waiting" || row.Reason != reasonDomain {
		t.Fatalf("at its time: %s %q", row.Status, row.Reason)
	}
	for late := time.Hour; late <= 8*24*time.Hour; late *= 2 {
		fx.srv.sweepScheduledSends(t.Context(), clockAt(at.Add(late)))
	}
	if row := scheduledRow(t, fx.srv, id); row.Status != "returned" || row.Reason != reasonDomain {
		t.Errorf("in the end: %s %q", row.Status, row.Reason)
	}
	if ids := must1(fx.box.PendingOutbound(t.Context(), 10)); len(ids) != 0 {
		t.Errorf("queued: %v", ids)
	}
}

// Mail to a member at an address on their organisation's own domain is encrypted or not sent,
// like all mail between members.
func TestMailToOwnDomainIsEncrypted(t *testing.T) {
	fx := hostedRuleFixture(t)
	_, bUser := fx.equip(fx.b)
	const theirs, unknown = "info@beta.example", "nobody@beta.example"
	must1(fx.srv.ssoLifecycle.AddNativeAlias(fx.domainHolder(t.Context(), theirs), fx.srv.stateDir, fx.b.ID, theirs))
	send := func(address, raw string) *httptest.ResponseRecorder {
		return fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(address, raw)}})
	}
	for _, address := range []string{theirs, "info+tag@beta.example", unknown} {
		w := send(address, fx.readable(address))
		if fx.stored(w) {
			t.Errorf("%s: stored", address)
		}
		refusedFor(t, address, w, false, address)
	}
	if told := askRecipientsRaw(t, fx.srv, fx.a.ID, theirs); !strings.Contains(told, `"hasKey":true`) {
		t.Errorf("the lookup: %s", told)
	}
	if w := send(theirs, fx.sealed(theirs, bUser.PGPPublicKey)); !fx.stored(w) {
		t.Errorf("encrypted: %d %s", w.Code, w.Body)
	}

	// Not listed again since a restore: whose it is can't be told, so nothing goes.
	fx.exec(`UPDATE mail_domains SET state = 'pending' WHERE domain = 'beta.example'`)
	if w := send(theirs, fx.sealed(theirs, bUser.PGPPublicKey)); fx.stored(w) || w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "@") {
		t.Errorf("unconfirmed: %d %s", w.Code, w.Body)
	}
	// It moves while the keys are read: the answer is void.
	fx.exec(`UPDATE mail_domains SET state = 'verified' WHERE domain = 'beta.example'`)
	moved := false
	keyReadHook = func(string) {
		if !moved {
			moved = true
			fx.exec(`UPDATE mail_domains SET state = 'removed' WHERE domain = 'beta.example'`)
		}
	}
	w := send(theirs, fx.sealed(theirs, bUser.PGPPublicKey))
	keyReadHook = nil
	if fx.stored(w) || !moved || w.Code != http.StatusServiceUnavailable {
		t.Errorf("moved: %t %d %s", moved, w.Code, w.Body)
	}
	// Nobody's here any more: it is ordinary mail to somebody outside.
	if w := send(theirs, fx.readable(theirs)); !fx.stored(w) {
		t.Errorf("a domain that left: %d %s", w.Code, w.Body)
	}
}

// Staff hold and release a domain's sending with step-up, a listed reason and an audit entry
// that names neither the domain nor the organisation.
func TestCustomerDomainSendingRoutes(t *testing.T) {
	fx, _, staff := staffFixture(t)
	srv := fx.srv
	must1(srv.tenancy.Exec(`INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at) VALUES('b1', ?, 'acme.example', 'verified', 1, '_kcdx.acme.example', 'x', 0, 0)`, orgA))
	must1(srv.tenancy.Exec(`INSERT INTO mail_domain_labels(binding_id, org_id, label, suffix, created_at, told, held, put_at, cleared_at, checked_at, proof_ok_at, proof_missed_at, report_seq) VALUES('b1', ?, 'l1', 'dkim.mail.example', 0, 0, '', 0, 0, 0, 0, 0, 0)`, orgA))
	held := func() (held, since int64) {
		if err := srv.tenancy.QueryRow(`SELECT (SELECT count(*) FROM mail_domain_holds WHERE domain = 'acme.example'), send_since FROM mail_domain_labels`).Scan(&held, &since); err != nil {
			t.Fatal(err)
		}
		return held, since
	}
	const base = "/api/admin/customer-domains/"
	const hold, release = base + "b1/hold-sending", base + "b1/release-sending"
	const why, done = `{"reason":"abuse","case":"KR-1042"}`, `{"reason":"reviewed"}`
	call := func(path, body string) int { return fx.staffCall(staff, http.MethodPost, path, body, "").Code }
	if a, b := call(hold, why), call(release, done); a != http.StatusNotFound || b != http.StatusNotFound {
		t.Fatal("feature off:", a, b)
	}
	srv.SetDomainKey(make([]byte, 32))
	t.Setenv(config.DKIMSuffixEnv, "dkim.mail.example")
	t.Setenv(config.DomainResolverEnv, "127.0.0.1:1")
	mark := fx.lastAudit()
	for path, body := range map[string]string{hold: why, release: done} {
		if c := fx.call(fx.a, http.MethodPost, path, body, nil).Code; c != http.StatusForbidden {
			t.Error("a customer:", path, c)
		}
		if c := fx.staffCallGrant(staff, http.MethodPost, path, body, "", func(g *ssoStepUp) { g.Verified = false }).Code; c == http.StatusOK {
			t.Error("no step-up:", path, c)
		}
	}
	for path, bodies := range map[string][]string{
		hold:    {`{"reason":"reviewed"}`, `{}`, `{"reason":"abuse","case":"anna@acme.example"}`, `{"reason":"abuse","case":"a b"}`, `{"reason":"abuse","case":"` + strings.Repeat("1", 41) + `"}`},
		release: {`{"reason":"abuse"}`, `{"reason":"because"}`},
	} {
		for _, body := range bodies {
			if c := call(path, body); c != http.StatusBadRequest {
				t.Error(path, body, c)
			}
		}
	}
	if c := call(base+"b2/hold-sending", why); c != http.StatusNotFound {
		t.Error("unknown:", c)
	}
	audit := srv.backup
	srv.backup = nil
	if c := call(hold, why); c != http.StatusServiceUnavailable {
		t.Error("no audit log:", c)
	}
	srv.backup = audit
	restoring := filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile)
	if err := vol.OpenDocument(restoring).Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if a, b := call(hold, why), call(release, done); a != http.StatusConflict || b != http.StatusConflict {
		t.Error("restore hold:", a, b)
	}
	if err := vol.RemoveFile(restoring); err != nil {
		t.Fatal(err)
	}
	if h, r := held(); h != 0 || r != 0 || len(fx.auditSince(mark)) != 0 {
		t.Fatal("a refused call changed something:", h, r, fx.auditSince(mark))
	}
	if c := call(hold, why); c != http.StatusOK {
		t.Fatal("hold:", c)
	}
	if h, r := held(); h != 1 || r != 0 {
		t.Error("held:", h, r)
	}
	if c := call(release, done); c != http.StatusOK {
		t.Fatal("release:", c)
	}
	if h, r := held(); h != 0 || r != 0 {
		t.Error("released:", h, r)
	}
	rows := fx.auditSince(mark)
	if len(rows) != 4 {
		t.Fatalf("audit: %+v", rows)
	}
	for _, a := range rows {
		raw := string(must1(json.Marshal(a)))
		holds := a.Action == "admin.hold_domain_sending"
		if !holds && a.Action != "admin.release_domain_sending" || a.Target != "mail-domain:b1" || a.Actor != staff.ID || holds != strings.Contains(raw, "KR-1042") || strings.Contains(raw, "acme") || strings.Contains(raw, orgA) {
			t.Errorf("audit entry %s", raw)
		}
	}
}

// A notice pauses the domain; staff see its name and lift it by its binding, with step-up. The
// log names the binding alone.
func TestCustomerDomainPauseRoutes(t *testing.T) {
	fx, _, staff := staffFixture(t)
	srv, ctx := fx.srv, t.Context()
	sns := enableSESFeedback(t, srv)
	srv.SetDomainKey(make([]byte, 32))
	t.Setenv(config.DKIMSuffixEnv, "dkim.mail.example")
	t.Setenv(config.DomainResolverEnv, "127.0.0.1:1")
	var logs bytes.Buffer
	srv.logger = must1(logging.NewWithOutput(&logs))
	for id, domain := range map[string]string{"b1": "acme.example", "b2": "beta.example"} {
		must1(srv.tenancy.Exec(`INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at) VALUES(?, ?, ?, 'verified', 1, 'x', 'x', 0, 0)`, id, orgA, domain))
		must1(srv.tenancy.Exec(`INSERT INTO mail_domain_labels(binding_id, org_id, label, suffix, created_at, told, held, put_at, cleared_at, checked_at, proof_ok_at, proof_missed_at, report_seq) VALUES(?, ?, ?, 'dkim.mail.example', 0, 0, '', 0, 0, 0, 0, 0, 0)`, id, orgA, "l-"+id))
	}
	check(fx, srv.globalStore.RecordSESMessage(ctx, "m", "someone", orgA, 100, time.Now().Unix()))
	check(fx, srv.globalStore.BindDomainMessage(ctx, "m", "acme.example"))
	for i, x := range []string{"x@example.org", "y@example.org", "z@example.org"} {
		if rec := sns.post(t, srv, sesNotification("n-"+strconv.Itoa(i), sesBounce("m", "Permanent", x))); rec.Code != http.StatusOK {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	if list, err := srv.globalStore.SendPauses(ctx); err != nil || !slices.ContainsFunc(list, func(p state.SendPause) bool { return p.Scope == "domain" && p.Domain == "acme.example" }) {
		t.Fatalf("not paused: %+v %v", list, err)
	}
	const path = "/api/admin/send-pauses/lift"
	lift := func(id string) int {
		return fx.staffCall(staff, http.MethodPost, path, `{"scope":"domain","domainId":"`+id+`"}`, "").Code
	}
	if c := fx.staffCallGrant(staff, http.MethodPost, path, `{"scope":"domain","domainId":"b1"}`, "", func(g *ssoStepUp) { g.Verified = false }).Code; c == http.StatusOK {
		t.Error("no step-up:", c)
	}
	for _, c := range []struct {
		id   string
		want int
	}{{"b2", http.StatusNotFound}, {"acme.example", http.StatusNotFound}, {"b1", http.StatusOK}, {"b1", http.StatusNotFound}} {
		if got := lift(c.id); got != c.want {
			t.Errorf("lift of %s: %d, want %d", c.id, got, c.want)
		}
	}
	if err := srv.globalStore.DomainRefusal(ctx, "acme.example", time.Now()); err != nil {
		t.Error("after the lift:", err)
	}
	if s := logs.String(); !strings.Contains(s, "sending paused for review") || !strings.Contains(s, "mail-domain:b1") || strings.Contains(s, "acme") {
		t.Errorf("the log: %s", s)
	}
}
