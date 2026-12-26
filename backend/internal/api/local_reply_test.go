//go:build linux

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

var replyRefused = regexp.MustCompile(`"reason":"([a-z_]+)"`)

// Mail inside a hosted server: somebody away answers a colleague, encrypted, once, and nobody
// else. Every message here goes through the outbox and local delivery as a person's would.
func TestLocalAutomaticReplies(t *testing.T) {
	fx := newRuleFixture(t)
	srv, ctx := fx.srv, t.Context()
	seal := map[string]string{} // address -> certificate
	open := map[string]*pgpmail.Identity{}
	equip := func(m orgMember) string {
		address := hostedAddress(fx.orgFixture, m.User, "")
		id := must1(pgpmailtest.GenerateIdentity(m.Username, address))
		info := must1(pgpmail.InspectPublicKey(id.ArmoredPublicKey))
		must1(srv.users.SetPGPIdentityClientProtected(m.ID, info.Fingerprint, info.KeyID, id.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
		seal[address], open[address] = id.ArmoredPublicKey, id
		return address
	}
	writer, away, foreign := equip(fx.a), equip(fx.other), equip(fx.b)
	for _, org := range []string{orgA, orgB} { // room for mail
		seq, _, err := tenancy.NextStorageSeq(ctx, srv.tenancy, org)
		check(fx.orgFixture, err)
		check(fx.orgFixture, tenancy.SetGrant(ctx, srv.tenancy, org, seq, tenancy.Grant{Ceiling: 1 << 30, Expires: time.Now().Add(time.Hour)}))
	}
	namePolicyFixture(t, srv, allowTestName)
	mask := func(m orgMember) string {
		var masked config.MaskedAddress
		if w := fx.call(m, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &masked) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return masked.Address
	}
	writerMasked, awayMasked := mask(fx.a), mask(fx.other)

	p := must1(processor.New(config.Default(), srv.logger, srv.globalStore, srv.users, srv.stateDir, srv.configDir, nil, nil, nil))
	t.Cleanup(p.Stop)
	p.SetOrgGate(srv.orgGate())
	p.EnableNativeMail()
	lookup := MemberKeys(srv.logger, srv.users, srv.globalStore, srv.tenancy, srv.configDir, srv.stateDir)
	p.SetMemberKeys(lookup)
	arrivals := 0
	take, stop := p.LocalReplies(ctx, srv.nativeDomains)
	t.Cleanup(stop)
	// Members can't write to a masked or shared address, so those come in only here.
	var arriving func(*sso.LocalArrival)
	srv.SetLocalReplies(func(a sso.LocalArrival) {
		arrivals++
		if arriving != nil {
			arriving(&a)
		}
		take(a)
	})

	remote := func(on bool) {
		cfg := config.Default()
		cfg.OutOfOfficeRemote = on
		check(fx.orgFixture, config.Save(srv.configDir+"/config.yaml", cfg))
	}
	remote(false)
	outside := config.RemoteOn
	isAway := func(m orgMember, period string) {
		check(fx.orgFixture, config.UpdateUserSettings(srv.userSettingsPath(m.ID), func(s *config.UserSettings) error {
			s.OutOfOffice = config.OutOfOffice{Enabled: period != "", Period: period, LocalMessage: "back on Monday", Remote: outside, RemoteMessage: "for outsiders"}
			return nil
		}))
	}
	boxes := map[string]*mailbox.Store{fx.a.ID: fx.openMailbox(fx.a), fx.b.ID: fx.openMailbox(fx.b), fx.other.ID: fx.openMailbox(fx.other)}
	relayKey := must1(cryptutil.LoadKey(config.SecretDir() + "/native-relay.key"))
	send := func(m orgMember, from, to, key string, change func(*mailmsg.Message, *mailbox.OutboundJob)) {
		t.Helper()
		u := must1(srv.users.Get(m.ID))
		message := mailmsg.Message{From: from, To: []string{to}, Subject: "lunch", Body: "are you there?"}.Stamp()
		job := mailbox.OutboundJob{From: from, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision}
		if u.PGPKeyring != nil {
			job.MaterialGeneration = u.PGPKeyring.MaterialGeneration
		}
		if change != nil {
			change(&message, &job)
		}
		// As the apps write it: no Message-ID, and nothing but addresses outside.
		armored := must1(pgpmail.ExtractPGPMIMEEncryptedPayload(must1(pgpmail.EncryptMIME(message.Build(), []string{key}, nil))))
		raw := strings.Replace(fx.wrap(message.To[0], armored), "Wed, 23 Dec 2026 10:00:00 +0000", time.Now().UTC().Format(time.RFC1123Z), 1)
		raw = strings.Replace(raw, "From: "+fx.from, "From: "+from, 1)
		job.Deliveries = []mailbox.OutboundDelivery{{Recipients: []string{to}, Raw: must1(mailmsg.NormalizeSMTPMessage([]byte(raw)))}}
		out := srv.nativeOutbound()
		out.Admission = func(context.Context, string, users.User, []string, string, config.SendQuota, time.Time) (time.Duration, error) {
			return 0, nil // more than a member may send in an hour
		}
		if res, err := out.Send(ctx, m.ID, newID(fx.orgFixture), job); err != nil || !res.Accepted {
			t.Fatalf("not delivered: %+v %v", res, err)
		}
	}
	// settled waits for the answer to the last message: "" with the reply queued, or the reason.
	settled := func() (reason, id string) {
		t.Helper()
		logged := ""
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			logged += fx.logs.take()
			if strings.Contains(logged, "out-of-office reply sent") {
				ids := must1(boxes[fx.other.ID].PendingOutbound(ctx, 10))
				if len(ids) != 1 {
					t.Fatalf("%d replies are queued", len(ids))
				}
				return "", ids[0]
			}
			if _, line, ok := strings.Cut(logged, "out-of-office reply not queued"); ok {
				if m := replyRefused.FindStringSubmatch(line); m != nil {
					return m[1], ""
				}
			}
		}
		t.Fatal("no answer:", logged)
		return "", ""
	}
	deliver := func(id string) {
		t.Helper()
		if res, err := srv.nativeOutbound().Submit(ctx, fx.other.ID, id, 0); err != nil || !res.Accepted {
			t.Fatalf("the reply is not delivered: %+v %v", res, err)
		}
	}

	// inside is what the newest message to m says once opened.
	inside := func(m orgMember, address string) string {
		t.Helper()
		list := must1(boxes[m.ID].List(ctx, "INBOX", 0, 10))
		if len(list) == 0 || !strings.Contains(list[0].Sender, away) {
			t.Fatalf("the inbox: %+v", list)
		}
		return string(must1(pgpmailtest.DecryptMIME(must1(pgpmail.ExtractPGPMIMEEncryptedPayload(must1(boxes[m.ID].Raw(ctx, "INBOX", list[0].ID)))), open[address], nil)).Content)
	}

	t.Run("a colleague gets it encrypted, once", func(t *testing.T) {
		isAway(fx.other, "first")
		isAway(fx.a, "also away") // two people who are away don't answer each other
		before := arrivals
		send(fx.a, writer, away, seal[away], nil)
		reason, id := settled()
		if reason != "" {
			t.Fatal(reason)
		}
		job, _, _, err := boxes[fx.other.ID].ReadOutbound(ctx, relayKey, id)
		check(fx.orgFixture, err)
		wire := job.Deliveries[0].Raw
		if !outboundscan.SealedMail(wire) {
			t.Fatalf("the envelope isn't one an app writes:\n%s", wire)
		}
		message := must1(pgpmail.InspectEncryptedPackets(must1(pgpmail.ExtractPGPMIMEEncryptedPayload(wire))))
		if !slices.Equal(job.Deliveries[0].Recipients, []string{writer}) || !job.AutoReply || strings.Contains(string(wire), "Automatic reply") || !pgpmail.OpensWithCurrentKey(message, seal[writer]) {
			t.Fatalf("not encrypted to the colleague alone:\n%s", wire)
		}
		deliver(id)
		got := inside(fx.a, writer)
		if !strings.Contains(got, "\r\nAuto-Submitted: auto-replied\r\n") || strings.Contains(string(wire), "Auto-Submitted") {
			t.Fatalf("only the inside says that it is automatic: %s\n%s", got, wire)
		}
		if !strings.Contains(got, base64.StdEncoding.EncodeToString([]byte("back on Monday"))) || !strings.Contains(got, "Subject: Automatic reply") {
			t.Fatalf("the reply says: %s", got)
		}
		if arrivals != before+1 {
			t.Fatalf("%d arrivals to answer, want one: the reply itself is none", arrivals-before)
		}
		send(fx.a, writer, away, seal[away], nil)
		if reason, _ := settled(); reason != "already_answered" {
			t.Fatalf("a second message in the same absence: %q", reason)
		}
		isAway(fx.a, "")
	})

	for _, tc := range []struct {
		name, from, to, want string
		writer               orgMember
		before               func() (undo func())
		change               func(*mailmsg.Message, *mailbox.OutboundJob)
	}{
		{name: "another organisation", writer: fx.b, from: foreign, to: away, want: "remote_off"},
		{name: "a masked sender", writer: fx.a, from: writerMasked, to: away, want: "no_key"},
		{name: "a masked sender, outside replies on", writer: fx.a, from: writerMasked, to: away, want: "no_key",
			before: func() func() { remote(true); return func() { remote(false) } }},
		{name: "to a masked address", writer: fx.a, from: writer, to: away, want: "masked_recipient",
			before: func() func() {
				arriving = func(a *sso.LocalArrival) { a.To = awayMasked }
				return func() { arriving = nil }
			}},
		{name: "blind copy", writer: fx.a, from: writer, to: away, want: "not_addressed", change: func(m *mailmsg.Message, _ *mailbox.OutboundJob) { m.To = []string{"visible@outside.test"} }},
		{name: "a rule deletes it", writer: fx.a, from: writer, to: away, want: "junk", before: func() func() {
			rs := must1(srv.userRulesStore(fx.other.ID))
			r := must1(rs.Upsert(rules.Rule{Name: "no", Enabled: true, Match: rules.MatchGroup{Conditions: []rules.Condition{{Field: "from", Comparator: "contains", Value: writer}}}, Actions: []rules.Action{{Type: "delete"}}}))
			return func() { must1(rs.Delete(r.ID)) }
		}},
		{name: "others read the mailbox", writer: fx.a, from: writer, to: away, want: "shared_mailbox", before: func() func() {
			arriving = func(*sso.LocalArrival) {
				check(fx.orgFixture, tenancy.SetMailboxMembers(ctx, srv.tenancy, fx.other.ID, []string{fx.a.ID}))
			}
			return func() {
				arriving = nil
				check(fx.orgFixture, tenancy.SetMailboxMembers(ctx, srv.tenancy, fx.other.ID, nil))
			}
		}},
		{name: "another absence than it came in", writer: fx.a, from: writer, to: away, want: "off", before: func() func() {
			arriving = func(a *sso.LocalArrival) { a.Period = "an earlier one" }
			return func() { arriving = nil }
		}},
		{name: "contacts only, saved earlier", writer: fx.b, from: foreign, to: away, want: "not_contact", before: func() func() {
			remote(true)
			outside = config.RemoteContacts
			isAway(fx.other, "contacts")
			return func() { remote(false); outside = config.RemoteOn }
		}},
		{name: "no key lookup", writer: fx.a, from: writer, to: away, want: "keys_unreadable", before: func() func() {
			p.SetMemberKeys(nil)
			return func() { p.SetMemberKeys(lookup) }
		}},
		{name: "keys can't be read", writer: fx.a, from: writer, to: away, want: "keys_unreadable", before: func() func() {
			p.SetMemberKeys(func(context.Context, string) (string, bool, error) { return "", false, errors.New("away") })
			return func() { p.SetMemberKeys(lookup) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isAway(fx.other, tc.name)
			undo := func() {}
			if tc.before != nil {
				undo = tc.before()
			}
			send(tc.writer, tc.from, tc.to, seal[away], tc.change)
			reason, _ := settled()
			undo()
			if reason != tc.want {
				t.Fatalf("got %q, want %q", reason, tc.want)
			}
			// A refusal keeps nothing: the next message is answered. It can't be here for the
			// masked address and the other organisation, which are refused again.
			if tc.from == writer {
				send(fx.a, writer, away, seal[away], nil)
				reason, id := settled()
				if reason != "" {
					t.Fatalf("the next message: %q", reason)
				}
				deliver(id)
			}
		})
	}

	t.Run("another organisation, outside replies on", func(t *testing.T) {
		remote(true)
		defer remote(false)
		isAway(fx.other, "outside")
		send(fx.b, foreign, away, seal[away], nil)
		reason, id := settled()
		if reason != "" {
			t.Fatal(reason)
		}
		deliver(id)
		if got := inside(fx.b, foreign); !strings.Contains(got, base64.StdEncoding.EncodeToString([]byte("for outsiders"))) {
			t.Fatalf("the reply says: %s", got)
		}
	})

	// What the server writes itself, mail to somebody who is there, and mail from a blocked
	// sender is never offered.
	t.Run("nothing to answer", func(t *testing.T) {
		before := arrivals
		isAway(fx.other, "system")
		send(fx.a, writer, away, seal[away], func(_ *mailmsg.Message, job *mailbox.OutboundJob) { job.System = true })
		isAway(fx.other, "")
		send(fx.a, writer, away, seal[away], nil)
		isAway(fx.other, "blocked")
		blocks := must1(ingress.Open(filepath.Join(srv.stateDir, "receiving"), ingress.ReceivingLimits))
		scope := ingress.MailBlockScope{Org: fx.other.OrgID, Account: fx.other.ID}
		block := must1(blocks.PutMailBlock(ctx, scope, "address", foreign))
		send(fx.b, foreign, away, seal[away], nil)
		check(fx.orgFixture, blocks.RemoveMailBlock(ctx, scope, block.ID))
		check(fx.orgFixture, blocks.Close())
		if arrivals != before {
			t.Fatalf("%d messages were offered", arrivals-before)
		}
	})

	// Read when the reply is sent, not when the message was.
	t.Run("ended meanwhile", func(t *testing.T) {
		var held []sso.LocalArrival
		srv.SetLocalReplies(func(a sso.LocalArrival) { held = append(held, a) })
		isAway(fx.other, "ended")
		send(fx.a, writer, away, seal[away], nil)
		fx.logs.take()
		for _, tc := range []struct {
			name, want string
			change     func()
		}{
			{"organisation suspended", "org_not_served", func() { setOrg(t, srv.tenancy, orgA, "suspended", true, `{}`) }},
			{"organisation to be deleted", "org_not_served", func() { setOrg(t, srv.tenancy, orgA, "deletion_scheduled", true, `{}`) }},
			{"writer disabled", "no_key", func() {
				setOrg(t, srv.tenancy, orgA, "active", true, `{}`)
				must1(srv.users.Deactivate(fx.a.ID))
			}},
			{"person disabled", "account", func() { must1(srv.users.Deactivate(fx.other.ID)) }},
		} {
			tc.change()
			take(held[0])
			if reason, _ := settled(); reason != tc.want {
				t.Errorf("%s: %q, want %q", tc.name, reason, tc.want)
			}
		}
	})
}

// A server for one organisation reads them, so there the choice stays.
func TestOutOfOfficeForContacts(t *testing.T) {
	s, u := newTestServerWithUser(t)
	if rec := oooPut(t, s, u, `{"enabled":true,"localMessage":"x","remote":"contacts","remoteMessage":"y"}`); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	if v := s.oooView(u.ID, must1(s.loadOutOfOffice(u.ID))); v.Remote != config.RemoteContacts || !v.ContactsAllowed {
		t.Fatalf("%+v", v)
	}
}

// A hosted server can't read contacts: "only my contacts" is refused, and one saved earlier is
// off, also for whoever turns the reply off with everything else unchanged.
func TestHostedOutOfOfficeHasNoContactsMode(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	store := func(remote string) {
		check(fx, config.UpdateUserSettings(s.userSettingsPath(fx.a.ID), func(u *config.UserSettings) error {
			u.OutOfOffice = config.OutOfOffice{Enabled: true, Period: "p", LocalMessage: "x", Remote: remote, RemoteMessage: "y"}
			return nil
		}))
	}
	store(config.RemoteContacts)
	u := must1(s.users.Get(fx.a.ID))
	if v := s.oooView(u.ID, must1(s.loadOutOfOffice(u.ID))); v.Remote != config.RemoteOff || v.ContactsAllowed {
		t.Fatalf("%+v", v)
	}
	if rec := oooPut(t, s, u, `{"enabled":true,"localMessage":"x","remote":"contacts","remoteMessage":"y"}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "can't read your contacts") {
		t.Fatal(rec.Code, rec.Body)
	}
	if saved, err := s.saveOOO(u.ID, true, func(prev config.OutOfOffice) (config.OutOfOffice, error) { prev.Enabled = false; return prev, nil }); err != nil || saved.Enabled || saved.Remote != config.RemoteOff {
		t.Fatalf("turning it off: %+v %v", saved, err)
	}
}
