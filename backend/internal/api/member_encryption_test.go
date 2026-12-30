//go:build linux

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

const outsider = "visible@outside.test"

// ruleFixture is an org fixture with a relay nobody answers, so an accepted message stays
// queued and can be read back. fx.a sends and has no key.
type ruleFixture struct {
	*orgFixture
	from string
	box  *mailbox.Store
	key  []byte
	logs *syncBuffer
	// signers sign with an account's v6 key, by account (equipAddressSecret).
	signers map[string]func([]byte) (string, error)
}

func newRuleFixture(t *testing.T) *ruleFixture {
	t.Helper()
	fx, logs := newOrgFixture(t)
	keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
	_, err := mailmsg.SaveDomainRelay(t.Context(), filepath.Join(fx.srv.configDir, "native-relay.json"), keyPath, mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"})
	check(fx, err)
	return &ruleFixture{orgFixture: fx, from: hostedAddress(fx, fx.a.User, ""), box: fx.openMailbox(fx.a), key: must1(cryptutil.LoadKey(keyPath)), logs: logs, signers: map[string]func([]byte) (string, error){}}
}

// equip gives m a v4 and a v6 key and returns its address.
func (fx *ruleFixture) equip(m orgMember) (string, users.User) {
	address := hostedAddress(fx.orgFixture, m.User, "")
	return address, equipPQKey(fx.t, fx.srv, must1(fx.srv.users.Get(m.ID)), address, testV6Key(fx.t, address, true))
}

func (fx *ruleFixture) head(to, subject string) string {
	return "From: " + fx.from + "\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
}

// sealed is what an app sends: a message encrypted to keys alone.
func (fx *ruleFixture) sealed(to string, keys ...string) string {
	fx.t.Helper()
	wire := must1(pgpmail.EncryptMIME(mailmsg.Message{From: fx.from, To: []string{outsider}, Subject: "inside", Body: "inside"}.Build(), keys, nil))
	return fx.wrap(to, must1(pgpmail.ExtractPGPMIMEEncryptedPayload(wire)))
}

// appBoundary is a separator as the web app writes it.
const appBoundary = "kypost-pgp-boundary-070707070707070707070707"

func (fx *ruleFixture) wrap(to, armored string) string {
	return fx.head(to, pgpmail.OuterPlaceholderSubject) + "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=" + appBoundary + "\r\n\r\n--" + appBoundary + "\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--" + appBoundary + "\r\nContent-Type: application/octet-stream\r\n\r\n" + armored + "\r\n--" + appBoundary + "--\r\n"
}

func (fx *ruleFixture) readable(to string) string {
	return fx.head(to, "s") + "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha512; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\nxx\r\n-----END PGP SIGNATURE-----\r\n--b--\r\n"
}

func to(address, raw string) clientEncryptedDelivery {
	return clientEncryptedDelivery{Recipients: []string{address}, Ciphertext: raw}
}

func (fx *ruleFixture) sendPGP(req clientEncryptedSendRequest) *httptest.ResponseRecorder {
	return fx.call(fx.a, http.MethodPost, "/api/mail/send-pgp", string(must1(json.Marshal(req))), nil)
}

// askRecipientsRaw is the answer of both lookup routes about address.
func askRecipientsRaw(t *testing.T, s *Server, asker, address string) string {
	t.Helper()
	body := `{"addresses":["` + address + `"]}`
	return postKeys(s, asker, "check", body).Body.String() + postKeys(s, asker, "resolve", body).Body.String()
}

// queued returns the job an answer names, or nil when nothing new is stored anywhere.
func (fx *ruleFixture) queued(w *httptest.ResponseRecorder, before []string) *mailbox.OutboundJob {
	fx.t.Helper()
	var out struct{ OutboxID string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	after := fx.pending()
	if out.OutboxID == "" {
		if !slices.Equal(after, before) {
			fx.t.Errorf("refused with %d %s, but stored: %v", w.Code, w.Body, after)
		}
		return nil
	}
	job, _, _, err := fx.box.ReadOutbound(fx.t.Context(), fx.key, out.OutboxID)
	check(fx.orgFixture, err)
	return &job
}

func (fx *ruleFixture) pending() []string {
	fx.t.Helper()
	ids := must1(fx.box.PendingOutbound(fx.t.Context(), 1000))
	list := fx.call(fx.a, http.MethodGet, "/api/scheduled", "", nil)
	if list.Code != 200 {
		fx.t.Fatal(list.Code, list.Body)
	}
	slices.Sort(ids)
	return append(ids, list.Body.String())
}

// calendarMail sends what KyCalendar would, and reports whether the outbox holds it. The
// test's relay is a closed port, so a stored message waits there for its next try.
func (fx *ruleFixture) calendarMail(method, to string) (*itipRefusal, bool) {
	fx.t.Helper()
	ctx, id := fx.t.Context(), newID(fx.orgFixture)
	wire := mailmsg.Message{From: fx.from, To: []string{to}, Subject: "s", Body: "b", Calendar: []byte("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"), CalendarMethod: method}.Build()
	f := fx.srv.sendNativeITIPJob(ctx, "kycalendar", must1(fx.srv.users.Get(fx.a.ID)), fx.a.ID, id, 0, fx.from, []string{to}, wire, wire)
	job, _, _, err := fx.box.ReadOutbound(ctx, fx.key, id)
	return f, err == nil && slices.Equal(job.Deliveries[0].Recipients, []string{to})
}

// refusedFor fails unless w is the rule's answer naming exactly recipients.
func refusedFor(t *testing.T, name string, w *httptest.ResponseRecorder, clientSide bool, recipients ...string) {
	t.Helper()
	var got struct {
		Code             string
		Recipients       []string
		ClientSideNeeded bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusConflict || got.Code != "encryption_required" || !slices.Equal(got.Recipients, recipients) || got.ClientSideNeeded != clientSide {
		t.Errorf("%s: %d %s, want a refusal for %v", name, w.Code, w.Body, recipients)
	}
}

// Every recipient on the cell with a key gets a copy encrypted to that key, or nobody
// gets anything.
func TestMembersGetEncryptedMailOnly(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	c, cUser := fx.equip(fx.other)
	bExtra := hostedAddress(fx.orgFixture, fx.b.User, fx.b.extra)
	stranger := must1(pgpmailtest.GenerateIdentity("Stranger", outsider)).ArmoredPublicKey
	shared := hostedAddress(fx.orgFixture, fx.other.User, fx.other.extra)
	check(fx.orgFixture, tenancy.SetMailboxMembers(t.Context(), fx.srv.tenancy, fx.other.extra, []string{fx.a.ID}))
	namePolicyFixture(t, fx.srv, allowTestName)
	var masked config.MaskedAddress
	if w := fx.call(fx.b, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &masked) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	noKey := map[string]bool{masked.Address: true, shared: true, fx.from: true, "nobody@example.test": true}
	// Which kind of address has no key shows neither in the answer nor in what is read for it.
	refusal := func(address string) string {
		reads := []string{}
		keyReadHook = func(what string) { reads = append(reads, what) }
		defer func() { keyReadHook = nil }()
		w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(address, fx.readable(address))}})
		return fmt.Sprint(w.Code, w.Header(), strings.ReplaceAll(w.Body.String(), address, "x"), reads)
	}
	for address := range noKey {
		if got, want := refusal(address), refusal("nobody@example.test"); got != want || !strings.HasPrefix(got, "409") {
			t.Errorf("%s: %s\nan unknown address: %s", address, got, want)
		}
	}
	upper, tagged := strings.ToUpper(b), strings.Replace(b, "@", "+tag@", 1)
	upperLocal := must1(asciiAddress(upper)) // the domain in lower case, as every app has it
	sealed := fx.sealed(b, bUser.PGPPublicKeyV6)
	for name, tt := range map[string]struct {
		deliveries []clientEncryptedDelivery
		refused    []string
	}{
		"the v6 key":                {[]clientEncryptedDelivery{to(b, sealed)}, nil},
		"the v4 key":                {[]clientEncryptedDelivery{to(b, fx.sealed(b, bUser.PGPPublicKey))}, nil},
		"their other mailbox":       {[]clientEncryptedDelivery{to(bExtra, fx.sealed(bExtra, bUser.PGPPublicKey))}, nil},
		"both in one copy":          {[]clientEncryptedDelivery{{Recipients: []string{b, c}, Ciphertext: fx.sealed(b+", "+c, bUser.PGPPublicKey, cUser.PGPPublicKey)}}, nil},
		"someone else readable":     {[]clientEncryptedDelivery{to(b, sealed), to(outsider, fx.readable(outsider))}, nil},
		"a masked address":          {[]clientEncryptedDelivery{to(masked.Address, fx.readable(masked.Address))}, []string{masked.Address}},
		"a shared mailbox":          {[]clientEncryptedDelivery{to(shared, fx.readable(shared))}, []string{shared}},
		"no key":                    {[]clientEncryptedDelivery{to(fx.from, fx.readable(fx.from))}, []string{fx.from}},
		"nobody's":                  {[]clientEncryptedDelivery{to("nobody@example.test", fx.readable("nobody@example.test"))}, []string{"nobody@example.test"}},
		"no key, encrypted":         {[]clientEncryptedDelivery{to(fx.from, fx.sealed(fx.from, stranger))}, []string{fx.from}},
		"no key beside a key":       {[]clientEncryptedDelivery{to(b, sealed), to(fx.from, fx.readable(fx.from))}, []string{fx.from}},
		"readable":                  {[]clientEncryptedDelivery{to(b, fx.readable(b))}, []string{b}},
		"readable, upper case":      {[]clientEncryptedDelivery{to(upper, fx.readable(b))}, []string{upperLocal}},
		"readable, tagged":          {[]clientEncryptedDelivery{to(tagged, fx.readable(b))}, []string{tagged}},
		"readable, other mailbox":   {[]clientEncryptedDelivery{to(bExtra, fx.readable(bExtra))}, []string{bExtra}},
		"readable, own org":         {[]clientEncryptedDelivery{to(c, fx.readable(c))}, []string{c}},
		"someone else's key":        {[]clientEncryptedDelivery{to(b, fx.sealed(b, stranger))}, []string{b}},
		"a colleague's key":         {[]clientEncryptedDelivery{{Recipients: []string{b, c}, Ciphertext: fx.sealed(b, bUser.PGPPublicKey)}}, []string{c}},
		"readable beside an outer":  {[]clientEncryptedDelivery{{Recipients: []string{outsider, b}, Ciphertext: fx.readable(b)}}, []string{b}},
		"one of two copies":         {[]clientEncryptedDelivery{to(b, sealed), to(c, fx.readable(c))}, []string{c}},
		"a subject outside":         {[]clientEncryptedDelivery{to(b, strings.Replace(sealed, pgpmail.OuterPlaceholderSubject, "confidential", 1))}, []string{b}},
		"text as the separator":     {[]clientEncryptedDelivery{to(b, strings.ReplaceAll(sealed, appBoundary, "confidential"))}, []string{b}},
		"another header outside":    {[]clientEncryptedDelivery{to(b, "X-Anything: text\r\n"+sealed)}, []string{b}},
		"text beside the encrypted": {[]clientEncryptedDelivery{to(b, strings.Replace(sealed, "\r\n\r\n--"+appBoundary, "\r\n\r\ntext\r\n--"+appBoundary, 1))}, []string{b}},
	} {
		before := fx.pending()
		w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: tt.deliveries})
		job := fx.queued(w, before)
		if tt.refused != nil {
			refusedFor(t, name, w, false, tt.refused...)
			// Why someone has no key is not told: a masked address would give itself away.
			if none := noKey[tt.refused[0]]; strings.Contains(w.Body.String(), `"noKey":["`) != none || strings.Contains(w.Body.String(), noMemberKeyMessage) != none {
				t.Errorf("%s: %s", name, w.Body)
			}
		}
		if (job == nil) != (tt.refused != nil) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Something that only looks encrypted.
	before := fx.pending()
	fake := "-----BEGIN PGP MESSAGE-----\r\n\r\nywtiAG1zZwAAAABoaQ==\r\n-----END PGP MESSAGE-----"
	if w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, fx.wrap(b, fake))}}); fx.queued(w, before) != nil || w.Code < 400 {
		t.Errorf("fake ciphertext: %d %s", w.Code, w.Body)
	}
	// Names the apps leave in To don't leave the server.
	job := fx.queued(fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, strings.Replace(sealed, "To: "+b, "To: Team Lunch <"+b+">", 1))}}), before)
	if job == nil || strings.Contains(string(job.Deliveries[0].Raw), "Team Lunch") {
		t.Errorf("a name in To: %+v", job)
	}
}

// One check reads each thing once for a recipient, and the check just before a message is
// stored reads all of it again: whatever ended in between stops the send.
func TestLastSendCheckReadsAgain(t *testing.T) {
	type fixture struct {
		*ruleFixture
		mine   *state.Store
		sender state.NativeDevice
	}
	phone := func(fx *ruleFixture, m orgMember) (*state.Store, state.NativeDevice) {
		store, now := must1(fx.srv.userStore(m.ID)), time.Now().UTC()
		end := now.Add(time.Hour).Unix()
		d := state.NativeDevice{DeviceID: "phone-" + newID(fx.orgFixture), Platform: "android", PushToken: "push-" + m.ID, SecretHash: "hash", UserID: m.ID,
			SSOSubject: m.SSOSub, SSOIssuedAt: now.Unix(), ExpiresAt: end, HardExpiresAt: end}
		check(fx.orgFixture, store.UpsertNativeDevice(d))
		return store, d
	}
	const recipient = `"code":"encryption_required"`
	for name, tt := range map[string]struct {
		between func(fixture)
		refusal string
	}{
		"nothing":                 {func(fixture) {}, ""},
		"the recipient's v6 key":  {func(fx fixture) { phone(fx.ruleFixture, fx.b) }, recipient},
		"the recipient's account": {func(fx fixture) { must1(fx.srv.users.Deactivate(fx.b.ID)) }, recipient},
		"the sender's phone":      {func(fx fixture) { must1(fx.mine.RemoveNativeDevice(fx.sender.DeviceID)) }, "Nothing was sent"},
		"the sender's account":    {func(fx fixture) { must1(fx.srv.users.Deactivate(fx.a.ID)) }, "sender authority changed"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := fixture{ruleFixture: newRuleFixture(t)}
			b, bUser := fx.equip(fx.b)
			fx.mine, fx.sender = phone(fx.ruleFixture, fx.a)
			body := string(must1(json.Marshal(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, fx.sealed(b, bUser.PGPPublicKeyV6))}})))
			var reads []string
			checks := 0
			keyReadHook = func(what string) {
				if reads = append(reads, what); what == "ledger" {
					if checks++; checks == 2 {
						tt.between(fx)
					}
				}
			}
			defer func() { keyReadHook = nil }()
			u := must1(fx.srv.users.Get(fx.a.ID))
			req := httptest.NewRequest(http.MethodPost, "/api/mail/send-pgp", strings.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: u.ID, OrgID: u.OrgID, DeviceID: fx.sender.DeviceID, DeviceWitness: state.NativeDeviceWitness(fx.sender), NativeSendEpoch: u.NativeSendEpoch}))
			w := httptest.NewRecorder()
			fx.srv.handleMailSendPGP(w, req)
			stored := len(must1(fx.box.QueuedOutboundFrom(t.Context(), fx.key)))
			if once := []string{"ledger", "settings", "account", "members", "store"}; name == "nothing" && (w.Code >= 300 || stored != 1 || !slices.Equal(reads, slices.Concat(once, once))) {
				t.Errorf("%d %s, %d stored, read %v", w.Code, w.Body, stored, reads)
			}
			if tt.refusal != "" && (checks != 2 || w.Code < 400 || stored != 0 || !strings.Contains(w.Body.String(), tt.refusal)) {
				t.Errorf("%d checks: %d %s, %d stored", checks, w.Code, w.Body, stored)
			}
		})
	}
}

// A refusal tells who has a key, so it counts as a lookup does: past the limits it names nobody.
func TestRefusalsCountAsLookups(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	plain := func(address string) *httptest.ResponseRecorder {
		return fx.call(fx.a, http.MethodPost, "/api/mail/send", `{"to":"`+address+`","subject":"s","body":"b"}`, nil)
	}
	apps := func(address string) *httptest.ResponseRecorder {
		return fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(address, fx.readable(address))}})
	}
	refusedFor(t, "before the limit", plain("first@example.test"), true, "first@example.test")
	addresses := make([]string, 49)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("nobody%d@example.test", i)
	}
	if w := postKeys(fx.srv, fx.a.ID, "check", string(must1(json.Marshal(map[string]any{"addresses": addresses})))); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	// The refusal above was the fiftieth.
	for name, send := range map[string]func(string) *httptest.ResponseRecorder{"send": plain, "send-pgp": apps} {
		before, address := fx.pending(), "new-"+name+"@example.test"
		w := send(address)
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"key_lookup_limit"`) || strings.Contains(w.Body.String(), "@") || !slices.Equal(fx.pending(), before) {
			t.Errorf("%s past the limit: %d %s", name, w.Code, w.Body)
		}
		refusedFor(t, name+" to a known address", send("first@example.test"), name == "send", "first@example.test")
		refusedFor(t, name+" to someone with a key", send(b), name == "send", b)
	}
	before := fx.pending()
	if w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, fx.sealed(b, bUser.PGPPublicKey))}}); fx.queued(w, before) == nil {
		t.Errorf("encrypted mail past the limit: %d %s", w.Code, w.Body)
	}
}

// The copies a client asks to keep are encrypted too.
func TestKeptCopiesAreEncrypted(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	good := fx.sealed(b, bUser.PGPPublicKey)
	bad := strings.Replace(good, pgpmail.OuterPlaceholderSubject, "confidential", 1)
	at := sendTime()
	dated := strings.Replace(good, "Wed, 23 Dec 2026 10:00:00 +0000", at.Format(time.RFC1123Z), 1)
	later := at.Format(time.RFC3339)
	for name, tt := range map[string]struct {
		sent, draft, at string
		refused         bool
	}{
		"both encrypted":       {dated, dated, later, false},
		"sent encrypted":       {good, "", "", false},
		"a subject on sent":    {bad, "", "", true},
		"a subject on a draft": {dated, bad, later, true},
	} {
		before, delivery := fx.pending(), good
		if tt.at != "" {
			delivery = dated
		}
		w := fx.sendPGP(clientEncryptedSendRequest{To: []string{b}, Deliveries: []clientEncryptedDelivery{to(b, delivery)}, SentCopy: tt.sent, SentCopyEncrypted: true, DraftCopy: tt.draft, SendAt: tt.at})
		if tt.refused {
			refusedFor(t, name, w, false)
			fx.queued(w, before)
		} else if tt.at != "" && w.Code != http.StatusAccepted || tt.at == "" && fx.queued(w, before) == nil {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// So are the drafts of every app, saved by themselves or for scheduled mail to someone outside.
func TestDraftsAreEncrypted(t *testing.T) {
	fx := newRuleFixture(t)
	drafts := func() []string {
		t.Helper()
		out := []string{}
		for _, m := range must1(fx.box.List(t.Context(), "Drafts", 0, 100)) {
			out = append(out, strings.TrimSpace(string(must1(fx.box.Raw(t.Context(), "Drafts", m.ID)))))
		}
		return out
	}
	save := func(raw string) *httptest.ResponseRecorder {
		return fx.call(fx.a, http.MethodPost, "/api/mail/draft", string(must1(json.Marshal(map[string]any{"to": "you@x.test", "pgpDraft": raw}))), nil)
	}
	schedule := func(raw string) *httptest.ResponseRecorder {
		return fx.call(fx.a, http.MethodPost, "/api/mail/send", string(must1(json.Marshal(map[string]any{"to": outsider, "subject": "s", "body": "b", "sendAt": sendTime().Format(time.RFC3339), "pgpDraft": raw}))), nil)
	}
	mine := func(raw string) string { return strings.Replace(raw, "From: me@local.test", "From: "+fx.from, 1) }
	apps := map[string]string{}
	for _, app := range []string{"web", "android", "apple", "linux"} {
		apps[app] = mine(string(must1(os.ReadFile("../../../testdata/pgp-mime-" + app + ".eml"))))
	}
	for app, raw := range apps {
		if w := save(raw); w.Code != http.StatusOK || !slices.Contains(drafts(), strings.TrimSpace(raw)) {
			t.Errorf("%s: %d %s, or not kept as it is", app, w.Code, w.Body)
		}
	}
	good := apps["web"]
	toLine := good[strings.Index(good, "To: "):strings.Index(good, "Subject: ")]
	named := strings.Replace(good, toLine, "To: \"B, C\" <b@x.test>\r\n", 1)
	if w := save(named); w.Code != http.StatusOK || !slices.Contains(drafts(), strings.TrimSpace(strings.Replace(good, toLine, "To: b@x.test\r\n", 1))) {
		t.Errorf("a name in To: %d %s", w.Code, w.Body)
	}
	if w := schedule(good); w.Code != http.StatusAccepted {
		t.Errorf("scheduled: %d %s", w.Code, w.Body)
	}
	for name, raw := range map[string]string{
		"a subject":             strings.Replace(good, "Subject: ", "Subject: confidential ", 1),
		"text as the separator": strings.ReplaceAll(good, "kypost-pgp-boundary-", "confidential-"),
	} {
		for path, post := range map[string]func(string) *httptest.ResponseRecorder{"draft": save, "send": schedule} {
			t.Setenv(config.InternalEncryptionEnv, "enforce")
			fx.logs.take()
			stored, pending := drafts(), fx.pending()
			refusedFor(t, name+" to "+path, post(raw), false)
			if logs := fx.logs.take(); !strings.Contains(logs, "member encryption") || !strings.Contains(logs, "path="+path) && !strings.Contains(logs, `"path":"`+path+`"`) {
				t.Errorf("%s to %s isn't counted: %s", name, path, logs)
			}
			if !slices.Equal(drafts(), stored) || !slices.Equal(fx.pending(), pending) {
				t.Errorf("%s to %s: refused, but stored", name, path)
			}
			t.Setenv(config.InternalEncryptionEnv, "report")
			if w := post(raw); w.Code != http.StatusOK && w.Code != http.StatusAccepted || !strings.Contains(fx.logs.take(), "member encryption") {
				t.Errorf("%s to %s while counting: %d %s", name, path, w.Code, w.Body)
			}
		}
	}
}

// Mail this server would build is readable to it, so it goes only to other servers.
func TestServerBuiltMailNeverGoesToMembers(t *testing.T) {
	fx := newRuleFixture(t)
	b, _ := fx.equip(fx.b)
	for body, refused := range map[string][]string{
		`{"to":"` + b + `","subject":"s","body":"b"}`:                                                    {b},
		`{"to":"` + outsider + `","cc":"` + b + `","subject":"s","body":"b"}`:                            {b},
		`{"to":"` + outsider + `","bcc":"` + b + `","subject":"s","body":"b"}`:                           {b},
		`{"to":"` + b + `","subject":"s","body":"b","encrypt":true}`:                                     {b},
		`{"to":"` + b + `","subject":"s","body":"b","sendAt":"` + sendTime().Format(time.RFC3339) + `"}`: {b},
		`{"to":"` + fx.from + `","subject":"s","body":"b"}`:                                              {fx.from},
		`{"to":"` + outsider + `","subject":"s","body":"b"}`:                                             nil,
	} {
		before := fx.pending()
		w := fx.call(fx.a, http.MethodPost, "/api/mail/send", body, nil)
		job := fx.queued(w, before)
		if refused != nil {
			refusedFor(t, body, w, true, refused...)
		}
		if (job == nil) != (refused != nil) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	// An answer to an invitation is no exception: it goes to organizers elsewhere.
	answer := `{"to":"` + b + `","subject":"Accepted: Lunch","body":"x","calendarReply":{"ics":"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:e1@x.test\r\nORGANIZER:mailto:` + b + `\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:` + fx.from + `\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"}}`
	before := fx.pending()
	w := fx.call(fx.a, http.MethodPost, "/api/mail/send", answer, nil)
	refusedFor(t, "an answer to a member", w, false, b)
	fx.queued(w, before)
	if w := fx.call(fx.a, http.MethodPost, "/api/mail/send", strings.ReplaceAll(answer, b, outsider), nil); fx.queued(w, before) == nil {
		t.Errorf("an answer to someone else: %d %s", w.Code, w.Body)
	}
	// Nor is what KyCalendar sends.
	for _, method := range []string{"REQUEST", "CANCEL", "REPLY"} {
		for to, refused := range map[string]bool{b: true, outsider: false} {
			if f, stored := fx.calendarMail(method, to); (f != nil && f.code == "encryption_required") != refused || stored == refused {
				t.Errorf("%s to %s: stored %v, %+v", method, to, stored, f)
			}
		}
	}
	// The closed list: automatic replies. A system message is on it no more.
	u := must1(fx.srv.users.Get(fx.a.ID))
	for name, set := range map[string]func(*mailbox.OutboundJob){
		"":           func(*mailbox.OutboundJob) {},
		"system":     func(j *mailbox.OutboundJob) { j.System = true },
		"auto reply": func(j *mailbox.OutboundJob) { j.AutoReply = true },
	} {
		job := mailbox.OutboundJob{From: fx.from, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{b}, Raw: mailmsg.Message{From: fx.from, To: []string{b}, Subject: "s", Body: "b"}.Build()}}}
		set(&job)
		err := fx.srv.nativeOutbound().Queue(t.Context(), fx.a.ID, newID(fx.orgFixture), job)
		if errors.As(err, new(*encryptionRequired)) != (name != "auto reply") || name == "auto reply" && err != nil {
			t.Errorf("%q in the outbox: %v", name, err)
		}
	}
}

// Whether someone has a key can't be told, so nothing is sent: the lookup's own rule
// (internalAccounts), also for a mail domain to verify and a hole in the ledger.
func TestUnreadableMemberKeysStopTheSend(t *testing.T) {
	for why, breakIt := range map[string]func(*ruleFixture){
		"damaged settings": func(fx *ruleFixture) {
			check(fx.orgFixture, vol.OpenDocument(fx.srv.userSettingsPath(fx.b.ID)).Write([]byte("maskedAddresses: {")))
		},
		"a domain to verify": func(fx *ruleFixture) {
			must1(fx.srv.nativeDomains.ConfigureDomain(t.Context(), "example.test", must1(fx.srv.nativeDomains.ReadSet()).Issuer))
		},
		"a mailbox without storage": func(fx *ruleFixture) {
			check(fx.orgFixture, ssotest.DamageAuthority(fx.srv.configDir, "UPDATE mailboxes SET source = '' WHERE id = ?", fx.b.ID))
		},
	} {
		t.Run(why, func(t *testing.T) {
			fx := newRuleFixture(t)
			b, bUser := fx.equip(fx.b)
			breakIt(fx)
			before := fx.pending()
			if err := fx.srv.recipientKeysHealth(t.Context()); err != nil {
				t.Errorf("degraded before anything failed: %v", err)
			}
			if err := fx.srv.requireMemberEncryption(t.Context(), AuthContext{}, "outbox", []mailbox.OutboundDelivery{{Recipients: []string{b}}}); !errors.Is(err, errMemberKeys) {
				t.Errorf("the outbox: %v", err)
			}
			for name, w := range map[string]*httptest.ResponseRecorder{
				"encrypted": fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, fx.sealed(b, bUser.PGPPublicKey))}}),
				"readable":  fx.call(fx.a, http.MethodPost, "/api/mail/send", `{"to":"`+b+`","subject":"s","body":"b"}`, nil),
			} {
				if fx.queued(w, before) != nil || w.Code != http.StatusServiceUnavailable && why != "a domain to verify" || w.Code < 400 || strings.Contains(w.Body.String(), "@") {
					t.Errorf("%s: %d %s", name, w.Code, w.Body)
				}
			}
			if fx.srv.recipientKeysHealth(t.Context()) == nil {
				t.Error("the monitor isn't told")
			}
			if why != "damaged settings" {
				return // the sender is on that domain too, or shares the ledger
			}
			if w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(outsider, fx.readable(outsider))}}); fx.queued(w, before) == nil {
				t.Errorf("mail to someone else: %d %s", w.Code, w.Body)
			}
		})
	}
}

// A scheduled message that a server took while it only counted goes back to Drafts when the
// rule applies by the time it is due.
func TestScheduledMailToANewKeyReturns(t *testing.T) {
	for reason, withKey := range map[string]bool{reasonEncrypt: true, reasonNoKey: false} {
		testScheduledMailReturns(t, reason, withKey)
	}
}

func testScheduledMailReturns(t *testing.T, reason string, withKey bool) {
	fx := newRuleFixture(t)
	t.Setenv(config.InternalEncryptionEnv, "report")
	b := hostedAddress(fx.orgFixture, fx.b.User, "")
	f := &nativeScheduled{s: fx.srv, u: must1(fx.srv.users.Get(fx.a.ID)), box: fx.box, key: fx.key}
	at := sendTime()
	mail := map[string]any{"to": b, "subject": "later", "body": "b", "sendAt": at.Format(time.RFC3339)}
	id := f.schedule(t, "/api/mail/send", mail, nil)
	if withKey {
		fx.equip(fx.b)
	}
	t.Setenv(config.InternalEncryptionEnv, "enforce")
	fx.srv.sweepScheduledSends(t.Context(), clockAt(at))
	if row := scheduledRow(t, fx.srv, id); row.Status != "returned" || row.Reason != reason {
		t.Errorf("%s %q", row.Status, row.Reason)
	}
	if ids := must1(fx.box.PendingOutbound(t.Context(), 10)); len(ids) != 0 {
		t.Errorf("queued: %v", ids)
	}
}

// Report sends and counts; anything unclear enforces.
func TestMemberEncryptionModes(t *testing.T) {
	fx := newRuleFixture(t)
	b, _ := fx.equip(fx.b)
	for mode, sent := range map[string]bool{"enforce": false, "": false, "off": false, "report": true} {
		t.Setenv(config.InternalEncryptionEnv, mode)
		fx.logs.take()
		before := fx.pending()
		w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, fx.readable(b))}})
		logs := fx.logs.take()
		if (fx.queued(w, before) != nil) != sent || !strings.Contains(logs, `"count":"1"`) {
			t.Errorf("%q: %d %s\n%s", mode, w.Code, w.Body, logs)
		}
		if got := askRecipientsRaw(t, fx.srv, fx.a.ID, b); strings.Contains(got, `"encryptedOnly":true`) == sent {
			t.Errorf("%q: the lookup says %s", mode, got)
		}
		if v := maskedView(t, fx.call(fx.a, http.MethodGet, "/api/addresses", "", nil)); !v.MembersCantMail {
			t.Errorf("%q: the address settings don't say who can't write to a masked address", mode)
		}
		before = fx.pending()
		w = fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(fx.from, fx.readable(fx.from))}})
		if none := fx.logs.take(); (fx.queued(w, before) != nil) != sent || !strings.Contains(none, "no_key") {
			t.Errorf("%q, no key: %d %s\n%s", mode, w.Code, w.Body, none)
		}
		if strings.Contains(logs, b) || strings.Contains(logs, fx.b.ID) {
			t.Errorf("%q: the log names the recipient: %s", mode, logs)
		}
		// A KyCalendar that doesn't know the refusal yet loses no invitation while the mode is report.
		for _, method := range []string{"REQUEST", "CANCEL", "REPLY"} {
			f, stored := fx.calendarMail(method, b)
			if refused := f != nil && f.code == "encryption_required"; refused == sent || stored != sent || !strings.Contains(fx.logs.take(), "member encryption") {
				t.Errorf("%q: %s from KyCalendar: stored %v, %+v", mode, method, stored, f)
			}
		}
	}
}

// texts are the messages in folder of the mailbox m, newest first.
func (fx *ruleFixture) texts(m orgMember, folder string) []string {
	fx.t.Helper()
	box := fx.openMailbox(m)
	var out []string
	for _, msg := range must1(box.List(fx.t.Context(), folder, 0, 50)) {
		out = append(out, string(must1(box.Raw(fx.t.Context(), folder, msg.ID))))
	}
	return out
}

// states tells for each delivery whether it was tried and may be again ("tried"), or its state. The test's
// members have no storage and its relay is a closed port, so a delivery that the rule lets
// go is tried and not accepted.
func (fx *ruleFixture) states(id string) string {
	fx.t.Helper()
	_, statuses, _, err := fx.box.ReadOutbound(fx.t.Context(), fx.key, id)
	check(fx.orgFixture, err)
	var out []string
	for _, st := range statuses {
		if st.Attempts > 0 && st.State != "failed" {
			st.State = "tried"
		}
		out = append(out, st.State)
	}
	return strings.Join(out, " ")
}

// queue stores a message without trying to send it, as a full outside budget or an earlier
// server version leaves one.
func (fx *ruleFixture) queue(sent string, deliveries ...mailbox.OutboundDelivery) string {
	fx.t.Helper()
	u, id := must1(fx.srv.users.Get(fx.a.ID)), newID(fx.orgFixture)
	check(fx.orgFixture, fx.srv.nativeOutbound().Queue(fx.t.Context(), fx.a.ID, id, mailbox.OutboundJob{From: fx.from, NativeSendEpoch: u.NativeSendEpoch,
		PGPRevision: u.PGPRevision, Sent: []byte(sent), Deliveries: deliveries}))
	return id
}

func delivery(raw string, recipients ...string) mailbox.OutboundDelivery {
	return mailbox.OutboundDelivery{Recipients: recipients, Raw: must1(mailmsg.NormalizeSMTPMessage([]byte(raw)))}
}

// Mail that waited is checked again before it goes: what the rule no longer allows goes back
// to its sender, who learns exactly who didn't get it.
func TestQueuedMailIsCheckedAgain(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	c, cUser := fx.equip(fx.other)
	bExtra := hostedAddress(fx.orgFixture, fx.b.User, fx.b.extra)
	recover := func(id string) {
		t.Helper()
		_ = fx.srv.nativeOutbound().Recover(t.Context(), fx.a.ID, id) // the relay answers nobody
	}
	// Queued while the server only counted.
	t.Setenv(config.InternalEncryptionEnv, "report")
	alone := fx.queue(fx.head(b, "alone")+"\r\nbody\r\n", delivery(fx.readable(b), b))
	noCopy := fx.queue("", delivery(fx.readable(b), b))
	mixed := fx.queue(fx.head(b, "mixed")+"\r\nbody\r\n", delivery(fx.readable(b), b, bExtra), delivery(fx.sealed(c, cUser.PGPPublicKey), c), delivery(fx.readable(outsider), outsider))
	t.Setenv(config.InternalEncryptionEnv, "enforce")
	for _, id := range []string{alone, noCopy, mixed} {
		recover(id)
		recover(id) // a second pass, or a second worker, tells nothing twice
	}
	if got := fx.states(alone) + "/" + fx.states(noCopy); got != "failed/failed" {
		t.Error(got)
	}
	if got := fx.states(mixed); got != "failed failed tried tried" {
		t.Errorf("mixed: %s", got)
	}
	if drafts := fx.texts(fx.a, "Drafts"); len(drafts) != 1 || !strings.Contains(drafts[0], "Subject: alone") {
		t.Errorf("drafts: %q", drafts)
	}
	notices := fx.texts(fx.a, "INBOX")
	if len(notices) != 3 {
		t.Fatalf("%d notices: %q", len(notices), notices)
	}
	for i, want := range [][]string{{"didn't go to everyone", b + "\r\n" + bExtra, "your copy is in Sent"}, {"wasn't sent", b, "no copy of it"}, {"wasn't sent", b, "back in Drafts"}} {
		msg := must1(mail.ReadMessage(strings.NewReader(notices[i])))
		text := msg.Header.Get("Subject") + "\r\n" + string(must1(io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))))
		for _, part := range want {
			if !strings.Contains(text, part) {
				t.Errorf("notice %d lacks %q: %s", i, part, text)
			}
		}
		if strings.Contains(text, outsider) || strings.Contains(text, "alone") {
			t.Errorf("notice %d says too much: %s", i, text)
		}
	}

	// Encrypted, but to a key that was replaced since.
	former := must1(pgpmailtest.GenerateIdentity("b", b)).ArmoredPublicKey
	t.Setenv(config.InternalEncryptionEnv, "report")
	stale := fx.queue(fx.head(b, "stale")+"\r\nbody\r\n", delivery(fx.sealed(b, former), b))
	fine := fx.queue(fx.head(b, "fine")+"\r\nbody\r\n", delivery(fx.sealed(b, bUser.PGPPublicKeyV6), b))
	t.Setenv(config.InternalEncryptionEnv, "enforce")
	recover(stale)
	recover(fine)
	if got := fx.states(stale) + "/" + fx.states(fine); got != "failed/tried" || len(fx.texts(fx.a, "Drafts")) != 2 {
		t.Errorf("a former key, the current key: %s", got)
	}
	// An automatic reply that waited is asked for the key too, and after its time it isn't sent.
	// It ends without a word: nobody wrote it.
	u, before := must1(fx.srv.users.Get(fx.a.ID)), len(fx.texts(fx.a, "INBOX"))
	for _, tc := range []struct {
		name, raw, want string
		after           time.Duration
	}{
		{"readable", fx.readable(b), "failed", 0},
		{"to a former key", fx.sealed(b, former), "failed", 0},
		{"to the current key", fx.sealed(b, bUser.PGPPublicKeyV6), "tried", 0},
		{"too late", fx.sealed(b, bUser.PGPPublicKeyV6), "failed", 2 * time.Hour},
	} {
		id := newID(fx.orgFixture)
		out := fx.srv.nativeOutbound()
		job := mailbox.OutboundJob{From: fx.from, AutoReply: true, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, ExpiresAt: time.Now().Add(time.Hour).Unix(),
			Sent: []byte(fx.head(b, "reply") + "\r\naway\r\n"), Deliveries: []mailbox.OutboundDelivery{delivery(tc.raw, b)}}
		check(fx.orgFixture, out.Queue(t.Context(), fx.a.ID, id, job))
		out.Now = func() time.Time { return time.Now().Add(tc.after) }
		_ = out.Recover(t.Context(), fx.a.ID, id)
		if fx.states(id) != tc.want {
			t.Errorf("an automatic reply, %s: %s", tc.name, fx.states(id))
		}
	}
	if len(fx.texts(fx.a, "INBOX")) != before || len(fx.texts(fx.a, "Drafts")) != 2 {
		t.Error("the sender was told of an automatic reply")
	}
}

// While a key can't be read, that delivery waits and the others go. After a day it ends, and
// the sender hears that the keys couldn't be read.
func TestQueuedMailWaitsForUnreadableKeys(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	c, cUser := fx.equip(fx.other)
	settings := vol.OpenDocument(fx.srv.userSettingsPath(fx.b.ID))
	unreadable := func() { check(fx.orgFixture, settings.Write([]byte("maskedAddresses: {"))) }
	start := time.Now()
	recover := func(id string, after time.Duration) string {
		t.Helper()
		out := fx.srv.nativeOutbound()
		out.Now = func() time.Time { return start.Add(after) }
		_ = out.Recover(t.Context(), fx.a.ID, id) // the relay answers nobody
		return fx.states(id)
	}
	both := func() string {
		return fx.queue(fx.head(b, "s")+"\r\nbody\r\n", delivery(fx.sealed(b, bUser.PGPPublicKey), b), delivery(fx.sealed(c, cUser.PGPPublicKey), c))
	}
	alone := func() string {
		return fx.queue(fx.head(b, "alone")+"\r\nbody\r\n", delivery(fx.sealed(b, bUser.PGPPublicKey), b))
	}
	// Readable again before the limit: it goes, encrypted as it was.
	id := both()
	unreadable()
	for _, after := range []time.Duration{0, 23 * time.Hour} {
		if got := recover(id, after); got != "queued tried" {
			t.Errorf("unreadable after %v: %s", after, got)
		}
	}
	if got := fx.texts(fx.a, "INBOX"); len(got) != 0 {
		t.Errorf("a notice already: %q", got)
	}
	check(fx.orgFixture, settings.Write([]byte("{}")))
	if got := recover(id, 23*time.Hour+time.Minute); got != "tried tried" {
		t.Errorf("readable again: %s", got)
	}
	// Past the limit. One failed reading of old mail is no reason yet.
	first, second := alone(), both()
	unreadable()
	if got := recover(second, 0); got != "queued tried" { // the test's org is served for less than a day
		t.Errorf("two people: %s", got)
	}
	recover(second, 23*time.Hour) // it is tried all the time
	if got := recover(first, 25*time.Hour) + "/" + recover(second, 25*time.Hour); got != "queued/failed tried" {
		t.Errorf("a day later: %s", got)
	}
	for range 2 {
		if got := recover(first, 27*time.Hour) + "/" + recover(second, 27*time.Hour); got != "failed/failed tried" {
			t.Errorf("past the limit: %s", got)
		}
	}
	if drafts := fx.texts(fx.a, "Drafts"); len(drafts) != 1 || !strings.Contains(drafts[0], "Subject: alone") {
		t.Errorf("drafts: %q", drafts)
	}
	notices := fx.texts(fx.a, "INBOX")
	if len(notices) != 2 {
		t.Fatalf("%d notices", len(notices))
	}
	for i, where := range []string{"back in Drafts", "your copy is in Sent"} {
		msg := must1(mail.ReadMessage(strings.NewReader(notices[i])))
		text := string(must1(io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))))
		if !strings.Contains(text, "couldn't be read for a day") || !strings.Contains(text, "doesn't mean that they have none:\r\n\r\n"+b+"\r\n") || !strings.Contains(text, where) || strings.Contains(text, c) || strings.Contains(text, "only encrypted to the key") {
			t.Errorf("notice %d: %s", i, text)
		}
	}
	if got := fx.texts(fx.b, "INBOX"); len(got) != 0 {
		t.Errorf("something arrived: %q", got)
	}
	// Nothing else that stops a delivery starts the count again.
	check(fx.orgFixture, settings.Write([]byte("{}")))
	id = alone()
	unreadable()
	recover(id, 24*time.Hour)
	must1(fx.srv.users.SetPaused(fx.a.ID, true))
	recover(id, 24*time.Hour+30*time.Minute)
	must1(fx.srv.users.SetPaused(fx.a.ID, false))
	if got := recover(id, 25*time.Hour+time.Minute); got != "failed" {
		t.Errorf("a pause in between: %s", got)
	}
	// A worker without the rule sends nothing of a member's.
	check(fx.orgFixture, settings.Write([]byte("{}")))
	id = alone()
	out := fx.srv.nativeOutbound()
	out.Sealed = nil
	if _, err := out.Submit(t.Context(), fx.a.ID, id, 0); !errors.Is(err, sso.ErrNativeOutboundHeld) || fx.states(id) != "queued" {
		t.Errorf("without the rule: %v, %s", err, fx.states(id))
	}
}

// What stops all mail decides before the rule: the message waits as it is, and nobody is told
// that it ended.
func TestHeldMailIsNotReturned(t *testing.T) {
	for why, hold := range map[string]func(*ruleFixture) (release func()){
		"a paused person": func(fx *ruleFixture) func() {
			must1(fx.srv.users.SetPaused(fx.a.ID, true))
			return func() { must1(fx.srv.users.SetPaused(fx.a.ID, false)) }
		},
		"an organisation that isn't served": func(fx *ruleFixture) func() {
			setOrg(t, fx.srv.tenancy, fx.a.OrgID, "suspended", true, `{}`)
			return func() { setOrg(t, fx.srv.tenancy, fx.a.OrgID, "active", true, `{}`) }
		},
		"a restored server": func(fx *ruleFixture) func() {
			hold := vol.OpenDocument(filepath.Join(fx.srv.stateDir, sso.NativeRestoreHoldFile))
			check(fx.orgFixture, hold.Write([]byte("{}")))
			return func() { check(fx.orgFixture, hold.Remove()) }
		},
	} {
		t.Run(why, func(t *testing.T) {
			fx := newRuleFixture(t)
			b, _ := fx.equip(fx.b)
			t.Setenv(config.InternalEncryptionEnv, "report")
			id := fx.queue(fx.head(b, "held")+"\r\nbody\r\n", delivery(fx.readable(b), b))
			t.Setenv(config.InternalEncryptionEnv, "enforce")
			release := hold(fx)
			_ = fx.srv.nativeOutbound().Recover(t.Context(), fx.a.ID, id)
			release()
			if got := fx.states(id); got != "queued" || len(fx.texts(fx.a, "INBOX")) != 0 || len(fx.texts(fx.a, "Drafts")) != 0 {
				t.Errorf("held: %s", got)
			}
			_ = fx.srv.nativeOutbound().Recover(t.Context(), fx.a.ID, id)
			if got := fx.states(id); got != "failed" || len(fx.texts(fx.a, "INBOX")) != 1 || len(fx.texts(fx.a, "Drafts")) != 1 {
				t.Errorf("released: %s", got)
			}
		})
	}
}

// Report counts, once for each message, and nothing else: the message stays as it was written,
// and reading the keys neither holds it up nor piles up.
func TestReportOnlyCounts(t *testing.T) {
	fx := newRuleFixture(t)
	t.Setenv(config.InternalEncryptionEnv, "report")
	b, bUser := fx.equip(fx.b)
	named := strings.Replace(fx.sealed(b, bUser.PGPPublicKeyV6), "To: "+b, "To: Team Lunch <"+b+">", 1)
	send := func(raw string) (string, string) {
		t.Helper()
		fx.logs.take()
		before := fx.pending()
		w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(b, raw)}})
		job := fx.queued(w, before)
		if job == nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return string(job.Deliveries[0].Raw), fx.logs.take()
	}
	raw, logs := send(named)
	if want := string(delivery(strings.TrimSpace(named), b).Raw); raw != want {
		t.Error("changed under report")
	}
	if strings.Contains(logs, "member encryption") {
		t.Errorf("a name in To is counted: %s", logs)
	}
	if _, logs := send(fx.readable(b)); strings.Count(logs, "member encryption") != 1 {
		t.Errorf("one message, one count: %s", logs)
	}
	old := encryptionReportWait
	encryptionReportWait = 50 * time.Millisecond
	blocked, reads := make(chan struct{}), atomic.Int32{}
	keyReadHook = func(string) { reads.Add(1); <-blocked }
	for range maxEncryptionReports + 2 {
		if _, logs = send(named); strings.Count(logs, "not_told") != 1 {
			t.Errorf("a slow reading: %s", logs)
		}
	}
	if n := reads.Load(); n != maxEncryptionReports {
		t.Errorf("%d readings at once", n)
	}
	close(blocked)
	for fx.srv.encryptionReports.Load() != 0 {
		time.Sleep(time.Millisecond)
	}
	keyReadHook, encryptionReportWait = nil, old
	if n := reads.Load(); n != maxEncryptionReports {
		t.Errorf("%d reads: a reading that was given up went on", n)
	}
	if err := fx.srv.recipientKeysHealth(t.Context()); err != nil {
		t.Errorf("a slow reading is reported as a fault: %v", err)
	}
	// Given up at any reading, it starts no other: not every one can be stopped.
	deliveries := []mailbox.OutboundDelivery{delivery(fx.sealed(b, bUser.PGPPublicKeyV6), b)}
	for _, last := range []string{"ledger", "settings", "account", "members", "store"} {
		ctx, cancel := context.WithCancel(t.Context())
		var after []string
		keyReadHook = func(what string) {
			if ctx.Err() != nil {
				after = append(after, what)
			}
			if what == last {
				cancel()
			}
		}
		_, _, err := fx.srv.memberEncryption(ctx, "", deliveries)
		if keyReadHook = nil; !errors.Is(err, context.Canceled) || (last == "settings" || last == "store") && len(after) > 0 {
			t.Errorf("given up at %s: %v, then read %v", last, err, after)
		}
		cancel()
	}
}

// Mail whose sender may no longer send it ends without a word, whatever the rule says of it.
func TestStaleMailIsNotReturned(t *testing.T) {
	for why, stale := range map[string]func(*ruleFixture){
		"a new password": func(fx *ruleFixture) {
			must1(fx.srv.users.SetPassword(fx.t.Context(), fx.a.ID, "another long pass phrase 7", false, nil))
		},
		"a deactivated person": func(fx *ruleFixture) { must1(fx.srv.users.Deactivate(fx.a.ID)) },
	} {
		t.Run(why, func(t *testing.T) {
			fx := newRuleFixture(t)
			b, _ := fx.equip(fx.b)
			t.Setenv(config.InternalEncryptionEnv, "report")
			id := fx.queue(fx.head(b, "stale")+"\r\nbody\r\n", delivery(fx.readable(b), b))
			t.Setenv(config.InternalEncryptionEnv, "enforce")
			stale(fx)
			_ = fx.srv.nativeOutbound().Recover(t.Context(), fx.a.ID, id)
			told := append(must1(fx.box.List(t.Context(), "INBOX", 0, 1)), must1(fx.box.List(t.Context(), "Drafts", 0, 1))...)
			if got := fx.states(id); got != "quarantined" || len(told) != 0 {
				t.Errorf("%s, told %v", got, told)
			}
		})
	}
}

// A worker without an api server asks the same rule, and keeps nothing open.
func TestSendRuleOfAWorker(t *testing.T) {
	fx := newRuleFixture(t)
	b, bUser := fx.equip(fx.b)
	s := fx.srv
	sealed := SendRule(s.logger, s.users, s.globalStore, s.tenancy, s.configDir, s.stateDir)
	for name, want := range map[string]struct {
		raw, to string
		sealed  bool
	}{
		"encrypted":       {fx.sealed(b, bUser.PGPPublicKeyV6), b, true},
		"readable":        {fx.readable(b), b, false},
		"no key":          {fx.readable(fx.from), fx.from, false},
		"somewhere else ": {fx.readable(outsider), outsider, true},
	} {
		if ok, err := sealed(t.Context(), delivery(want.raw, want.to)); ok != want.sealed || err != nil {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	check(fx.orgFixture, vol.OpenDocument(s.userSettingsPath(fx.b.ID)).Write([]byte("maskedAddresses: {")))
	if ok, err := sealed(t.Context(), delivery(fx.sealed(b, bUser.PGPPublicKeyV6), b)); ok || !errors.Is(err, errMemberKeys) {
		t.Errorf("unreadable: %v %v", ok, err)
	}
}

// Text behind the last packet isn't ciphertext, however well it hides in the armor.
func TestTextBehindThePacketsIsReadable(t *testing.T) {
	key := must1(pgpmailtest.GenerateIdentity("b", "b@x.test")).ArmoredPublicKey
	raw := (&ruleFixture{orgFixture: &orgFixture{t: t}, from: "a@x.test"}).sealed("b@x.test", key)
	const head, foot = "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"
	start, end := strings.Index(raw, head)+len(head), strings.Index(raw, foot)
	block := must1(armor.Decode(strings.NewReader(raw[start-len(head) : end+len(foot)])))
	packets := must1(io.ReadAll(block.Body))
	build := func(b []byte) []byte {
		out := raw[:start] + "\r\n"
		for line := range slices.Chunk([]byte(base64.StdEncoding.EncodeToString(b)), 64) {
			out += "\r\n" + string(line)
		}
		return []byte(out + "\r\n" + raw[end:])
	}
	if _, reason := sealedPackets(build(packets)); reason != "" {
		t.Fatalf("the message itself: %s", reason)
	}
	if _, reason := sealedPackets(build(append(packets, "meet me at noon"...))); reason == "" {
		t.Error("text behind the packets passes")
	}
}

// The line about keys that can't be read names nobody, whatever the error quotes.
func TestUnreadableKeysLogNamesNobody(t *testing.T) {
	fx := newRuleFixture(t)
	for _, text := range []string{"read Anna@Example.test: denied", `Key (address)=(anna@example.test) exists`, "open /state/anna@example.test/x", `parse "Anna" <anna@example.test>, ben+tag@other.test`} {
		fx.logs.take()
		fx.srv.recipientKeysFailed(newID(fx.orgFixture), &unreadableAddress{"anna@example.test", errors.New(text)})
		if logs := fx.logs.take(); !strings.Contains(logs, "recipient keys could not be read") || strings.Contains(logs, "@") || strings.Contains(strings.ToLower(logs), "example.test") {
			t.Errorf("%s: %s", text, logs)
		}
	}
}
