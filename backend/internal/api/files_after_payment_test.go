//go:build linux

package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Files after the first payment go by the sender's organisation, and every place gives the same
// answer: the page, the send route, the check before storing and the outbox at each attempt.
func TestFilesAfterFirstPayment(t *testing.T) {
	fx := newRuleFixture(t)
	s, ctx := fx.srv, t.Context()
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:1/checkv2") // mail inside the server never asks it
	rev := int64(100)
	paid := func(org, status string, since time.Time) {
		t.Helper()
		rev++
		check(fx.orgFixture, tenancy.ApplyOrg(ctx, s.tenancy, suitedir.Org{ID: org, Status: status, Revision: rev, Enabled: true, Quotas: []byte(`{}`), HomeRegion: testCell}, time.Now(), tenancy.ExternalSend{State: "plan", Since: since.Unix()}))
	}
	for _, org := range []string{orgA, orgB} {
		seq, _, err := tenancy.NextStorageSeq(ctx, s.tenancy, org)
		check(fx.orgFixture, err)
		check(fx.orgFixture, tenancy.SetGrant(ctx, s.tenancy, org, seq, tenancy.Grant{Ceiling: 1 << 30, Expires: time.Now().Add(time.Hour)}))
	}
	to, member := fx.equip(fx.b)
	text := make([]byte, 900_000)
	_, _ = rand.Read(text)
	armored := must1(pgpmail.ExtractPGPMIMEEncryptedPayload(must1(pgpmail.EncryptMIME(mailmsg.Message{From: fx.from, To: []string{to}, Subject: "s", Body: base64.StdEncoding.EncodeToString(text)}.Build(), []string{member.PGPPublicKeyV6}, nil))))
	big := must1(mailmsg.NormalizeSMTPMessage([]byte(fx.wrap(to, armored))))
	if len(big) <= outboundscan.MaxOpaqueBytes {
		t.Fatal("the encrypted message is too small for the test:", len(big))
	}
	file := []byte("From: " + fx.from + "\r\nTo: " + to + "\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nhi\r\n--x\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nx\r\n--x--\r\n")
	job := func(raw []byte) mailbox.OutboundJob {
		u := must1(s.users.Get(fx.a.ID))
		return mailbox.OutboundJob{From: fx.from, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{to}, Raw: raw}}}
	}
	apps := func(what string, m orgMember, allowed bool) {
		t.Helper()
		var keys struct{ OutboundFiles struct{ Allowed *bool } }
		if w := fx.call(m, "GET", "/api/pgp/bootstrap", "", nil); json.Unmarshal(w.Body.Bytes(), &keys) != nil || keys.OutboundFiles.Allowed == nil || *keys.OutboundFiles.Allowed != allowed {
			t.Errorf("%s: the apps get %d %s", what, w.Code, w.Body)
		}
	}
	page := func(what string, m orgMember, allowed bool) {
		t.Helper()
		var me struct{ OutboundFiles struct{ Allowed *bool } }
		w := fx.call(m, "GET", "/api/auth/me", "", nil)
		if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || w.Code != 200 || me.OutboundFiles.Allowed == nil || *me.OutboundFiles.Allowed != allowed {
			t.Errorf("%s: the page gets %d %s", what, w.Code, w.Body)
		}
	}
	same := func(what string, m orgMember, allowed bool) {
		t.Helper()
		var want error
		if !allowed {
			want = outboundscan.ErrWarmupFiles
		}
		if err := s.filesRefused(ctx, m.OrgID, []string{to}); !errors.Is(err, want) {
			t.Errorf("%s: the send route says %v, want %v", what, err, want)
		}
		if err := s.nativeOutbound().CheckSafety(ctx, m.ID, newID(fx.orgFixture), job(file)); !errors.Is(err, want) {
			t.Errorf("%s: a file before storing: %v, want %v", what, err, want)
		}
		if err := s.nativeOutbound().CheckSafety(ctx, m.ID, newID(fx.orgFixture), job(big)); (err == nil) != allowed || !allowed && !errors.Is(err, outboundscan.ErrOpaqueSize) {
			t.Errorf("%s: a big encrypted message before storing: %v", what, err)
		}
		page(what, m, allowed)
		apps(what, m, allowed)
		// Never to outside recipients, however long ago the payment was.
		if err := s.filesRefused(ctx, m.OrgID, []string{to, outsider}); err == nil {
			t.Errorf("%s: a file may go outside", what)
		}
	}
	// From the request to the answer, for both ways to put a file into a message.
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionReport) // enforce lets no readable mail through at all
	post := func(what string, m orgMember, code int) {
		t.Helper()
		for _, body := range []string{
			`{"to":"` + to + `","subject":"s","body":"hi","mode":"plain","attachments":[{"name":"a.pdf","mimeType":"application/pdf","dataBase64":"cGRm"}]}`,
			`{"to":"` + to + `","subject":"s","body":"<p>hi<img src=\"data:image/png;base64,AAAA\"></p>","mode":"html"}`,
		} {
			w := fx.call(m, "POST", "/api/mail/send", body, nil)
			if w.Code != code || code == 422 && !strings.Contains(w.Body.String(), "7 days after") {
				t.Errorf("%s: POST /api/mail/send: %d %s, want %d", what, w.Code, w.Body, code)
			}
		}
		if w := fx.call(m, "POST", "/api/mail/send", `{"to":"`+to+`","subject":"s","body":"<p>data: none</p>","mode":"html"}`, nil); w.Code != 200 {
			t.Errorf("%s: a message without a file: %d %s", what, w.Code, w.Body)
		}
	}
	week := time.Now().Add(-tenancy.ExternalRamp)
	paid(orgA, suitedir.OrgActive, week)
	paid(orgB, suitedir.OrgActive, week.Add(time.Minute))
	post("paid seven days ago", fx.a, 200)
	post("the other organisation, a minute short", fx.b, 422)
	same("paid seven days ago", fx.a, true)
	same("another member of it", fx.other, true)
	same("the other organisation, a minute short", fx.b, false)
	// A grant allows the same until its end, and tells the clients so.
	grant := func(until time.Time) {
		t.Helper()
		rev++
		check(fx.orgFixture, tenancy.ApplyOrg(ctx, s.tenancy, suitedir.Org{ID: orgA, Status: suitedir.OrgActive, Revision: rev, Enabled: true, Quotas: []byte(`{}`), HomeRegion: testCell}, time.Now(), tenancy.ExternalSend{State: "granted", Until: until.Unix()}))
	}
	granted := func(what string, want bool) {
		t.Helper()
		if files, ok := s.outboundFiles(ctx, must1(s.users.Get(fx.a.ID)), nil); !ok || (files["granted"] == true) != want {
			t.Errorf("%s: clients get %v %v", what, files, ok)
		}
	}
	granted("paid", false)
	grant(time.Now().Add(time.Hour))
	same("a grant", fx.a, true)
	granted("a grant", true)
	grant(time.Now().Add(-time.Second))
	same("a grant that ended", fx.a, false)
	granted("a grant that ended", false)
	paid(orgA, suitedir.OrgActive, time.Unix(0, 0))
	same("no payment", fx.a, false)
	if err := s.filesRefused(ctx, staffOrg, []string{to}); !errors.Is(err, outboundscan.ErrWarmupFiles) {
		t.Errorf("the staff organisation has no payment date: %v", err)
	}
	if err := s.filesRefused(ctx, "", []string{to}); (err != nil) != config.HostedBuild {
		t.Errorf("a self-hosted server has no such time: %v", err)
	}

	// Stored mail is judged when it goes out, by the answer of then.
	paid(orgA, suitedir.OrgActive, week)
	id := newID(fx.orgFixture)
	check(fx.orgFixture, s.nativeOutbound().Queue(ctx, fx.a.ID, id, job(big)))
	attempt := func(what string, want error, state string) {
		t.Helper()
		err := s.nativeOutbound().Recover(ctx, fx.a.ID, id)
		statuses, _, statusErr := s.nativeOutbound().Status(ctx, fx.a.ID, id)
		if !errors.Is(err, want) || statusErr != nil || statuses[0].State != state {
			t.Fatalf("%s: %v, %+v, want %v and %s", what, err, statuses, want, state)
		}
	}
	paid(orgA, suitedir.OrgSuspended, week)
	attempt("suspended for a while", nil, "queued")
	paid(orgA, suitedir.OrgActive, week)
	agePoll(t, s.tenancy, orgA, tenancy.StaleAfter+time.Minute)
	attempt("KyIdentity is away", nil, "queued")
	if _, err := s.nativeOutbound().Send(ctx, fx.a.ID, newID(fx.orgFixture), job(big)); err == nil || sso.Refused(err) || errors.Is(err, outboundscan.ErrPending) {
		t.Errorf("a first send while KyIdentity is away: %v, want neither a refusal for good nor queued", err)
	}
	if err := s.filesRefused(ctx, orgA, []string{to}); err == nil || sso.Refused(err) {
		t.Errorf("the send route while KyIdentity is away: %v", err)
	}
	paid(orgA, suitedir.OrgActive, week)
	attempt("served again", nil, "accepted")

	id = newID(fx.orgFixture)
	check(fx.orgFixture, s.nativeOutbound().Queue(ctx, fx.a.ID, id, job(big)))
	paid(orgA, suitedir.OrgActive, time.Unix(0, 0)) // the payment was taken back
	attempt("no payment any more", outboundscan.ErrOpaqueSize, "quarantined")

	// The mail domains can't be read: the page gets a strict rule, never none.
	paid(orgA, suitedir.OrgActive, week)
	if !dbbackend.Postgres() {
		path := filepath.Join(s.configDir, sso.NativeDomainsFile)
		good := must1(os.ReadFile(path))
		check(fx.orgFixture, os.WriteFile(path, []byte("{"), 0o600))
		page("mail domains unreadable", fx.a, false)
		check(fx.orgFixture, os.WriteFile(path, good, 0o600))
	}
	page("readable again", fx.a, true)

	// Nobody can tell: nothing is refused for good, nothing goes, and the page stays strict.
	_, err := s.tenancy.ExecContext(ctx, `ALTER TABLE orgs RENAME TO orgs_away`)
	check(fx.orgFixture, err)
	if _, _, err := sso.FilePolicy(ctx, s.nativeDomains, s.orgGate(), orgA); err == nil || sso.Refused(err) {
		t.Errorf("unreadable: %v", err)
	}
	if files, ok := s.outboundFiles(ctx, must1(s.users.Get(fx.a.ID)), nil); !ok || files["allowed"] != false {
		t.Errorf("unreadable: clients get %v %v", files, ok)
	}
	_, err = s.tenancy.ExecContext(ctx, `ALTER TABLE orgs_away RENAME TO orgs`)
	check(fx.orgFixture, err)
}

// On PostgreSQL the page's answer comes with the session in one reading; it is the same one.
func TestFilesAfterFirstPaymentInOneReading(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fx, _ := newOrgFixture(t)
	s := fx.srv
	mountServerDocuments(t, s)
	s.UseSharedState(s.globalStore)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")
	tokens := map[bool]string{true: seedSharedSSOSession(t, s, fx.a.User, false), false: seedSharedSSOSession(t, s, fx.b.User, false)}
	week := time.Now().Add(-tenancy.ExternalRamp)
	for i, org := range []string{orgA, orgB} {
		check(fx, tenancy.ApplyOrg(t.Context(), s.tenancy, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 100, Enabled: true, Quotas: []byte(`{}`), HomeRegion: testCell},
			time.Now(), tenancy.ExternalSend{State: "ramp", Since: week.Add(time.Duration(i) * time.Minute).Unix()}))
	}
	for _, s.disableAuthBatchPG = range []bool{true, false} {
		for allowed, token := range tokens {
			if code, me := callMeJSON(t, s, token); code != 200 || me["outboundFiles"].(map[string]any)["allowed"] != allowed {
				t.Errorf("one by one %v: %d %v, want %v", s.disableAuthBatchPG, code, me["outboundFiles"], allowed)
			}
		}
	}
	check(fx, tenancy.ApplyOrg(t.Context(), s.tenancy, suitedir.Org{ID: orgB, Status: suitedir.OrgActive, Revision: 101, Enabled: true, Quotas: []byte(`{}`), HomeRegion: testCell},
		time.Now(), tenancy.ExternalSend{State: "granted", Until: time.Now().Add(time.Hour).Unix()}))
	for _, s.disableAuthBatchPG = range []bool{true, false} {
		if code, me := callMeJSON(t, s, tokens[false]); code != 200 || me["outboundFiles"].(map[string]any)["allowed"] != true || me["outboundFiles"].(map[string]any)["granted"] != true {
			t.Errorf("a grant, one by one %v: %d %v", s.disableAuthBatchPG, code, me["outboundFiles"])
		}
	}
}

// An account without an organisation gets the same rule from the one reading as from
// sso.FilePolicy: its own domains, and no week without files.
func TestFileRuleWithoutAnOrganisationInOneReading(t *testing.T) {
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")
	w := newMCPWorld(t)
	s := w.srv
	docs := map[string][]byte{}
	for _, name := range sso.FilePolicySnapshotPaths {
		if body, err := os.ReadFile(filepath.Join(s.configDir, name)); err == nil {
			docs[name] = body
		}
	}
	authority := filepath.Join(s.configDir, sso.NativeAuthorityFile)
	_, err := os.Stat(authority)
	present := err == nil
	if dbbackend.Postgres() {
		present = must1(dbbackend.Exists(authority))
	}
	me := &meSnapshot{}
	s.readFilePolicy(me, docs, present, w.user.OrgID, tenancy.Org{}, time.Now())
	want, ok := s.outboundFiles(t.Context(), w.user, nil)
	if !ok || want["allowed"] != true || !slices.Equal(want["localDomains"].([]string), []string{"example.test"}) {
		t.Fatalf("sso.FilePolicy: %v %v", want, ok)
	}
	if got, ok := s.outboundFiles(t.Context(), w.user, me); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("one reading: %v %v, want %v", got, ok, want)
	}
}
