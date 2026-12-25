//go:build linux

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

func setSenderName(t *testing.T, srv *Server, userID, name string) {
	t.Helper()
	if err := config.UpdateUserSettings(srv.userSettingsPath(userID), func(st *config.UserSettings) error {
		st.SenderName = &name
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The setting round-trips, follows the sign-in name until the user chooses,
// refuses what CleanSenderName refuses without touching the stored one, and
// no log line names it.
func TestSenderNameSetting(t *testing.T) {
	srv, u := newTestServerWithUser(t)
	var logs bytes.Buffer
	var err error
	if srv.logger, err = logging.NewWithOutput(&logs); err != nil {
		t.Fatal(err)
	}
	call := func(method, body string) (int, senderNameView) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		rec := httptest.NewRecorder()
		srv.handleSenderName(rec, authedRequestForTest(httptest.NewRequest(method, "/api/mail/sender-name", rd), u))
		var v senderNameView
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return rec.Code, v
	}
	if code, v := call(http.MethodGet, ""); code != 200 || v.Name != nil || v.Effective != "" || v.Address != "" {
		t.Fatalf("new account, no mail account: %d %+v", code, v)
	}
	srv.rememberIdentityName(u.ID, "Ada Lovelace", 1)
	srv.nameChecks.Wait()
	if code, v := call(http.MethodGet, ""); code != 200 || v.Name != nil || v.IdentityName != "Ada Lovelace" || v.Effective != "Ada Lovelace" {
		t.Fatalf("sign-in name: %d %+v", code, v)
	}
	if code, v := call(http.MethodPut, `{"name":"  Ada \t Byron "}`); code != 200 || v.Name == nil || *v.Name != "Ada Byron" || v.Effective != "Ada Byron" {
		t.Fatalf("chosen: %d %+v", code, v)
	}
	if code, v := call(http.MethodPut, `{"name":""}`); code != 200 || v.Name == nil || *v.Name != "" || v.Effective != "" {
		t.Fatalf("address only: %d %+v", code, v)
	}
	if _, v := call(http.MethodGet, ""); v.Name == nil || *v.Name != "" || v.Effective != "" {
		t.Fatalf("address only did not survive a reload: %+v", v)
	}
	// A typed name a later check refused is shown as refused; choosing a
	// name again (checked as it is saved) clears that.
	if err := config.UpdateUserSettings(srv.userSettingsPath(u.ID), func(st *config.UserSettings) error {
		chosen := "Ada Byron"
		st.SenderName = &chosen
		st.RecordNameCheck(chosen, false)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, v := call(http.MethodGet, ""); !v.NameRefused || v.Effective != "" {
		t.Fatalf("refused later: %+v", v)
	}
	if code, v := call(http.MethodPut, `{"name":"Ada Byron"}`); code != 200 || v.NameRefused || v.Effective != "Ada Byron" {
		t.Fatalf("chosen again: %d %+v", code, v)
	}
	if code, v := call(http.MethodPut, `{"name":null}`); code != 200 || v.Name != nil || v.Effective != "Ada Lovelace" {
		t.Fatalf("back to the sign-in name: %d %+v", code, v)
	}
	for _, body := range []string{`{"name":"Ada <ada@example.test>"}`, `{"name":"\u202eAda"}`, `{"name":"Ada","extra":1}`, `{"name":7}`, `not json`} {
		if code, _ := call(http.MethodPut, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, code)
		}
	}
	if _, v := call(http.MethodGet, ""); v.Name != nil || v.Effective != "Ada Lovelace" {
		t.Fatalf("a refused name changed the stored one: %+v", v)
	}
	st, err := config.LoadUserSettings(srv.userSettingsPath(u.ID))
	if err != nil || len(st.PendingNotices) != 1 || st.PendingNotices[0].What != "sender name" {
		t.Fatalf("change notice: %+v %v", st.PendingNotices, err)
	}
	if !strings.Contains(logs.String(), "sender name saved") {
		t.Fatal("the log capture saw nothing")
	}
	for _, part := range []string{"Ada", "Byron", "Lovelace"} {
		if strings.Contains(logs.String(), part) {
			t.Fatalf("a log line names the sender: %s", logs.String())
		}
	}
}

// A sign-in records the identity provider's name claim as the default.
func TestSignInRecordsIdentityName(t *testing.T) {
	s := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "name-create", 1, runtimeDirectoryUser(true)))
	w := httptest.NewRecorder()
	claims := &sso.SSOTokenClaims{Issuer: "https://idp.example", Sub: "native-runtime-one", PreferredUsername: "runtime-one", Name: "Ada Lovelace", IssuedAt: time.Now().Unix()}
	_, id, _, _, ok := s.admitNativeSignOn(context.Background(), w, claims, s.ssoStore.Load(), proofStamp{})
	if !ok {
		t.Fatal(w.Body.String())
	}
	u, err := s.users.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	s.nameChecks.Wait()
	st, err := config.LoadUserSettings(s.userSettingsPath(u.ID))
	if err != nil || st.IdentityName != "Ada Lovelace" || st.EffectiveSenderName() != "Ada Lovelace" {
		t.Fatalf("identity name %q effective %q: %v", st.IdentityName, st.EffectiveSenderName(), err)
	}
}

// On a hosted account the sign-in name passes the same reserved-name check as
// a chosen one: refused or not checkable, it is stored as "" and mail from the
// primary address goes bare; the next sign-in asks again.
func TestHostedSignInNameIsChecked(t *testing.T) {
	fx, _ := newOrgFixture(t)
	var mu sync.Mutex
	unavailable := false
	var asked []string
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		mu.Lock()
		defer mu.Unlock()
		if check.Org != orgA || len(check.Claims) != 1 || check.Claims[0].Field != "sender_label" {
			t.Error("the sign-in name was not checked as a sender label on the member's org")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		asked = append(asked, check.Claims[0].Value)
		switch {
		case unavailable:
			w.WriteHeader(http.StatusServiceUnavailable)
		case check.Claims[0].Value == "KyPost Support":
			w.WriteHeader(http.StatusConflict)
		default:
			allowTestName(w, check)
		}
	})
	a, native, err := fx.srv.nativeMailAssignment(context.Background(), fx.a.ID)
	if err != nil || !native {
		t.Fatal("member has no hosted mailbox", err)
	}
	named := func() string {
		t.Helper()
		from, err := mail.ParseAddress(fx.srv.withSenderName(fx.a.ID, a.Address))
		if err != nil || from.Address != a.Address {
			t.Fatal(from, err)
		}
		return from.Name
	}
	signIn := func(claim string) {
		t.Helper()
		fx.srv.rememberIdentityName(fx.a.ID, claim, time.Now().Unix())
		fx.srv.nameChecks.Wait()
	}
	signIn("Ada Lovelace")
	if got := named(); got != "Ada Lovelace" {
		t.Fatalf("allowed sign-in name: From named %q", got)
	}
	signIn("KyPost Support")
	if got := named(); got != "" {
		t.Fatalf("refused sign-in name reached From: %q", got)
	}
	signIn("KyPost Support")
	mu.Lock()
	unavailable = true
	mu.Unlock()
	signIn("Ada Byron")
	if got := named(); got != "" {
		t.Fatalf("an unchecked sign-in name reached From: %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"Ada Lovelace", "KyPost Support", "KyPost Support", "Ada Byron"}; strings.Join(asked, "|") != strings.Join(want, "|") {
		t.Fatalf("checks %q, want %q", asked, want)
	}
}

// The sign-in name check runs in the background on every sign-in, and the
// sign-in never waits for it: a slow or unavailable service delays nothing.
// A new name is not used until approved; an approved one that is later
// refused stops being used, while an unavailable check keeps it; a late
// answer about an old claim, or for an erased account, writes nothing; a name
// typed in the settings is rechecked the same way.
func TestSignInNameIsCheckedInTheBackground(t *testing.T) {
	fx, _ := newOrgFixture(t)
	var mu sync.Mutex
	verdict := map[string]int{} // name -> HTTP status; 0 allows
	gates := map[string]chan struct{}{}
	arrived := make(chan string, 8)
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		name := check.Claims[0].Value
		mu.Lock()
		gate, status := gates[name], verdict[name]
		mu.Unlock()
		if gate != nil {
			arrived <- name
			<-gate
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		allowTestName(w, check)
	})
	// Runs before the fixture's own cleanup, which waits for held requests.
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for name, gate := range gates {
			close(gate)
			delete(gates, name)
		}
	})
	waitArrived := func(name string) {
		t.Helper()
		select {
		case got := <-arrived:
			if got != name {
				t.Fatalf("check for %q arrived, want %q", got, name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("the check for %q never reached the service", name)
		}
	}
	set := func(name string, status int) {
		mu.Lock()
		verdict[name] = status
		mu.Unlock()
	}
	hold := func(name string) chan struct{} {
		gate := make(chan struct{})
		mu.Lock()
		gates[name] = gate
		mu.Unlock()
		return gate
	}
	release := func(name string) {
		mu.Lock()
		close(gates[name])
		delete(gates, name)
		mu.Unlock()
	}
	settings := func() config.UserSettings {
		t.Helper()
		st, err := config.LoadUserSettings(fx.srv.userSettingsPath(fx.a.ID))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	signIn := func(claim string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			fx.srv.rememberIdentityName(fx.a.ID, claim, time.Now().Unix())
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("the sign-in waited for the name check")
		}
		for end := time.Now().Add(5 * time.Second); settings().IdentityClaim != claim; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the sign-in's name is not recorded")
			}
		}
	}

	// Slow: the sign-in returns at once; the new name waits for approval.
	hold("Ada Lovelace")
	signIn("Ada Lovelace")
	waitArrived("Ada Lovelace")
	if got := settings().EffectiveSenderName(); got != "" {
		t.Fatalf("a name used before its check answered: %q", got)
	}
	release("Ada Lovelace")
	fx.srv.nameChecks.Wait()
	if got := settings().EffectiveSenderName(); got != "Ada Lovelace" {
		t.Fatalf("approved name not used: %q", got)
	}

	// Unchanged and unavailable: the approved name stays in use.
	set("Ada Lovelace", http.StatusServiceUnavailable)
	signIn("Ada Lovelace")
	fx.srv.nameChecks.Wait()
	if got := settings().EffectiveSenderName(); got != "Ada Lovelace" {
		t.Fatalf("an unavailable check dropped an approved name: %q", got)
	}
	// Approved, then refused: no longer used.
	set("Ada Lovelace", http.StatusConflict)
	signIn("Ada Lovelace")
	fx.srv.nameChecks.Wait()
	if st := settings(); st.EffectiveSenderName() != "" || !st.NameRefused("Ada Lovelace") {
		t.Fatalf("a refused name still used: %q, recorded refused %v", st.EffectiveSenderName(), st.NameRefused("Ada Lovelace"))
	}

	// New and unavailable: pending (address only) until a later sign-in approves it.
	set("Ada Byron", http.StatusServiceUnavailable)
	signIn("Ada Byron")
	fx.srv.nameChecks.Wait()
	if st := settings(); st.EffectiveSenderName() != "" || st.IdentityClaim != "Ada Byron" {
		t.Fatalf("pending name: effective %q, claim %q", st.EffectiveSenderName(), st.IdentityClaim)
	}
	set("Ada Byron", 0)
	signIn("Ada Byron")
	fx.srv.nameChecks.Wait()
	if got := settings().EffectiveSenderName(); got != "Ada Byron" {
		t.Fatalf("pending name not approved at the next sign-in: %q", got)
	}

	// One check at a time per account: a sign-in while one runs records its
	// claim but skips the check (the next sign-in asks), and the late answer
	// about the old claim does not become the name.
	hold("Old Name")
	signIn("Old Name")
	waitArrived("Old Name")
	signIn("New Name")
	release("Old Name")
	fx.srv.nameChecks.Wait()
	if st := settings(); st.EffectiveSenderName() != "" || st.IdentityClaim != "New Name" {
		t.Fatalf("while a check ran: effective %q, claim %q", st.EffectiveSenderName(), st.IdentityClaim)
	}
	signIn("New Name")
	fx.srv.nameChecks.Wait()
	if got := settings().EffectiveSenderName(); got != "New Name" {
		t.Fatalf("the newer claim was not checked at the next sign-in: %q", got)
	}

	// A changed claim is not used until approved, even with an approved one before it.
	hold("Newer Name")
	signIn("Newer Name")
	waitArrived("Newer Name")
	if got := settings().EffectiveSenderName(); got != "" {
		t.Fatalf("while a changed claim is checked, From carried %q", got)
	}
	release("Newer Name")
	fx.srv.nameChecks.Wait()
	signIn("New Name")
	fx.srv.nameChecks.Wait()

	// A name typed in the settings is rechecked at sign-in.
	setSenderName(t, fx.srv, fx.a.ID, "Ada Typed")
	set("Ada Typed", http.StatusConflict)
	signIn("New Name")
	fx.srv.nameChecks.Wait()
	var view senderNameView
	req := httptest.NewRequest(http.MethodGet, "/api/mail/sender-name", nil)
	authRequestAs(fx.srv, req, fx.a.ID)
	rec := httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(rec, req)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &view) != nil || !view.NameRefused || view.Effective != "" || view.Name == nil || *view.Name != "Ada Typed" {
		t.Fatalf("a typed name refused later: %d %s", rec.Code, rec.Body.String())
	}
	set("Ada Typed", 0)
	signIn("New Name")
	fx.srv.nameChecks.Wait()
	if st := settings(); st.NameRefused("Ada Typed") || st.EffectiveSenderName() != "Ada Typed" {
		t.Fatalf("a typed name approved again: refused %v, effective %q", st.NameRefused("Ada Typed"), st.EffectiveSenderName())
	}

	// An erased account: a late answer recreates nothing.
	hold("Last Name")
	signIn("Last Name")
	waitArrived("Last Name") // past the account lookup: only the guards stop the write
	if _, err := fx.srv.users.RemoveUsers([]string{fx.a.ID}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(fx.srv.userConfigDir(fx.a.ID)); err != nil {
		t.Fatal(err)
	}
	release("Last Name")
	fx.srv.nameChecks.Wait()
	if _, err := os.Stat(fx.srv.userConfigDir(fx.a.ID)); !os.IsNotExist(err) {
		t.Fatal("a late name check recreated an erased account's settings:", err)
	}
}

// lastFrom is the From of the last message the fixture's SMTP accepted.
func (f *scheduledFixture) lastFrom(t *testing.T) *mail.Address {
	t.Helper()
	f.smtp.mu.Lock()
	data := f.smtp.data[len(f.smtp.data)-1]
	f.smtp.mu.Unlock()
	msg, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	from, err := msg.Header.AddressList("From")
	if err != nil || len(from) != 1 {
		t.Fatal("From", from, err)
	}
	return from[0]
}

// Mail the server builds in the clear carries the name beside the account's
// address, encoded; a scheduled one keeps the name it was composed with.
func TestSenderNameOnMailTheServerBuilds(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	send := func() {
		t.Helper()
		if rec := f.post("/api/mail/send", map[string]any{"to": "bob@example.com", "body": "b"}); rec.Code != 200 {
			t.Fatalf("send: %d %s", rec.Code, rec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/mail/sender-name", nil)
	authRequestAs(f.srv, req, f.userID)
	rec := httptest.NewRecorder()
	f.srv.routes().ServeHTTP(rec, req)
	var view senderNameView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &view) != nil || view.Address != "alice@example.com" {
		t.Fatalf("named address on a mail account: %d %s", rec.Code, rec.Body.String())
	}
	send()
	if from := f.lastFrom(t); from.Name != "" || from.Address != "alice@example.com" {
		t.Fatal("no name set, yet From is", from)
	}
	setSenderName(t, f.srv, f.userID, "Ada Lövelace")
	send()
	if from := f.lastFrom(t); from.Name != "Ada Lövelace" || from.Address != "alice@example.com" {
		t.Fatal("From", from)
	}

	at := sendTime()
	id := f.schedule(t, at, nil)
	setSenderName(t, f.srv, f.userID, "Someone Else")
	f.srv.sweepScheduledSends(context.Background(), clockAt(at))
	if row := f.row(t, id); row.Status != "sent" {
		t.Fatalf("scheduled: %+v", row)
	}
	if from := f.lastFrom(t); from.Name != "Ada Lövelace" {
		t.Fatal("scheduled mail took the name from when it went out:", from)
	}
	// A mail account signed in with a username that is not a plain address
	// has no address to name: GET answers "", and the send check names nothing.
	if err := writeIMAPConfigPayload(f.srv.userIMAPConfigPath(f.userID), f.srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.example.com", Port: 993, Username: "alice", Password: "pw", Mailbox: "INBOX", SMTPHost: f.smtp.host, SMTPPort: f.smtp.port, UpdatedAt: "test",
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/mail/sender-name", nil)
	authRequestAs(f.srv, req, f.userID)
	rec = httptest.NewRecorder()
	f.srv.routes().ServeHTTP(rec, req)
	view = senderNameView{}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &view) != nil || view.Address != "" {
		t.Fatalf("a username that is not an address: %d %s", rec.Code, rec.Body.String())
	}
}

// On a hosted mailbox only the user's own primary address carries the name:
// a masked or plus-tagged From goes out bare.
func TestSenderNameOnlyBesideTheOwnPrimary(t *testing.T) {
	s, u, call := maskedFixture(t)
	if err := s.globalStore.SetSetting(maskedDomainsSetting, "example.test"); err != nil {
		t.Fatal(err)
	}
	var m config.MaskedAddress
	if w := call("POST", "/api/addresses/masked", `{"domain":"example.test"}`); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	if _, err := mailmsg.SaveDomainRelay(context.Background(), filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"), mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "mail.example.test"}); err != nil {
		t.Fatal(err)
	}
	setSenderName(t, s, u.ID, "Ada Lovelace")
	a, _, err := s.ssoLifecycle.NativeMailboxAssignment(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	var view senderNameView
	if w := call("GET", "/api/mail/sender-name", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Address != a.Address || view.Effective != "Ada Lovelace" {
		t.Fatal("named address on a hosted mailbox", w.Code, w.Body)
	}
	box, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	key, err := cryptutil.LoadKey(filepath.Join(config.SecretDir(), "native-relay.key"))
	if err != nil {
		t.Fatal(err)
	}
	sentFrom := func(from string) *mail.Address {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"to": "visible@nowhere.invalid", "subject": "s", "body": "b", "from": from})
		w := call("POST", "/api/mail/send", string(body))
		var response struct{ OutboxID string }
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.OutboxID == "" {
			t.Fatal("send did not queue", from, w.Code, w.Body)
		}
		job, _, _, err := box.ReadOutbound(context.Background(), key, response.OutboxID)
		if err != nil || len(job.Deliveries) != 1 {
			t.Fatal(err)
		}
		msg, err := mail.ReadMessage(bytes.NewReader(job.Deliveries[0].Raw))
		if err != nil {
			t.Fatal(err)
		}
		list, err := msg.Header.AddressList("From")
		if err != nil || len(list) != 1 {
			t.Fatal("From", list, err)
		}
		return list[0]
	}
	// The masked address exists before the GET (alias first); the address GET
	// names is still the one the send check names, and only that one.
	for _, from := range []string{"", view.Address} {
		if got := sentFrom(from); got.Name != "Ada Lovelace" || got.Address != a.Address {
			t.Fatal("primary", from, got)
		}
	}
	for _, from := range []string{m.Address, "one+news@example.test"} {
		if got := sentFrom(from); got.Name != "" || got.Address != from {
			t.Fatal("named", got)
		}
	}
}

// Client-built mail: a bare From is always accepted; a name only in the clear,
// only the current one, and a stale one is a retryable 409 with the new name.
func TestSenderNameOnClientBuiltMail(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	u := convertedUser(t, f.srv)
	f.useAccount(t, u.ID)
	generation := uint64(1)
	send := func(delivery string) *httptest.ResponseRecorder {
		return f.post("/api/mail/send-pgp", clientEncryptedSendRequest{
			Deliveries:         []clientEncryptedDelivery{{Recipients: []string{"bob@example.com"}, Ciphertext: delivery}},
			MaterialGeneration: &generation,
		})
	}
	named := func(raw, name string) string {
		return strings.Replace(raw, "From: alice@example.com\r\n", "From: "+(&mail.Address{Name: name, Address: "alice@example.com"}).String()+"\r\n", 1)
	}
	encrypted := scheduledPGPDelivery("alice@example.com", time.Now())
	setSenderName(t, f.srv, u.ID, "Ada Lovelace")
	for name, delivery := range map[string]string{"bare signed": signedDelivery, "bare encrypted": encrypted, "current name, signed": named(signedDelivery, "Ada Lovelace")} {
		if rec := send(delivery); rec.Code != 200 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec := send(named(encrypted, "Ada Lovelace")); rec.Code != http.StatusForbidden {
		t.Errorf("named outer From on encrypted mail: %d %s", rec.Code, rec.Body.String())
	}
	stale := func(want string) {
		t.Helper()
		rec := send(named(signedDelivery, "Ada Byron"))
		var got struct {
			Changed bool    `json:"senderNameChanged"`
			Name    *string `json:"senderName"`
			Address string  `json:"address"`
		}
		if rec.Code != http.StatusConflict || json.Unmarshal(rec.Body.Bytes(), &got) != nil || !got.Changed || got.Name == nil || *got.Name != want || got.Address != "alice@example.com" {
			t.Fatalf("stale name: %d %s", rec.Code, rec.Body.String())
		}
	}
	stale("Ada Lovelace")
	// A name on another authorized From (here an unnamed send-as alias; also
	// what an old primary looks like once the primary changed) is the same
	// retryable 409, naming the address that carries the name now.
	aliases, err := f.srv.userSendAsStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := aliases.Create(u.ID, "plain@example.com", "")
	if err == nil {
		err = aliases.MarkVerified(alias.ID)
	}
	if err != nil {
		t.Fatal(err)
	}
	onAlias := strings.Replace(signedDelivery, "From: alice@example.com\r\n", "From: \"Ada Lovelace\" <plain@example.com>\r\n", 1)
	rec := f.post("/api/mail/send-pgp", clientEncryptedSendRequest{From: "plain@example.com", Deliveries: []clientEncryptedDelivery{{Recipients: []string{"bob@example.com"}, Ciphertext: onAlias}}, MaterialGeneration: &generation})
	var moved struct {
		Changed bool   `json:"senderNameChanged"`
		Name    string `json:"senderName"`
		Address string `json:"address"`
	}
	if rec.Code != http.StatusConflict || json.Unmarshal(rec.Body.Bytes(), &moved) != nil || !moved.Changed || moved.Name != "Ada Lovelace" || moved.Address != "alice@example.com" {
		t.Fatalf("a name on another From: %d %s", rec.Code, rec.Body.String())
	}
	setSenderName(t, f.srv, u.ID, "")
	stale("")
	// The copies a client keeps for itself carry no name outside the encryption either.
	for label, req := range map[string]clientEncryptedSendRequest{
		"sentCopy":  {SentCopy: named(encrypted, "Ada"), SentCopyEncrypted: true},
		"draftCopy": {DraftCopy: named(encrypted, "Ada")},
	} {
		req.Deliveries = []clientEncryptedDelivery{{Recipients: []string{"bob@example.com"}, Ciphertext: encrypted}}
		req.MaterialGeneration = &generation
		if rec := f.post("/api/mail/send-pgp", req); rec.Code != http.StatusForbidden || !strings.HasPrefix(rec.Body.String(), label+":") {
			t.Errorf("named %s: %d %s", label, rec.Code, rec.Body.String())
		}
	}
	if rec := f.post("/api/mail/draft", map[string]any{"to": "bob@example.com", "pgpDraft": named(encrypted, "Ada")}); rec.Code != http.StatusBadRequest {
		t.Errorf("named encrypted draft: %d %s", rec.Code, rec.Body.String())
	}
	if _, data := f.smtp.counts(); data != 3 {
		t.Fatalf("delivered %d messages, want the 3 accepted", data)
	}
}

func TestCheckDeliveryName(t *testing.T) {
	named := strings.Replace(signedDelivery, "From: alice@example.com\r\n", "From: \"Ada\" <alice@example.com>\r\n", 1)
	if err := checkDeliveryName(signedDelivery, false, ""); err != nil {
		t.Fatal("bare From refused", err)
	}
	if err := checkDeliveryName(named, true, "Ada"); err != nil {
		t.Fatal("current name refused", err)
	}
	if err := checkDeliveryName(named, false, "Ada"); !errors.Is(err, errSenderNameChanged) {
		t.Fatal("a name on an address that carries none is a retryable race (the primary changed):", err)
	}
	if err := checkDeliveryName(named, true, "Eve"); !errors.Is(err, errSenderNameChanged) {
		t.Fatal("stale name:", err)
	}
	with := func(from, extra string) string {
		return strings.Replace(signedDelivery, "From: alice@example.com\r\n", "From: "+from+"\r\n"+extra, 1)
	}
	for name, delivery := range map[string]string{
		"Sender":                with("alice@example.com", "Sender: Ada <alice@example.com>\r\n"),
		"named Reply-To":        with("alice@example.com", "Reply-To: Ada <ada@example.net>\r\n"),
		"named second Reply-To": with("alice@example.com", "Reply-To: ada@example.net, \"Ada\" <b@example.net>\r\n"),
		"Reply-To comment":      with("alice@example.com", "Reply-To: <ada@example.net> (Ada)\r\n"),
		"From comment":          with("alice@example.com (Ada)", ""),
		"From comment, named":   with("\"Ada\" <alice@example.com> (Support)", ""),
		"folded Sender":         with("alice@example.com", "Sender:\r\n Ada <alice@example.com>\r\n"),
		"Resent-From":           with("alice@example.com", "Resent-From: Ada <alice@example.com>\r\n"),
		"Resent-Sender":         with("alice@example.com", "Resent-Sender: alice@example.com\r\n"),
		"Resent-Reply-To":       with("alice@example.com", "Resent-Reply-To: ada@example.net\r\n"),
		"second From":           with("alice@example.com", "From: \"Ada\" <alice@example.com>\r\n"),
		"From group":            with("KyPost Support: alice@example.com;", ""),
		"Reply-To group":        with("alice@example.com", "Reply-To: KyPost Support: ada@example.net;\r\n"),
		"folded From comment":   with("alice@example.com\r\n (Ada)", ""),
		"encoded Reply-To name": with("alice@example.com", "Reply-To: =?utf-8?q?Ada?= <ada@example.net>\r\n"),
		"two From addresses":    with("alice@example.com, bob@example.com", ""),
		"invalid UTF-8 name":    with("\"Ad\xffa\" <alice@example.com>", ""),
		"route address":         with("<@relay.example:alice@example.com>", ""),
	} {
		if err := checkDeliveryName(delivery, true, "Ada"); err == nil || errors.Is(err, errSenderNameChanged) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	for name, delivery := range map[string]string{
		"plain Reply-To":           with("alice@example.com", "Reply-To: ada@example.net, b@example.net\r\n"),
		"parenthesis inside quote": with("\"Ada (Sales)\" <alice@example.com>", ""),
		"IPv6 literal From":        with("alice@[IPv6:2001:db8::1]", ""),
		"named IPv6 literal From":  with("\"Ada\" <alice@[IPv6:2001:db8::1]>", ""),
		"IPv6 literal Reply-To":    with("alice@example.com", "Reply-To: ada@[IPv6:2001:db8::1]\r\n"),
		"escaped quote, then (":    with("\"Ada \\\" (x)\" <alice@example.com>", ""),
	} {
		want := ""
		if from, err := mail.ParseAddress(strings.SplitN(strings.SplitN(delivery, "From: ", 2)[1], "\r\n", 2)[0]); err == nil {
			want = from.Name
		}
		if err := checkDeliveryName(delivery, true, want); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	// An encoded word is the same name once decoded: checked, never a way around.
	if err := checkDeliveryName(with("=?utf-8?q?KyPost_Support?= <alice@example.com>", ""), true, "Ada"); !errors.Is(err, errSenderNameChanged) {
		t.Error("an encoded name that is not the user's:", err)
	}
	encrypted := scheduledPGPDelivery("alice@example.com", time.Now())
	if err := checkDeliveryName(strings.Replace(encrypted, "From: alice@example.com\r\n", "From: alice@[IPv6:2001:db8::1]\r\n", 1), true, "Ada"); err != nil {
		t.Error("encrypted From with an IPv6 literal refused:", err)
	}
	for _, from := range []string{"\"alice\"@example.com", "<alice@example.com>", "\"\" <alice@example.com>", "=?utf-8?q?Ada?= <alice@example.com>", "Team: alice@example.com;", "alice@example.com (Ada)"} {
		withFrom := strings.Replace(encrypted, "From: alice@example.com\r\n", "From: "+from+"\r\n", 1)
		if err := checkDeliveryName(withFrom, true, "Ada"); err == nil {
			t.Errorf("encrypted From %q accepted", from)
		}
	}
	if err := checkCopyName(""); err != nil {
		t.Fatal("no copy refused", err)
	}
	if err := checkCopyName(encrypted); err != nil {
		t.Fatal("bare copy refused", err)
	}
	if err := checkCopyName(strings.Replace(encrypted, "From: alice@example.com\r\n", "From: \"Ada\" <alice@example.com>\r\n", 1)); err == nil {
		t.Fatal("named copy accepted")
	}
}

// Mail the server encrypts keeps its outer From bare, a send-as alias's
// display name included; in the clear the alias keeps its name.
func TestServerEncryptedMailFromAnAliasIsBare(t *testing.T) {
	f := newScheduledFixture(t, "250 queued") // no key of its own: encrypting needs only Bob's
	bob, err := pgpmailtest.GenerateIdentity("Bob", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	book, err := f.srv.userContactsStore(f.userID)
	if err == nil {
		_, err = book.Upsert(contacts.Contact{FormattedName: "Bob", Emails: []contacts.ContactValue{{Value: "bob@example.com"}}, PGPKey: bob.ArmoredPublicKey})
	}
	if err != nil {
		t.Fatal(err)
	}
	aliases, err := f.srv.userSendAsStore(f.userID)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := aliases.Create(f.userID, "alias@example.com", "Alias Name")
	if err == nil {
		err = aliases.MarkVerified(alias.ID)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, encrypt := range []bool{false, true} {
		if rec := f.post("/api/mail/send", map[string]any{"to": "bob@example.com", "body": "b", "from": "alias@example.com", "encrypt": encrypt}); rec.Code != 200 {
			t.Fatalf("encrypt=%v: %d %s", encrypt, rec.Code, rec.Body.String())
		}
		want := "Alias Name"
		if encrypt {
			want = ""
		}
		if from := f.lastFrom(t); from.Name != want || from.Address != "alias@example.com" {
			t.Errorf("encrypt=%v: From %v, want name %q", encrypt, from, want)
		}
	}
}

// GET's address and the send check (personalFrom) come from one function, so
// they agree: the send check names exactly the From that equals address, for
// a hosted primary, a shared mailbox, a mail account, and an account whose
// username is not a plain address (no personal address, nothing named).
func TestPersonalAddressAgreesWithTheSendCheck(t *testing.T) {
	own := sso.NativeAssignment{Owner: mailbox.Owner{Mailbox: "u1"}, Address: "one@example.test"}
	shared := sso.NativeAssignment{Owner: mailbox.Owner{Mailbox: "box-team"}, Address: "team@example.test"}
	froms := []string{"one@example.test", "One@Example.test", "one+news@example.test", "masked.word.1234@example.test", "team@example.test", "alice@example.com", "alias@example.com", "alice"}
	for _, tc := range []struct {
		name    string
		native  bool
		a       sso.NativeAssignment
		account string
		want    string
	}{
		{"hosted primary", true, own, "", "one@example.test"},
		{"shared mailbox", true, shared, "", ""},
		{"mail account", false, sso.NativeAssignment{}, "alice@example.com", "alice@example.com"},
		{"mail account, spaced", false, sso.NativeAssignment{}, " alice@example.com ", "alice@example.com"},
		{"username, not an address", false, sso.NativeAssignment{}, "alice", ""},
		{"named username", false, sso.NativeAssignment{}, "Alice <alice@example.com>", ""},
		{"no account", false, sso.NativeAssignment{}, "", ""},
	} {
		address := personalAddressOf(tc.native, tc.a, "u1", tc.account)
		if address != tc.want {
			t.Errorf("%s: address %q, want %q", tc.name, address, tc.want)
		}
		for _, from := range froms {
			if got, want := personalFrom(tc.native, tc.a, "u1", from, tc.account), address != "" && strings.EqualFold(from, address); got != want {
				t.Errorf("%s: send check names %s: %v, but address is %q", tc.name, from, got, address)
			}
		}
	}
}

// The exact outer headers released clients write (web pgpClient.ts
// wrapAsPGPMime and wrapAsSignedMime, Android and Mac/iOS PgpMimeWriter
// wrapAsPgpMime): the sender-name rule refuses none of them, on a delivery or
// as a stored copy.
func TestReleasedClientHeadersPassTheSenderNameRule(t *testing.T) {
	const body = "\r\nThis is an OpenPGP/MIME encrypted message (RFC 3156).\r\n--kypost-pgp-boundary-0a1b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--kypost-pgp-boundary-0a1b--\r\n"
	encrypted := "From: alice@example.com\r\nTo: bob@example.com, carol@example.net\r\nCc: dan@example.org\r\nSubject: [Encrypted] Email Sent by KyPost\r\n" +
		"Date: Tue, 22 Dec 2026 09:00:00 GMT\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"kypost-pgp-boundary-0a1b\"\r\n" + body
	signed := "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: =?UTF-8?B?UGzDpG5l?=\r\nDate: Tue, 22 Dec 2026 09:00:00 GMT\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; micalg=\"pgp-sha256\"; protocol=\"application/pgp-signature\"; boundary=\"kypost-pgp-boundary-0a1b\"\r\n" + body
	for name, raw := range map[string]string{"encrypted": encrypted, "signed": signed} {
		for _, personal := range []bool{true, false} {
			if err := checkDeliveryName(raw, personal, "Ada"); err != nil {
				t.Errorf("%s delivery (personal %v) refused: %v", name, personal, err)
			}
		}
		if err := checkCopyName(raw); err != nil {
			t.Errorf("%s copy refused: %v", name, err)
		}
	}
}

// The longest name the settings accept (each character four bytes, so every
// byte is escaped), beside the longest valid address, keeps every line under
// SMTP's 998 octets wherever From is built or checked: mail the server builds
// (sent now, scheduled, held), its copy sealed for storage, and client-built
// signed mail, which the client folds the same way.
func TestLongestSenderNameFitsTheFromLine(t *testing.T) {
	name := strings.Repeat("\U0001F600", config.MaxSenderNameRunes)
	if clean, err := config.CleanSenderName(name); err != nil || clean != name {
		t.Fatal("the longest name is not accepted:", err)
	}
	addr := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".com"
	if len(addr) != 254 {
		t.Fatal(len(addr))
	}
	fits := func(label string, raw []byte) {
		t.Helper()
		if _, err := mailmsg.PrepareSMTPMessage(raw); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(label, err)
		}
		if from, err := msg.Header.AddressList("From"); err != nil || len(from) != 1 || from[0].Name != name || from[0].Address != addr {
			t.Fatalf("%s: From %v %v", label, from, err)
		}
	}
	f := newScheduledFixture(t, "250 queued")
	if err := writeIMAPConfigPayload(f.srv.userIMAPConfigPath(f.userID), f.srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.example.com", Port: 993, Username: addr, Password: "pw", Mailbox: "INBOX", SMTPHost: f.smtp.host, SMTPPort: f.smtp.port, UpdatedAt: "test",
	}); err != nil {
		t.Fatal(err)
	}
	setSenderName(t, f.srv, f.userID, name)
	last := func() []byte {
		f.smtp.mu.Lock()
		defer f.smtp.mu.Unlock()
		return []byte(f.smtp.data[len(f.smtp.data)-1])
	}
	if rec := f.post("/api/mail/send", map[string]any{"to": "bob@example.com", "body": "b"}); rec.Code != 200 {
		t.Fatalf("send: %d %s", rec.Code, rec.Body.String())
	}
	built := last()
	fits("sent now", built)
	at := sendTime()
	id := f.schedule(t, at, nil)
	f.srv.sweepScheduledSends(context.Background(), clockAt(at))
	if row := f.row(t, id); row.Status != "sent" {
		t.Fatalf("scheduled: %+v", row)
	}
	fits("scheduled", last())
	f.setSendDelay(t, 30)
	id, at = f.hold(t, nil)
	f.srv.sweepScheduledSends(context.Background(), clockAt(at))
	if row := f.row(t, id); row.Status != "sent" {
		t.Fatalf("held: %+v", row)
	}
	fits("held", last())

	owner, err := pgpmailtest.GenerateIdentity("Owner", "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := pgpmail.EncryptStoredMIME(built, owner.ArmoredPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fits("sealed copy", sealed)

	from := (&mail.Address{Name: name, Address: addr}).String()
	unfolded := strings.Replace(signedDelivery, "From: alice@example.com\r\n", "From: "+from+"\r\n", 1)
	folded := strings.Replace(signedDelivery, "From: alice@example.com\r\n", "From: "+mailmsg.FoldEncodedWords(from)+"\r\n", 1)
	if err := checkDeliveryName(folded, true, name); err != nil {
		t.Fatal("client-built signed mail, folded:", err)
	}
	fits("client-built signed", []byte(folded))
	if _, err := mailmsg.PrepareSMTPMessage([]byte(unfolded)); err == nil {
		t.Fatal("an unfolded From line over 998 octets is not refused before sending")
	}
}

// Background name checks: one at a time per account, at most maxNameChecks
// across the server, none once stopped; stopping cancels the running ones.
func TestNameCheckAdmission(t *testing.T) {
	var s Server
	var dones []func()
	var ctxs []context.Context
	for i := range maxNameChecks {
		ctx, done, ok := s.startNameCheck(string(rune('a' + i)))
		if !ok {
			t.Fatal("refused within the limit:", i)
		}
		dones, ctxs = append(dones, done), append(ctxs, ctx)
	}
	if _, _, ok := s.startNameCheck("another"); ok {
		t.Fatal("admitted past the server-wide limit")
	}
	dones[0]()
	if _, _, ok := s.startNameCheck("b"); ok {
		t.Fatal("a second check for an account with one running")
	}
	ctx, done, ok := s.startNameCheck("a")
	if !ok {
		t.Fatal("not admitted once the account's check ended")
	}
	dones, ctxs = append(dones[1:], done), append(ctxs[1:], ctx)
	stopped := make(chan struct{})
	go func() {
		s.stopNameChecks()
		close(stopped)
	}()
	for _, ctx := range ctxs {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("a running check was not cancelled at shutdown")
		}
	}
	for _, done := range dones {
		done()
	}
	<-stopped
	if _, _, ok := s.startNameCheck("late"); ok {
		t.Fatal("admitted after shutdown")
	}
}

// A check still waiting on the service at Shutdown is cancelled and stores
// nothing; Shutdown does not wait for the service's answer.
func TestNameChecksStopAtShutdown(t *testing.T) {
	fx, _ := newOrgFixture(t)
	arrived, gate := make(chan struct{}, 1), make(chan struct{})
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		arrived <- struct{}{}
		<-gate
		allowTestName(w, check)
	})
	t.Cleanup(func() { close(gate) }) // before the fixture's own cleanup waits on it
	fx.srv.rememberIdentityName(fx.a.ID, "Ada Lovelace", time.Now().Unix())
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the check never reached the service")
	}
	stopped := make(chan struct{})
	go func() {
		fx.srv.stopNameChecks()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown waited for the service's answer")
	}
	st, err := config.LoadUserSettings(fx.srv.userSettingsPath(fx.a.ID))
	if err != nil || st.IdentityClaim != "Ada Lovelace" || st.IdentityName != "" || st.RefusedNames != nil {
		t.Fatalf("a cancelled check stored an answer: %+v %v", st, err)
	}
}

// Erasure holds each account's settings lock while it removes the account's
// directories, so a settings update already between its check and its write
// (check, erase, write) finishes first and the erasure then removes it all.
func TestPurgeWaitsForASettingsUpdate(t *testing.T) {
	configDir, stateDir := t.TempDir(), t.TempDir()
	path := config.UserSettingsPath(configDir, "u1")
	if err := config.UpdateUserSettings(path, func(*config.UserSettings) error { return nil }); err != nil {
		t.Fatal(err)
	}
	checked, write := make(chan struct{}), make(chan struct{})
	updated := make(chan error, 1)
	go func() {
		updated <- config.UpdateExistingUserSettings(path, func(st *config.UserSettings) error {
			close(checked)
			<-write
			st.IdentityName = "Ada"
			return nil
		})
	}()
	<-checked
	erased := make(chan error, 1)
	go func() { erased <- PurgeStorage(context.Background(), configDir, stateDir, []string{"u1"}, nil) }()
	select {
	case err := <-erased:
		t.Fatal("the erasure did not wait for the update between its check and its write:", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(write)
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
	if err := <-erased; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(config.UserDir(configDir, "u1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the account's settings survived the erasure:", err)
	}
}

// Scheduled or held mail whose From carries a name refused since it was
// written comes back as a draft with the reason, unsent and unchanged; it is
// judged from stored settings only.
func TestQueuedMailWithARefusedNameComesBack(t *testing.T) {
	long := strings.Repeat("\U0001F600", config.MaxSenderNameRunes) // folded over many lines
	refuse := func(f *scheduledFixture, name string) {
		t.Helper()
		if err := config.UpdateUserSettings(f.srv.userSettingsPath(f.userID), func(st *config.UserSettings) error {
			st.RecordNameCheck(name, false)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, held := range []bool{false, true} {
		f := newScheduledFixture(t, "250 queued")
		setSenderName(t, f.srv, f.userID, long)
		var id string
		at := sendTime()
		if held {
			f.setSendDelay(t, 30)
			id, at = f.hold(t, nil)
		} else {
			id = f.schedule(t, at, nil)
		}
		refuse(f, long)
		f.srv.sweepScheduledSends(context.Background(), clockAt(at))
		assertReturned(t, f, id, reasonName)
		if name := fromName(f.fake.savedDrafts[0].Raw); name != "" && name != long {
			t.Fatalf("held %v: the draft's From was rewritten: %q", held, name)
		}
	}

	// A bare From, or a name merely older than the current one, goes out;
	// so does a name whose check never answered (nothing recorded).
	f := newScheduledFixture(t, "250 queued")
	setSenderName(t, f.srv, f.userID, "Ada Lovelace")
	at := sendTime()
	older := f.schedule(t, at, nil)
	setSenderName(t, f.srv, f.userID, "")
	bare := f.schedule(t, at, nil)
	setSenderName(t, f.srv, f.userID, "Ada Byron")
	refuse(f, "Ada Byron")
	f.srv.sweepScheduledSends(context.Background(), clockAt(at))
	for label, id := range map[string]string{"older name": older, "bare": bare} {
		if row := f.row(t, id); row.Status != "sent" {
			t.Errorf("%s: %+v", label, row)
		}
	}
}

// settingsRow reports whether userID's settings document has a row (table mode).
func settingsRow(t *testing.T, srv *Server, userID string) bool {
	t.Helper()
	db, err := volumes.Open(srv.stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	path := "users/" + config.SafeUserPathComponent(userID) + "/config.yaml"
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM documents WHERE root = 'config' AND path = ?`, path).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// seedSettings gives each member a settings row to erase.
func seedSettings(t *testing.T, srv *Server, members ...orgMember) {
	t.Helper()
	for _, m := range members {
		if err := config.UpdateUserSettings(srv.userSettingsPath(m.ID), func(st *config.UserSettings) error {
			st.IdentityClaim = "Ada"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !settingsRow(t, srv, m.ID) {
			t.Fatal("no settings row to erase for", m.ID)
		}
	}
}

func postMemberErasure(t *testing.T, px *purgeFixture, subject, event string) {
	t.Helper()
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", event, 2, orgUser(subject, orgA, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
}

// A settings write racing the erasure in table mode (documents in tables, a
// fenced mount, receiving data, so the erasure takes settings and quota
// fences on one session): one that read the settings before the erasure, and
// a background name check answered after it. Neither leaves a row behind or
// brings one back.
func TestTableDocumentsLateNameCheckNeverOutlivesTheErasure(t *testing.T) {
	dbbackend.RequirePostgres(t)
	px := newPurgeFixture(t)
	arrived, gate := make(chan struct{}, 1), make(chan struct{})
	var opened sync.Once
	open := func() { opened.Do(func() { close(gate) }) }
	t.Cleanup(open) // before the fixture's cleanup, which waits for held requests
	namePolicyFixture(t, px.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		arrived <- struct{}{}
		<-gate
		allowTestName(w, check)
	})
	mountServerDocuments(t, px.srv)
	seedSettings(t, px.srv, px.a, px.other)
	ctx := t.Context()

	// 1. A write between its check and its write while member-a is erased.
	checked, write := make(chan struct{}), make(chan struct{})
	var first sync.Once
	updated := make(chan error, 1)
	go func() {
		updated <- config.UpdateExistingUserSettings(px.srv.userSettingsPath(px.a.ID), func(st *config.UserSettings) error {
			first.Do(func() {
				close(checked)
				<-write
			})
			st.IdentityName = "Ada"
			return nil
		})
	}()
	<-checked
	postMemberErasure(t, px, "member-a", "erase-member-a")
	purged := make(chan error, 1)
	go func() { purged <- px.srv.runPurges(ctx, time.Now()) }()
	time.Sleep(200 * time.Millisecond)
	close(write)
	<-updated // a refusal or a write before the erasure; the row is what counts
	if err := <-purged; err != nil {
		t.Fatal(err)
	}
	if settingsRow(t, px.srv, px.a.ID) {
		t.Fatal("a settings write in flight left a row behind the erasure")
	}

	// 2. A sign-in's name check still at the service while member-a2 is erased.
	px.srv.rememberIdentityName(px.other.ID, "Bea", time.Now().Unix())
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the name check never reached the service")
	}
	postMemberErasure(t, px, "member-a2", "erase-member-a2")
	if err := px.srv.runPurges(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if settingsRow(t, px.srv, px.other.ID) {
		t.Fatal("the erasure left member-a2's settings")
	}
	open()
	px.srv.nameChecks.Wait()
	if settingsRow(t, px.srv, px.other.ID) {
		t.Fatal("a late name check brought the erased settings back")
	}
	err := config.UpdateExistingUserSettings(px.srv.userSettingsPath(px.other.ID), func(*config.UserSettings) error { return nil })
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a later write was not refused:", err)
	}
	if settingsRow(t, px.srv, px.other.ID) {
		t.Fatal("a later write brought the erased settings back")
	}
	if done, err := tenancy.Purged(ctx, px.db, orgA, "member-a2"); err != nil || !done {
		t.Fatal("member-a2's erasure did not finish", done, err)
	}
}
