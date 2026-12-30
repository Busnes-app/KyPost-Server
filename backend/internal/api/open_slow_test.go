package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// silentBucket puts message bodies into a bucket that takes every write and, once silent,
// answers no read. gets counts the reads, and onGet runs in each.
func silentBucket(t *testing.T) (silent *atomic.Bool, gets *atomic.Int32, onGet *atomic.Pointer[func()]) {
	t.Helper()
	silent, gets, onGet = &atomic.Bool{}, &atomic.Int32{}, &atomic.Pointer[func()]{}
	var objects sync.Map
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			objects.Store(r.URL.Path, body)
			w.Header().Set("ETag", `"x"`)
			w.Header().Set("X-Amz-Version-Id", "1")
			return
		}
		gets.Add(1)
		if f := onGet.Load(); f != nil {
			(*f)()
		}
		if silent.Load() {
			panic(http.ErrAbortHandler)
		}
		body, ok := objects.Load(r.URL.Path)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body.([]byte))))
		_, _ = w.Write(body.([]byte))
	}))
	t.Cleanup(srv.Close)
	client := must1(s3.New(s3.Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: srv.Client()}))
	o := must1(vol.NewObject(client, vol.DefaultAppPrefix, []string{"cell-a"}, objecttest.Key))
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return o, mailbox.BodyScope{Cell: "cell-a", Org: orgA}, nil
	})
	mailbox.SetObjectThreshold(8 << 10)
	t.Cleanup(func() { mailbox.SetObjectBodies(nil); mailbox.SetObjectThreshold(0) })
	return silent, gets, onGet
}

// Opening a message while its storage is silent keeps the status and text every client knows,
// and tells the web page with a header that asking again is worth it.
func TestOpeningNamesSlowStorage(t *testing.T) {
	silent, gets, onGet := silentBucket(t)
	srv, owner := mailBodyServer(t, &fakeMailClient{})
	store := must1(mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: owner, Mailbox: owner},
		mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}))
	defer store.Close()
	id := must1(store.Append(t.Context(), "INBOX", strings.NewReader("From: a@example.test\r\nTo: tester@example.com\r\nSubject: s\r\n\r\n"+strings.Repeat("a line of text\r\n", 1000)), false))
	client := must1(mailbox.NewClient(store, "tester@example.com"))
	native := must1(state.NewNative(filepath.Join(t.TempDir(), "state"), client.MailSourceIdentity()))
	t.Cleanup(func() { _ = native.Close() })
	srv.userMu.Lock()
	srv.userStores[owner] = native
	srv.userMail[owner] = &serverMailEntry{client: client, updatedAt: "test"}
	srv.userMu.Unlock()
	ref := url.QueryEscape("n1:" + store.MessageReferenceGeneration() + ":" + strconv.FormatInt(id, 10))
	routes := srv.routes()
	open := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path+"?messageId="+ref, nil)
		authRequestAs(srv, req, owner)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		return rec
	}
	if rec := open("/api/mail/body"); rec.Code != http.StatusOK || rec.Header().Get(storageHeader) != "" {
		t.Fatalf("storage that answers: %d %s", rec.Code, rec.Body)
	}
	silent.Store(true)
	gets.Store(0)
	_, _ = store.Raw(t.Context(), "INBOX", id)
	two := gets.Load()
	for _, path := range []string{"/api/mail/body", "/api/mail/pgp-payload"} {
		gets.Store(0)
		rec := open(path)
		if rec.Code != http.StatusBadGateway || rec.Body.String() != "failed to fetch message\n" || rec.Header().Get(storageHeader) != "slow" {
			t.Errorf("%s: %d %q, storage %q", path, rec.Code, rec.Body, rec.Header().Get(storageHeader))
		}
		if two == 0 || gets.Load() != two/2*3 {
			t.Errorf("%s: %d requests, two tries take %d", path, gets.Load(), two)
		}
	}

	// The wait ends with the request, and that is no error of the server's.
	var logs bytes.Buffer
	srv.logger = must1(logging.NewWithOutput(&logs))
	for _, path := range []string{"/api/mail/body", "/api/mail/pgp-payload"} {
		logs.Reset()
		gets.Store(0)
		ctx, leave := context.WithCancel(t.Context())
		req := httptest.NewRequest(http.MethodGet, path+"?messageId="+ref, nil).WithContext(ctx)
		authRequestAs(srv, req, owner)
		during := func() { leave() }
		onGet.Store(&during)
		routes.ServeHTTP(httptest.NewRecorder(), req)
		onGet.Store(nil)
		if gets.Load() != 1 || logs.Len() != 0 {
			t.Errorf("%s, the page left: %d requests, logged %s", path, gets.Load(), logs.String())
		}
	}

	// A sign-in that ended while storage was slow gets no mail, once the answer is late.
	silent.Store(false)
	late := lateAnswer
	t.Cleanup(func() { lateAnswer = late })
	sealed := must1(store.Append(t.Context(), "INBOX", strings.NewReader("From: a@example.test\r\nTo: tester@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n"+
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n"+
		"--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n"+strings.Repeat("a line of text\r\n", 1000)+"-----END PGP MESSAGE-----\r\n--b--\r\n"), false))
	key := must1(pgpmailtest.GenerateIdentity(owner, "tester@example.com"))
	must1(srv.users.SetPGPIdentityClientProtected(owner, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil))
	for path, id := range map[string]int64{"/api/mail/body": id, "/api/mail/pgp-payload": sealed} {
		ref := url.QueryEscape("n1:" + store.MessageReferenceGeneration() + ":" + strconv.FormatInt(id, 10))
		for wait, want := range map[time.Duration]int{0: http.StatusUnauthorized, time.Hour: http.StatusOK} {
			lateAnswer = wait
			req := httptest.NewRequest(http.MethodGet, path+"?messageId="+ref, nil)
			authRequestAs(srv, req, owner)
			end := func() { _ = srv.dropSession(context.Background(), "session-token-"+owner) }
			onGet.Store(&end)
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)
			onGet.Store(nil)
			if rec.Code != want || want != http.StatusOK && strings.Contains(rec.Body.String(), "a line of text") {
				t.Errorf("%s, ended session, late after %v: %d %s", path, wait, rec.Code, rec.Body)
			}
		}
	}

	// Any other reason isn't named, so nothing asks again by itself.
	srv, owner = mailBodyServer(t, &fakeMailClient{bodyUnavailable: map[int]bool{7: true}})
	if rec, _ := fetchMailBody(t, srv, owner, "messageId=7&mailbox=INBOX"); rec.Code != http.StatusBadGateway || rec.Header().Get(storageHeader) != "" {
		t.Errorf("another reason: %d, storage %q", rec.Code, rec.Header().Get(storageHeader))
	}
}

// A member of a shared mailbox gets the same header with that route's own answer.
func TestSharedMailboxNamesSlowStorage(t *testing.T) {
	silent, _, _ := silentBucket(t)
	fx, _ := newOrgFixture(t)
	s, ctx, box := fx.srv, context.Background(), fx.a.extra
	check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, box, []string{fx.other.ID}))
	for _, m := range []orgMember{fx.a, fx.other} {
		key := must1(pgpmailtest.GenerateIdentity(m.ID, "member@example.test"))
		_, err := s.users.SetPGPIdentityClientProtected(m.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
		check(fx, err)
	}
	t.Cleanup(mailbox.InstallSeal(processor.IncomingSeal(s.users, s.stateDir, s.globalStore, func(ctx context.Context, box string) ([]string, error) {
		return tenancy.MailboxMembers(ctx, s.tenancy, box)
	})))
	a, _, err := s.nativeMailboxAssignment(ctx, fx.a.ID, box)
	check(fx, err)
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	t.Cleanup(func() { _ = st.Close() })
	id, err := st.Import(ctx, mailbox.Receipt{Gateway: "slow", Delivery: newID(fx), Sender: "a@example.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
		bytes.NewReader([]byte("From: a@example.test\r\nTo: "+a.Address+"\r\nSubject: s\r\n\r\n"+strings.Repeat("a line of text\r\n", 1000))))
	check(fx, err)
	path := "/api/mail/pgp-payload?messageId=" + url.QueryEscape("n1:"+st.MessageReferenceGeneration()+":"+strconv.FormatInt(id, 10))
	for _, slow := range []bool{false, true} {
		silent.Store(slow)
		w := fx.call(fx.other, http.MethodGet, path, "", map[string]string{mailboxHeader: box})
		want, header := http.StatusOK, ""
		if slow {
			want, header = http.StatusServiceUnavailable, "slow"
		}
		if w.Code != want || w.Header().Get(storageHeader) != header {
			t.Errorf("silent %v: %d %s, storage %q", slow, w.Code, w.Body, w.Header().Get(storageHeader))
		}
	}
}

// A mailbox that was withdrawn while storage was slow gives no mail either: a late answer does
// not go by the admission the request was let in with.
func TestLateOpeningAsksForTheMailboxAgain(t *testing.T) {
	_, _, onGet := silentBucket(t)
	fx, _ := newOrgFixture(t)
	s := fx.srv
	a, _, err := s.nativeMailAssignment(t.Context(), fx.a.ID)
	check(fx, err)
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	t.Cleanup(func() { _ = st.Close() })
	id, err := st.Import(t.Context(), mailbox.Receipt{Gateway: "late", Delivery: newID(fx), Sender: "a@example.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
		strings.NewReader("From: a@example.test\r\nTo: "+a.Address+"\r\nSubject: s\r\n\r\n"+strings.Repeat("a line of text\r\n", 1000)))
	check(fx, err)
	path := "/api/mail/body?messageId=" + url.QueryEscape("n1:"+st.MessageReferenceGeneration()+":"+strconv.FormatInt(id, 10))
	late, on := lateAnswer, s.ssoStore.Load()
	t.Cleanup(func() { lateAnswer = late })
	for _, c := range []struct {
		wait     time.Duration
		withdraw bool
		want     int
	}{{0, false, http.StatusOK}, {time.Hour, true, http.StatusOK}, {0, true, http.StatusUnauthorized}} {
		lateAnswer = c.wait
		check(fx, s.ssoStore.Save(on))
		during := func() {
			if c.withdraw {
				off := on
				off.Enabled = false
				_ = s.ssoStore.Save(off)
			}
		}
		onGet.Store(&during)
		w := fx.call(fx.a, http.MethodGet, path, "", nil)
		onGet.Store(nil)
		if w.Code != c.want || strings.Contains(w.Body.String(), "a line of text") != (c.want == http.StatusOK) {
			t.Errorf("late after %v, withdrawn %v: %d %.200s", c.wait, c.withdraw, w.Code, w.Body)
		}
	}
}

// A sign-in that ended meanwhile is not replaced by another one that the request also carries.
func TestLateOpeningKeepsItsSignIn(t *testing.T) {
	_, _, onGet := silentBucket(t)
	fx, _ := newOrgFixture(t)
	s := fx.srv
	a, _, err := s.nativeMailAssignment(t.Context(), fx.a.ID)
	check(fx, err)
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	t.Cleanup(func() { _ = st.Close() })
	id, err := st.Import(t.Context(), mailbox.Receipt{Gateway: "late", Delivery: newID(fx), Sender: "a@example.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
		strings.NewReader("From: a@example.test\r\nTo: "+a.Address+"\r\nSubject: s\r\n\r\n"+strings.Repeat("a line of text\r\n", 1000)))
	check(fx, err)
	path := "/api/mail/body?messageId=" + url.QueryEscape("n1:"+st.MessageReferenceGeneration()+":"+strconv.FormatInt(id, 10))
	late := lateAnswer
	t.Cleanup(func() { lateAnswer = late })
	lateAnswer = 0
	own, ownSecret := pairNativeDevice(t, s, fx.a.ID, "late-own")
	other, otherSecret := pairNativeDevice(t, s, fx.b.ID, "late-other")
	for _, c := range []struct {
		name, device, secret string
		end                  bool
		want                 int
	}{
		{"session stays", other, otherSecret, false, http.StatusOK},
		{"another account's device", other, otherSecret, true, http.StatusUnauthorized},
		{"the account's own device", own, ownSecret, true, http.StatusUnauthorized},
	} {
		during := func() {
			if c.end {
				_ = s.dropSession(context.Background(), "session-token-"+fx.a.ID)
			}
		}
		onGet.Store(&during)
		w := fx.call(fx.a, http.MethodGet, path, "", map[string]string{headerDeviceID: c.device, headerDeviceSecret: c.secret})
		onGet.Store(nil)
		if w.Code != c.want || strings.Contains(w.Body.String(), "a line of text") != (c.want == http.StatusOK) {
			t.Errorf("%s: %d %.200s", c.name, w.Code, w.Body)
		}
	}
	// Signed in with the device from the start, it is still the same sign-in.
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set(headerDeviceID, own)
	r.Header.Set(headerDeviceSecret, ownSecret)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "a line of text") {
		t.Errorf("device: %d %.200s", w.Code, w.Body)
	}
}
