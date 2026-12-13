package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func TestCardDAVRetired(t *testing.T) {
	s, admin, member := adminAndMember(t)
	for _, test := range []struct{ method, path string }{
		{"PROPFIND", "/dav/alice/contacts/"}, {"GET", "/.well-known/carddav"},
		{"POST", "/api/contacts/dav-password"}, {"POST", "/api/contacts/carddav-client/config"},
		{"POST", "/api/contacts/carddav-client/sync"}, {"PUT", "/api/users/" + member.ID + "/carddav-client"},
	} {
		w := doJSONAs(t, s, admin.ID, test.method, test.path, nil)
		if w.Code != 404 && w.Code != 405 && w.Code != 410 {
			t.Errorf("%s: %d", test.path, w.Code)
		}
	}
}

func TestHostedContactBook(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	cookie := sessionCookieFrom(signInRecorder(t, srv, idp, map[string]any{"sub": "alice", "preferred_username": "u_alice", "sid": "contacts", "roles": []string{}, "org_id": orgA}))
	if cookie == nil {
		t.Fatal("no session")
	}
	sess, _, _ := srv.lookupSession(context.Background(), cookie.Value)
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.AddCookie(cookie)
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: sess.CSRFToken})
		req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return w
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if w := call(method, "/api/contacts/sync", nil); w.Code != http.StatusNotFound {
			t.Fatalf("hosted %s /api/contacts/sync = %d, want 404", method, w.Code)
		}
	}
	store, err := contacts.New(srv.userStateDir(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Upsert(contacts.Contact{FormattedName: "Legacy"})
	if err != nil {
		t.Fatal(err)
	}
	get := call("GET", "/api/contact-book", nil)
	if get.Code != 200 || !bytes.Contains(get.Body.Bytes(), []byte("Legacy")) {
		t.Fatal(get.Code, get.Body.String())
	}
	photo := map[string]any{"envelope": append([]byte{1}, make([]byte, 40)...), "migration": true, "restart": true}
	if w := call("POST", "/api/contact-book/photos", photo); w.Code != 409 {
		t.Fatal("staging without a storage grant", w.Code)
	}
	seq, grant, err := tenancy.NextStorageSeq(t.Context(), db, orgA)
	if err != nil {
		t.Fatal(err)
	}
	grant.Ceiling, grant.Expires = 1<<30, time.Now().Add(time.Minute)
	if err := tenancy.SetGrant(t.Context(), db, orgA, seq, grant); err != nil {
		t.Fatal(err)
	}
	stage := call("POST", "/api/contact-book/photos", photo)
	var saved struct {
		Ref string `json:"ref"`
	}
	if stage.Code != 200 || json.Unmarshal(stage.Body.Bytes(), &saved) != nil || saved.Ref == "" {
		t.Fatal(stage.Code, stage.Body.String())
	}
	if !srv.bookPhotosFit(u.ID, []string{saved.Ref, saved.Ref}) || srv.bookPhotosFit(u.ID, []string{"../bad"}) {
		t.Fatal("photo budget must count unique owned references")
	}
	payload := map[string]any{"subject": "alice", "org": orgA, "revision": c.Rev, "book": contacts.SealedBook{Photos: []string{saved.Ref}, Envelope: append([]byte{1}, make([]byte, 40)...)}}
	if w := call("PUT", "/api/contact-book", payload); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("PUT", "/api/contact-book", payload); w.Code != 409 {
		t.Fatal("stale write", w.Code)
	}
	if w := call("GET", "/api/contact-book", nil); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("Legacy")) {
		t.Fatal("legacy visible", w.Code)
	}
	if w := call("POST", "/api/contact-book/photos", photo); w.Code != 409 {
		t.Fatal("migration after publication", w.Code)
	}
	if w := call("GET", "/api/contact-book/photos/"+saved.Ref, nil); w.Code != 200 {
		t.Fatal("published photo lost", w.Code)
	}
	if w := call("POST", "/api/contact-book/photos/discard", map[string]any{"refs": []string{saved.Ref}}); w.Code != 200 {
		t.Fatal("discard after lost publication response", w.Code)
	}
	if w := call("POST", "/api/contact-book/photos/discard", map[string]any{"refs": []string{"../bad"}}); w.Code != 400 {
		t.Fatal("invalid discard path", w.Code)
	}
	// A full published generation must leave room for a staged replacement.
	filler := srv.userContactPhotoPath(u.ID, strings.Repeat("f", 64)+".enc")
	if err := os.WriteFile(filler, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filler, encryptedPhotoBudget); err != nil {
		t.Fatal(err)
	}
	replacement := map[string]any{"envelope": append([]byte{1}, make([]byte, 41)...)}
	if w := call("POST", "/api/contact-book/photos", replacement); w.Code != 200 {
		t.Fatal("replacement at published limit", w.Code, w.Body.String())
	}
	if err := os.Truncate(filler, 2*encryptedPhotoBudget); err != nil {
		t.Fatal(err)
	}
	replacement["envelope"] = append([]byte{1}, make([]byte, 42)...)
	if w := call("POST", "/api/contact-book/photos", replacement); w.Code != 409 {
		t.Fatal("unbounded staging", w.Code)
	}
	expired := time.Now().Add(-31 * time.Minute)
	if err := os.Chtimes(filler, expired, expired); err != nil {
		t.Fatal(err)
	}
	if w := call("POST", "/api/contact-book/photos", replacement); w.Code != 200 {
		t.Fatal("replacement should reclaim expired staging without a book edit", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filler); !os.IsNotExist(err) {
		t.Fatal("expired upload still present", err)
	}
	if w := call("GET", "/api/contact-book/photos/"+saved.Ref, nil); w.Code != 200 {
		t.Fatal("quota cleanup removed published photo", w.Code)
	}
	if w := call("POST", "/api/contacts", map[string]string{"fn": "plaintext"}); w.Code != 404 && w.Code != 405 {
		t.Fatal("plaintext route", w.Code)
	}
}

type bookDeliveryWriter struct {
	*httptest.ResponseRecorder
	onWrite func()
}

func (w *bookDeliveryWriter) Write(p []byte) (int, error) {
	if during := w.onWrite; during != nil {
		w.onWrite = nil
		during()
	}
	return w.ResponseRecorder.Write(p)
}

func TestContactBookReadConcurrencyIsBounded(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	cookie := sessionCookieFrom(signInRecorder(t, srv, idp, map[string]any{"sub": "alice", "preferred_username": "u_alice", "sid": "contacts", "roles": []string{}, "org_id": orgA}))
	handler := srv.routes()
	read := func(during func(), want int) {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/contact-book", nil)
		req.AddCookie(cookie)
		req.Header.Set("Accept-Encoding", "gzip")
		w := &bookDeliveryWriter{httptest.NewRecorder(), during}
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("book read = %d, want %d", w.Code, want)
		}
	}
	// Start the next request before the previous response finishes writing.
	read(func() {
		read(func() { read(nil, http.StatusTooManyRequests) }, http.StatusOK)
	}, http.StatusOK)
	read(nil, http.StatusOK)
}

func TestContactBookReadServerLimit(t *testing.T) {
	var slots bookReadSlots
	for _, user := range []string{"a", "b", "c", "d"} {
		release := slots.acquire(user)
		if release == nil {
			t.Fatal("slot unavailable", user)
		}
		defer release()
	}
	if slots.acquire("e") != nil {
		t.Fatal("server limit exceeded")
	}
}

func TestHostedConcurrentDuplicatePhotoReservation(t *testing.T) {
	dbbackend.RequirePostgres(t)
	srv, _, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	mountServerDocuments(t, srv)
	seq, grant, err := tenancy.NextStorageSeq(t.Context(), db, orgA)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte{1}, 4096)
	grant.Ceiling, grant.Expires = grant.Used+int64(len(body)), time.Now().Add(time.Minute)
	if err := tenancy.SetGrant(t.Context(), db, orgA, seq, grant); err != nil {
		t.Fatal(err)
	}
	start, results := make(chan struct{}), make(chan error, 3)
	for range cap(results) {
		go func() {
			<-start
			_, err := srv.storePhotoBytes(u.ID, body, "enc", maxContactPhotoBytes+64, 2*encryptedPhotoBudget)
			results <- err
		}()
	}
	close(start)
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	got, err := tenancy.StorageGrant(t.Context(), db, orgA)
	if err != nil {
		t.Fatal(err)
	}
	if got.Used-grant.Used != int64(len(body)) || got.Admitted-grant.Admitted != int64(len(body)) {
		t.Fatalf("used %d, admitted %d, want one %d-byte photo", got.Used-grant.Used, got.Admitted-grant.Admitted, len(body))
	}
	// The remaining grant is zero. A rejected insert must not leave a row.
	if _, err := srv.storePhotoBytes(u.ID, []byte("different"), "enc", maxContactPhotoBytes+64, 2*encryptedPhotoBudget); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("another photo with a full grant: %v", err)
	}
	if used, err := srv.contactPhotoBytesUsed(u.ID); err != nil || used != int64(len(body)) {
		t.Fatalf("photo bytes after refused insert = %d, %v", used, err)
	}
}
