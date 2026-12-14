package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/groups"
)

const nativeBookPath = "/api/native/contact-book"

func TestNativeContactBook(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	exchange := func(delivered bool) nativeExchangeResult {
		ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(delivered), testKeyringPK(t), "198.51.100.55:1")
		if rec.Code != http.StatusOK {
			t.Fatalf("exchange: %d", rec.Code)
		}
		return ex
	}
	without := exchange(false)
	if w := nativeDeviceRequest(srv, "GET", nativeBookPath, without.DeviceID, without.DeviceSecret, nil); w.Code != 403 {
		t.Fatalf("missing handoff: %d", w.Code)
	}
	ex := exchange(true)
	if ex.SubscriberID == "" || ex.SubscriberID != without.SubscriberID || ex.SubscriberID == u.ID {
		t.Fatal("native sign-in must preserve the existing pairing subscriber identity")
	}
	if w := nativeSetupRequest(srv, "GET", nativeBookPath, ex.SetupToken, nil); w.Code != 401 {
		t.Fatalf("setup: %d", w.Code)
	}
	for _, name := range []string{"Authorization", "Cookie"} {
		req := httptest.NewRequest("GET", nativeBookPath, nil)
		req.Header.Set(name, "other")
		req.Header.Set(headerDeviceID, ex.DeviceID)
		req.Header.Set(headerDeviceSecret, ex.DeviceSecret)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		if w.Code != 401 {
			t.Fatalf("mixed %s: %d", name, w.Code)
		}
	}
	call := func(method string, body []byte, want int) []byte {
		t.Helper()
		w := nativeDeviceRequest(srv, method, nativeBookPath, ex.DeviceID, ex.DeviceSecret, body)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d want %d", method, w.Code, want)
		}
		return w.Body.Bytes()
	}
	if data := call("GET", nil, 200); !bytes.Contains(data, []byte(`"book":null`)) {
		t.Fatal("missing initial state")
	}
	book := contacts.SealedBook{Envelope: append([]byte{1, 0, 0, 0, 1}, make([]byte, 40)...)}
	payload := func(revision int64, subject string) []byte {
		body, err := json.Marshal(map[string]any{"revision": revision, "org": orgA, "subject": subject, "book": book})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	call("PUT", payload(0, "bob"), 400)
	call("PUT", payload(0, "alice"), 200)
	call("PUT", payload(0, "alice"), 409)
	var result contacts.Snapshot
	if err := json.Unmarshal(call("GET", nil, 200), &result); err != nil || result.Revision != 1 || result.Book == nil || !bytes.Equal(result.Book.Envelope, book.Envelope) {
		t.Fatal("encrypted book did not round-trip", err)
	}
	call("PUT", payload(1, "alice"), 200)
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveNativeDevice(ex.DeviceID); err != nil {
		t.Fatal(err)
	}
	call("GET", nil, 401)
}

func TestNativeContactBookRequiresWebMigration(t *testing.T) {
	for _, kind := range []string{"contact", "group"} {
		t.Run(kind, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			u := provisionMember(t, srv, db, "alice", orgA)
			ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), testKeyringPK(t), "198.51.100.56:1")
			if rec.Code != 200 {
				t.Fatal(rec.Code)
			}
			old, err := contacts.New(srv.userStateDir(u.ID))
			if err != nil {
				t.Fatal(err)
			}
			if kind == "contact" {
				if _, err = old.Upsert(contacts.Contact{FormattedName: "Legacy"}); err != nil {
					t.Fatal(err)
				}
			} else {
				gs, err := srv.userGroupsStore(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = gs.Upsert(groups.Group{Name: "Legacy"}); err != nil {
					t.Fatal(err)
				}
			}
			snap, err := old.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			book := contacts.SealedBook{Envelope: append([]byte{1, 0, 0, 0, 1}, make([]byte, 40)...)}
			body, err := json.Marshal(map[string]any{"revision": snap.Revision, "org": orgA, "subject": "alice", "book": book})
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{"GET", "PUT"} {
				w := nativeDeviceRequest(srv, method, nativeBookPath, ex.DeviceID, ex.DeviceSecret, body)
				if w.Code != 409 || nativeErrorCode(w) != "web_migration_required" || bytes.Contains(w.Body.Bytes(), []byte("Legacy")) {
					t.Fatalf("%s legacy %s: %d", method, kind, w.Code)
				}
			}
			// Webmail owns the first conversion. The same phone can then read the sealed book.
			if err = old.Seal(snap.Revision, book); err != nil {
				t.Fatal(err)
			}
			if w := nativeDeviceRequest(srv, "GET", nativeBookPath, ex.DeviceID, ex.DeviceSecret, nil); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("Legacy")) {
				t.Fatal("post migration", w.Code)
			}
		})
	}
}

type lateGroupBody struct {
	*bytes.Reader
	insert func()
}

func (b *lateGroupBody) Read(p []byte) (int, error) {
	if b.insert != nil {
		b.insert()
		b.insert = nil
	}
	return b.Reader.Read(p)
}

func TestNativeContactBookGroupDuringUpload(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), testKeyringPK(t), "198.51.100.56:1")
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	gs, err := srv.userGroupsStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"revision": 0, "org": orgA, "subject": "alice", "book": contacts.SealedBook{Envelope: append([]byte{1}, make([]byte, 40)...)}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", nativeBookPath, &lateGroupBody{bytes.NewReader(body), func() {
		if _, err := gs.Upsert(groups.Group{Name: "Late"}); err != nil {
			t.Error(err)
		}
	}})
	req.Header.Set(headerDeviceID, ex.DeviceID)
	req.Header.Set(headerDeviceSecret, ex.DeviceSecret)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, req)
	if w.Code != 409 || nativeErrorCode(w) != "web_migration_required" {
		t.Fatalf("late group: %d %s", w.Code, w.Body.String())
	}
	list, err := gs.List()
	if err != nil || len(list) != 1 || list[0].Name != "Late" {
		t.Fatal("group lost", err)
	}
}
