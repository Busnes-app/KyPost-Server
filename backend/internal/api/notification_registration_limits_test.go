package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Registration was unbounded. Delivery walks every registered destination
// serially, each with its own multi-second network timeout, inside the
// goroutine poller.tick's wg.Wait() awaits — so the row count is a multiplier
// on how long the whole instance's polling is held up, and an ordinary
// authenticated account could raise it without limit while never doing
// anything it was not allowed to do.

// Endpoints are IP literals, not hostnames: ValidateUnifiedPushEndpointURL
// resolves a name before accepting it, and a test that depends on live DNS
// fails for a reason that has nothing to do with what it is checking. The
// address is a real public one because the guard (correctly) refuses private
// and reserved space, TEST-NET included.
func subscribeRequest(t *testing.T, srv *Server, userID, endpoint string) *httptest.ResponseRecorder {
	t.Helper()
	p256dh, auth := validWebPushKeys(t)
	body, _ := json.Marshal(map[string]any{
		"endpoint": endpoint,
		"keys":     map[string]string{"p256dh": p256dh, "auth": auth},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(body))
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

func TestWebPushSubscriptionsAreCapped(t *testing.T) {
	srv, u := newTestServerWithUser(t)

	for i := 0; i < state.MaxNotificationSubscriptions; i++ {
		rec := subscribeRequest(t, srv, u.ID, fmt.Sprintf("https://93.184.216.34/%d", i))
		if rec.Code != http.StatusOK {
			t.Fatalf("subscription %d below the cap: status = %d, want 200 (%s)", i, rec.Code, rec.Body.String())
		}
	}

	rec := subscribeRequest(t, srv, u.ID, "https://93.184.216.34/one-too-many")
	if rec.Code != http.StatusConflict {
		t.Fatalf("subscription past the cap: status = %d, want %d", rec.Code, http.StatusConflict)
	}

	// The cap must not stop a browser at the cap from rotating its keys — that
	// would turn a bound on quantity into a bound on staying subscribed.
	if rec := subscribeRequest(t, srv, u.ID, "https://93.184.216.34/0"); rec.Code != http.StatusOK {
		t.Fatalf("refreshing an existing subscription at the cap: status = %d, want 200", rec.Code)
	}
}

// The 1 MiB body limit bounds one REQUEST. It never bounded what got STORED:
// every field below was persisted at whatever length the caller chose, up to
// that limit, and then read back on every delivery attempt.
func TestWebPushSubscriptionFieldsAreBounded(t *testing.T) {
	srv, u := newTestServerWithUser(t)

	huge := "https://93.184.216.34/" + strings.Repeat("a", maxPushEndpointLen)
	if rec := subscribeRequest(t, srv, u.ID, huge); rec.Code != http.StatusBadRequest {
		t.Fatalf("over-length endpoint: status = %d, want %d", rec.Code, http.StatusBadRequest)
	}

	body, _ := json.Marshal(map[string]any{
		"endpoint": "https://93.184.216.34/ok",
		"keys": map[string]string{
			"p256dh": "BParkedPublicKeyValue",
			"auth":   strings.Repeat("k", maxPushKeyLen+1),
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(body))
	authRequestAs(srv, req, u.ID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over-length key: status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

// POST /api/notifications/test is the one endpoint that lets an authenticated
// caller trigger the serial fanout on demand, as often as they like, against
// destinations they chose. Unmetered, it was the trigger the cap alone does
// not cover.
func TestNotificationTestEndpointIsMetered(t *testing.T) {
	srv, u := newTestServerWithUser(t)

	fire := func() int {
		req := httptest.NewRequest(http.MethodPost, "/api/notifications/test", bytes.NewReader([]byte(`{}`)))
		authRequestAs(srv, req, u.ID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec.Code
	}

	if code := fire(); code == http.StatusTooManyRequests {
		t.Fatal("the first test notification was refused; the meter must not fire on a first request")
	}
	if code := fire(); code != http.StatusTooManyRequests {
		t.Fatalf("second test notification: status = %d, want %d", code, http.StatusTooManyRequests)
	}
}

// A malformed body must not spend the meter.
//
// The cooldown was consumed before the body was decoded, and the decode error
// was discarded — so a truncated or malformed request fell through to the zero
// value, sent the default notification anyway, and left the caller refused
// until the cooldown expired. Whether the notification is "harmless" is beside
// the point: the request the user meant to make is the one that gets rejected,
// and they cannot retry it.
func TestMalformedNotificationTestDoesNotSpendTheCooldown(t *testing.T) {
	srv, u := newTestServerWithUser(t)

	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/notifications/test", bytes.NewReader([]byte(body)))
		authRequestAs(srv, req, u.ID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec.Code
	}

	if code := post(`{"title": "truncated`); code != http.StatusBadRequest {
		t.Fatalf("malformed body: status = %d, want %d", code, http.StatusBadRequest)
	}

	// The real request must still go through: the malformed one above cost the
	// caller nothing.
	if code := post(`{"title":"real","body":"real"}`); code == http.StatusTooManyRequests {
		t.Fatal("a malformed request spent the cooldown; the caller cannot retry correctly")
	}
}

func validWebPushKeys(t *testing.T) (p256dh, auth string) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var rawAuth [16]byte
	if _, err := rand.Read(rawAuth[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		base64.RawURLEncoding.EncodeToString(rawAuth[:])
}

func openUserStateRawDB(t *testing.T, srv *Server, userID string) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(srv.userStateDir(userID), "state.db")
	var (
		db  *sql.DB
		err error
	)
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(dbPath, "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("open raw user state db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestWebPushCrossAccountSealedReuseRejected proves that an authenticated
// attacker who obtains another account's sealed WebPush subscription row
// cannot register that ciphertext under their own account, cannot have the
// server decrypt it via runtime upserts or cross-account row copy, and cannot
// trigger notification delivery to the original subscriber.
func TestWebPushCrossAccountSealedReuseRejected(t *testing.T) {
	srv, victim := newTestServerWithUser(t)
	attacker, err := srv.users.Create(context.Background(), "attacker-push", "attacker-push-testpassword", users.RoleUser)
	if err != nil {
		t.Fatalf("create attacker: %v", err)
	}

	const endpoint = "https://93.184.216.34/victim-subscription"
	p256dh, plainAuth := validWebPushKeys(t)

	// 1. Victim registers a valid WebPush subscription.
	victimBody, _ := json.Marshal(map[string]any{
		"endpoint": endpoint,
		"keys":     map[string]string{"p256dh": p256dh, "auth": plainAuth},
	})
	victimReq := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(victimBody))
	authRequestAs(srv, victimReq, victim.ID)
	victimRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(victimRec, victimReq)
	if victimRec.Code != http.StatusOK {
		t.Fatalf("victim subscribe: status = %d, want 200 (%s)", victimRec.Code, victimRec.Body.String())
	}

	// Simulate DB disclosure: read the raw sealed auth blob from victim's store.
	victimDB := openUserStateRawDB(t, srv, victim.ID)
	var sealedAuth string
	if err := victimDB.QueryRow(`SELECT auth FROM notifications WHERE endpoint = ?`, endpoint).Scan(&sealedAuth); err != nil {
		t.Fatalf("read victim raw auth: %v", err)
	}
	if !strings.HasPrefix(sealedAuth, "kpps1:") {
		t.Fatalf("victim auth was not sealed: %q", sealedAuth)
	}

	// 2. Attacker submits victim's raw sealed subscription via the API: must be rejected.
	attackBody, _ := json.Marshal(map[string]any{
		"endpoint": endpoint,
		"keys":     map[string]string{"p256dh": p256dh, "auth": sealedAuth},
	})
	attackReq := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(attackBody))
	authRequestAs(srv, attackReq, attacker.ID)
	attackRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(attackRec, attackReq)
	if attackRec.Code != http.StatusBadRequest {
		t.Fatalf("attacker sealed-auth subscribe: status = %d, want %d (%s)", attackRec.Code, http.StatusBadRequest, attackRec.Body.String())
	}

	// Attacker's store must remain empty and POST /api/notifications/test must
	// dispatch zero notifications to the victim.
	attackerStore, err := srv.userStore(attacker.ID)
	if err != nil {
		t.Fatalf("attacker store: %v", err)
	}
	if subs, err := attackerStore.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 0 {
		t.Fatalf("attacker subs after rejected reuse = %+v, err=%v; want empty", subs, err)
	}
	testReq := httptest.NewRequest(http.MethodPost, "/api/notifications/test", bytes.NewReader([]byte(`{"title":"forged","body":"cross-account"}`)))
	authRequestAs(srv, testReq, attacker.ID)
	testRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK {
		t.Fatalf("attacker test notification: status = %d (%s)", testRec.Code, testRec.Body.String())
	}
	var testResp struct {
		Sent    int `json:"sent"`
		Failed  int `json:"failed"`
		Removed int `json:"removed"`
	}
	if err := json.Unmarshal(testRec.Body.Bytes(), &testResp); err != nil {
		t.Fatalf("decode test notification response: %v", err)
	}
	if testResp.Sent != 0 || testResp.Failed != 0 || testResp.Removed != 0 {
		t.Fatalf("attacker test notification attempted delivery to victim: %+v", testResp)
	}

	// 3. Defense-in-depth at the store layer: runtime upsert must seal the
	// literal input rather than passing through kpps1: ciphertext, so it never
	// decrypts the victim's secret.
	if err := attackerStore.UpsertNotificationSubscription(state.NotificationSubscription{
		Endpoint: endpoint,
		Auth:     sealedAuth,
		P256DH:   p256dh,
	}); err != nil {
		t.Fatalf("direct upsert: %v", err)
	}
	subs, err := attackerStore.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 {
		t.Fatalf("attacker subs after direct upsert = %+v, err=%v", subs, err)
	}
	if subs[0].Auth == plainAuth {
		t.Fatal("runtime upsert passed through sealed ciphertext and decrypted victim's auth secret")
	}
	if subs[0].Auth != sealedAuth {
		t.Fatalf("runtime upsert auth = %q, want literal input %q", subs[0].Auth, sealedAuth)
	}

	// 4. Defense-in-depth in AAD: even copying victim's raw sealed row directly
	// into attacker's DB must fail authentication because AAD binds store scope.
	attackerDB := openUserStateRawDB(t, srv, attacker.ID)
	if _, err := attackerDB.Exec(`UPDATE notifications SET auth = ? WHERE endpoint = ?`, sealedAuth, endpoint); err != nil {
		t.Fatalf("inject victim ciphertext into attacker db: %v", err)
	}
	if _, err := attackerStore.ListNotificationSubscriptionsStrict(); err == nil {
		t.Fatal("victim ciphertext opened inside attacker store; AAD does not bind account/store scope")
	}

	// Victim's own subscription still decrypts cleanly.
	victimStore, err := srv.userStore(victim.ID)
	if err != nil {
		t.Fatalf("victim store: %v", err)
	}
	if vsubs, err := victimStore.ListNotificationSubscriptionsStrict(); err != nil || len(vsubs) != 1 || vsubs[0].Auth != plainAuth {
		t.Fatalf("victim subs = %+v, err=%v; want original plaintext", vsubs, err)
	}
}
