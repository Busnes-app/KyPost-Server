package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/captcha"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// powChallengeFor fetches a challenge from srv for ip; account is sent as `account=` when
// named is true.
func powChallengeFor(t *testing.T, srv *Server, ip, account string, named bool) captcha.Challenge {
	t.Helper()
	target := "/api/auth/pow-challenge"
	if named {
		target += "?account=" + url.QueryEscape(account)
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = ip + ":1234"
	rec := httptest.NewRecorder()
	srv.handlePoWChallenge(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge: %d %s", rec.Code, rec.Body.String())
	}
	var ch captcha.Challenge
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	return ch
}

// solvePoW brute-forces ch as the browser does and encodes it as the frontend does.
func solvePoW(t *testing.T, ch captcha.Challenge) string {
	t.Helper()
	for n := 0; n <= ch.MaxNumber; n++ {
		sum := sha256.Sum256([]byte(ch.Salt + strconv.Itoa(n)))
		if hex.EncodeToString(sum[:]) == ch.Challenge {
			raw, _ := json.Marshal(map[string]any{
				"algorithm": ch.Algorithm, "salt": ch.Salt, "challenge": ch.Challenge,
				"maxnumber": ch.MaxNumber, "expires": ch.Expires, "clientip": ch.ClientIP,
				"signature": ch.Signature, "number": n,
			})
			return base64.StdEncoding.EncodeToString(raw)
		}
	}
	t.Fatalf("no solution for %+v", ch)
	return ""
}

func loginWithProof(t *testing.T, srv *Server, ip, username, password, token string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username": username, "authSecret": testAuthSecret(srv, username, password), "captchaToken": token,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.RemoteAddr = ip + ":1234"
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)
	return rec
}

// usePoW makes v both the login check and the challenge issuer, as the self-hosted
// proof of work is configured, and lifts the instance KDF budget out of the way.
func usePoW(v *captcha.PoWVerifier, srvs ...*Server) {
	for _, s := range srvs {
		s.powVerifier, s.captchaVerifier, s.loginRateLimiter = v, v, nil
	}
}

// checkAccountFriction spreads accountFrictionFailures wrong passwords for a real and an
// unknown name over a and b, each from its own address, and checks both names end up
// behind the ceiling proof with identical answers, while the right password with that
// proof still signs in.
func checkAccountFriction(t *testing.T, a, b *Server, username, password string) {
	t.Helper()
	const unknown = "nobody-has-this-name"
	addr := 10
	next := func() string { addr++; return fmt.Sprintf("203.0.113.%d", addr) }
	for i := range accountFrictionFailures {
		srv := []*Server{a, b}[i%2]
		for _, name := range []string{username, unknown} {
			ip := next()
			proof := solvePoW(t, powChallengeFor(t, srv, ip, name, true))
			if rec := loginWithProof(t, srv, ip, name, "wrong-password-guess", proof); rec.Code != http.StatusUnauthorized {
				t.Fatalf("guess %d for %q: %d %s", i, name, rec.Code, rec.Body.String())
			}
		}
	}

	for _, srv := range []*Server{a, b} {
		for _, name := range []string{username, " " + strings.ToUpper(username) + " ", unknown} {
			if got := powChallengeFor(t, srv, next(), name, true).MaxNumber; got != powMaxNumberCeiling {
				t.Fatalf("challenge for %q = %d, want the ceiling %d", name, got, powMaxNumberCeiling)
			}
		}
		if got := powChallengeFor(t, srv, next(), "someone-else", true).MaxNumber; got != 100 {
			t.Fatalf("an untouched name pays %d, want the base 100", got)
		}
		if got := powChallengeFor(t, srv, next(), "", false).MaxNumber; got != powMaxNumberCeiling {
			t.Fatalf("a challenge naming no account pays %d, want the ceiling", got)
		}
	}

	// A base proof is refused the same way for both names, even with the right password.
	answers := map[string]string{}
	for _, c := range []struct{ name, pw string }{{username, password}, {unknown, password}} {
		ip := next()
		proof := solvePoW(t, powChallengeFor(t, b, ip, "someone-else", true))
		rec := loginWithProof(t, b, ip, c.name, c.pw, proof)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"powAccount":true`) {
			t.Fatalf("base proof for %q: %d %s", c.name, rec.Code, rec.Body.String())
		}
		answers[c.name] = rec.Body.String()
	}
	if answers[username] != answers[unknown] {
		t.Fatalf("friction tells names apart: %q vs %q", answers[username], answers[unknown])
	}

	// The ceiling proof: a wrong guess is an ordinary failure, the right password signs in.
	ip := next()
	if rec := loginWithProof(t, a, ip, unknown, password, solvePoW(t, powChallengeFor(t, a, ip, unknown, true))); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "powAccount") {
		t.Fatalf("ceiling proof, unknown name: %d %s", rec.Code, rec.Body.String())
	}
	ip = next()
	if rec := loginWithProof(t, a, ip, username, password, solvePoW(t, powChallengeFor(t, a, ip, username, true))); rec.Code != http.StatusOK {
		t.Fatalf("right password with the ceiling proof: %d %s", rec.Code, rec.Body.String())
	}
}

// TestAccountFrictionAcrossReplicas is the fleet bound (#477): address windows count per
// replica, each under its own hashing key, so the name's shared window is what slows a
// guesser spreading over replicas and addresses. Friction, never a lock.
func TestAccountFrictionAcrossReplicas(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a := newTestServer(t)
	if _, err := a.users.Create(context.Background(), "friction-user", "friction-user-password", users.RoleUser); err != nil {
		t.Fatal(err)
	}
	b := replicaOf(t, a)
	a.UseSharedState(a.globalStore)
	b.UseSharedState(b.globalStore)
	if a.ipHasher.HashBucket("203.0.113.1") == b.ipHasher.HashBucket("203.0.113.1") {
		t.Fatal("replicas share a hashing key; the test would not show the fleet bound")
	}
	v, err := captcha.NewPoWVerifier([]byte("shared-test-key"), 100)
	if err != nil {
		t.Fatal(err)
	}
	usePoW(v, a, b)
	checkAccountFriction(t, a, b, "friction-user", "friction-user-password")
}

// TestAccountFrictionOneServer is the same contract on one process (no PostgreSQL).
func TestAccountFrictionOneServer(t *testing.T) {
	srv := newTestServer(t)
	if _, err := srv.users.Create(context.Background(), "friction-user", "friction-user-password", users.RoleUser); err != nil {
		t.Fatal(err)
	}
	v, err := captcha.NewPoWVerifier([]byte("test-key"), 100)
	if err != nil {
		t.Fatal(err)
	}
	usePoW(v, srv)
	checkAccountFriction(t, srv, srv, "friction-user", "friction-user-password")
}

// TestSignedInCheckKeyFollowsTheCredential pins the step-up, MFA-confirm and password
// change key: one session is one window whatever its address (and so on every replica),
// and another session of the same account is not touched by it.
func TestSignedInCheckKeyFollowsTheCredential(t *testing.T) {
	srv := newTestServer(t)
	key := func(ac AuthContext, ip string) string {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.RemoteAddr = ip + ":1"
		return srv.signedInCheckKey(ac.UserID, req.WithContext(withAuthContext(req.Context(), ac)))
	}
	one := AuthContext{UserID: "u1", SessionCSRFToken: "session-one"}
	two := AuthContext{UserID: "u1", SessionCSRFToken: "session-two"}
	if key(one, "203.0.113.1") != key(one, "2001:db8::1") {
		t.Fatal("one session keys differently by address")
	}
	if key(one, "203.0.113.1") == key(two, "203.0.113.1") {
		t.Fatal("two sessions of one account share a window")
	}
	if b := replicaOf(t, srv); b.signedInCheckKey("u1", httptest.NewRequest(http.MethodPost, "/", nil).WithContext(withAuthContext(context.Background(), one))) != key(one, "198.51.100.9") {
		t.Fatal("a session keys differently on another replica")
	}
	if k := key(AuthContext{UserID: "u1", DeviceID: "dev"}, "203.0.113.1"); k != key(AuthContext{UserID: "u1", DeviceID: "dev"}, "198.51.100.1") {
		t.Fatal("a device keys differently by address")
	}
	if strings.Contains(key(one, "203.0.113.1"), "session-one") {
		t.Fatal("the key carries the session secret")
	}
}
