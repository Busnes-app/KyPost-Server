package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

// TestKeyPolicyAtEveryAPIEntry runs the allowlist set through each way a
// public key enters from the API side: contact JSON, mobile sync, CardDAV and
// vCard (validateContactKey), WKD (validateDiscoveredKey) and the keyserver.
func TestKeyPolicyAtEveryAPIEntry(t *testing.T) {
	allowLoopbackOutboundForTest(t)
	const email = "policy@example.org"
	keys, err := pgpmailtest.PolicyKeys(email)
	if err != nil {
		t.Fatal(err)
	}
	var served string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(served))
	}))
	defer srv.Close()
	old := keyserverBaseURL
	keyserverBaseURL = srv.URL
	defer func() { keyserverBaseURL = old }()

	for _, k := range keys {
		t.Run(k.Name, func(t *testing.T) {
			if err := validateContactKey(k.Armored, []contacts.ContactValue{{Value: email}}); k.Allowed != (err == nil) {
				t.Errorf("contact key: allowed=%v, got %v", k.Allowed, err)
			}
			if _, err := validateDiscoveredKey(k.Armored, email); k.Allowed != (err == nil) {
				t.Errorf("WKD key: allowed=%v, got %v", k.Allowed, err)
			}
			served = k.Armored
			if _, _, _, err := keyserverLookup(context.Background(), notHosted, email); k.Allowed != (err == nil) {
				t.Errorf("keyserver key: allowed=%v, got %v", k.Allowed, err)
			}
		})
	}
}

// TestStoredKeyOutsideAllowlistStillBinds: a contact key stored before the
// allowlist keeps its fingerprint for pin checks, so it does not turn into a
// key conflict; only new keys are refused.
func TestStoredKeyOutsideAllowlistStillBinds(t *testing.T) {
	keys, err := pgpmailtest.PolicyKeys("policy@example.org")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Name != "v4 ECDSA P-256" && k.Name != "v4 RSA-1024" {
			continue
		}
		if fp := keyFingerprintCached(k.Armored); fp == "" {
			t.Errorf("%s: stored key lost its fingerprint", k.Name)
		}
	}
}
