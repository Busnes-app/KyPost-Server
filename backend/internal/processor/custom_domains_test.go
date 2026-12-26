package processor

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The outbox hears "wait" and "gone" in its own words, and neither for a fault: a message is
// never given up, nor sent, because something could not be read.
func TestDomainSendingAnswers(t *testing.T) {
	db, settings := multiGate(t), sso.NewStore(t.TempDir())
	breakers, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = breakers.Close() })
	if DomainSending(db, settings, breakers, nil) != nil {
		t.Fatal("on without the setting")
	}
	secrets := t.TempDir()
	t.Setenv("SECRET_DIR", secrets)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", orgB)
	t.Setenv("KY_CELLS", "cell-a")
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.DKIMSuffixEnv, "dkim.mail.example")
	t.Setenv(config.DomainResolverEnv, "127.0.0.1:1")
	if DomainSending(nil, settings, breakers, nil) != nil || DomainSending(db, settings, nil, nil) != nil {
		t.Fatal("on without a store")
	}
	d := DomainSending(db, settings, breakers, []string{"cell-a"})
	fault := func(what string) {
		t.Helper()
		if _, err := d.SendGrant(t.Context(), "acme.example", orgA); err == nil || errors.Is(err, sso.ErrCustomerDomainWaits) || errors.Is(err, sso.ErrCustomerDomainGone) {
			t.Errorf("%s: %v", what, err)
		}
	}
	fault("no key file")
	if err := os.WriteFile(filepath.Join(secrets, tenancy.DomainKeyFile), []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SendGrant(t.Context(), "acme.example", orgA); !errors.Is(err, sso.ErrCustomerDomainGone) {
		t.Error("nobody's domain:", err)
	}
	const scope = "00000000-0000-4000-8000-000000000001"
	if _, err := db.Exec(`INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at, scope) VALUES(?, ?, 'acme.example', 'lapsed', 1, '', '', 1, 0, ?)`, scope, orgA, scope); err != nil {
		t.Fatal(err)
	}
	if g, err := d.SendGrant(t.Context(), "acme.example", orgA); !errors.Is(err, sso.ErrCustomerDomainWaits) || g.Scope != scope {
		t.Error("lapsed:", g.Scope, err)
	}
	if _, err := d.SendGrant(t.Context(), "acme.example", orgB); !errors.Is(err, sso.ErrCustomerDomainGone) {
		t.Error("somebody else's:", err)
	}
	_ = db.Close()
	fault("the store can't be read")
}
