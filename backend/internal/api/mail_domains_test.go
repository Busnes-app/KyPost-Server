package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The poller runs only where the switch is on in multi mode, writes this cell's bindings and
// logs no customer when KyIdentity fails.
func TestMailDomainPoller(t *testing.T) {
	fx, logs := newOrgFixture(t)
	srv := fx.srv
	srv.cells = []string{testCell}
	entry := func(id, cell, domain string) map[string]any {
		return map[string]any{"id": id, "org_id": orgA, "home_region": cell, "domain": domain, "state": "verified",
			"revision": 1, "proof_name": "_kcdx." + domain, "proof": "kcdx-v1=token"}
	}
	var calls, down atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body := map[string]any{"domains": []any{entry("00000000-0000-4000-8000-000000000001", testCell, "acme.example")}}
		if down.Load() != 0 {
			body = map[string]any{"domains": []any{entry("acme.example "+orgA, testCell, "acme.example")}}
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(idp.Close)
	if err := srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}); err != nil {
		t.Fatal(err)
	}
	run := func(until func() bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); srv.StartMailDomainPoller(ctx) }()
		for deadline := time.Now().Add(10 * time.Second); !until(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the poller did nothing in time")
				break
			}
		}
		cancel()
		<-done
	}
	rows := func() (n int) {
		if err := srv.tenancy.QueryRow(`SELECT count(*) FROM mail_domains`).Scan(&n); err != nil {
			t.Error(err)
		}
		return n
	}

	// Off: it returns at once, without a ctx end and without a request.
	srv.StartMailDomainPoller(context.Background())
	if calls.Load() != 0 {
		t.Fatal("the feed was read with the switch off")
	}
	logs.take()
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv("KY_CELLS", testCell)
	t.Setenv(config.CustomDomainsEnv, "true")
	run(func() bool { return rows() == 1 })

	down.Store(1)
	var l string
	run(func() bool {
		l += logs.take()
		return strings.Contains(l, "customer mail domains not refreshed")
	})
	if rows() != 1 {
		t.Error("a malformed answer changed the copy")
	}
	if strings.Contains(l, "acme.example") || strings.Contains(l, orgA) || strings.Contains(l, idp.URL) {
		t.Errorf("the log names a customer or the URL: %s", l)
	}
}

// The keeper runs only with the key, stands still during a restore hold, and its log names no
// customer.
func TestDomainKeeperWiring(t *testing.T) {
	fx, logs := newOrgFixture(t)
	srv := fx.srv
	setOrg(t, srv.tenancy, orgA, "active", true, `{}`)
	if _, err := srv.tenancy.Exec(`UPDATE orgs SET home_region = ? WHERE id = ?`, testCell, orgA); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tenancy.Exec(`INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at) VALUES('b1', ?, 'acme.example', 'verified', 1, '_kcdx.acme.example', 'x', 0, 0)`, orgA); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "acme.example", http.StatusServiceUnavailable)
	}))
	t.Cleanup(idp.Close)
	if err := srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.DKIMSuffixEnv, "dkim.mail.example")
	t.Setenv(config.DomainResolverEnv, "127.0.0.1:1")
	labels := func() (n int) {
		if err := srv.tenancy.QueryRow(`SELECT count(*) FROM mail_domain_labels`).Scan(&n); err != nil {
			t.Error(err)
		}
		return n
	}
	srv.StartDomainKeeper(context.Background()) // no key: returns at once
	if labels() != 0 {
		t.Fatal("it ran without the key")
	}
	srv.SetDomainKey(make([]byte, 32))
	hold := filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile)
	if err := vol.OpenDocument(hold).Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := srv.keepDomains(t.Context()); err != nil || labels() != 0 || calls.Load() != 0 {
		t.Fatal("it ran during a restore hold", err)
	}
	if err := vol.RemoveFile(hold); err != nil {
		t.Fatal(err)
	}
	logs.take()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); srv.StartDomainKeeper(ctx) }()
	var l string
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(l, "need attention") && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		l += logs.take()
	}
	cancel()
	<-done
	if labels() != 1 || calls.Load() == 0 || !strings.Contains(l, "b1") {
		t.Errorf("%d labels, %d calls, log %s", labels(), calls.Load(), l)
	}
	if strings.Contains(l, "acme") || strings.Contains(l, orgA) || strings.Contains(l, idp.URL) {
		t.Errorf("the log names a customer or the URL: %s", l)
	}
}
