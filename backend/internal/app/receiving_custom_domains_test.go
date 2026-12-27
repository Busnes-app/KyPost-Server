//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func domainBinding(n int, domain, state string, lapsed time.Time) tenancy.MailDomain {
	d := tenancy.MailDomain{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), Org: receivingOrgA, HomeRegion: "test-1", Domain: domain, State: state, Revision: int64(n)}
	switch state {
	case tenancy.DomainVerified:
		d.ProofName, d.Proof = "_kcdx."+domain, "kcdx-v1=token"
	case tenancy.DomainLapsed:
		d.LapsedAt = lapsed.Unix()
	}
	return d
}

// customDomainsAt gives r a registry with a clock and a refresh that reads feed.
func customDomainsAt(t *testing.T, r *receivingRuntime, now *time.Time, feed func() ([]tenancy.MailDomain, error)) *atomic.Int32 {
	t.Helper()
	var refreshes atomic.Int32
	r.customDomains = &customDomains{db: r.tenancy, now: func() time.Time { return *now }, refresh: func(ctx context.Context, at time.Time) error {
		refreshes.Add(1)
		listed, err := feed()
		if err != nil {
			return err
		}
		return tenancy.ApplyMailDomains(ctx, r.tenancy, sso.HoldDomains(r.configDir), []string{"test-1"}, listed, at)
	}}
	return &refreshes
}

// Each state's answer at RCPT TO. No customer address exists yet, so a domain that may
// receive answers "no such user".
func TestHostedBindCustomDomainStates(t *testing.T) {
	r, _ := importFixture(t, receivingOrgA, receivingOrgB)
	now := time.Now().Truncate(time.Second)
	listed := []tenancy.MailDomain{
		domainBinding(1, "verified.example", tenancy.DomainVerified, now),
		domainBinding(2, "lapsed.example", tenancy.DomainLapsed, now.Add(-tenancy.LapsedReceives)),
		domainBinding(3, "lapsed-long.example", tenancy.DomainLapsed, now.Add(-tenancy.LapsedReceives-time.Second)),
		domainBinding(4, "releasing.example", tenancy.DomainReleasing, now),
		domainBinding(5, "removed.example", tenancy.DomainRemoved, now),
		domainBinding(6, "pending.example", tenancy.DomainPending, now),
		domainBinding(8, "xn--mller-kva.example", tenancy.DomainPending, now),
		domainBinding(9, "ab--cd.example", tenancy.DomainPending, now),
		// The platform's own domain stays its own, whatever the feed says.
		domainBinding(7, "example.test", tenancy.DomainRemoved, now),
	}
	down := errors.New("away")
	refreshes := customDomainsAt(t, r, &now, func() ([]tenancy.MailDomain, error) { return listed, down })
	if err := tenancy.ApplyMailDomains(t.Context(), r.tenancy, sso.HoldDomains(r.configDir), []string{"test-1"}, listed, now); err != nil {
		t.Fatal(err)
	}
	answers := func(when string, want map[string]int) {
		t.Helper()
		for domain, code := range want {
			if got := bindExit(r, when+domain, "One@"+strings.ToUpper(domain), probeSource); got != code {
				t.Errorf("%s, %s: exit %d, want %d", when, domain, got, code)
			}
		}
	}
	answers("current", map[string]int{"verified.example": 3, "lapsed.example": 3, "lapsed-long.example": 18, "releasing.example": 18,
		"removed.example": 18, "pending.example": 19, "müller.example": 19, "xn--mller-kva.example": 19, "ab--cd.example": 19, "unknown.example": 18, "example.test": 0})
	if real := domainRefusalAge + tenancy.MailDomainClockSkew; real > 10*time.Second {
		t.Errorf("a final refusal may come from a copy %v old", real)
	}
	now = now.Add(domainRefusalAge)
	answers("5 seconds old", map[string]int{"verified.example": 3, "removed.example": 18, "pending.example": 19})
	if refreshes.Load() != 0 {
		t.Errorf("%d refreshes with a fresh copy", refreshes.Load())
	}

	// Away, the feed cannot say that a refused domain has not been verified since.
	now = now.Add(domainCopyLimit - domainRefusalAge)
	answers("at the limit", map[string]int{"verified.example": 3, "lapsed-long.example": 17, "releasing.example": 17, "removed.example": 17, "pending.example": 19})
	now = now.Add(time.Second)
	answers("out of date", map[string]int{"verified.example": 17, "removed.example": 17, "pending.example": 17, "example.test": 0})
	if refreshes.Load() != 1 {
		t.Errorf("%d refreshes in one second", refreshes.Load())
	}
	now, down = now.Add(domainRefreshEvery), nil
	listed[4] = domainBinding(5, "removed.example", tenancy.DomainVerified, now)
	listed[4].Revision = 9
	listed = append(listed[:4:4], append(listed[5:], listed[4])...)
	answers("back", map[string]int{"removed.example": 3, "releasing.example": 18, "verified.example": 3})
	if refreshes.Load() != 2 {
		t.Errorf("%d refreshes after the feed came back", refreshes.Load())
	}

	// A copy stamped by a clock that runs ahead has no known age, and the next read replaces it.
	stamp := func(at time.Time) {
		t.Helper()
		if _, err := r.tenancy.Exec(`UPDATE mail_domain_poll SET polled_at = ?`, at.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	now, down = now.Add(domainRefreshEvery), errors.New("away")
	stamp(now.Add(tenancy.MailDomainClockSkew))
	answers("a little ahead", map[string]int{"verified.example": 3, "releasing.example": 18, "unknown.example": 18})
	stamp(now.Add(tenancy.MailDomainClockSkew + time.Second))
	answers("ahead", map[string]int{"verified.example": 17, "releasing.example": 17, "unknown.example": 17, "pending.example": 17})
	now, down = now.Add(domainRefreshEvery), nil
	stamp(now.Add(time.Hour))
	answers("replaced", map[string]int{"verified.example": 3, "releasing.example": 18, "unknown.example": 18})

	r.customDomains = nil
	answers("off", map[string]int{"verified.example": 3, "removed.example": 3, "unknown.example": 3, "example.test": 0})
}

// Unknown domains share one refresh in 10 seconds, find a domain that was just added, and are
// refused for good only from a copy that is current.
func TestHostedBindUnknownCustomDomainRefreshes(t *testing.T) {
	r, _ := importFixture(t, receivingOrgA, receivingOrgB)
	now := time.Now().Truncate(time.Second)
	var listed []tenancy.MailDomain
	var down error
	refreshes := customDomainsAt(t, r, &now, func() ([]tenancy.MailDomain, error) { return listed, down })
	receives := func(domain string) int {
		if err := r.customDomainReceives(t.Context(), domain); err != nil {
			return receivingExit(err)
		}
		return 0
	}
	burst := func(want int) {
		t.Helper()
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				if got := receives(fmt.Sprintf("random%d.example", i)); got != want {
					t.Errorf("unknown domain: exit %d, want %d", got, want)
				}
			})
		}
		wg.Wait()
	}
	burst(18)
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes for one burst", n)
	}
	now = now.Add(domainRefusalAge)
	burst(18)
	// Older by the stamp, the copy may be 10 seconds old by another replica's clock.
	now = now.Add(time.Second)
	burst(17)
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes within 10 seconds", n)
	}
	now = now.Add(domainRefreshEvery - domainRefusalAge)
	listed = []tenancy.MailDomain{domainBinding(1, "new.example", tenancy.DomainVerified, now)}
	if got := receives("new.example"); got != 0 || refreshes.Load() != 2 {
		t.Fatalf("a domain added since: exit %d after %d refreshes", got, refreshes.Load())
	}

	// KyIdentity is away: the copy cannot say that a domain is unknown, but still answers for its own.
	now, down = now.Add(domainRefreshEvery+time.Second), errors.New("away")
	burst(17)
	if n := refreshes.Load(); n != 3 {
		t.Fatalf("%d refreshes while the feed is away", n)
	}
	if got := receives("new.example"); got != 0 {
		t.Fatalf("known domain while the feed is away: exit %d", got)
	}
	now, down = now.Add(domainRefreshEvery), nil
	burst(18)
	if n := refreshes.Load(); n != 4 {
		t.Fatalf("%d refreshes after the feed came back", n)
	}
}

// The MX host hands unknown domains to the cell only where the cell says so, and never the
// feedback domain. Over TLS, the cell reads KyIdentity's feed for a domain it does not know.
func TestHostedMXCustomDomains(t *testing.T) {
	f := multiReceivingFixture(t)
	if err := tenancy.BindSubject(t.Context(), f.db, "https://identity.example.test", "one", receivingOrgA); err != nil {
		t.Fatal(err)
	}
	setOrg(t, f.db, receivingOrgA, suitedir.OrgActive)
	multiRuntime(t, f.r, f.db)
	f.r.feedbackDomain = testFeedbackDomain
	key, _ := f.key(t, "a", "mx-a")
	t.Setenv(mxProfileEnv, "16gib")
	cert, certKey, leaf := receivingTestCertificate(t, t.TempDir())
	render := func(listener string) string {
		t.Helper()
		t.Setenv(mxFeedbackListenEnv, listener)
		var out bytes.Buffer
		if err := runReceivingConfig([]string{"127.0.0.1:2525", leaf.DNSNames[0], cert, certKey}, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	addr, _ := f.serve(t)
	f.remote(t, key, []string{addr})
	plainOff, splitOff := render(""), render("[::]:2526")

	var calls atomic.Int32
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"domains": []any{
			domainBinding(1, "acme.example", tenancy.DomainPending, time.Time{}),
			func() tenancy.MailDomain {
				d := domainBinding(2, "elsewhere.example", tenancy.DomainPending, time.Time{})
				d.HomeRegion, d.Org = "test-2", receivingOrgB
				return d
			}(),
		}})
	}))
	t.Cleanup(idp.Close)
	// A build that opens multi mode reads settings only with an issuer of its own.
	toIDP := idp.Client().Transport.(*http.Transport).Clone()
	toIDP.TLSClientConfig.ServerName = "example.com"
	toIDP.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, idp.Listener.Addr().String())
	}
	transport := http.DefaultTransport
	http.DefaultTransport = toIDP
	t.Cleanup(func() { http.DefaultTransport = transport })
	configDir := t.TempDir()
	if err := sso.NewStore(configDir).Save(sso.SSOSettings{Enabled: true, IssuerURL: "https://id.e2e.test", ClientID: "kypost", ClientSecret: "suite-secret"}); err != nil {
		t.Fatal(err)
	}
	if c, err := openCustomDomains(configDir, f.db); err != nil || c != nil {
		t.Fatalf("switch off: %v %v", c, err)
	}
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
	c, err := openCustomDomains(configDir, f.db)
	if err != nil {
		t.Fatal(err)
	}
	f.r.customDomains = c
	on, _ := f.serve(t)
	f.remote(t, key, []string{on})

	refused := "    destination " + testFeedbackDomain + " { reject }\n"
	plain := strings.Replace(plainOff, "    default_destination { reject }\n", refused+"    default_destination { deliver_to dummy }\n", 1)
	if got := render(""); got != plain || plain == plainOff {
		t.Errorf("without the feedback listener:\n%s", got)
	}
	split := strings.Replace(splitOff, "    default_destination { reject }\n", refused+"    default_destination { deliver_to &kypost_bind }\n", 1)
	if got := render("[::]:2526"); got != split || strings.Count(split, "default_destination { reject }") != 1 {
		t.Errorf("with the feedback listener:\n%s", got)
	}
	for rcpt, code := range map[string]int{"a@acme.example": 19, "a@elsewhere.example": 18, "a@nobody.example": 18, "one@example.test": 0} {
		if got := exitCode(runReceivingCommand([]string{"bind", rcpt, tlsSender, rcpt, probeSource}, nil)); got != code {
			t.Errorf("%s: exit %d, want %d", rcpt, got, code)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("%d feed reads", calls.Load())
	}
}

// The pinned Maddy asks the cell about a customer's domain in both profile layouts, passes its
// answer on, and refuses the feedback domain itself. Other recipients still get the message.
func TestHostedMaddyCustomDomains(t *testing.T) {
	binary := maddyProofBinary(t)
	for name, oneCell := range map[string]bool{"routed": false, "one cell": true} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			a, _, _, _, _ := cellsHelper(t, func(r *receivingRuntime) {
				r.feedbackDomain = testFeedbackDomain
				customDomainsAt(t, r, &now, func() ([]tenancy.MailDomain, error) {
					return []tenancy.MailDomain{
						domainBinding(1, "verified.example", tenancy.DomainVerified, now),
						domainBinding(2, "pending.example", tenancy.DomainPending, now),
						domainBinding(3, "xn--mller-kva.example", tenancy.DomainPending, now),
						domainBinding(4, "removed.example", tenancy.DomainRemoved, now),
					}, nil
				})
			})
			if oneCell {
				path := os.Getenv("KYPOST_RECEIVING_REMOTE")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var remote map[string]any
				if err := json.Unmarshal(raw, &remote); err != nil {
					t.Fatal(err)
				}
				delete(remote, "cells")
				delete(remote, "relay_domain")
				if raw, err = json.Marshal(remote); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			root, l, leaf, _, _ := startHostedMaddy(t, binary)
			global, peer, err := mxConcurrency(true)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_ = serveMXProxyWithAdmission(l, mxSocket(root), newMXProxyAdmission(global, peer, 0), mxSessionLifetime)
			}()
			client := dialHostedMaddy(t, l.Addr().String(), leaf)
			if err := client.Mail(tlsSender); err != nil {
				t.Fatal(err)
			}
			refused := func(rcpt string, code int, text string) {
				t.Helper()
				var rejection *textproto.Error
				if err := client.Rcpt(rcpt); !errors.As(err, &rejection) || rejection.Code != code || !strings.HasPrefix(rejection.Msg, text) {
					t.Errorf("%s: %v, want %d %s", rcpt, err, code, text)
				}
			}
			refused("a@pending.example", 451, "4.7.0")
			refused("a@xn--mller-kva.example", 451, "4.7.0")
			refused("a@removed.example", 550, "5.7.1")
			refused("a@unknown.example", 550, "5.7.1")
			refused("a@verified.example", 550, "5.1.1")
			before := a.conns.Load()
			refused("fbl@"+testFeedbackDomain, 554, "5.7.0")
			// With one cell and no feedback listener Maddy asks for every recipient first.
			if !oneCell && a.conns.Load() != before {
				t.Error("the feedback domain reached the cell on the mailbox listener")
			}
			if err := client.Rcpt(a.masked); err != nil {
				t.Fatal(err)
			}
			w, err := client.Data()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(tlsMessage); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			pass(t, a.r, "import")
			if got := inbox(t, a.r, a.created[0]); len(got) != 1 {
				t.Errorf("the accepted recipient's inbox: %v", got)
			}
		})
	}
}
