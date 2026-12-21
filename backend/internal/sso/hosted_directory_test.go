//go:build linux

package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type hostedDomainsTransport func(*http.Request) (*http.Response, error)

func (f hostedDomainsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func hostedDomainsFixture(t *testing.T, config string) {
	t.Helper()
	if err := NewStore(config).Save(SSOSettings{Enabled: true, IssuerURL: nativeIssuer, ClientID: "kypost", ClientSecret: "suite-secret"}); err != nil {
		t.Fatal(err)
	}
	prior := SetTransport(hostedDomainsTransport(func(r *http.Request) (*http.Response, error) {
		id, secret, ok := r.BasicAuth()
		if r.URL.String() != nativeIssuer+"/api/suite/email-domains" || !ok || id != "kypost" || secret != "suite-secret" {
			t.Fatalf("unexpected suite request: %s", r.URL.Redacted())
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"domains":["example.test"]}`)), Header: make(http.Header)}, nil
	}))
	t.Cleanup(func() { SetTransport(prior) })
}

func hostedDesired(t *testing.T, life *LifecycleStore, sub, signIn, address string, revision int) {
	t.Helper()
	body := map[string]any{"schemas": []string{scimUserSchema}, "id": sub, "externalId": sub, "userName": sub, "active": true, "roles": []string{}, "emails": []map[string]any{{"value": signIn, "type": "work", "primary": true}}, "meta": map[string]string{"version": fmt.Sprintf(`W/"%d"`, revision)}}
	if address != "" {
		body["emails"] = append(body["emails"].([]map[string]any), map[string]any{"value": address, "type": "mailbox", "primary": false})
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var resource DirectoryUser
	if err := json.Unmarshal(raw, &resource); err != nil {
		t.Fatal(err)
	}
	ev := syncauth.Event{ID: sub + fmt.Sprintf(`W/"%d"`, revision), Type: "user.updated", At: time.Now()}
	if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, resource, EventDigest(ev.Type, raw), func() (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
}

func TestHostedDirectoryMailboxAllocation(t *testing.T) {
	for _, tc := range []struct{ name, address, wantStatus, wantFailure string }{
		{"suite-domain", "member@example.test", "applied", ""},
		{"sign-in-only", "", "pending", "mailbox_address_missing"},
		{"non-suite-domain", "member@other.test", "failed", "primary_domain_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, root := t.TempDir(), t.TempDir()
			life := NewLifecycleStore(config)
			domains := provenNativeDomain(t, config)
			// A DNS-proven domain outside the suite list is still refused.
			if _, err := domains.ConfigureDomain(context.Background(), "other.test", nativeIssuer); err != nil {
				t.Fatal(err)
			}
			answerEveryDomain(domains, map[string]bool{})
			hostedDomainsFixture(t, config)
			accounts, err := users.LoadOrMigrate(context.Background(), config, filepath.Join(config, "admin.env"))
			if err != nil {
				t.Fatal(err)
			}
			hostedDesired(t, life, "member", "signin@example.test", tc.address, 1)
			u, err := life.AllocateNativeAccount(context.Background(), root, nativeIssuer, "member", domains, accounts, nativeLimits, heldOrg)
			a, found, readErr := life.NativeAssignment(nativeIssuer, "member")
			if readErr != nil || !found || a.Status != tc.wantStatus || a.Failure != tc.wantFailure {
				t.Fatalf("assignment %+v, %v", a, readErr)
			}
			if tc.wantStatus != "applied" {
				if !errors.Is(err, ErrNativeProvisioning) || u.ID != "" || a.Address != "" || a.Source != "" {
					t.Fatalf("unexpected mailbox: %+v %+v %v", u, a, err)
				}
				if _, err := accounts.GetBySSOSub("member"); !errors.Is(err, users.ErrNotFound) {
					t.Fatal("published without a mailbox", err)
				}
				// A newer directory profile can finish the pending allocation.
				hostedDesired(t, life, "member", "signin@example.test", "member@example.test", 2)
				if _, err := life.AllocateNativeAccount(context.Background(), root, nativeIssuer, "member", domains, accounts, nativeLimits, heldOrg); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != nil || a.Address != tc.address || u.OrgID != heldOrg || u.NativeMailboxSource == "" {
				t.Fatal(u, a, err)
			}
			d, _, err := life.Directory(nativeIssuer, "member")
			if err != nil || d.Resource.Emails[1].Type != "mailbox" || d.Resource.Emails[0].Type != "work" {
				t.Fatal("email types lost", err)
			}
			if _, err := life.AdmitNativeMailbox(context.Background(), root, nativeIssuer, u.ID, u.ID, accounts); err != nil {
				t.Fatal("hosted admission", err)
			}
			if _, err := mailbox.ValidatePreparedAccount(root, a.Owner, a.Address, nativeLimits); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSuiteEmailDomainsPreservesTransientErrors(t *testing.T) {
	settings := SSOSettings{Enabled: true, IssuerURL: nativeIssuer, ClientID: "kypost", ClientSecret: "suite-secret"}
	transportErr := errors.New("connection refused")

	for _, tc := range []struct {
		name          string
		roundTrip     func(*http.Request) (*http.Response, error)
		wantIs        error
		wantNotDomain bool
		wantSubstring string
	}{
		{
			name:          "deadline-exceeded",
			roundTrip:     func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded },
			wantIs:        context.DeadlineExceeded,
			wantNotDomain: true,
		},
		{
			name:          "context-canceled",
			roundTrip:     func(*http.Request) (*http.Response, error) { return nil, context.Canceled },
			wantIs:        context.Canceled,
			wantNotDomain: true,
		},
		{
			name:          "transport-error",
			roundTrip:     func(*http.Request) (*http.Response, error) { return nil, transportErr },
			wantIs:        transportErr,
			wantNotDomain: true,
		},
		{
			name: "http-429",
			roundTrip: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader(`{"error":"rate_limit_exceeded"}`)), Header: make(http.Header)}, nil
			},
			wantNotDomain: true,
			wantSubstring: "429",
		},
		{
			name: "http-503",
			roundTrip: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
			},
			wantNotDomain: true,
			wantSubstring: "503",
		},
		{
			name: "http-403-remains-domain-refusal",
			roundTrip: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"error":"forbidden"}`)), Header: make(http.Header)}, nil
			},
			wantIs: ErrNativeDomain,
		},
		{
			name: "invalid-json-remains-domain-refusal",
			roundTrip: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`not-json`)), Header: make(http.Header)}, nil
			},
			wantIs: ErrNativeDomain,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := SetTransport(hostedDomainsTransport(tc.roundTrip))
			t.Cleanup(func() { SetTransport(prior) })

			_, err := settings.SuiteEmailDomains(context.Background())
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("err = %v, want errors.Is(..., %v)", err, tc.wantIs)
			}
			if tc.wantNotDomain && errors.Is(err, ErrNativeDomain) {
				t.Fatalf("transient error %v was misclassified as ErrNativeDomain", err)
			}
			if tc.wantSubstring != "" && !strings.Contains(err.Error(), tc.wantSubstring) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSubstring)
			}
		})
	}

	// End-to-end through AllocateNativeAccount: a timeout fetching suite domains
	// must surface context.DeadlineExceeded (not ErrNativeDomain) and write nothing.
	t.Run("allocate-surfaces-deadline-and-writes-nothing", func(t *testing.T) {
		config, root := t.TempDir(), t.TempDir()
		life := NewLifecycleStore(config)
		domains := provenNativeDomain(t, config)
		if err := NewStore(config).Save(settings); err != nil {
			t.Fatal(err)
		}
		prior := SetTransport(hostedDomainsTransport(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}))
		t.Cleanup(func() { SetTransport(prior) })
		accounts, err := users.LoadOrMigrate(context.Background(), config, filepath.Join(config, "admin.env"))
		if err != nil {
			t.Fatal(err)
		}
		hostedDesired(t, life, "member-timeout", "signin@example.test", "member-timeout@example.test", 1)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err = life.AllocateNativeAccount(ctx, root, nativeIssuer, "member-timeout", domains, accounts, nativeLimits, heldOrg)
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNativeDomain) {
			t.Fatalf("AllocateNativeAccount err = %v, want context.DeadlineExceeded (not ErrNativeDomain)", err)
		}
		if _, found, rerr := life.NativeAssignment(nativeIssuer, "member-timeout"); rerr != nil || found {
			t.Fatalf("unexpected assignment after timeout: found=%v err=%v", found, rerr)
		}
		if _, uerr := accounts.GetBySSOSub("member-timeout"); !errors.Is(uerr, users.ErrNotFound) {
			t.Fatalf("unexpected user published after timeout: %v", uerr)
		}
	})
}
