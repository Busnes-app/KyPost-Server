package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/health"
)

func TestSuiteHealthRoute(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report *health.DaemonReport
		apiOK  bool
		want   int
	}{
		{"healthy", ptrDaemonReport(health.NewDaemonReport(health.Status{Healthy: true}, time.Now())), true, http.StatusOK},
		{"missing daemon", nil, true, http.StatusServiceUnavailable},
		{"stale daemon", ptrDaemonReport(health.NewDaemonReport(health.Status{Healthy: true}, time.Now().Add(-health.DaemonHeartbeatMaxAge-time.Minute))), true, http.StatusServiceUnavailable},
		{"mailbox unavailable", ptrDaemonReport(health.NewDaemonReport(health.Status{Healthy: true}, time.Now())), false, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			if tc.apiOK {
				srv.health.MarkHealthy()
			} else {
				srv.health.MarkUnhealthy("mailbox 127.0.0.1 unavailable")
			}
			if tc.report != nil {
				raw, err := tc.report.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if err := srv.globalStore.SetDaemonHealth(raw); err != nil {
					t.Fatal(err)
				}
			}
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if rec.Code != tc.want {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var body struct {
				Schema  string                                  `json:"schema"`
				Service string                                  `json:"service"`
				Status  string                                  `json:"status"`
				Checks  []struct{ Name, Status, Reason string } `json:"checks"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			wantStatus := "ok"
			if tc.want != http.StatusOK {
				wantStatus = "down"
			}
			if body.Schema != "ky.health/1" || body.Service != "kypost" || body.Status != wantStatus || len(body.Checks) != 2 || body.Checks[1].Name != "recipient_keys" || body.Checks[1].Status != "ok" || body.Checks[0].Name != "service" || body.Checks[0].Status != wantStatus || body.Checks[0].Reason != "" {
				t.Fatalf("unexpected suite health: %+v", body)
			}
			for _, secret := range []string{"mailbox", "daemon", "version", "reason", "127.0.0.1"} {
				if strings.Contains(strings.ToLower(rec.Body.String()), secret) {
					t.Fatalf("response exposes %q: %s", secret, rec.Body.String())
				}
			}
		})
	}
}

func ptrDaemonReport(report health.DaemonReport) *health.DaemonReport { return &report }

func TestSuiteHealthCachesResult(t *testing.T) {
	srv := newTestServer(t)
	srv.health.MarkHealthy()
	raw, err := health.NewDaemonReport(health.Status{Healthy: true}, time.Now()).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.globalStore.SetDaemonHealth(raw); err != nil {
		t.Fatal(err)
	}
	h := srv.routes()
	request := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		return rec
	}
	first := request()
	if first.Code != http.StatusOK {
		t.Fatalf("first: %d %s", first.Code, first.Body.String())
	}
	if err := srv.globalStore.SetDaemonHealth(""); err != nil {
		t.Fatal(err)
	}
	second := request()
	if second.Code != http.StatusOK || first.Body.String() != second.Body.String() {
		t.Fatalf("cache miss: first=%s second=%s", first.Body.String(), second.Body.String())
	}
}

// A recipient whose state can't be read shows as degraded, for a while and without a name.
func TestSuiteHealthReportsUnreadableRecipients(t *testing.T) {
	srv := newTestServer(t)
	srv.health.MarkHealthy()
	raw, err := health.NewDaemonReport(health.Status{Healthy: true}, time.Now()).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.globalStore.SetDaemonHealth(raw); err != nil {
		t.Fatal(err)
	}
	status := func(want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		var body struct {
			Status string
			Checks []struct{ Name, Status, Reason string }
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || body.Status != want {
			t.Fatalf("want %s: %d %s", want, rec.Code, rec.Body)
		}
		if want == "degraded" && (len(body.Checks) != 2 || body.Checks[1].Reason != "state_unreadable") || strings.Contains(rec.Body.String(), "example") {
			t.Fatalf("checks: %s", rec.Body)
		}
	}
	srv.markRecipientKeysUnread(nil)
	srv.markRecipientKeysUnread(fmt.Errorf("a@example.test: %w", context.Canceled))
	status("ok")
	srv.markRecipientKeysUnread(errors.New("a@example.test: damaged"))
	status("degraded")
	stored := func(ago time.Duration, want string) {
		t.Helper()
		if err := srv.globalStore.SetSetting(recipientKeysUnreadSetting, strconv.FormatInt(time.Now().Add(-ago).Unix(), 10)); err != nil {
			t.Fatal(err)
		}
		status(want)
	}
	// A failure 59 seconds after the stored one isn't stored, and shows for 15 minutes too.
	stored(15*time.Minute+50*time.Second, "degraded")
	stored(17*time.Minute, "ok")
}
