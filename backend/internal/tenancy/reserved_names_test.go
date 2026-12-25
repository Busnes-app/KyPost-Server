package tenancy

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
)

func TestReservedNamesRefusesUnusableDecisions(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	const org = "3be1f745-73a5-40ab-84c4-324bacca79f4"
	const cell = "us-east-2"
	const target = "30202afb-9c4c-4866-96de-e4c569624fb4"
	const decision = "40a070fa-81ec-4ef5-bc61-0d0cfbb0dd27"
	const allow = `{"policy_revision":"1.2","decision_id":"` + decision + `"}`
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: suitedir.OrgActive, Enabled: true, Revision: 1, HomeRegion: cell}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var redirected atomic.Bool
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		_, _ = io.WriteString(w, allow)
	}))
	t.Cleanup(redirect.Close)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"allow", 200, allow, nil},
		{"conflict", 409, `{"error":"name_unavailable"}`, ErrNameUnavailable},
		{"invalid claim", 400, "", ErrInvalidName},
		{"old issuer", 404, "", ErrNameCheck},
		{"unexpected status", 202, allow, ErrNameCheck},
		{"outage", 503, allow, ErrNameCheck},
		{"missing decision", 200, `{"policy_revision":"1.2"}`, ErrNameCheck},
		{"missing revision", 200, `{"decision_id":"` + decision + `"}`, ErrNameCheck},
		{"trailing data", 200, allow + `{}`, ErrNameCheck},
		{"oversized", 200, allow + strings.Repeat(" ", 4096), ErrNameCheck},
		{"redirect", 307, "", ErrNameCheck},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", redirect.URL)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer idp.Close()
			var logs bytes.Buffer
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			dir := suitedir.Client{Issuer: idp.URL, ClientID: "kypost", ClientSecret: "local-test-secret"}
			got, err := CheckReservedNames(ctx, db, []string{cell}, dir, org, target, SendAsNameClaims("sender@example.net", "Sender"))
			if !errors.Is(err, tc.want) || tc.want == nil && got != decision || tc.want != nil && got != "" {
				t.Errorf("decision=%q error=%v, want error %v", got, err, tc.want)
			}
			// Staff hear of a server KyIdentity doesn't know; nothing else, and no name or organisation.
			if (tc.status == 404) != strings.Contains(logs.String(), `"target":"`+cell+`"`) || strings.Contains(logs.String(), org) || strings.Contains(logs.String(), "sender@") {
				t.Errorf("the log says: %s", logs.String())
			}
		})
	}
	if redirected.Load() {
		t.Error("the confidential check followed an issuer redirect")
	}
}
