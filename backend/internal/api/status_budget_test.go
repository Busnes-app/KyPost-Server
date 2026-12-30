package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The cell-wide outside budget and lost-message count cover every tenant: staff only.
func TestStatusExternalSendBudgetStaffOnly(t *testing.T) {
	srv, u := newTestServerWithUser(t)
	makeMultiTenant(t, srv)
	srv.UseObjects(&vol.Object{})
	srv.reportLostBodies(3, true)
	for org, want := range map[string]bool{orgA: false, staffOrg: true} {
		req := httptest.NewRequest("GET", "/api/status", nil)
		rec := httptest.NewRecorder()
		srv.handleStatus(rec, req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: u.ID, Username: u.Username, Role: users.RoleAdmin, OrgID: org})))
		if got := strings.Contains(rec.Body.String(), `"externalSendBudget"`); rec.Code != 200 || got != want {
			t.Fatalf("org %s: status %d, budget shown %v, want %v", org, rec.Code, got, want)
		}
		if got := strings.Contains(rec.Body.String(), `"lostMessageBodies":3`); got != want {
			t.Fatalf("org %s: lost messages shown %v, want %v", org, got, want)
		}
		if got := strings.Contains(rec.Body.String(), `"maskedAddressCreations":{"lastHour":0,"perHour":500}`); got != want {
			t.Fatalf("org %s: masked address use shown %v, want %v: %s", org, got, want, rec.Body)
		}
	}
}
