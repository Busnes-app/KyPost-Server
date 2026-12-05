package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The cell-wide outside budget sums every tenant's sends: staff only.
func TestStatusExternalSendBudgetStaffOnly(t *testing.T) {
	srv, u := newTestServerWithUser(t)
	makeMultiTenant(t, srv)
	for org, want := range map[string]bool{orgA: false, staffOrg: true} {
		req := httptest.NewRequest("GET", "/api/status", nil)
		rec := httptest.NewRecorder()
		srv.handleStatus(rec, req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: u.ID, Username: u.Username, Role: users.RoleAdmin, OrgID: org})))
		if got := strings.Contains(rec.Body.String(), `"externalSendBudget"`); rec.Code != 200 || got != want {
			t.Fatalf("org %s: status %d, budget shown %v, want %v", org, rec.Code, got, want)
		}
	}
}
