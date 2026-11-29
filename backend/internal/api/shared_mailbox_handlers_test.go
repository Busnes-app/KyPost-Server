package api

import (
	"context"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The members routes accept only other native accounts of the owner's org, at most
// tenancy.MaxMailboxMembers, and only in multi mode.
func TestAdminMailboxMembers(t *testing.T) {
	fx, _, staff := staffFixture(t)
	path := "/api/admin/mailboxes/" + fx.a.extra + "/members"
	set := func(members ...string) (int, string) {
		t.Helper()
		body := `{"members":["` + strings.Join(members, `","`) + `"]}`
		if len(members) == 0 {
			body = `{"members":[]}`
		}
		w := fx.staffCall(staff, "POST", path, body, orgA)
		return w.Code, w.Body.String()
	}
	if code, body := set(fx.other.ID); code != 200 || !strings.Contains(body, fx.other.ID) {
		t.Fatalf("same-org member: %d %s", code, body)
	}
	for name, id := range map[string]string{"other org": fx.b.ID, "owner": fx.a.ID, "unknown": missingUUID, "staff": staff.ID} {
		if code, body := set(id); code != 400 || !strings.Contains(body, "invalid_member") {
			t.Errorf("%s accepted as a member: %d %s", name, code, body)
		}
	}
	many := make([]string, tenancy.MaxMailboxMembers+1)
	for i := range many {
		many[i] = fx.other.ID
	}
	if code, body := set(many...); code != 400 || !strings.Contains(body, "too_many_members") {
		t.Errorf("over the cap: %d %s", code, body)
	}
	got, err := tenancy.MailboxMembers(context.Background(), fx.srv.tenancy, fx.a.extra)
	if err != nil || len(got) != 1 || got[0] != fx.other.ID {
		t.Fatalf("stored members %v %v", got, err)
	}
	if code, _ := set(); code != 200 {
		t.Fatal("clearing the members failed")
	}
	if got, _ := tenancy.MailboxMembers(context.Background(), fx.srv.tenancy, fx.a.extra); len(got) != 0 {
		t.Fatalf("members left after clearing: %v", got)
	}
	fx.srv.tenancy = nil // single mode
	if w := fx.staffCall(staff, "GET", path, "", ""); w.Code != 409 || !strings.Contains(w.Body.String(), "multi_tenant_only") {
		t.Errorf("single mode: %d %s", w.Code, w.Body)
	}
}
