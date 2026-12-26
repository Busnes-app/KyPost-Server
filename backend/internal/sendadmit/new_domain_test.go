package sendadmit

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The cap of a new domain counts outside recipients only, over all its members, and holds after
// a member is deleted and when the domain is another organisation's.
func TestAdmitFromNewDomain(t *testing.T) {
	a, db := fixture(t, `{}`)
	a.LocalDomains = []string{"krotri.test"}
	ctx, now := t.Context(), time.Now()
	const orgB, d = "00000000-0000-4000-8000-0000000000bb", "acme.example"
	for _, org := range []string{orgA, orgB} {
		if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: "active", Revision: 2, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "cell-a", MemberSendPerHour: 60, MemberRecipientsPerDay: 1000}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: 30, RecipientsPerDay: 200}); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"b1", "b2"} {
		if err := tenancy.BindUser(ctx, db, u, orgB); err != nil {
			t.Fatal(err)
		}
	}
	mixed := []string{"friend@krotri.test"}
	for i := range 95 {
		mixed = append(mixed, fmt.Sprintf("r%d@elsewhere.test", i))
	}
	send := func(id, user, org string, to []string, from string) error {
		_, err := a.AdmitFrom(ctx, id, users.User{ID: user, OrgID: org}, to, from, install, now)
		return err
	}
	if err := send("native:1", "a1", orgA, mixed, d); err != nil {
		t.Fatal(err)
	}
	if err := send("native:2", "a2", orgA, mixed, d); err != nil {
		t.Fatal(err)
	}
	if err := a.Store.PurgeUsers(ctx, []string{"a1", "a2"}); err != nil {
		t.Fatal(err)
	}
	// 190 of 200 are used. The domain moves to another organisation.
	if err := send("native:3", "b1", orgB, mixed[:12], d); !errors.Is(err, state.ErrNewDomainQuota) {
		t.Error("11 more:", err)
	}
	if err := send("native:4", "b1", orgB, mixed[:11], d); err != nil {
		t.Error("10 more:", err)
	}
	if err := send("native:5", "b2", orgB, mixed[1:2], d); !errors.Is(err, state.ErrNewDomainQuota) {
		t.Error("another member:", err)
	}
	if err := send("native:6", "b2", orgB, mixed[:1], d); err != nil {
		t.Error("inside Krotri:", err)
	}
	if err := send("native:7", "b2", orgB, mixed[1:2], ""); err != nil {
		t.Error("from the platform's domain:", err)
	}
	if err := send(state.CalendarFreeSendID+"8", "b2", orgB, mixed[1:2], d); !errors.Is(err, state.ErrNewDomainQuota) {
		t.Error("calendar mail:", err)
	}
}
