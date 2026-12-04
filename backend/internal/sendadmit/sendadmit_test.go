package sendadmit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const (
	orgA  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	staff = "ffffffff-ffff-4fff-8fff-ffffffffffff"
)

func fixture(t *testing.T, quotas string) (Admitter, *sql.DB) {
	t.Helper()
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, now := context.Background(), time.Now()
	for _, o := range []string{orgA, staff} {
		if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: o, Status: "active", Revision: 1, Enabled: true, Quotas: json.RawMessage(quotas), HomeRegion: "cell-a"}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: 30, RecipientsPerDay: 200}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tenancy.MarkPolled(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"a1", "a2"} {
		if err := tenancy.BindUser(ctx, db, u, orgA); err != nil {
			t.Fatal(err)
		}
	}
	return Admitter{Store: store, Tenancy: db, StaffOrg: staff}, db
}

var install = config.SendQuota{MessagesPerHour: 60, RecipientsPerDay: 1000}

// KyPost H9: the hosted ceiling binds even an account with a larger override.
func TestAdmitHostedCeiling(t *testing.T) {
	a, _ := fixture(t, `{"sendPerHour":1000}`)
	u := users.User{ID: "a1", OrgID: orgA, SendQuota: &config.SendQuota{MessagesPerHour: 500, RecipientsPerDay: 5000}}
	now := time.Now()
	for i := range config.HostedSendQuota.MessagesPerHour {
		if _, err := a.Admit(context.Background(), "m"+string(rune('a'+i)), u, []string{"r@x.test"}, install, now); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if _, err := a.Admit(context.Background(), "over", u, []string{"r@x.test"}, install, now); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("21st send: %v", err)
	}
}

// KyPost H9: an org with no caps still has DefaultOrgQuota; the org ceiling
// is checked with the account's in one statement, so a refusal charges
// neither, and a retry of an admitted id is not counted twice.
func TestAdmitOrgCeilingDefaultAndAtomic(t *testing.T) {
	a, _ := fixture(t, `{}`)
	prev := DefaultOrgQuota
	t.Cleanup(func() { DefaultOrgQuota = prev })
	DefaultOrgQuota = config.SendQuota{MessagesPerHour: 2, RecipientsPerDay: 1000}
	ctx, now := context.Background(), time.Now()
	a1, a2 := users.User{ID: "a1", OrgID: orgA}, users.User{ID: "a2", OrgID: orgA}
	if _, err := a.Admit(ctx, "s1", a1, []string{"r@x.test"}, install, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admit(ctx, "s1", a1, []string{"r@x.test"}, install, now); err != nil {
		t.Fatalf("retry of an admitted id: %v", err)
	}
	if _, err := a.Admit(ctx, "s2", a2, []string{"r@x.test"}, install, now); err != nil {
		t.Fatal(err)
	}
	wait, err := a.Admit(ctx, "s3", a2, []string{"r@x.test"}, install, now)
	if !errors.Is(err, state.ErrSendQuota) || wait < time.Minute {
		t.Fatalf("over the org ceiling: %v %v", wait, err)
	}
	if m, _, err := a.Store.OrgSendUsage(ctx, []string{"a1", "a2"}, now.Unix()); err != nil || m != 2 {
		t.Fatalf("org charges %d (%v), want 2: the refusal or the retry was counted", m, err)
	}
	// The staff org has no org ceiling.
	s := users.User{ID: "s1", OrgID: staff}
	for i := range 3 {
		if _, err := a.Admit(ctx, "staff"+string(rune('a'+i)), s, []string{"r@x.test"}, install, now); err != nil {
			t.Fatalf("staff send %d: %v", i, err)
		}
	}
}

// An org that is not served sends nothing, and nothing is charged.
func TestAdmitRefusesUnservedOrg(t *testing.T) {
	a, db := fixture(t, `{}`)
	ctx, now := context.Background(), time.Now()
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "suspended", Revision: 2, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "cell-a"}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: 30, RecipientsPerDay: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admit(ctx, "x", users.User{ID: "a1", OrgID: orgA}, []string{"r@x.test"}, install, now); !errors.Is(err, tenancy.ErrNotServed) {
		t.Fatalf("suspended org: %v", err)
	}
	if charged, _ := a.Store.SendCharged(ctx, "x"); charged {
		t.Fatal("a refused send was charged")
	}
}
