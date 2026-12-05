package processor

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The real ledger: an active native address resolves to its mailbox's owner.
func TestOOOAddressOwnerReadsLedger(t *testing.T) {
	p, life, u, m := nativeMailboxFixture(t)
	ctx := context.Background()
	if _, err := life.AddNativeAlias(ctx, p.stateDir, m.ID, "gone@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := life.ReleaseNativeAlias(ctx, p.stateDir, "gone@example.test"); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"gone@example.test":      "",   // released: it may belong to anyone next
		m.Addresses[0].Address:   u.ID, // an extra mailbox's address
		"SALES@example.test":     u.ID,
		"sales+tag@example.test": u.ID,
		"nobody@example.test":    "",
	} {
		if got := oooAddressOwner(p, addr); got != want {
			t.Errorf("%s: owner %q, want %q", addr, got, want)
		}
	}
}

func multiGate(t *testing.T) *sql.DB {
	t.Helper()
	db, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func applyOrg(t *testing.T, db *sql.DB, org, status, quotas string) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: status, Revision: now.UnixNano(), Enabled: true, Quotas: json.RawMessage(quotas), HomeRegion: "cell-a"}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.MarkPolled(ctx, db, now); err != nil {
		t.Fatal(err)
	}
}

// KyPost H1: in multi mode the shared domain and the suite directory prove
// nothing; only an address in the replier's own org gets the internal text.
func TestOOOLocalIsOrgScopedInMulti(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true // the directory would call everyone a colleague
	prev := oooAddressOrg
	t.Cleanup(func() { oooAddressOrg = prev })
	oooAddressOrg = func(_ *Poller, addr string) string {
		return map[string]string{"colleague@zentrimail.test": orgA, "stranger@zentrimail.test": orgB}[addr]
	}
	u := users.User{ID: "u1", OrgID: orgA}
	uc := userCtx{id: "u1", mailbox: "u1"}
	if !h.p.oooLocal(context.Background(), uc, u, "stranger@zentrimail.test") {
		t.Fatal("single mode: the directory no longer decides")
	}
	h.p.SetOrgGate(&tenancy.Gate{DB: multiGate(t)})
	for addr, want := range map[string]bool{"colleague@zentrimail.test": true, "stranger@zentrimail.test": false, "outside@example.org": false} {
		if got := h.p.oooLocal(context.Background(), uc, u, addr); got != want {
			t.Errorf("%s: local=%v, want %v", addr, got, want)
		}
	}
	if h.p.oooLocal(context.Background(), uc, users.User{ID: "u0"}, "outside@example.org") {
		t.Error("an account with no org matched an unknown sender")
	}
}

// KyPost H9: an auto-reply takes the same admission as every API send: the
// org must be served and the org's ceiling counts every member's sends.
func TestOOOAdmissionIsTheSendAdmission(t *testing.T) {
	h := newOOOHarness(t)
	db := multiGate(t)
	h.p.SetOrgGate(&tenancy.Gate{DB: db})
	applyOrg(t, db, orgA, "active", `{"sendPerHour":1}`)
	applyOrg(t, db, orgB, "active", `{}`)
	applyOrg(t, db, orgC, "suspended", `{}`)
	ctx := context.Background()
	for user, org := range map[string]string{"a1": orgA, "a2": orgA, "b1": orgB, "c1": orgC} {
		if err := tenancy.BindUser(ctx, db, user, org); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if _, err := h.p.globalStore.AdmitSend(ctx, "a2-earlier", "a2", 1, 20, 100, now.Unix()); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{"a1": "quota", "b1": "", "c1": "org_not_served"} {
		u := users.User{ID: user, OrgID: map[string]string{"a1": orgA, "b1": orgB, "c1": orgC}[user]}
		if got := h.p.admitOOO(ctx, u, "k-"+user, "alice@example.com", now, h.p.currentConfig().SendQuota); got != want {
			t.Errorf("%s: %q, want %q", user, got, want)
		}
	}
	if m, _, err := h.p.globalStore.OrgSendUsage(ctx, []string{"a1"}, now.Unix()); err != nil || m != 0 {
		t.Fatalf("the refused reply was charged: %d %v", m, err)
	}
}

func TestOOOTrialExternalAdmission(t *testing.T) {
	h := newOOOHarness(t)
	db := multiGate(t)
	h.p.SetOrgGate(&tenancy.Gate{DB: db})
	now, ctx := time.Now(), context.Background()
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Enabled: true, Revision: 1}, now); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.SetSendDomains(ctx, db, []string{"krotri.test"}, now); err != nil {
		t.Fatal(err)
	}
	u := users.User{ID: "a1", OrgID: orgA}
	if got := h.p.admitOOO(ctx, u, "trial", "outside@other.test", now, h.p.currentConfig().SendQuota); got != "external_send_blocked" {
		t.Fatalf("trial OOO: %s", got)
	}
	if got := h.p.admitOOO(ctx, u, "internal", "member@krotri.test", now, h.p.currentConfig().SendQuota); got != "" {
		t.Fatalf("Krotri OOO: %s", got)
	}
}

const (
	orgA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	orgB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	orgC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)
