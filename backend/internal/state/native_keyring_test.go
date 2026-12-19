package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// The flow table refuses at its cap instead of evicting, frees expired rows, consumes a flow
// once, and stores nothing about the client's address.
func TestNativeFlowCreateConsumeAndCap(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t.Cleanup(func() { NativeFlowMaxRowsForTest.Store(0) })
	NativeFlowMaxRowsForTest.Store(25)

	ctx := context.Background()
	base := time.Unix(1_700_000_000, 0).UTC()
	mkFlow := func(id string, createdAt time.Time) NativeFlow {
		return NativeFlow{
			State:         id,
			Nonce:         "n-" + id,
			CodeChallenge: "c-" + id,
			KeyringPKHash: "h-" + id,
			RedirectURI:   "https://mail.example.test/auth/android/callback",
			CreatedAt:     createdAt.Unix(),
			ExpiresAt:     createdAt.Add(NativeFlowTTL).Unix(),
		}
	}
	for i := range 25 {
		if err := st.CreateNativeFlow(ctx, mkFlow(fmt.Sprintf("f-%02d", i), base), base, true); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	if err := st.CreateNativeFlow(ctx, mkFlow("over", base), base, true); !errors.Is(err, ErrNativeFlowsFull) {
		t.Fatalf("at cap: %v, want ErrNativeFlowsFull", err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sso_native_flows`).Scan(&n); err != nil || n != 25 {
		t.Fatalf("rows after refusal = %d (%v); nothing may be evicted", n, err)
	}
	got, err := st.ConsumeNativeFlow(ctx, "f-00", base)
	if err != nil || got.State != "f-00" || got.KeyringPKHash != "h-f-00" {
		t.Fatalf("consume: %+v %v", got, err)
	}
	if _, err := st.ConsumeNativeFlow(ctx, "f-00", base); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("replay: %v, want ErrNoRows", err)
	}
	// Once the TTL passes, the expired rows go and new flows fit again.
	later := base.Add(NativeFlowTTL)
	if err := st.CreateNativeFlow(ctx, mkFlow("after-expiry", later), later, true); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sso_native_flows`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows after expiry = %d (%v), want 1", n, err)
	}
	var stored int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sso_native_flows WHERE prefix_leaf <> '' OR prefix_mid <> '' OR prefix_agg <> ''`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("%d rows hold an address prefix (%v)", stored, err)
	}

}

// A row an older version wrote with its prefixes is blanked at upgrade, and once upgraded the
// table refuses any write that would put a prefix back (an older replica still running in a
// rolling deploy): its insert fails, as does an update, and nothing about the address persists.
func TestNativeFlowsRefuseLegacyPrefixes(t *testing.T) {
	dir := t.TempDir()
	const legacy = `INSERT INTO sso_native_flows(state,nonce,code_challenge,keyring_pk_hash,redirect_uri,prefix_leaf,prefix_mid,prefix_agg,created_at,expires_at)
		VALUES('legacy','n','c','h','r','v4:198.51.100.7/32','v4:198.51.100.0/24','v4:198.51.100.0/24',1,9999999999)`
	if dbbackend.Postgres() {
		old := pgSchema
		for _, line := range []string{
			"ALTER TABLE sso_native_flows DROP CONSTRAINT IF EXISTS sso_native_flows_no_prefix;\n",
			"ALTER TABLE sso_native_flows ADD CONSTRAINT sso_native_flows_no_prefix CHECK (prefix_leaf = '' AND prefix_mid = '' AND prefix_agg = '') NOT VALID;\n",
			"UPDATE sso_native_flows SET prefix_leaf = '', prefix_mid = '', prefix_agg = '' WHERE prefix_leaf <> '' OR prefix_mid <> '' OR prefix_agg <> '';\n",
		} {
			if !strings.Contains(old, line) {
				t.Fatalf("pgSchema no longer holds %q", line)
			}
			old = strings.Replace(old, line, "", 1)
		}
		db, err := dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: Kind, DDL: old, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(legacy); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		st, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TRIGGER sso_native_flows_no_prefix_insert; DROP TRIGGER sso_native_flows_no_prefix_update`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(legacy); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	prefixed := func() int {
		t.Helper()
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sso_native_flows WHERE prefix_leaf <> '' OR prefix_mid <> '' OR prefix_agg <> ''`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := prefixed(); n != 0 {
		t.Fatalf("upgrade left %d legacy prefixes", n)
	}
	if _, err := st.db.Exec(strings.Replace(legacy, "'legacy'", "'old-writer'", 1)); err == nil {
		t.Fatal("an old-style insert with prefixes was accepted")
	}
	if _, err := st.db.Exec(`UPDATE sso_native_flows SET prefix_leaf = 'v4:198.51.100.7/32' WHERE state = 'legacy'`); err == nil {
		t.Fatal("an update writing a prefix was accepted")
	}
	var rows int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sso_native_flows`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("rows = %d (%v), want only the blanked legacy row", rows, err)
	}
	if n := prefixed(); n != 0 {
		t.Fatalf("%d rows hold a prefix after old-style writes", n)
	}
}

// Expired flows are deleted by the sweep without another start.
func TestPruneExpiredNativeFlows(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	base := time.Unix(1_700_000_000, 0).UTC()
	for i, at := range []time.Time{base, base.Add(time.Minute)} {
		f := NativeFlow{State: fmt.Sprintf("s-%d", i), Nonce: "n", CodeChallenge: "c", KeyringPKHash: "h", RedirectURI: "r", CreatedAt: at.Unix(), ExpiresAt: at.Add(NativeFlowTTL).Unix()}
		if err := st.CreateNativeFlow(ctx, f, at, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PruneExpiredNativeFlows(ctx, base.Add(NativeFlowTTL)); err != nil {
		t.Fatal(err)
	}
	var left []string
	rows, err := st.db.Query(`SELECT state FROM sso_native_flows`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		left = append(left, s)
	}
	if err := rows.Close(); err != nil || len(left) != 1 || left[0] != "s-1" {
		t.Fatalf("after the sweep: %v (%v), want only the unexpired s-1", left, err)
	}
}

// The last fifth of the table is held for light aggregates: a heavy caller is refused there,
// a light one still fits, and nothing is evicted either way.
func TestNativeFlowReserve(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	t.Cleanup(func() { NativeFlowMaxRowsForTest.Store(0) })
	NativeFlowMaxRowsForTest.Store(10)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	create := func(id string, light bool) error {
		return st.CreateNativeFlow(ctx, NativeFlow{State: id, Nonce: "n", CodeChallenge: "c", KeyringPKHash: "h", RedirectURI: "r", CreatedAt: now.Unix(), ExpiresAt: now.Add(NativeFlowTTL).Unix()}, now, light)
	}
	for i := range 8 {
		if err := create(fmt.Sprintf("heavy-%d", i), false); err != nil {
			t.Fatalf("heavy %d below the reserve: %v", i, err)
		}
	}
	if err := create("heavy-reserve", false); !errors.Is(err, ErrNativeFlowsFull) {
		t.Fatalf("heavy caller in the reserve: %v, want ErrNativeFlowsFull", err)
	}
	for i := range 2 {
		if err := create(fmt.Sprintf("light-%d", i), true); err != nil {
			t.Fatalf("light %d in the reserve: %v", i, err)
		}
	}
	if err := create("light-over", true); !errors.Is(err, ErrNativeFlowsFull) {
		t.Fatalf("light caller past the cap: %v", err)
	}
	if agg, light := NativeFlowQuotas(); agg != 1 || light != 1 {
		t.Fatalf("quotas at a cap of 10: aggregate %d light %d", agg, light)
	}
}

func TestNativeDevicePushRefreshPreservesSSOAndConditionalRenew(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Unix(1_700_000_000, 0).UTC()
	exp := now.Add(HostedNativeDeviceIdleTTL).Unix()
	hard := now.Add(HostedNativeDeviceHardTTL).Unix()
	dev := NativeDevice{
		DeviceID:      "dev-sso-1",
		BookOrg:       "org-a",
		Platform:      "android",
		PushToken:     "tok-1",
		UserID:        "u1",
		SecretHash:    "sha256:aaa",
		SSOIssuer:     "https://id.krotri.app",
		SSOClientID:   "kypost",
		SSOSubject:    "sub-1",
		SSOSID:        "sid-1",
		SSOIssuedAt:   now.Unix(),
		ExpiresAt:     exp,
		HardExpiresAt: hard,
	}
	if err := st.UpsertNativeDeviceByID(dev); err != nil {
		t.Fatal(err)
	}

	// Ordinary push-token refresh (empty SSOIssuer) must preserve SSO linkage & expiry.
	refresh := NativeDevice{
		DeviceID:   "dev-sso-1",
		Platform:   "android",
		PushToken:  "tok-2",
		UserID:     "u1",
		SecretHash: "sha256:aaa",
	}
	if err := st.UpsertNativeDeviceByID(refresh); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetNativeDevice("dev-sso-1")
	if err != nil || !ok {
		t.Fatalf("GetNativeDeviceStrict: ok=%v err=%v", ok, err)
	}
	if got.BookOrg != "org-a" || got.PushToken != "tok-2" || got.SSOIssuer != dev.SSOIssuer || got.SSOSID != dev.SSOSID || got.ExpiresAt != exp || got.HardExpiresAt != hard {
		t.Fatalf("refresh stripped SSO fields: %+v", got)
	}

	// Conditional renewal succeeds when matching, fails cleanly if secret_hash changed concurrently.
	nextExp := now.Add(HostedNativeDeviceIdleTTL + 10*time.Minute).Unix()
	updated, err := st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:aaa", exp, hard, nextExp)
	if err != nil || !updated {
		t.Fatalf("RenewNativeDeviceExpiry matching: updated=%v err=%v", updated, err)
	}
	stale, err := st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:wrong", nextExp, hard, nextExp+600)
	if err != nil || stale {
		t.Fatalf("RenewNativeDeviceExpiry stale secret: updated=%v err=%v", stale, err)
	}
	stale, err = st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:aaa", nextExp, hard+600, nextExp+600)
	if err != nil || stale {
		t.Fatalf("RenewNativeDeviceExpiry stale hard deadline: updated=%v err=%v", stale, err)
	}
	refresh.SecretHash = "different"
	if err := st.UpsertNativeDeviceByID(refresh); err != nil {
		t.Fatal(err)
	}
	if row, ok, err := st.GetNativeDevice(refresh.DeviceID); err != nil || !ok || row.BookOrg != "" {
		t.Fatal("replacement inherited book access", err)
	}
}

func TestRevokedNativeDeviceTombstoneRetention(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{
		DeviceID:   "dev-rev-1",
		UserID:     "u1",
		SecretHash: "sha256:bbb",
	}, now); err != nil {
		t.Fatal(err)
	}

	// Day 99: still live.
	rec, ok, err := st.GetRevokedNativeDevice(ctx, "dev-rev-1", now.Add(99*24*time.Hour))
	if err != nil || !ok || rec.SecretHash != "sha256:bbb" {
		t.Fatalf("day 99 tombstone: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	// Day 101: lapsed (not returned).
	_, ok, err = st.GetRevokedNativeDevice(ctx, "dev-rev-1", now.Add(101*24*time.Hour))
	if err != nil || ok {
		t.Fatalf("day 101 tombstone should lapse: ok=%v err=%v", ok, err)
	}

	// PurgeUsers removes tombstones for the purged user.
	if err := st.PurgeUsers(ctx, []string{"u1"}); err != nil {
		t.Fatal(err)
	}
	_, ok, err = st.GetRevokedNativeDevice(ctx, "dev-rev-1", now.Add(time.Hour))
	if err != nil || ok {
		t.Fatalf("purged tombstone should be gone: ok=%v err=%v", ok, err)
	}
}

func TestRevokedNativeDeviceTombstoneQuota(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	RevokedNativeDeviceCapsForTest.PerUser.Store(3)
	RevokedNativeDeviceCapsForTest.Total.Store(5)
	t.Cleanup(func() {
		RevokedNativeDeviceCapsForTest.PerUser.Store(0)
		RevokedNativeDeviceCapsForTest.Total.Store(0)
	})
	base := time.Unix(1_700_000_000, 0).UTC()
	record := func(user, dev string, i int) {
		t.Helper()
		at := base.Add(time.Duration(i) * time.Minute)
		if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: dev, UserID: user, SecretHash: "h"}, at); err != nil {
			t.Fatal(err)
		}
	}
	held := func(dev string) bool {
		t.Helper()
		_, ok, err := st.GetRevokedNativeDevice(ctx, dev, base.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	// Per user: the oldest go first, the newest always stays.
	for i := range 5 {
		record("u1", fmt.Sprintf("a%d", i), i)
	}
	for i, want := range []bool{false, false, true, true, true} {
		if got := held(fmt.Sprintf("a%d", i)); got != want {
			t.Fatalf("a%d held=%v want %v", i, got, want)
		}
	}
	// Re-recording a held device grows nothing and evicts nothing.
	record("u1", "a4", 5)
	if !held("a2") || !held("a3") || !held("a4") {
		t.Fatal("rewriting a held tombstone evicted another")
	}

	// Another user is untouched by u1's churn.
	record("u2", "b0", 6)
	record("u2", "b1", 7)
	if !held("a2") || !held("b0") || !held("b1") {
		t.Fatal("per-user cap crossed users")
	}

	// Total: u2 and u3 push past 5 rows; the globally oldest (u1's) go, whoever owns the new row.
	record("u3", "c0", 8)
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM revoked_native_devices`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("rows = %d err=%v, want the total cap 5", n, err)
	}
	if held("a2") || !held("a3") || !held("a4") || !held("c0") {
		t.Fatal("total cap did not evict the oldest first")
	}
	record("u3", "c1", 9)
	if held("a3") || !held("c1") {
		t.Fatal("total cap did not evict the oldest first on the next insert")
	}

	// Lapsed rows go without any new revocation.
	late := base.Add(RevocationTombstoneTTL + time.Hour)
	if err := st.PruneExpiredRevokedNativeDevices(ctx, late); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM revoked_native_devices`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows after prune = %d err=%v, want 0", n, err)
	}
}

func TestPruneExpiredNativeSSODevicesForSlot(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()

	// Fill MaxNativeDevices with 1 legacy device, 2 expired SSO devices (older + newer),
	// and MaxNativeDevices-3 live SSO devices.
	if err := st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "legacy-1", Platform: "android", SecretHash: "sha256:leg",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "sso-expired-old", Platform: "android", SecretHash: "sha256:old",
		SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
		ExpiresAt: now.Add(-48 * time.Hour).Unix(), HardExpiresAt: now.Add(10 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "sso-expired-new", Platform: "android", SecretHash: "sha256:new",
		SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
		ExpiresAt: now.Add(-1 * time.Hour).Unix(), HardExpiresAt: now.Add(10 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxNativeDevices-3; i++ {
		if err := st.UpsertNativeDeviceByID(NativeDevice{
			DeviceID: fmt.Sprintf("sso-live-%d", i), Platform: "android", SecretHash: "sha256:live",
			SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
			ExpiresAt: now.Add(HostedNativeDeviceIdleTTL).Unix(), HardExpiresAt: now.Add(HostedNativeDeviceHardTTL).Unix(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Pruning at cap removes ONLY the oldest expired SSO device, leaving the newer
	// expired SSO device intact so it can still answer session_expired.
	pruned, err := st.PruneExpiredNativeSSODevicesForSlot(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned) != 1 || pruned[0] != "sso-expired-old" {
		t.Fatalf("pruned = %v, want [sso-expired-old]", pruned)
	}
	if _, ok, err := st.GetNativeDevice("sso-expired-new"); err != nil || !ok {
		t.Fatalf("newer expired SSO device should be preserved: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.GetNativeDevice("legacy-1"); err != nil || !ok {
		t.Fatalf("legacy device must never be pruned: ok=%v err=%v", ok, err)
	}

	// Below cap, pruning is a no-op.
	pruned, err = st.PruneExpiredNativeSSODevicesForSlot(now)
	if err != nil || len(pruned) != 0 {
		t.Fatalf("below-cap prune = (%v, %v), want ([], nil)", pruned, err)
	}

	// Re-filling to cap and inserting another live device automatically prunes the
	// remaining expired SSO device inside UpsertNativeDeviceByID.
	if err := st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "sso-live-extra-1", Platform: "android", SecretHash: "sha256:e1",
		SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
		ExpiresAt: now.Add(HostedNativeDeviceIdleTTL).Unix(), HardExpiresAt: now.Add(HostedNativeDeviceHardTTL).Unix(),
	}); err != nil {
		t.Fatalf("insert at cap-1: %v", err)
	}
	if err := st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "sso-live-extra-2", Platform: "android", SecretHash: "sha256:e2",
		SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
		ExpiresAt: now.Add(HostedNativeDeviceIdleTTL).Unix(), HardExpiresAt: now.Add(HostedNativeDeviceHardTTL).Unix(),
	}); err != nil {
		t.Fatalf("insert replacing expired slot: %v", err)
	}
	if _, ok, err := st.GetNativeDevice("sso-expired-new"); err != nil || ok {
		t.Fatalf("second expired SSO device should have been pruned at cap: ok=%v err=%v", ok, err)
	}

	// Now all MaxNativeDevices slots are live/legacy: another insert must return ErrRegistrationLimit.
	err = st.UpsertNativeDeviceByID(NativeDevice{
		DeviceID: "sso-live-overflow", Platform: "android", SecretHash: "sha256:ov",
		SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-1",
		ExpiresAt: now.Add(HostedNativeDeviceIdleTTL).Unix(), HardExpiresAt: now.Add(HostedNativeDeviceHardTTL).Unix(),
	})
	if !errors.Is(err, ErrRegistrationLimit) {
		t.Fatalf("all-live overflow err = %v, want ErrRegistrationLimit", err)
	}
}

// A tombstone flagged RowLive (its device row may still exist) is never evicted by either
// cap; the cap is soft there. Releasing it makes it evictable again.
func TestRevokedNativeDeviceTombstoneQuotaKeepsLiveRows(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	RevokedNativeDeviceCapsForTest.PerUser.Store(3)
	RevokedNativeDeviceCapsForTest.Total.Store(5)
	t.Cleanup(func() {
		RevokedNativeDeviceCapsForTest.PerUser.Store(0)
		RevokedNativeDeviceCapsForTest.Total.Store(0)
	})
	base := time.Unix(1_700_000_000, 0).UTC()
	record := func(user, dev string, i int, live bool) {
		t.Helper()
		at := base.Add(time.Duration(i) * time.Minute)
		if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: dev, UserID: user, SecretHash: "h", RowLive: live}, at); err != nil {
			t.Fatal(err)
		}
	}
	held := func(dev string) bool {
		t.Helper()
		_, ok, err := st.GetRevokedNativeDevice(ctx, dev, base.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	// Per user: the oldest tombstone is live, so newer ones are evicted around it.
	record("u1", "old-live", 0, true)
	for i := 1; i <= 6; i++ {
		record("u1", fmt.Sprintf("n%d", i), i, false)
	}
	if !held("old-live") {
		t.Fatal("per-user cap evicted a tombstone whose row is live")
	}
	if held("n1") || held("n2") || held("n3") || held("n4") || !held("n5") || !held("n6") {
		t.Fatal("per-user cap did not evict the oldest evictable first")
	}

	// Only live tombstones left to evict: the new one is still recorded, the cap is exceeded.
	record("u2", "l1", 7, true)
	record("u2", "l2", 8, true)
	record("u2", "l3", 9, true)
	record("u2", "l4", 10, true)
	for _, d := range []string{"l1", "l2", "l3", "l4"} {
		if !held(d) {
			t.Fatalf("live tombstone %s not recorded or evicted", d)
		}
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM revoked_native_devices WHERE user_id = 'u2'`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("u2 rows = %d err=%v, want 4 (soft cap)", n, err)
	}
	// Total cap (5): u2's inserts already pushed it; the evictable u1 rows went, live rows stay
	// even when the total is exceeded.
	record("u3", "c0", 11, true)
	if held("n5") || held("n6") {
		t.Fatal("total cap kept an evictable tombstone")
	}
	if !held("old-live") || !held("l1") || !held("l4") || !held("c0") {
		t.Fatal("total cap evicted a live tombstone")
	}

	// Once the row delete is confirmed the tombstone is subject to the cap again.
	if err := st.ReleaseRevokedNativeDevice(ctx, "old-live"); err != nil {
		t.Fatal(err)
	}
	record("u1", "n7", 12, false)
	if held("old-live") {
		t.Fatal("released tombstone was not evicted as the oldest")
	}
}
