package state

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// insertLegacyNativeFlow writes a row the way a replica older than the sealed start did (with
// the prefix columns empty, as the schema now requires).
func insertLegacyNativeFlow(t *testing.T, st *Store, name string, createdAt, expiresAt time.Time) {
	t.Helper()
	if _, err := st.db.Exec(`INSERT INTO sso_native_flows(state, nonce, code_challenge, keyring_pk_hash, redirect_uri, prefix_leaf, prefix_mid, prefix_agg, created_at, expires_at)
		VALUES(?, 'n', 'c', 'h', 'r', '', '', '', ?, ?)`, name, createdAt.Unix(), expiresAt.Unix()); err != nil {
		t.Fatal(err)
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

// Expired legacy flows are deleted by the sweep.
func TestPruneExpiredNativeFlows(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	base := time.Unix(1_700_000_000, 0).UTC()
	for i, at := range []time.Time{base, base.Add(time.Minute)} {
		insertLegacyNativeFlow(t, st, fmt.Sprintf("s-%d", i), at, at.Add(NativeFlowTTL))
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
	if ok, err := st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:aaa", nextExp, hard-600, nextExp); err != nil || !ok {
		t.Fatalf("RenewNativeDeviceExpiry to an earlier hard deadline: updated=%v err=%v", ok, err)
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

	// Total: u2 and u3 push past 5 rows; the globally oldest (u1's) go for a writer without any of their own.
	record("u3", "c0", 8)
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM revoked_native_devices`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("rows = %d err=%v, want the total cap 5", n, err)
	}
	if held("a2") || !held("a3") || !held("a4") || !held("c0") {
		t.Fatal("total cap did not evict the oldest first")
	}
	record("u4", "d0", 9)
	if held("a3") || !held("c0") || !held("d0") {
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

// Which phones make room on a full account: the sign-ins that expired longest ago, as few as
// needed, never a live phone or one without a sign-in.
func TestExpiredNativeSignInsForSlot(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	device := func(id, issuer string, idle, hard int64) NativeDevice {
		return NativeDevice{DeviceID: id, SSOIssuer: issuer, ExpiresAt: idle, HardExpiresAt: hard}
	}
	special := []NativeDevice{
		device("no sign-in", "", at(-time.Hour), at(-time.Hour)),
		device("newer", "id", at(-time.Hour), at(time.Hour)),
		device("oldest", "id", at(time.Hour), at(-48*time.Hour)), // the hard end counts too
		device("second", "id", at(-24*time.Hour), 0),
		device("now", "id", 0, at(0)),
		device("no time", "id", 0, 0),
	}
	full := func(over int) []NativeDevice {
		devices := slices.Clone(special)
		for i := len(devices); i < MaxNativeDevices+over; i++ {
			devices = append(devices, device(fmt.Sprint("live-", i), "id", at(time.Hour), at(time.Hour)))
		}
		return devices
	}
	for _, c := range []struct {
		over int
		want string
	}{{-1, ""}, {0, "oldest"}, {1, "oldest second"}, {3, "oldest second newer now"}, {4, ""}} {
		var got []string
		for _, dev := range ExpiredNativeSignInsForSlot(full(c.over), now) {
			got = append(got, dev.DeviceID)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%d over the limit: %v, want %q", c.over, got, c.want)
		}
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
	if err := st.ReleaseRevokedNativeDevice(ctx, "old-live", "h"); err != nil {
		t.Fatal(err)
	}
	record("u1", "n7", 12, false)
	if held("old-live") {
		t.Fatal("released tombstone was not evicted as the oldest")
	}
}

// A tombstone whose device row may still be there is all that refuses it: it outlives its
// 100 days, whichever way tombstones are pruned, until the delete is confirmed.
func TestRevokedNativeDeviceOutlivesItsRow(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	base := time.Unix(1_700_000_000, 0).UTC()
	late := base.Add(RevocationTombstoneTTL + time.Hour)
	for id, live := range map[string]bool{"row-left": true, "row-gone": false} {
		if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: id, UserID: "u", SecretHash: "h", RowLive: live}, base); err != nil {
			t.Fatal(err)
		}
	}
	held := func(when, id string, want bool) {
		t.Helper()
		if _, ok, err := st.GetRevokedNativeDevice(t.Context(), id, late); err != nil || ok != want {
			t.Fatalf("%s: %s held %v (%v), want %v", when, id, ok, err, want)
		}
	}
	held("lapsed", "row-left", true)
	held("lapsed", "row-gone", false)
	if err := st.PruneExpiredRevokedNativeDevices(t.Context(), late); err != nil {
		t.Fatal(err)
	}
	held("pruned", "row-left", true)
	if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: "another", UserID: "u", SecretHash: "h"}, late); err != nil {
		t.Fatal(err)
	}
	held("pruned by another removal", "row-left", true)
	if err := st.ReleaseRevokedNativeDevice(t.Context(), "row-left", "h"); err != nil {
		t.Fatal(err)
	}
	held("delete confirmed", "row-left", false)
}

// At the total cap a person's own tombstones make room first, and only then the oldest of
// anybody's: many removals by one never push out what another's phone still has to hear.
func TestRevokedNativeDeviceQuotaTakesTheWritersOwnFirst(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	RevokedNativeDeviceCapsForTest.PerUser.Store(10)
	RevokedNativeDeviceCapsForTest.Total.Store(4)
	t.Cleanup(func() {
		RevokedNativeDeviceCapsForTest.PerUser.Store(0)
		RevokedNativeDeviceCapsForTest.Total.Store(0)
	})
	base := time.Unix(1_700_000_000, 0).UTC()
	left := func(want ...string) {
		t.Helper()
		var got []string
		for _, id := range []string{"quiet-1", "quiet-2", "b-1", "b-2", "b-3", "b-4", "b-5", "new"} {
			if _, ok, err := st.GetRevokedNativeDevice(t.Context(), id, base.Add(time.Hour)); err != nil {
				t.Fatal(err)
			} else if ok {
				got = append(got, id)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("left %q, want %q", got, want)
		}
	}
	for i, d := range []struct{ user, id string }{{"quiet", "quiet-1"}, {"quiet", "quiet-2"}, {"busy", "b-1"}, {"busy", "b-2"}, {"busy", "b-3"}, {"busy", "b-4"}, {"busy", "b-5"}} {
		if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: d.id, UserID: d.user, SecretHash: "h"}, base.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	left("quiet-1", "quiet-2", "b-4", "b-5")
	// Somebody with none of their own: the oldest goes.
	if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: "new", UserID: "third", SecretHash: "h"}, base.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	left("quiet-2", "b-4", "b-5", "new")
}

// A restore's notes leave every removal in place, and room for later ones.
func TestRestoredPhonesNeverPushOutARemoval(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	RevokedNativeDeviceCapsForTest.Total.Store(8)
	t.Cleanup(func() { RevokedNativeDeviceCapsForTest.Total.Store(0) })
	now := time.Now()
	old := now.Add(-24 * time.Hour)
	if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: "removed", UserID: "a", SecretHash: "h"}, old); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"p-1", "p-2", "p-3", "p-4"} {
		if err := st.UpsertNativeDevice(NativeDevice{DeviceID: id, UserID: "b", Platform: "android", SecretHash: "h-" + id, SSOSID: "sid-" + id, SSOIssuedAt: 5}); err != nil {
			t.Fatal(err)
		}
	}
	notes, err := RestoredPhones(t.Context(), st.db, "b", now)
	if err != nil || len(notes) != 4 {
		t.Fatal(notes, err)
	}
	notes = append([]RevokedNativeDevice{{DeviceID: "removed", UserID: "a", SecretHash: "h", RevokedAt: 1, ExpiresAt: now.Add(time.Hour).Unix(), SignInAgain: true}}, notes...)
	if err := st.txContext(t.Context(), func(tx *sql.Tx) error { return KeepRestoredPhones(t.Context(), tx, notes) }); err != nil {
		t.Fatal(err)
	}
	left := func(want int) {
		t.Helper()
		if got, ok, err := st.GetRevokedNativeDevice(t.Context(), "removed", now); err != nil || !ok || got.SignInAgain || got.RevokedAt != old.Unix() {
			t.Fatalf("the removal: %+v %v %v", got, ok, err)
		}
		var n int
		if err := st.db.QueryRow(`SELECT count(*) FROM revoked_native_devices WHERE sign_in_again = 1`).Scan(&n); err != nil || n != want {
			t.Fatalf("%d notes, want %d: %v", n, want, err)
		}
	}
	left(3) // the fourth has no room
	if err := st.RevokeEndedNativeDevices(t.Context(), "b", "sid-other", 0, now); err != nil {
		t.Fatal(err)
	}
	left(3)
	// The phone's sign-in is logged out only after the restore: it hears that all the same.
	if err := st.RevokeEndedNativeDevices(t.Context(), "b", "sid-p-1", 0, now); err != nil {
		t.Fatal(err)
	}
	left(2)
	if err := st.RecordRevokedNativeDevices(t.Context(), []RevokedNativeDevice{{DeviceID: "c-1", UserID: "c", SecretHash: "h"}, {DeviceID: "d-1", UserID: "d", SecretHash: "h"}}, now); err != nil {
		t.Fatal(err)
	}
	left(2)
}

// A phone paired again since its earlier tombstone is known by its present secret after a
// restore, also when the notes have no room left; a removal of this very pairing stays one.
func TestRestoredPhoneIsKnownByItsPresentSecret(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	RevokedNativeDeviceCapsForTest.Total.Store(6)
	t.Cleanup(func() { RevokedNativeDeviceCapsForTest.Total.Store(0) })
	now := time.Now()
	if err := st.RecordRevokedNativeDevices(t.Context(), []RevokedNativeDevice{
		{DeviceID: "noted", UserID: "a", SecretHash: "before", SignInAgain: true, SSOSID: "sid-before"},
		{DeviceID: "removed", UserID: "a", SecretHash: "before", RowLive: true},
		{DeviceID: "same", UserID: "a", SecretHash: "present"},
	}, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"noted", "removed", "same", "no-room"} {
		if err := st.UpsertNativeDevice(NativeDevice{DeviceID: id, UserID: "b", Platform: "android", SecretHash: "present", SSOSID: "sid"}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // a restore may be repeated
		notes, err := RestoredPhones(t.Context(), st.db, "b", now)
		if err != nil || len(notes) != 4 {
			t.Fatal(notes, err)
		}
		notes = append(notes, notes...) // one statement may not write a row twice
		if err := st.txContext(t.Context(), func(tx *sql.Tx) error { return KeepRestoredPhones(t.Context(), tx, notes) }); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"noted", "removed"} {
			if got, ok, err := st.GetRevokedNativeDevice(t.Context(), id, now); err != nil || !ok || got.SecretHash != "present" || got.UserID != "b" || !got.SignInAgain {
				t.Errorf("%s: %+v %v %v", id, got, ok, err)
			}
		}
		if got, ok, err := st.GetRevokedNativeDevice(t.Context(), "same", now); err != nil || !ok || got.SignInAgain || got.UserID != "a" {
			t.Errorf("a removal was softened: %+v %v %v", got, ok, err)
		}
		if got, ok, err := st.GetRevokedNativeDevice(t.Context(), "no-room", now); err != nil || ok {
			t.Errorf("a note past the limit: %+v %v", got, err)
		}
	}
	if live, err := st.RowLiveRevokedNativeDevices(t.Context()); err != nil || len(live) != 0 {
		t.Errorf("rows still held: %+v %v", live, err)
	}
}

// At the cap a device that only has to sign in again makes room before one revoked for good on
// the same day, though its record lapses later.
func TestEndedDevicesAreEvictedBeforeRevokedOnes(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	RevokedNativeDeviceCapsForTest.Total.Store(4)
	t.Cleanup(func() { RevokedNativeDeviceCapsForTest.Total.Store(0) })
	now := time.Unix(1_700_000_000, 0)
	later := now.UTC().Truncate(24 * time.Hour).Add(24*time.Hour + RevocationTombstoneTTL).Unix() // as RestoredPhones
	if err := st.RecordRevokedNativeDevices(t.Context(), []RevokedNativeDevice{
		{DeviceID: "removed-1", UserID: "a", SecretHash: "h"}, {DeviceID: "removed-2", UserID: "b", SecretHash: "h"},
		{DeviceID: "ended-1", UserID: "a", SecretHash: "h", SignInAgain: true, ExpiresAt: later}, {DeviceID: "ended-2", UserID: "b", SecretHash: "h", SignInAgain: true, ExpiresAt: later},
	}, now); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		id   string
		left []string
	}{{"new-1", []string{"removed-1", "removed-2", "ended-2", "new-1"}}, {"new-2", []string{"removed-1", "removed-2", "new-1", "new-2"}}} {
		// Each by a person without a record of their own.
		if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: step.id, UserID: step.id, SecretHash: "h"}, now); err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, id := range []string{"removed-1", "removed-2", "ended-1", "ended-2", "new-1", "new-2"} {
			if _, ok, err := st.GetRevokedNativeDevice(t.Context(), id, now); err != nil {
				t.Fatal(err)
			} else if ok {
				left = append(left, id)
			}
		}
		if !slices.Equal(left, step.left) {
			t.Fatalf("after %s: %q, want %q", step.id, left, step.left)
		}
	}
}

// When the table is full, tombstones that still name an account go first, oldest first, and
// what an erasure kept goes last.
func TestErasedDevicesAreEvictedLast(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	RevokedNativeDeviceCapsForTest.Total.Store(3)
	t.Cleanup(func() { RevokedNativeDeviceCapsForTest.Total.Store(0) })
	ctx, now := t.Context(), time.Now()
	record := func(id, user string, at time.Time) {
		t.Helper()
		if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: id, UserID: user, SecretHash: "sha256:" + id}, at); err != nil {
			t.Fatal(err)
		}
	}
	left := func(when string, erased bool, want ...string) {
		t.Helper()
		if ok, err := st.NativeDeviceErased(ctx, "sha256:gone", now); err != nil || ok != erased {
			t.Fatalf("%s: erased account's phone known %v (%v), want %v", when, ok, err, erased)
		}
		for _, id := range want {
			if _, ok, err := st.GetRevokedNativeDevice(ctx, id, now); err != nil || !ok {
				t.Fatalf("%s: %s is gone (%v)", when, id, err)
			}
		}
	}
	record("gone", "erased-user", now.Add(-48*time.Hour))
	if err := st.PurgeUsers(ctx, []string{"erased-user"}); err != nil {
		t.Fatal(err)
	}
	record("a", "a", now)
	record("b", "b", now)
	left("full", true, "a", "b")
	record("c", "c", now.Add(time.Second))
	left("one over", true, "b", "c")
	for _, id := range []string{"b", "c"} { // rows that may not go
		if _, err := st.db.Exec(`UPDATE revoked_native_devices SET row_live = 1 WHERE device_id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
	record("d", "d", now)
	left("nothing else can go", false, "b", "c", "d")
}

// What an erasure keeps names only the day, and lasts at least the full 100 days however late
// on that day it was.
func TestErasedDevicesLastTheirFullTime(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, day := t.Context(), time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	for hash, at := range map[string]time.Time{"sha256:early": day, "sha256:late": day.Add(24*time.Hour - time.Minute)} {
		if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: hash, UserID: "u", SecretHash: hash}, at); err != nil {
			t.Fatal(err)
		}
		if err := st.tx(func(tx *sql.Tx) error { return keepErasedDevices(ctx, tx, "u", at) }); err != nil {
			t.Fatal(err)
		}
		for after, want := range map[time.Duration]bool{RevocationTombstoneTTL - time.Second: true, RevocationTombstoneTTL + 24*time.Hour: false} {
			if got, err := st.NativeDeviceErased(ctx, hash, at.Add(after)); err != nil || got != want {
				t.Errorf("%s: known %v after the erasure: %v (%v), want %v", hash, after, got, err, want)
			}
		}
		var kept int64
		if err := st.db.QueryRow(`SELECT revoked_at FROM revoked_native_devices WHERE device_id = ?`, erasedDevicePrefix+hash).Scan(&kept); err != nil || kept != day.Unix() {
			t.Errorf("%s: stored time %d (%v), want only the day %d", hash, kept, err, day.Unix())
		}
	}
}

// Without a sign-in ID, a logout covers what was signed in up to its time. That is compared with
// the sign-in's own time, since both come from the identity provider: this server's clock, which
// says when the device ended here, may run ahead or behind. A record from before the sign-in's
// time was kept has only that one.
func TestRevokeEndedNativeDevicesComparesOneClock(t *testing.T) {
	signedIn := time.Unix(1_700_000_000, 0)
	for _, c := range []struct {
		name          string
		clock, logout time.Duration
		revoked       string
	}{
		{"clocks agree", time.Second, 2 * time.Second, "known old"},
		{"this clock 10 s ahead", 10 * time.Second, time.Second, "known"},
		{"this clock 15 s behind, a late logout", -15 * time.Second, -5 * time.Second, "old"},
		{"the same second", 0, 0, "known old"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			record := func(id string, issued int64) {
				t.Helper()
				if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: id, UserID: "u", SecretHash: "h", SignInAgain: true, SSOIssuedAt: issued}, signedIn.Add(c.clock)); err != nil {
					t.Fatal(err)
				}
			}
			record("known", signedIn.Add(-time.Hour).Unix()) // its next sign-in is what counts
			record("known", signedIn.Unix())
			record("old", 0)
			if err := st.RevokeEndedNativeDevices(t.Context(), "u", "", signedIn.Add(c.logout).Unix(), signedIn); err != nil {
				t.Fatal(err)
			}
			var revoked []string
			for _, id := range []string{"known", "old"} {
				got, ok, err := st.GetRevokedNativeDevice(t.Context(), id, signedIn)
				if err != nil || !ok {
					t.Fatal(id, ok, err)
				}
				if !got.SignInAgain {
					revoked = append(revoked, id)
				}
			}
			if got := strings.Join(revoked, " "); got != c.revoked {
				t.Errorf("revoked %q, want %q", got, c.revoked)
			}
		})
	}
}

// Restarting the ended devices of one person leaves their answer, a revoked device and everybody
// else's as they are.
func TestRestartEndedNativeDevices(t *testing.T) {
	const day = 24 * time.Hour
	ended := time.Unix(1_700_000_000, 0)
	late := ended.Add(98 * day)
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, d := range []RevokedNativeDevice{{DeviceID: "ended", UserID: "u", SignInAgain: true}, {DeviceID: "revoked", UserID: "u"}, {DeviceID: "somebody", UserID: "v", SignInAgain: true}} {
		d.SecretHash = "h"
		if err := st.RecordRevokedNativeDevice(t.Context(), d, ended); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RestartEndedNativeDevices(t.Context(), "u", late); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]time.Time{"ended": late.Add(100 * day), "revoked": ended.Add(100 * day), "somebody": ended.Add(100 * day)} {
		got, ok, err := st.GetRevokedNativeDevice(t.Context(), id, late)
		if err != nil || !ok || got.SignInAgain != (id != "revoked") || got.ExpiresAt != want.Unix() {
			t.Errorf("%s: %+v %v %v, want it kept until %d", id, got, ok, err, want.Unix())
		}
	}
}

// On a full table a record that started again is not the oldest: it goes by when it lapses.
func TestRestartedRecordOutlivesTheQuota(t *testing.T) {
	for name, c := range map[string]struct {
		perUser, total int64
		filler         string
	}{"one person's": {3, 100, "u"}, "all": {100, 3, "v"}} {
		t.Run(name, func(t *testing.T) {
			st, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			RevokedNativeDeviceCapsForTest.PerUser.Store(c.perUser)
			RevokedNativeDeviceCapsForTest.Total.Store(c.total)
			t.Cleanup(func() {
				RevokedNativeDeviceCapsForTest.PerUser.Store(0)
				RevokedNativeDeviceCapsForTest.Total.Store(0)
			})
			start := time.Unix(1_700_000_000, 0)
			at := func(day int) time.Time { return start.Add(time.Duration(day) * 24 * time.Hour) }
			record := func(user, id string, day int, again bool) {
				t.Helper()
				if err := st.RecordRevokedNativeDevice(t.Context(), RevokedNativeDevice{DeviceID: id, UserID: user, SecretHash: "h", SignInAgain: again}, at(day)); err != nil {
					t.Fatal(err)
				}
			}
			record("u", "ended", 0, true)
			record(c.filler, "one", 1, false)
			record(c.filler, "two", 2, false)
			if err := st.RestartEndedNativeDevices(t.Context(), "u", at(3)); err != nil {
				t.Fatal(err)
			}
			record("w", "somebody", 4, false)
			record(c.filler, "three", 5, false)
			for id, want := range map[string]bool{"ended": true, "one": false, "three": true} {
				if _, ok, err := st.GetRevokedNativeDevice(t.Context(), id, at(6)); err != nil || ok != want {
					t.Errorf("%s: held=%v err=%v, want %v", id, ok, err, want)
				}
			}
		})
	}
}

// A sign-in that had only ended is revoked up to 97 days later: every device of it, no other
// device, and from then on for another 100 days.
func TestRevokeEndedNativeDevices(t *testing.T) {
	const day = 24 * time.Hour
	ended := time.Unix(1_700_000_000, 0)
	late := ended.Add(97 * day)
	for _, c := range []struct {
		name, sid string
		issued    time.Time
		revoked   string
	}{
		{"one sign-in", "sid-1", late, "again lost twin"},
		{"an unknown sign-in", "sid-9", late, ""},
		{"all of them", "", ended, "again lost none other twin"},
		{"all of them, asked for before they ended", "", ended.Add(-time.Second), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			ctx := t.Context()
			record := func(id, user, sid string) {
				t.Helper()
				if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: id, UserID: user, SecretHash: "h-" + sid, SignInAgain: true, SSOSID: sid}, ended); err != nil {
					t.Fatal(err)
				}
			}
			record("lost", "u", "sid-1")
			record("twin", "u", "sid-1")
			record("again", "u", "sid-0") // its next sign-in is what counts
			record("again", "u", "sid-1")
			record("other", "u", "sid-2")
			record("none", "u", "")
			record("somebody", "v", "sid-1")
			if err := st.RevokeEndedNativeDevices(ctx, "u", c.sid, c.issued.Unix(), late); err != nil {
				t.Fatal(err)
			}
			var revoked []string
			for _, id := range []string{"again", "lost", "none", "other", "somebody", "twin"} {
				got, ok, err := st.GetRevokedNativeDevice(ctx, id, late)
				if err != nil || !ok {
					t.Fatal(id, ok, err)
				}
				until := ended.Add(100 * day)
				if !got.SignInAgain {
					revoked, until = append(revoked, id), late.Add(100*day)
				}
				if got.ExpiresAt != until.Unix() {
					t.Errorf("%s is kept until %d, want %d", id, got.ExpiresAt, until.Unix())
				}
			}
			if got := strings.Join(revoked, " "); got != c.revoked {
				t.Errorf("revoked %q, want %q", got, c.revoked)
			}
		})
	}
}

// A device whose sign-in ended may later be revoked for good, never the other way round by
// another ending of the same device; a tombstone from before the distinction counts as revoked.
func TestRevokedNativeDeviceNeverBecomesSignInAgain(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, now := context.Background(), time.Now()
	record := func(signInAgain bool) {
		t.Helper()
		if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: "d", UserID: "u", SecretHash: "h", SignInAgain: signInAgain}, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct{ write, want bool }{{true, true}, {true, true}, {false, false}, {true, false}} {
		record(step.write)
		if got, ok, err := st.GetRevokedNativeDevice(ctx, "d", now); err != nil || !ok || got.SignInAgain != step.want {
			t.Fatalf("after writing %v: %+v %v %v, want %v", step.write, got, ok, err, step.want)
		}
	}
	// Paired again under its ID it has another secret, and an ending of its own.
	if err := st.RecordRevokedNativeDevice(ctx, RevokedNativeDevice{DeviceID: "d", UserID: "u", SecretHash: "h2", SignInAgain: true}, now); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := st.GetRevokedNativeDevice(ctx, "d", now); err != nil || !ok || got.SecretHash != "h2" || !got.SignInAgain {
		t.Fatalf("paired again: %+v %v %v", got, ok, err)
	}
	if _, err := st.db.Exec(`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at) VALUES('old', 'u', 'h', 1, ?)`, now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := st.GetRevokedNativeDevice(ctx, "old", now); err != nil || !ok || got.SignInAgain {
		t.Fatalf("an older tombstone: %+v %v %v", got, ok, err)
	}
}
