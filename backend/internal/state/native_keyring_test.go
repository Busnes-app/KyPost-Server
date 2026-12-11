package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestNativePrefixHierarchy(t *testing.T) {
	leaf, mid, agg := NativePrefixHierarchy("203.0.113.42")
	if leaf != "v4:203.0.113.42/32" || mid != "v4:203.0.113.0/24" || agg != "v4:203.0.113.0/24" {
		t.Fatalf("ipv4 hierarchy = (%q, %q, %q)", leaf, mid, agg)
	}
	leaf, mid, agg = NativePrefixHierarchy("::ffff:203.0.113.42")
	if leaf != "v4:203.0.113.42/32" || mid != "v4:203.0.113.0/24" || agg != "v4:203.0.113.0/24" {
		t.Fatalf("v4-mapped ipv6 hierarchy = (%q, %q, %q)", leaf, mid, agg)
	}
	leaf, mid, agg = NativePrefixHierarchy("2001:db8:abcd:1234::9")
	if leaf != "v6:2001:db8:abcd:1234::/64" || mid != "v6:2001:db8:abcd:1200::/56" || agg != "v6:2001:db8:abcd::/48" {
		t.Fatalf("ipv6 hierarchy = (%q, %q, %q)", leaf, mid, agg)
	}
	leaf, mid, agg = NativePrefixHierarchy("not-an-ip")
	if leaf != "unknown:/0" || mid != "unknown:/0" || agg != "unknown:/0" {
		t.Fatalf("invalid ip hierarchy = (%q, %q, %q)", leaf, mid, agg)
	}
}

func TestNativeFlowCreateConsumeAndFairEviction(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t.Cleanup(func() { NativeFlowMaxRowsForTest.Store(0) })
	NativeFlowMaxRowsForTest.Store(25)

	ctx := context.Background()
	base := time.Unix(1_700_000_000, 0).UTC()

	mkFlow := func(id, ip string, createdAt time.Time) NativeFlow {
		l, m, a := NativePrefixHierarchy(ip)
		return NativeFlow{
			State:         id,
			Nonce:         "n-" + id,
			CodeChallenge: "c-" + id,
			KeyringPKHash: "h-" + id,
			RedirectURI:   "https://mail.example.test/auth/android/callback",
			PrefixLeaf:    l,
			PrefixMid:     m,
			PrefixAgg:     a,
			CreatedAt:     createdAt.Unix(),
			ExpiresAt:     createdAt.Add(NativeFlowTTL).Unix(),
		}
	}

	// Fill 21 old rows from one IPv6 /48 across distinct /64s (above /48 fair share of 20).
	for i := range 21 {
		ip := fmt.Sprintf("2001:db8:1111:%x::1", i)
		if err := st.CreateNativeFlow(ctx, mkFlow(fmt.Sprintf("flood-%02d", i), ip, base.Add(-2*time.Minute)), base); err != nil {
			t.Fatalf("seed flood %d: %v", i, err)
		}
	}
	// Fill 4 young rows (<60 s old) from distinct unrelated IPv4 addresses to hit cap=25.
	for i := range 4 {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		if err := st.CreateNativeFlow(ctx, mkFlow(fmt.Sprintf("legit-%02d", i), ip, base.Add(-10*time.Second)), base); err != nil {
			t.Fatalf("seed legit %d: %v", i, err)
		}
	}

	// An unrelated IPv4 caller arrives at cap: must succeed by evicting the oldest over-share
	// row (flood-00), leaving all young legit rows intact.
	if err := st.CreateNativeFlow(ctx, mkFlow("victim-check", "203.0.113.9", base), base); err != nil {
		t.Fatalf("unrelated caller at cap failed: %v", err)
	}
	if _, err := st.ConsumeNativeFlow(ctx, "flood-00", base); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected flood-00 evicted, got err=%v", err)
	}
	got, err := st.ConsumeNativeFlow(ctx, "legit-00", base)
	if err != nil || got.State != "legit-00" {
		t.Fatalf("legit-00 should survive eviction: got=%+v err=%v", got, err)
	}
	// Atomic single-use consume: replay must return sql.ErrNoRows.
	if _, err := st.ConsumeNativeFlow(ctx, "legit-00", base); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected replay ErrNoRows, got %v", err)
	}
}

func TestNativeDevicePushRefreshPreservesSSOAndConditionalRenew(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Unix(1_700_000_000, 0).UTC()
	exp := now.Add(NativeDeviceIdleTTL).Unix()
	hard := now.Add(NativeDeviceHardTTL).Unix()
	dev := NativeDevice{
		DeviceID:      "dev-sso-1",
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
	got, ok, err := st.GetNativeDeviceStrict("dev-sso-1")
	if err != nil || !ok {
		t.Fatalf("GetNativeDeviceStrict: ok=%v err=%v", ok, err)
	}
	if got.PushToken != "tok-2" || got.SSOIssuer != dev.SSOIssuer || got.SSOSID != dev.SSOSID || got.ExpiresAt != exp || got.HardExpiresAt != hard {
		t.Fatalf("refresh stripped SSO fields: %+v", got)
	}

	// Conditional renewal succeeds when matching, fails cleanly if secret_hash changed concurrently.
	nextExp := now.Add(NativeDeviceIdleTTL + 10*time.Minute).Unix()
	updated, err := st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:aaa", exp, hard, nextExp)
	if err != nil || !updated {
		t.Fatalf("RenewNativeDeviceExpiry matching: updated=%v err=%v", updated, err)
	}
	stale, err := st.RenewNativeDeviceExpiry(context.Background(), "dev-sso-1", "sha256:wrong", nextExp, hard, nextExp+600)
	if err != nil || stale {
		t.Fatalf("RenewNativeDeviceExpiry stale secret: updated=%v err=%v", stale, err)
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
