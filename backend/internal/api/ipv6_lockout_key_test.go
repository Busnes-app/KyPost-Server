package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An IPv6 client holds a whole /64 — the smallest allocation a residential ISP
// hands out — and SLAAC privacy extensions already rotate through it unasked.
// limiterAddr folds IPv6 to its /64 so the budget follows the subscriber rather
// than the address, and never returns the address itself or a plain hash of it.
func TestLimiterAddrFoldsPrefixesAndHidesTheAddress(t *testing.T) {
	srv := newTestServer(t)
	key := func(remote string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		return srv.limiterAddr(req)
	}
	v4 := key("203.0.113.7:1")
	if v4 != key("[::ffff:203.0.113.7]:2") {
		t.Error("an IPv4-mapped address spent a second budget for one host")
	}
	first, second, other := key("[2001:db8:aaaa:1::1]:1"), key("[2001:db8:aaaa:1:ffff:ffff:ffff:ffff]:1"), key("[2001:db8:aaaa:2::1]:1")
	if first != second {
		t.Error("addresses in one /64 got different keys: an IPv6 caller resets its budget by rotating inside its prefix")
	}
	if first == other || v4 == first || v4 == key("203.0.113.8:1") {
		t.Error("two subscribers share a key, so a stranger's failures lock you out")
	}
	for _, k := range []string{v4, first, other} {
		if !strings.HasPrefix(k, "iph_") {
			t.Errorf("limiter key %q is not an iphash token", k)
		}
		for _, trace := range []string{"203.0.113", "2001:db8", sha256Hex("203.0.113.7"), sha256Hex("2001:db8:aaaa:1::/64")} {
			if strings.Contains(k, trace) {
				t.Errorf("limiter key %q holds %q", k, trace)
			}
		}
	}
	// A closed hasher fails closed and visibly: one non-empty shared key, never the address.
	srv.closeIPHasher()
	if k := key("203.0.113.7:1"); k != unknownLimiterAddr {
		t.Errorf("limiter key after the hasher closed = %q, want %q", k, unknownLimiterAddr)
	}
}

// The end-to-end shape of the same thing, through a real lockout. Mirrors
// TestDeviceLockoutScopedToClientIP, which proves the IPv4 half; this proves an
// IPv6 attacker cannot walk out of the budget that test establishes.
func TestDeviceLockoutFollowsIPv6PrefixNotAddress(t *testing.T) {
	srv, u := newTestServerWithUser(t)
	deviceID, deviceSecret := pairNativeDevice(t, srv, u.ID, "victim-device")

	// Burn the budget from one address in the prefix.
	for i := 0; i < deviceMaxFailures; i++ {
		req := deviceRequest(deviceID, "wrong-secret")
		req.RemoteAddr = "[2001:db8:aaaa:1::1]:40000"
		srv.deviceAuthFromRequest(req)
	}

	// A different address in the SAME /64 is the same subscriber, one `ip -6 addr
	// add` away, and must not get a fresh budget.
	rotated := deviceRequest(deviceID, deviceSecret)
	rotated.RemoteAddr = "[2001:db8:aaaa:1::99]:40000"
	if _, _, ok, _ := srv.deviceAuthFromRequest(rotated); ok {
		t.Error("an address in the same /64 was not locked out: an IPv6 attacker resets " +
			"every per-IP budget in this package by rotating inside its own prefix")
	}

	// A different /64 is a different subscriber and must be unaffected.
	owner := deviceRequest(deviceID, deviceSecret)
	owner.RemoteAddr = "[2001:db8:aaaa:2::1]:40000"
	if _, _, ok, _ := srv.deviceAuthFromRequest(owner); !ok {
		t.Error("a different /64 is locked out because another prefix burned the budget; " +
			"the fold must not reach past a single subscriber's subnet")
	}
}
