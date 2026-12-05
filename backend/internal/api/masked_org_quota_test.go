package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// M D7: the per-org masked-address cap comes from the caller's own org's quotas_json,
// holds when members of one org create at once, and another org's larger cap never lifts it.
func TestMaskedOrgQuota(t *testing.T) {
	fx, _ := newOrgFixture(t)
	namePolicyFixture(t, fx.srv, allowTestName)
	db := fx.srv.tenancy
	create := func(m orgMember) (int, string) {
		w := fx.call(m, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil)
		return w.Code, w.Body.String()
	}
	orgCap := func(m orgMember) any {
		v := maskedView(t, fx.call(m, http.MethodGet, "/api/addresses", "", nil))
		if v.MaskedOrgPerDay == nil {
			return nil
		}
		return *v.MaskedOrgPerDay
	}

	// A missing key is the hosted default, and so is an org with no cached row (the staff org).
	if got := orgCap(fx.a); got != int64(tenancy.DefaultMaskedPerOrg) {
		t.Fatalf("default org cap %v, want %d", got, tenancy.DefaultMaskedPerOrg)
	}
	if caps, err := fx.srv.maskedCapsFor(t.Context(), staffOrg); err != nil || caps.live != maskedLimit || caps.perDay != maskedPerDay || caps.orgPerDay == nil || *caps.orgPerDay != tenancy.DefaultMaskedPerOrg {
		t.Fatalf("uncached staff org: %+v %v", caps, err)
	}

	// Two members of A race for A's 3; B's 100 must not help them.
	setOrg(t, db, orgA, "active", true, `{"maskedPerOrg":3}`)
	setOrg(t, db, orgB, "active", true, `{"maskedPerOrg":100}`)
	if got := orgCap(fx.a); got != int64(3) {
		t.Fatalf("A's org cap %v, want 3", got)
	}
	var mu sync.Mutex
	codes := map[int]int{}
	var refusal string
	var wg sync.WaitGroup
	for _, m := range []orgMember{fx.a, fx.other, fx.a, fx.other, fx.a, fx.other} {
		wg.Go(func() {
			code, body := create(m)
			mu.Lock()
			defer mu.Unlock()
			codes[code]++
			if code == http.StatusTooManyRequests {
				refusal = body
			}
		})
	}
	wg.Wait()
	if codes[200] != 3 || codes[429] != 3 {
		t.Fatalf("six concurrent creations under a cap of 3: %v", codes)
	}
	if refusal != "your organisation has made as many masked addresses today as its plan allows (3 per 24 hours); try again later\n" {
		t.Fatalf("org refusal %q", refusal)
	}
	if code, _ := create(fx.other); code != 429 {
		t.Fatalf("A past its cap: %d", code)
	}
	if code, body := create(fx.b); code != 200 {
		t.Fatalf("B refused by A's cap: %d %s", code, body)
	}

	// Raising A's key lets A create again; 0 refuses; the per-member keys apply too.
	setOrg(t, db, orgA, "active", true, `{"maskedPerOrg":4}`)
	if code, body := create(fx.a); code != 200 {
		t.Fatalf("A under a raised cap: %d %s", code, body)
	}
	setOrg(t, db, orgB, "active", true, `{"maskedPerOrg":0}`)
	if code, _ := create(fx.b); code != 429 {
		t.Fatalf("B created under maskedPerOrg 0: %d", code)
	}
	setOrg(t, db, orgB, "active", true, `{"maskedPerUser":1}`)
	if code, body := create(fx.b); code != 429 || !strings.HasPrefix(body, "masked address limit reached (1)") {
		t.Fatalf("B past maskedPerUser 1: %d %s", code, body)
	}
}
