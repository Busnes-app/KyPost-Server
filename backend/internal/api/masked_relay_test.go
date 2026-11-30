package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// testRelayCode is the throwaway relay code of the test servers' cell; tenancy's live table
// stays empty (tenancy.relayCodes).
const testRelayCode = 'q'

func init() {
	relayCode = func(cell string) (byte, bool) {
		if cell == testCell {
			return testRelayCode, true
		}
		return tenancy.RelayCode(cell)
	}
}

var (
	relayShape  = regexp.MustCompile(`^[a-z]+\.[a-z]+\.q[a-z2-7]{6}@relay\.test$`)
	singleShape = regexp.MustCompile(`^[a-z]+\.[a-z]+\.[1-9][0-9]{3}@relay\.test$`)
)

// D3 with the cell's code (MH10 routes on it): the code is the seventh-from-last character,
// outside the 6 random ones, and single mode keeps 4 digits.
func TestMaskedRelayLocalPart(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		a, err := randomMaskedAddress("relay.test", testRelayCode)
		if err != nil || !relayShape.MatchString(a) {
			t.Fatalf("relay address %q: %v", a, err)
		}
		local := a[:strings.IndexByte(a, '@')]
		seen[local[strings.LastIndexByte(local, '.')+2:]] = true
		s, err := randomMaskedAddress("relay.test", 0)
		if err != nil || !singleShape.MatchString(s) {
			t.Fatalf("single-tenant address %q: %v", s, err)
		}
	}
	if len(seen) < 190 {
		t.Fatalf("6 random characters drew only %d distinct tails in 200", len(seen))
	}
}

// Through the route in multi mode: a member's masked address carries its org's cell's code;
// an org of a cell with no code, or of a cell not served, gets no address at all.
func TestMaskedCreateUsesTheOrgsCellCode(t *testing.T) {
	fx, _ := newOrgFixture(t)
	var mu sync.Mutex
	var deniedAddress, deniedTarget, allowedTarget string
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		mu.Lock()
		defer mu.Unlock()
		if check.Org != orgA || len(check.Claims) != 1 || check.Claims[0].Field != "native_address" {
			t.Error("masked claim was not checked as a native address on the caller's org")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if deniedAddress == "" {
			deniedAddress, deniedTarget = check.Claims[0].Value, check.Target
			w.WriteHeader(http.StatusConflict)
			return
		}
		allowedTarget = check.Target
		allowTestName(w, check)
	})
	create := func() (int, string) {
		w := fx.call(fx.a, "POST", "/api/addresses/masked", `{"domain":"example.test"}`, nil)
		var m config.MaskedAddress
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m.Address
	}
	code, address := create()
	if code != 200 || !regexp.MustCompile(`^[a-z]+\.[a-z]+\.q[a-z2-7]{6}@example\.test$`).MatchString(address) {
		t.Fatalf("multi-mode masked address %d %q, want cell %s's code", code, address, testCell)
	}
	mu.Lock()
	if deniedTarget == "" || allowedTarget == "" || deniedTarget == allowedTarget || deniedAddress == address {
		t.Error("the rejected generation was not replaced by a new claim")
	}
	if rejected, err := fx.srv.ssoLifecycle.NativeAddress(deniedAddress); err != nil || rejected.Address != "" {
		t.Errorf("a denied generated alias reached the ledger: %v", err)
	}
	mu.Unlock()
	setRegion := func(region string) {
		t.Helper()
		if _, err := fx.srv.tenancy.Exec(`UPDATE orgs SET home_region=?`, region); err != nil {
			t.Fatal(err)
		}
	}
	// A served cell with no code.
	fx.srv.cells = []string{"nocode-1", testCell}
	setRegion("nocode-1")
	if code, address := create(); code != 503 || address != "" {
		t.Fatalf("cell without a code: %d %q, want 503 and no address", code, address)
	}
	// An org whose cell this deployment does not serve.
	setRegion("elsewhere-1")
	if code, address := create(); code != 503 || address != "" {
		t.Fatalf("cell not served: %d %q, want 503 and no address", code, address)
	}
	if _, err := fx.srv.maskedRelayCode(context.Background(), orgA); !errors.Is(err, tenancy.ErrOrgCell) {
		t.Fatalf("an org outside the served cells: %v", err)
	}
}
