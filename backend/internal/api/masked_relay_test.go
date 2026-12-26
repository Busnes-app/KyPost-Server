package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// testRelayCode and testExtendedRelayCode are throwaway relay codes for test cells; the live
// table (tenancy.relayCodes) carries only released launch cells.
const (
	testRelayCode         = "q"
	testExtendedRelayCode = "7q"
)

func init() {
	relayCode = func(cell string) (string, bool) {
		if cell == testCell {
			return testRelayCode, true
		}
		return tenancy.RelayCode(cell)
	}
}

var (
	relayShape    = regexp.MustCompile(`^[a-z]+\.[a-z]+\.q[a-z2-7]{6}@relay\.test$`)
	extRelayShape = regexp.MustCompile(`^[a-z]+\.[a-z]+\.7q[a-z2-7]{6}@relay\.test$`)
	singleShape   = regexp.MustCompile(`^[a-z]+\.[a-z]+\.[1-9][0-9]{3}@relay\.test$`)
)

// D3 with the cell's variable-length code (MH10 routes on it): both 1-char and 7-prefixed
// 2-char codes keep the 6 random base32 characters after the code and round-trip through
// tenancy.ParseRelayCode, invalid codes (including bare "7") are refused, and single mode
// keeps 4 digits.
func TestMaskedRelayLocalPart(t *testing.T) {
	seen, seenExt := map[string]bool{}, map[string]bool{}
	for range 200 {
		a, err := randomMaskedAddress("relay.test", testRelayCode)
		if err != nil || !relayShape.MatchString(a) {
			t.Fatalf("relay address %q: %v", a, err)
		}
		local := a[:strings.IndexByte(a, '@')]
		seg := local[strings.LastIndexByte(local, '.')+1:]
		if got, ok := tenancy.ParseRelayCode(seg); !ok || got != testRelayCode {
			t.Fatalf("round-trip 1-char address %q: ParseRelayCode(%q) = (%q, %v)", a, seg, got, ok)
		}
		seen[seg[len(testRelayCode):]] = true

		ext, err := randomMaskedAddress("relay.test", testExtendedRelayCode)
		if err != nil || !extRelayShape.MatchString(ext) {
			t.Fatalf("extended relay address %q: %v", ext, err)
		}
		extLocal := ext[:strings.IndexByte(ext, '@')]
		extSeg := extLocal[strings.LastIndexByte(extLocal, '.')+1:]
		if got, ok := tenancy.ParseRelayCode(extSeg); !ok || got != testExtendedRelayCode {
			t.Fatalf("round-trip 2-char address %q: ParseRelayCode(%q) = (%q, %v)", ext, extSeg, got, ok)
		}
		seenExt[extSeg[len(testExtendedRelayCode):]] = true

		s, err := randomMaskedAddress("relay.test", "")
		if err != nil || !singleShape.MatchString(s) {
			t.Fatalf("single-tenant address %q: %v", s, err)
		}
	}
	if len(seen) < 190 {
		t.Fatalf("6 random characters (1-char code) drew only %d distinct tails in 200", len(seen))
	}
	if len(seenExt) < 190 {
		t.Fatalf("6 random characters (2-char code) drew only %d distinct tails in 200", len(seenExt))
	}
	// Live cell round trip: eu-central-1 -> "a" -> address -> ParseRelayCode -> RelayCell -> eu-central-1.
	liveCode, ok := tenancy.RelayCode("eu-central-1")
	if !ok || liveCode != "a" {
		t.Fatalf("RelayCode(eu-central-1) = (%q, %v), want (\"a\", true)", liveCode, ok)
	}
	liveAddr, err := randomMaskedAddress("relay.test", liveCode)
	if err != nil {
		t.Fatalf("randomMaskedAddress(eu-central-1): %v", err)
	}
	liveLocal := liveAddr[:strings.IndexByte(liveAddr, '@')]
	parsedCode, ok := tenancy.ParseRelayCode(liveLocal[strings.LastIndexByte(liveLocal, '.')+1:])
	if !ok || parsedCode != liveCode {
		t.Fatalf("live address %q parsed code = (%q, %v), want %q", liveAddr, parsedCode, ok, liveCode)
	}
	if cell, ok := tenancy.RelayCell(parsedCode); !ok || cell != "eu-central-1" {
		t.Fatalf("RelayCell(%q) = (%q, %v), want eu-central-1", parsedCode, cell, ok)
	}
	// Bare '7', reserved '77', and malformed codes cannot generate a relay address.
	for _, bad := range []string{"7", "77", "77a", "aa", "A", "1"} {
		if a, err := randomMaskedAddress("relay.test", bad); err == nil {
			t.Errorf("randomMaskedAddress(%q) = %q, want error", bad, a)
		}
	}
}

// Generated addresses skip KyIdentity's reserved-name check, so their words must stay clear of
// its built-in names: each word alone, and joined as in an address with every region code there
// can be. The names and the comparison are a copy of KyIdentity's internal/store/reserved_match.go
// (reservedDefaults, reservedKeys), and "adm" of its internal/store/staff_names.go. The random
// characters are left out.
func TestMaskedWordsAreNotReserved(t *testing.T) {
	// As KyIdentity compares: no separators, digits read as letters, and "m" as "rn". Its
	// other look-alikes can't occur in these addresses.
	separators, digits := strings.NewReplacer(".", "", "-", ""), strings.NewReplacer("3", "e", "4", "a", "5", "s", "7", "t")
	keys := func(s string) []string {
		s = separators.Replace(s)
		read := digits.Replace(s)
		return []string{s, strings.ReplaceAll(s, "m", "rn"), read, strings.ReplaceAll(read, "m", "rn")}
	}
	whole := map[string]bool{} // reserved as a whole name only
	var anywhere []string      // reserved as a part of a name too
	reserve := func(name string) {
		for _, key := range keys(name) {
			whole[key] = true
		}
	}
	roles := strings.Fields("postmaster abuse hostmaster webmaster security info sales support noc marketing usenet news uucp ftp www " +
		"help helpdesk admin administrator root billing noreply mailer-daemon legal privacy")
	for _, role := range append([]string{"adm"}, roles...) {
		reserve(role)
	}
	for _, brand := range strings.Fields("ky ups dhl irs hmrc") {
		reserve(brand)
		for _, role := range roles {
			reserve(brand + role)
			reserve(role + brand)
		}
	}
	for _, brand := range strings.Fields("microsoft google oracle meta facebook apple visa mastercard paypal stripe fedex krotri zentri busnes kyidentity kysignon kypost kymessage kymessages kycalendar kydrive kynotes kyvault kyguard kypulse kyyard kyverify kysecurity") {
		anywhere = append(anywhere, keys(brand)[:2]...)
	}
	reserved := func(name string) bool {
		for _, key := range keys(name) {
			if whole[key] || slices.ContainsFunc(anywhere, func(brand string) bool { return strings.Contains(key, brand) }) {
				return true
			}
		}
		return false
	}
	for _, name := range []string{"admin", "adm", "ky.support", "mailer-daemon", "calm.visa", "vi.5a", "rneta"} {
		if !reserved(name) {
			t.Fatalf("the copy of KyIdentity's rules misses %q", name)
		}
	}

	var codes []string
	for _, last := range tenancy.RelayAlphabet {
		for _, code := range []string{string(last), string(tenancy.RelayExtendMarker) + string(last)} {
			if tenancy.ValidRelayCode(code) {
				codes = append(codes, code)
			}
		}
	}
	if len(codes) != 62 {
		t.Fatalf("%d region codes, want 62", len(codes))
	}
	for _, word := range slices.Concat(maskedAdjectives, maskedAnimals) {
		if reserved(word) {
			t.Errorf("the word %q is reserved", word)
		}
	}
	for _, adjective := range maskedAdjectives {
		for _, animal := range maskedAnimals {
			for _, code := range append([]string{""}, codes...) {
				if name := adjective + "." + animal + "." + code; reserved(name) {
					t.Errorf("%q is reserved", name)
				}
			}
		}
	}
}

// The name check used to refuse an org that isn't served; maskedRelayCode does it now, also
// when the org changes after the request was let in. Nothing is saved.
func TestMaskedCreateNeedsAServedOrg(t *testing.T) {
	fx, _ := newOrgFixture(t)
	db := fx.srv.tenancy
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{"suspended", func() { setOrg(t, db, orgA, "suspended", true, `{}`) }},
		{"deletion scheduled", func() { setOrg(t, db, orgA, "deletion_scheduled", true, `{}`) }},
		{"deleted", func() { setOrg(t, db, orgA, "deleted", true, `{}`) }},
		{"app off", func() { setOrg(t, db, orgA, "active", false, `{}`) }},
		{"out of date", func() { agePoll(t, db, orgA, tenancy.StaleAfter+time.Minute) }},
		{"missing", func() {
			if _, err := db.Exec(`DELETE FROM orgs WHERE id=?`, orgA); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrg(t, db, orgA, "active", true, `{}`)
			if code, err := fx.srv.maskedRelayCode(t.Context(), orgA); err != nil || code != testRelayCode {
				t.Fatalf("served org: %q, %v", code, err)
			}
			before := must1(fx.srv.ssoLifecycle.NativeAddresses())
			tc.set()
			if code, err := fx.srv.maskedRelayCode(t.Context(), orgA); !errors.Is(err, tenancy.ErrNotServed) || code != "" {
				t.Errorf("code %q, %v; want ErrNotServed", code, err)
			}
			// Past withAuth, as when the org changes while the request runs.
			r := httptest.NewRequest(http.MethodPost, "/api/addresses/masked", strings.NewReader(`{"domain":"example.test"}`))
			r = r.WithContext(context.WithValue(r.Context(), authContextKey{}, AuthContext{UserID: fx.a.ID, OrgID: orgA}))
			w := httptest.NewRecorder()
			fx.srv.handleMaskedCreate(w, r)
			if w.Code != http.StatusServiceUnavailable && w.Code != http.StatusNotFound {
				t.Errorf("handler: %d %s", w.Code, w.Body)
			}
			if w := fx.call(fx.a, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil); w.Code < 400 {
				t.Errorf("route: %d %s", w.Code, w.Body)
			}
			// Switched off after the first check: refused at the write, with no charge.
			setOrg(t, db, orgA, "active", true, `{}`)
			prev, asked := relayCode, false
			relayCode = func(cell string) (string, bool) { asked = true; tc.set(); return prev(cell) }
			t.Cleanup(func() { relayCode = prev })
			r = r.Clone(r.Context())
			r.Body = io.NopCloser(strings.NewReader(`{"domain":"example.test"}`))
			w = httptest.NewRecorder()
			fx.srv.handleMaskedCreate(w, r)
			if !asked || w.Code != http.StatusServiceUnavailable && w.Code != http.StatusNotFound {
				t.Errorf("changed in between: asked %v, %d %s", asked, w.Code, w.Body)
			}
			var charged int
			if err := db.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id=?`, orgA).Scan(&charged); err != nil || charged != 0 {
				t.Errorf("%d charges, %v", charged, err)
			}
			if after := must1(fx.srv.ssoLifecycle.NativeAddresses()); len(after) != len(before) {
				t.Errorf("%d addresses in the ledger, want %d", len(after), len(before))
			}
			if st := must1(config.LoadUserSettings(fx.srv.userSettingsPath(fx.a.ID))); len(st.MaskedAddresses) != 0 {
				t.Errorf("saved %d records", len(st.MaskedAddresses))
			}
			// Switched off after the admission, while the address is being made: no working address.
			setOrg(t, db, orgA, "active", true, `{}`)
			reader := rand.Reader
			t.Cleanup(func() { rand.Reader = reader })
			relayCode = func(cell string) (string, bool) {
				rand.Reader = &onFirstRead{Reader: reader, do: tc.set}
				return prev(cell)
			}
			r = r.Clone(r.Context())
			r.Body = io.NopCloser(strings.NewReader(`{"domain":"example.test"}`))
			w = httptest.NewRecorder()
			fx.srv.handleMaskedCreate(w, r)
			rand.Reader, relayCode = reader, prev
			if w.Code != http.StatusServiceUnavailable && w.Code != http.StatusNotFound {
				t.Errorf("changed after the admission: %d %s", w.Code, w.Body)
			}
			if err := db.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id=?`, orgA).Scan(&charged); err != nil || charged != 1 {
				t.Errorf("%d charges, %v; want the admission's", charged, err)
			}
			st := must1(config.LoadUserSettings(fx.srv.userSettingsPath(fx.a.ID)))
			if len(st.MaskedAddresses) != 1 || st.MaskedAddresses[0].State != "deleted" {
				t.Fatalf("records %+v, want one deleted", st.MaskedAddresses)
			}
			if x := must1(fx.srv.ssoLifecycle.NativeAddress(st.MaskedAddresses[0].Address)); x.State != "reserved" {
				t.Errorf("ledger state %q, want reserved", x.State)
			}
			if err := os.Remove(fx.srv.userSettingsPath(fx.a.ID)); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`DELETE FROM masked_creations`); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The org's cap is the one in force at the admission, not one read before it.
func TestMaskedCreateReadsTheCapAtTheAdmission(t *testing.T) {
	fx, _ := newOrgFixture(t)
	db := fx.srv.tenancy
	for quotas, want := range map[string]string{
		`{"maskedPerOrg":0}`:  "as its plan allows (0 per 24 hours)",
		`{"maskedPerUser":0}`: "masked address limit reached (0)",
		`{"maskedPerDay":0}`:  "too many masked addresses made today (0 per 24 hours)",
	} {
		setOrg(t, db, orgA, "active", true, `{}`)
		prev := relayCode
		relayCode = func(cell string) (string, bool) { setOrg(t, db, orgA, "active", true, quotas); return prev(cell) }
		w := fx.call(fx.a, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil)
		relayCode = prev
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", quotas, w.Code, w.Body)
		}
	}
}

type onFirstRead struct {
	io.Reader
	once sync.Once
	do   func()
}

func (r *onFirstRead) Read(p []byte) (int, error) {
	r.once.Do(r.do)
	return r.Reader.Read(p)
}

// Through the route in multi mode: a member's masked address carries its org's cell's code;
// an org of a cell with no code, or of a cell not served, gets no address at all.
func TestMaskedCreateUsesTheOrgsCellCode(t *testing.T) {
	fx, _ := newOrgFixture(t)
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, _ suiteNameRequest) {
		t.Error("a generated address was sent to the reserved-name check")
		w.WriteHeader(http.StatusBadRequest)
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
	if got, err := fx.srv.ssoLifecycle.NativeAddress(address); err != nil || got.State != "active" {
		t.Fatalf("created address in the ledger: %q, %v", got.State, err)
	}
	setRegion := func(region string) {
		t.Helper()
		if _, err := fx.srv.tenancy.Exec(`UPDATE orgs SET home_region=?`, region); err != nil {
			t.Fatal(err)
		}
	}
	// Extended 2-char relay code through the route: keeps the 6 random chars and round-trips.
	prevRelayCode := relayCode
	relayCode = func(cell string) (string, bool) {
		if cell == testCell {
			return testExtendedRelayCode, true
		}
		return prevRelayCode(cell)
	}
	t.Cleanup(func() { relayCode = prevRelayCode })
	if code, extAddr := create(); code != 200 || !regexp.MustCompile(`^[a-z]+\.[a-z]+\.7q[a-z2-7]{6}@example\.test$`).MatchString(extAddr) {
		t.Fatalf("extended-code masked address %d %q, want cell %s's code %q", code, extAddr, testCell, testExtendedRelayCode)
	} else {
		extLocal := extAddr[:strings.IndexByte(extAddr, '@')]
		if parsed, ok := tenancy.ParseRelayCode(extLocal[strings.LastIndexByte(extLocal, '.')+1:]); !ok || parsed != testExtendedRelayCode {
			t.Fatalf("created extended address %q did not round-trip: (%q, %v)", extAddr, parsed, ok)
		}
	}
	relayCode = prevRelayCode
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
