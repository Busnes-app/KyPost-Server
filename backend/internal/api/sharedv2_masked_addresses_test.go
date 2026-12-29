//go:build linux

package api

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

type maskedMove struct {
	*ruleFixture
	e *sharedv2test.Env
}

func newMaskedMove(t *testing.T) *maskedMove {
	t.Helper()
	e, fx := newSharedRuleFixture(t)
	namePolicyFixture(t, fx.srv, allowTestName)
	return &maskedMove{fx, e}
}

func (x *maskedMove) make(m orgMember, body string) string {
	x.t.Helper()
	return x.created(m, "/api/addresses/masked", body, "address")
}

func (x *maskedMove) list(m orgMember) []config.MaskedAddress {
	x.t.Helper()
	return maskedView(x.t, x.call(m, http.MethodGet, "/api/addresses", "", nil)).Masked
}

// document is m's settings document: whether it points to the table, and its own list.
func (x *maskedMove) document(m orgMember) (bool, []config.MaskedAddress) {
	x.t.Helper()
	st, _, err := config.LoadUserSettingsForSave(x.srv.userSettingsPath(m.ID))
	check(x.orgFixture, err)
	return st.MaskedInTable, st.KeptMasked()
}

func (x *maskedMove) revision(m orgMember) int64 {
	x.t.Helper()
	return x.e.Int(x.t, `SELECT revision FROM kypost_volumes.documents WHERE path = 'users/' || $1 || '/config.yaml'`, m.ID)
}

func (x *maskedMove) rows(m orgMember) int64 {
	x.t.Helper()
	return x.e.Int(x.t, `SELECT count(*) FROM kypost_user_state.masked_addresses WHERE org_id = $1 AND scope_id = $2`, m.OrgID, m.ID)
}

// olderWrites is an older release's write of m's settings: list, and no word of the table.
func (x *maskedMove) olderWrites(m orgMember, list []config.MaskedAddress) {
	x.t.Helper()
	check(x.orgFixture, config.UpdateUserSettings(x.srv.userSettingsPath(m.ID), func(st *config.UserSettings) error {
		st.MaskedInTable, st.MaskedAddresses = false, list
		return nil
	}))
}

// before puts m back to how an older release left it: the list in the settings, no rows.
func (x *maskedMove) before(m orgMember) []config.MaskedAddress {
	x.t.Helper()
	list := x.list(m)
	x.olderWrites(m, list)
	for _, q := range []string{`DELETE FROM kypost_user_state.masked_addresses WHERE org_id = $1 AND scope_id = $2`,
		`DELETE FROM kypost_user_state.scope_meta WHERE org_id = $1 AND scope_id = $2 AND key = 'masked_addresses_moved'`} {
		_, err := x.e.Super.Exec(x.t.Context(), q, m.OrgID, m.ID)
		check(x.orgFixture, err)
	}
	return list
}

func (x *maskedMove) want(m orgMember, what string, want []config.MaskedAddress) {
	x.t.Helper()
	if got := x.list(m); !slices.Equal(got, want) {
		x.t.Fatalf("%s: %+v, want %+v", what, got, want)
	}
	st, err := config.LoadUserSettings(x.srv.userSettingsPath(m.ID)) // what the mail paths read
	check(x.orgFixture, err)
	for _, w := range want {
		if got, ok := st.Masked(w.Address); !ok || got.State != w.State || got.ExpiresAt != w.ExpiresAt {
			x.t.Fatalf("%s: mail sees %+v, %v; want %+v", what, got, ok, w)
		}
	}
	if len(st.MaskedAddresses) != len(want) {
		x.t.Fatalf("%s: mail sees %d addresses, want %d", what, len(st.MaskedAddresses), len(want))
	}
}

// An account's masked addresses move from its settings to the table with everything they had,
// once, and only its own; the list in the settings stays as it was then.
func TestMaskedAddressesMoveToTheirTable(t *testing.T) {
	x := newMaskedMove(t)
	first := x.make(x.a, `{"domain":"example.test","note":"the book shop"}`)
	second := x.make(x.a, `{"domain":"example.test","expires":"7d"}`)
	third := x.make(x.a, `{"domain":"example.test"}`)
	theirs := x.make(x.b, `{"domain":"example.test","note":"theirs"}`)
	list, listB := x.before(x.a), x.before(x.b)
	at := func(l []config.MaskedAddress, address string) *config.MaskedAddress {
		return &l[slices.IndexFunc(l, func(m config.MaskedAddress) bool { return m.Address == address })]
	}
	if len(list) != 3 || at(list, first).Note != "the book shop" || at(list, second).ExpiresAt == 0 {
		t.Fatalf("the fixture: %+v", list)
	}
	x.want(x.a, "before the move", list)
	if in, _ := x.document(x.a); in || x.rows(x.a) != 0 {
		t.Fatal("reading moved the addresses")
	}

	change := func(m orgMember, method, address, body string, code int) {
		t.Helper()
		if w := x.call(m, method, "/api/addresses/masked/"+address, body, nil); w.Code != code {
			t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body)
		}
	}
	change(x.a, http.MethodPut, third, `{"state":"paused"}`, 200)
	now := slices.Clone(list)
	at(now, third).State = "paused"
	x.want(x.a, "after the move", now)
	if in, kept := x.document(x.a); !in || !slices.Equal(kept, list) || x.rows(x.a) != 3 {
		t.Fatalf("the settings: in the table %v, kept %+v, %d rows", in, kept, x.rows(x.a))
	}
	var note []byte
	if err := x.e.Super.QueryRow(t.Context(), `SELECT note FROM kypost_user_state.masked_addresses WHERE address = $1`, first).Scan(&note); err != nil || len(note) == 0 || bytes.Contains(note, []byte("book")) {
		t.Fatalf("the stored note is %q, %v", note, err)
	}

	// Later changes write no settings, and other settings leave the addresses alone.
	revision := x.revision(x.a)
	change(x.a, http.MethodPut, first, `{"note":"the other shop"}`, 200)
	change(x.a, http.MethodDelete, second, "", 200)
	at(now, first).Note, at(now, second).State = "the other shop", "deleted"
	x.want(x.a, "changed", now)
	if got := x.revision(x.a); got != revision {
		t.Fatalf("changing addresses wrote the settings %d times", got-revision)
	}
	if w := x.call(x.a, http.MethodPut, "/api/addresses/plus", `{"enabled":false}`, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	x.want(x.a, "after another setting", now)

	// The other organisation: nothing moved, nothing seen, nothing to change.
	if in, _ := x.document(x.b); in || x.rows(x.b) != 0 {
		t.Fatal("another account moved too")
	}
	x.want(x.b, "the other organisation", listB)
	change(x.b, http.MethodPut, theirs, `{"state":"paused"}`, 200)
	at(listB, theirs).State = "paused"
	change(x.b, http.MethodPut, first, `{"note":"mine"}`, 404)
	change(x.a, http.MethodDelete, theirs, "", 404)
	x.want(x.b, "the other organisation, moved", listB)
	x.want(x.a, "beside the other organisation", now)
	for address, want := range map[string]bool{first: true, theirs: true, hostedAddress(x.orgFixture, x.a.User, ""): false} {
		if held, err := x.srv.maskedHeld(address); err != nil || held != want {
			t.Fatalf("held as a masked address: %v, %v", held, err)
		}
	}

	// Back on an older release, which goes on from its own list, and forward again: a deleted
	// address stays deleted, what the older release changed counts.
	_, kept := x.document(x.a)
	at(kept, first).State, at(kept, third).State = "paused", "paused"
	x.olderWrites(x.a, kept)
	shown := slices.Clone(kept)
	at(shown, second).State = "paused" // the ledger has it closed
	if got := x.list(x.a); !slices.Equal(got, shown) {
		t.Fatalf("on the older release: %+v, want %+v", got, shown)
	}
	change(x.a, http.MethodPut, third, `{"note":"again"}`, 200)
	back := slices.Clone(kept)
	at(back, second).State, at(back, third).Note = "deleted", "again"
	x.want(x.a, "forward again", back)

	// An address made since the move, which the older release never knew, isn't lost either.
	since := x.make(x.other, `{"domain":"example.test"}`)
	x.olderWrites(x.other, nil)
	x.want(x.other, "unknown to the older release", nil)
	change(x.other, http.MethodPut, since, `{"note":"found"}`, 200)
	if got := x.list(x.other); len(got) != 1 || got[0].Address != since || got[0].Note != "found" {
		t.Fatalf("made since the move: %+v", got)
	}
}

// A move that stopped after the settings and before the rows: the settings' list counts, and
// the next change finishes it.
func TestMaskedAddressMoveStoppedHalfway(t *testing.T) {
	x := newMaskedMove(t)
	address := x.make(x.a, `{"domain":"example.test","note":"kept"}`)
	list := x.before(x.a)
	path := x.srv.userSettingsPath(x.a.ID)
	st, save, err := config.LoadUserSettingsForSave(path)
	check(x.orgFixture, err)
	if !st.MarkMaskedInTable() {
		t.Fatal("the fixture's settings point to the table already")
	}
	check(x.orgFixture, save(st))
	x.want(x.a, "stopped halfway", list)
	if x.rows(x.a) != 0 {
		t.Fatal("rows before the move finished")
	}
	if w := x.call(x.a, http.MethodPut, "/api/addresses/masked/"+address, `{"state":"paused"}`, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	list[0].State = "paused"
	x.want(x.a, "finished", list)
	if x.rows(x.a) != 1 {
		t.Fatalf("%d rows", x.rows(x.a))
	}
}

// The minute pass moves an account that has addresses, once, and leaves one without any alone.
func TestMaskedSweepMoves(t *testing.T) {
	x := newMaskedMove(t)
	x.make(x.a, `{"domain":"example.test"}`)
	expired := x.make(x.a, `{"domain":"example.test","expires":"24h"}`)
	list := x.before(x.a)
	i := slices.IndexFunc(list, func(m config.MaskedAddress) bool { return m.Address == expired })
	list[i].ExpiresAt = 1
	x.olderWrites(x.a, list)
	x.srv.sweepMaskedAddresses(t.Context())
	list[i].State = "deleted"
	x.want(x.a, "after the sweep", list)
	if a, err := x.srv.ssoLifecycle.NativeAddress(expired); err != nil || a.State != "reserved" {
		t.Fatalf("the expired address: %q, %v", a.State, err)
	}
	revision := x.revision(x.a)
	x.srv.sweepMaskedAddresses(t.Context())
	if in, _ := x.document(x.a); !in || x.rows(x.a) != 2 || x.revision(x.a) != revision {
		t.Fatalf("in the table %v, %d rows, %d writes by the second sweep", in, x.rows(x.a), x.revision(x.a)-revision)
	}
	if in, _ := x.document(x.other); in || x.rows(x.other) != 0 {
		t.Fatal("an account without addresses was marked")
	}
}

// Both hourly refusals say what is wrong, and the log counts them without saying whose.
func TestMaskedHourlyRefusals(t *testing.T) {
	x := newMaskedMove(t)
	t.Setenv(config.MaskedCreationsPerHour.Key, "5")
	setOrg(t, x.srv.tenancy, orgA, "active", true, `{"maskedPerOrg":1000}`)
	create := func(m orgMember, want error, detail string) {
		t.Helper()
		x.logs.take()
		w := x.call(m, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil)
		if w.Code != http.StatusTooManyRequests || w.Body.String() != want.Error()+"\n" {
			t.Fatalf("%d %q, want %q", w.Code, w.Body, want)
		}
		found := 0
		for line := range strings.Lines(x.logs.take()) {
			if !strings.Contains(line, "masked address hourly limit reached") {
				continue
			}
			found++
			if !strings.Contains(line, `"`+detail+`"`) || strings.Contains(line, m.ID) || strings.Contains(line, m.OrgID) || strings.Contains(line, "@") {
				t.Errorf("the line: %s", line)
			}
		}
		if found != 1 {
			t.Errorf("%d lines for one refusal", found)
		}
	}
	x.make(x.a, `{"domain":"example.test"}`)
	create(x.other, tenancy.ErrMaskedOrgHour, "organization")
	t.Setenv(config.MaskedCreationsPerHour.Key, "1")
	create(x.b, tenancy.ErrMaskedPlatform, "platform")
	if len(x.list(x.b)) != 0 || x.rows(x.b) != 0 {
		t.Error("a refused address was kept")
	}
}

// setMaskedExpiry changes the end of a masked address in its row, which no request can.
func setMaskedExpiry(t *testing.T, e *sharedv2test.Env, address string, at int64) {
	t.Helper()
	if _, err := e.Super.Exec(t.Context(), "UPDATE kypost_user_state.masked_addresses SET expires_at = $1 WHERE address = $2", at, address); err != nil {
		t.Fatal(err)
	}
}
