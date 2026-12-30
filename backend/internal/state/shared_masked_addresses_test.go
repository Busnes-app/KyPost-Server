package state_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func masked(address, st string, created int64) config.MaskedAddress {
	return config.MaskedAddress{Address: address, State: st, CreatedAt: created}
}

func wantMasked(t *testing.T, s *state.Store, want ...config.MaskedAddress) {
	t.Helper()
	got, moved, err := s.MaskedAddresses(context.Background())
	if err != nil || !moved || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
		t.Fatalf("addresses %+v, moved %v, %v; want %+v", got, moved, err, want)
	}
}

func TestSharedMaskedAddressesMove(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b, c := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgA", "userB"), openScope(t, e, "orgB", "userC")
	if got, moved, err := a.MaskedAddresses(ctx); err != nil || moved || len(got) != 0 {
		t.Fatalf("before the move: %+v %v %v", got, moved, err)
	}
	one, two, three := masked("one@example.test", "active", 10), masked("two@example.test", "paused", 20), masked("three@example.test", "deleted", 30)
	two.ExpiresAt = 99
	must(t, a.MoveMaskedAddresses(ctx, []config.MaskedAddress{two, three, one}))
	wantMasked(t, a, one, two, three)
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.masked_addresses WHERE changed_at > 0`); n != 0 {
		t.Fatalf("the move itself counts as %d changes", n)
	}

	// Again: an older release resumed a deleted one, paused another, and made one; the table has
	// one more that it never saw.
	four, five := masked("four@example.test", "active", 40), masked("five@example.test", "active", 50)
	must(t, a.SaveMaskedAddresses(ctx, []config.MaskedAddress{one, two, three}, []config.MaskedAddress{one, two, three, four}))
	pausedOne, resumed := one, three
	pausedOne.State, resumed.State = "paused", "active"
	must(t, a.MoveMaskedAddresses(ctx, []config.MaskedAddress{pausedOne, two, resumed, five}))
	wantMasked(t, a, pausedOne, two, three, four, five)

	// Paused as it was moved and resumed by the older release: active. Paused here since: paused,
	// unless the older release deleted it. The merge can be repeated.
	d := openScope(t, e, "orgA", "userD")
	list := []config.MaskedAddress{masked("p@example.test", "paused", 1), masked("q@example.test", "active", 2), masked("r@example.test", "active", 3)}
	must(t, d.MoveMaskedAddresses(ctx, list))
	since := slices.Clone(list)
	since[1].State, since[2].State = "paused", "paused"
	must(t, d.SaveMaskedAddresses(ctx, list, since))
	older := slices.Clone(list)
	older[0].State, older[2].State = "active", "deleted"
	merged := slices.Clone(older)
	merged[1].State = "paused"
	for range 2 {
		must(t, d.MoveMaskedAddresses(ctx, older))
		wantMasked(t, d, merged...)
	}

	// Another member and another organisation have none of it, and none is an answer too.
	for _, s := range []*state.Store{b, c} {
		if got, moved, err := s.MaskedAddresses(ctx); err != nil || moved || len(got) != 0 {
			t.Fatalf("someone else: %+v %v %v", got, moved, err)
		}
		must(t, s.MoveMaskedAddresses(ctx, nil))
		wantMasked(t, s)
	}
	must(t, c.SaveMaskedAddresses(ctx, nil, []config.MaskedAddress{one}))
	if err := c.SaveMaskedAddresses(ctx, []config.MaskedAddress{one, two}, []config.MaskedAddress{one}); !errors.Is(err, vol.ErrStale) {
		t.Fatalf("removing another organisation's address: %v", err)
	}
	wantMasked(t, c, one)
	wantMasked(t, a, pausedOne, two, three, four, five)
}

func TestSharedMaskedAddressesSave(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := openScope(t, e, "orgA", "userA")
	one, two, three := masked("one@example.test", "active", 10), masked("two@example.test", "active", 20), masked("three@example.test", "active", 30)
	was := []config.MaskedAddress{one, two}
	must(t, s.MoveMaskedAddresses(ctx, was))
	must(t, s.SaveMaskedAddresses(ctx, was, was))
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.masked_addresses WHERE changed_at > 0`); n != 0 {
		t.Fatalf("saving nothing new changed %d rows", n)
	}
	paused := one
	paused.State = "paused"
	must(t, s.SaveMaskedAddresses(ctx, was, []config.MaskedAddress{paused, three}))
	wantMasked(t, s, paused, three)
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.masked_addresses WHERE changed_at > 0`); n != 2 {
		t.Fatalf("%d rows changed since the move, want 2", n)
	}

	// Against an old view nothing is written, not even the part that would fit.
	deleted := one
	deleted.State = "deleted"
	for name, c := range map[string][2][]config.MaskedAddress{
		"a change":   {{one, three}, {deleted, three, two}},
		"a removal":  {{one, three}, {three, two}},
		"a new one":  {{paused}, {paused, three, two}},
		"a lost row": {{paused, three, masked("gone@example.test", "active", 1)}, {paused, three, two}},
	} {
		if err := s.SaveMaskedAddresses(ctx, c[0], c[1]); !errors.Is(err, vol.ErrStale) {
			t.Errorf("%s from an old view: %v", name, err)
		}
		wantMasked(t, s, paused, three)
	}
}

// The runtime role can change what a person changes and nothing else of a row.
func TestSharedMaskedAddressesColumns(t *testing.T) {
	e := sharedv2test.Setup(t)
	for column, want := range map[string]bool{"note": true, "state": true, "changed_at": true, "address": false, "org_id": false, "scope_id": false, "created_at": false, "expires_at": false} {
		var can bool
		must(t, e.Super.QueryRow(context.Background(), `SELECT has_column_privilege('kypost', 'kypost_user_state.masked_addresses', $1, 'UPDATE')`, column).Scan(&can))
		if can != want {
			t.Errorf("the runtime role may update %s: %v", column, can)
		}
	}
}

func TestMaskedAddressesNeedTheSharedLayout(t *testing.T) {
	s, err := state.New(t.TempDir())
	must(t, err)
	defer s.Close()
	ctx := context.Background()
	if _, _, err := s.MaskedAddresses(ctx); err == nil {
		t.Error("read on the old layout")
	}
	if s.MoveMaskedAddresses(ctx, nil) == nil || s.SaveMaskedAddresses(ctx, nil, nil) == nil {
		t.Error("written on the old layout")
	}
}
