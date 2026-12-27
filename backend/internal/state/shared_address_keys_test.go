package state_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func addressKey(address, secret string) state.AddressKey {
	return state.AddressKey{Address: address, Version: "v1", Secret: secret, V4: "4" + secret, V4Subkey: "4S" + secret, V6: "6" + secret, V6Subkey: "6S" + secret,
		V4Certificate: []byte("four " + address + secret), V6Certificate: []byte("six " + address + secret)}
}

func TestSharedAddressKeys(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgA", "userB")
	published := func(s *state.Store, address, secret string) {
		t.Helper()
		k, ok, err := s.PublishedAddressKey(ctx, address)
		if err != nil || ok != (secret != "") || k.Secret != secret {
			t.Fatalf("published key of %s = %q, %v, %v; want %q", address, k.Secret, ok, err, secret)
		}
		if ok && string(k.V6Certificate) != "six "+address+secret {
			t.Fatalf("certificate = %q", k.V6Certificate)
		}
	}
	published(a, "x@example.test", "")

	must(t, a.PublishAddressKey(ctx, addressKey("x@example.test", "AA"), 20))
	must(t, a.PublishAddressKey(ctx, addressKey("y@example.test", "AA"), 20))
	must(t, a.PublishAddressKey(ctx, addressKey("x@example.test", "BB"), 20))
	published(a, "x@example.test", "BB")
	published(a, "y@example.test", "AA")
	published(b, "x@example.test", "")

	// Back to a known record: it adds nothing, and the day's limit doesn't count.
	must(t, a.PublishAddressKey(ctx, addressKey("x@example.test", "AA"), 0))
	published(a, "x@example.test", "AA")
	must(t, a.PublishAddressKey(ctx, addressKey("x@example.test", "AA"), 0))

	other := addressKey("x@example.test", "BB")
	other.V4Certificate = []byte("changed")
	if err := a.PublishAddressKey(ctx, other, 20); !errors.Is(err, state.ErrAddressKeyConflict) {
		t.Fatalf("other keys for a known record: %v", err)
	}
	published(a, "x@example.test", "AA") // the refusal changed nothing
	if err := a.PublishAddressKey(ctx, addressKey("z@example.test", "AA"), 3); !errors.Is(err, state.ErrAddressKeyRate) {
		t.Fatalf("a fourth record today: %v", err)
	}
	e.Super.Exec(ctx, `UPDATE kypost_user_state.address_keys SET created_at = created_at - 90000 WHERE seq = 1`)
	must(t, a.PublishAddressKey(ctx, addressKey("z@example.test", "AA"), 3))

	all, err := a.AddressKeys(ctx, 0, 10, true)
	must(t, err)
	if len(all) != 4 || all[0].Seq != 1 || all[2].Secret != "BB" || all[2].Published || !all[3].Published || len(all[3].V4Certificate) == 0 {
		t.Fatalf("list = %+v", all)
	}
	page, err := a.AddressKeys(ctx, 1, 2, false)
	must(t, err)
	if len(page) != 2 || page[0].Seq != 2 || len(page[0].V4Certificate)+len(page[0].V6Certificate) != 0 || page[0].V6 != "6AA" {
		t.Fatalf("page = %+v", page)
	}

	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.address_keys SELECT org_id, scope_id, 100 + n, 'n' || n, version, secret_fp, v4_fp, v4_subkey,
 v6_fp, v6_subkey, v4_cert, v6_cert, FALSE, 0 FROM kypost_user_state.address_keys, generate_series(1, $1) n WHERE seq = 1`, state.MaxAddressKeys-4); err != nil {
		t.Fatal(err)
	}
	if err := a.PublishAddressKey(ctx, addressKey("w@example.test", "AA"), 20); !errors.Is(err, state.ErrAddressKeyLimit) {
		t.Fatalf("past the most records: %v", err)
	}

	must(t, b.PublishAddressKey(ctx, addressKey("b@example.test", "AA"), 20))
	must(t, a.DeleteAddressKeys(ctx))
	published(a, "x@example.test", "")
	published(b, "b@example.test", "AA")
}

// A record's keys can't be changed by the runtime role, whatever the code does.
func TestSharedAddressKeysOnlyChangePublished(t *testing.T) {
	e := sharedv2test.Setup(t)
	for column, want := range map[string]bool{"published": true, "v4_cert": false, "v6_cert": false, "address": false, "secret_fp": false, "created_at": false} {
		var can bool
		must(t, e.Super.QueryRow(context.Background(), `SELECT has_column_privilege('kypost', 'kypost_user_state.address_keys', $1, 'UPDATE')`, column).Scan(&can))
		if can != want {
			t.Errorf("the runtime role may update %s: %v", column, can)
		}
	}
}

func TestAddressKeysNeedTheSharedLayout(t *testing.T) {
	s, err := state.New(t.TempDir())
	must(t, err)
	defer s.Close()
	if err := s.PublishAddressKey(context.Background(), addressKey("x@example.test", "AA"), 20); !errors.Is(err, state.ErrNoAddressKeys) {
		t.Fatalf("published on the old layout: %v", err)
	}
	if _, ok, err := s.PublishedAddressKey(context.Background(), "x@example.test"); ok || err != nil {
		t.Fatalf("lookup on the old layout: %v, %v", ok, err)
	}
}
