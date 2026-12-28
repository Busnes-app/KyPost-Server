//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A request that only reads is admitted once; every other request is admitted again before
// each step, and so is one that lasts. Nothing of it reaches the next request.
func TestAdmissionReuseWithinARequest(t *testing.T) {
	e, fx := newSharedRuleFixture(t)
	s, id := fx.srv, fx.a.ID
	begin := func(method string) context.Context {
		return withRequestAdmissionCache(t.Context(), method)
	}
	// use is what a request does: its store, then one step of its mailbox client.
	use := func(ctx context.Context) (store, step error) {
		_, store = s.userStoreFor(ctx, id)
		client, native, err := s.nativeMailboxClientContext(ctx, id, "")
		if err != nil || !native {
			return store, err
		}
		_, step = client.ListOverviews(ctx, "INBOX", 1)
		return store, step
	}
	get, post, late := begin(http.MethodGet), begin(http.MethodPost), begin(http.MethodGet)
	for _, ctx := range []context.Context{get, post, late} {
		if store, step := use(ctx); store != nil || step != nil {
			t.Fatal(store, step)
		}
	}
	if _, ok := recentAdmission(t.Context(), id, ""); ok {
		t.Error("an admission outside a request")
	}
	if _, ok := recentAdmission(get, fx.b.ID, ""); ok {
		t.Error("another account has the admission")
	}
	cache := requestAdmissionCacheFrom(late)
	for key, entry := range cache.entries {
		entry.at = entry.at.Add(-admissionReuse)
		cache.entries[key] = entry
	}
	u := must1(s.users.Get(id))
	u.Role = users.RoleAdmin // which the directory never said
	must1(e.Super.Exec(t.Context(), `UPDATE kypost_volumes.accounts SET record = $2 WHERE id = $1`, id, must1(json.Marshal(u))))
	if _, step := use(get); step != nil {
		t.Error("the reading request was admitted a second time:", step)
	}
	for what, ctx := range map[string]context.Context{"a changing request": post, "a reading request that lasts": late, "the next request": begin(http.MethodGet)} {
		if _, step := use(ctx); step == nil {
			t.Errorf("%s reads the mailbox of an account with another role", what)
		}
	}
}
