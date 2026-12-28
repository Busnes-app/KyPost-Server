//go:build linux

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// requestContext is a request's context behind withMailAuth, on a route marked admittedOnce or not.
func requestContext(t *testing.T, once bool) context.Context {
	ctx := withRequestAdmissionCache(t.Context())
	if once {
		admittedOnce(func(http.ResponseWriter, *http.Request) {})(nil, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx))
	}
	return ctx
}

// A route marked admittedOnce is admitted once; every other one is admitted again before
// each step, and so is a request that lasts. Nothing of it reaches the next request.
func TestAdmissionReuseWithinARequest(t *testing.T) {
	e, fx := newSharedRuleFixture(t)
	s, id := fx.srv, fx.a.ID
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
	once, other, late := requestContext(t, true), requestContext(t, false), requestContext(t, true)
	for _, ctx := range []context.Context{once, other, late} {
		if store, step := use(ctx); store != nil || step != nil {
			t.Fatal(store, step)
		}
	}
	if _, ok := recentAdmission(t.Context(), id, ""); ok {
		t.Error("an admission outside a request")
	}
	if _, ok := recentAdmission(once, fx.b.ID, ""); ok {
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
	if _, step := use(once); step != nil {
		t.Error("the request was admitted a second time:", step)
	}
	if _, step := use(mailbox.WithLiveAccess(once)); step == nil {
		t.Error("a write inside a reading request was not admitted again")
	}
	for what, ctx := range map[string]context.Context{"a request of another route": other, "a request that lasts": late, "the next request": requestContext(t, true)} {
		if _, step := use(ctx); step == nil {
			t.Errorf("%s reads the mailbox of an account with another role", what)
		}
	}
}

// The routes admitted once only answer from the mailbox. An export hands mail out in parts and
// asks before each; think twice before adding a route here.
func TestRoutesAdmittedOnce(t *testing.T) {
	var got []string
	for _, m := range regexp.MustCompile(`HandleFunc\("([^"]+)".*admittedOnce\(`).FindAllSubmatch(must1(os.ReadFile("server.go")), -1) {
		got = append(got, string(m[1]))
	}
	want := []string{"GET /api/inbox", "GET /api/inbox/conversations", "GET /api/inbox/folders", "GET /api/mail/search",
		"GET /api/mail/body", "GET /api/mail/pgp-payload", "GET /api/mail/attachments", "GET /api/mail/attachment"}
	if !slices.Equal(got, want) {
		t.Errorf("admitted once: %v, want %v", got, want)
	}
}

// What a listing teaches the sorter is a change: the storage is checked again first.
func TestLearningFromAListingIsCheckedAgain(t *testing.T) {
	e, fx := newSharedRuleFixture(t)
	s, id := fx.srv, fx.a.ID
	store, entry := sorterMessage(t, s, id)
	entry.Keywords = []string{"Primary"}
	ctx := requestContext(t, true)
	if _, _, err := s.nativeMailboxAssignment(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	u := must1(s.users.Get(id))
	put := func(u users.User) {
		must1(e.Super.Exec(t.Context(), `UPDATE kypost_volumes.accounts SET record = $2 WHERE id = $1`, id, must1(json.Marshal(u))))
	}
	other := u
	other.NativeMailboxSource += "x"
	put(other)
	if _, err := s.userStoreFor(ctx, id); err != nil {
		t.Fatal("the listing itself was admitted a second time:", err)
	}
	s.learnFromSyncedKeywords(ctx, id, inboxCacheMailboxKey(""), []mailcache.Entry{entry})
	if n := len(corrections(t, store)); n != 0 {
		t.Fatalf("learned %d corrections for storage that is no longer the account's", n)
	}
	put(u)
	s.learnFromSyncedKeywords(ctx, id, inboxCacheMailboxKey(""), []mailcache.Entry{entry})
	if n := len(corrections(t, store)); n != 1 {
		t.Fatalf("learned %d corrections, want 1", n)
	}
}

// A domain set that is there but empty can't be read: it is neither "no domain yet" nor a refusal.
func TestEmptyDomainSetIsUnreadable(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	set := vol.OpenDocument(filepath.Join(fx.srv.configDir, sso.NativeDomainsFile))
	must1(set.Read())
	if err := set.Write(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.NewNativeDomainStore(fx.srv.configDir).ReadSet(); err == nil || errors.Is(err, sso.ErrNativeDomain) {
		t.Errorf("the empty set answers %v", err)
	}
}
