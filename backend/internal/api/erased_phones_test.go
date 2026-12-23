//go:build linux

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// hostedPhones pairs m two phones, one signed in and one from before phones carried their
// sign-in.
func hostedPhones(t *testing.T, px *purgeFixture, m orgMember) []phone {
	t.Helper()
	store, err := px.srv.userStore(m.ID)
	check(px.orgFixture, err)
	var out []phone
	for i, id := range []string{"signed-in", "older"} {
		p := phone{id: id + "-" + newID(px.orgFixture)}
		p.secret, err = randomToken(24)
		check(px.orgFixture, err)
		now := time.Now().UTC()
		dev := state.NativeDevice{DeviceID: p.id, Platform: "android", PushToken: "push-" + p.id, SecretHash: users.HashDeviceSecret(p.secret), UserID: m.ID,
			RegisteredAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)}
		if i == 0 {
			dev.SSOIssuer, dev.SSOClientID, dev.SSOSubject, dev.SSOSID = px.srv.ssoStore.Load().IssuerURL, "kypost", m.SSOSub, "sid-"+p.id
			dev.SSOIssuedAt, dev.ExpiresAt, dev.HardExpiresAt = now.Unix(), now.Add(24*time.Hour).Unix(), now.Add(24*time.Hour).Unix()
		}
		check(px.orgFixture, store.UpsertNativeDeviceByID(dev))
		out = append(out, p)
	}
	return out
}

func (px *purgeFixture) phonesHear(t *testing.T, when string, phones []phone, code int, reason string) {
	t.Helper()
	for _, p := range phones {
		if got, why := phoneAnswer(t, px.srv, p); got != code || why != reason {
			t.Errorf("%s: %s hears %d %q, want %d %q", when, p.id, got, why, code, reason)
		}
	}
}

// A phone that connects only after its account's data was erased, or its organisation's, is
// still told so for 100 days. What is kept for that names nobody.
func TestPhoneLearnsItsAccountWasErased(t *testing.T) {
	for name, erase := range map[string]func(*testing.T, *purgeFixture) error{
		"one person": func(t *testing.T, px *purgeFixture) error {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-erase", 2, orgUser("member-a2", orgA, false)))
			return px.srv.runPurges(context.Background(), time.Now())
		},
		"the organisation": func(t *testing.T, px *purgeFixture) error {
			setOrg(t, px.db, orgA, "deleted", false, `{}`)
			return px.srv.runPurges(context.Background(), time.Now())
		},
	} {
		t.Run(name, func(t *testing.T) {
			px := newPurgeFixture(t)
			phones := hostedPhones(t, px, px.other)
			root := openTestStateDB(t, filepath.Join(px.srv.stateDir, "state.db"))
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := root.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			check(px.orgFixture, erase(t, px))
			px.phonesHear(t, "erased", phones, http.StatusUnauthorized, "device_revoked")
			for _, p := range phones {
				p.secret += "x"
				plainAnswer(t, px.srv, p)
			}

			rows, err := root.Query(`SELECT device_id, user_id, secret_hash, revoked_at, expires_at, row_live, sign_in_again FROM revoked_native_devices`)
			check(px.orgFixture, err)
			defer rows.Close()
			kept := map[string]bool{}
			day := time.Now().UTC().Truncate(24 * time.Hour).Unix()
			for rows.Next() {
				var id, user, hash string
				var at, until, live, again int64
				check(px.orgFixture, rows.Scan(&id, &user, &hash, &at, &until, &live, &again))
				kept[hash] = true
				if id != "erased/"+hash || user != "" || at%86400 != 0 || at > day || at < day-86400 || until != at+100*86400 || live != 0 || again != 0 {
					t.Errorf("kept %q %q %q %d %d %d %d", id, user, hash, at, until, live, again)
				}
				if all := fmt.Sprint(id, user, hash); strings.Contains(all, px.other.ID) || strings.Contains(all, orgA) || strings.Contains(all, phones[0].id) || strings.Contains(all, phones[1].id) {
					t.Errorf("a kept row names somebody: %s", all)
				}
			}
			check(px.orgFixture, rows.Err())
			for _, p := range phones {
				if !kept[users.HashDeviceSecret(p.secret)] {
					t.Errorf("nothing kept for %s", p.id)
				}
			}

			exec(`ALTER TABLE revoked_native_devices RENAME TO away`)
			for _, p := range phones {
				if code, _ := phoneAnswer(t, px.srv, p); code != http.StatusServiceUnavailable {
					t.Errorf("unreadable: %d, want 503", code)
				}
			}
			exec(`ALTER TABLE away RENAME TO revoked_native_devices`)
			exec(`UPDATE revoked_native_devices SET expires_at = ?`, time.Now().Unix()-1)
			check(px.orgFixture, px.srv.globalStore.PruneExpiredRevokedNativeDevices(t.Context(), time.Now()))
			for _, p := range phones {
				plainAnswer(t, px.srv, p)
			}
		})
	}
}

// Why is stored before any row goes: while it can't be, the purge deletes no phone, and the
// next run finishes it.
func TestPurgeWaitsUntilItCanSayWhy(t *testing.T) {
	px := newPurgeFixture(t)
	phones := hostedPhones(t, px, px.other)
	repair := breakTombstoneWrites(t, px.srv)
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	if err := px.srv.runPurges(t.Context(), time.Now()); err == nil {
		t.Fatal("purged without a reason for its phones")
	}
	store, err := px.srv.userStore(px.other.ID)
	check(px.orgFixture, err)
	if devices := mustNativeDevices(t, store); len(devices) != 3 { // the fixture's own too
		t.Fatalf("%d phones left, want all 3", len(devices))
	}
	repair()
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	px.assertPurged(t)
	px.phonesHear(t, "purged later", phones, http.StatusUnauthorized, "device_revoked")
}

// Nothing of anybody goes before why is stored for everybody: neither the first account's
// sessions nor its agent tokens, while the last account's phones can't be read.
func TestPurgeStoresEveryReasonFirst(t *testing.T) {
	px := newPurgeFixture(t)
	hostedPhones(t, px, px.a)
	ids := []string{px.a.ID, px.other.ID}
	slices.Sort(ids)
	c := signInSession(t, px.srv, Session{UserID: ids[0]})
	tokens := func() int {
		t.Helper()
		list, err := px.srv.globalStore.AgentTokens(t.Context(), ids[0])
		check(px.orgFixture, err)
		return len(list)
	}
	before := tokens()
	db := openTestStateDB(t, filepath.Join(px.srv.userStateDir(ids[1]), "state.db"))
	rename := func(from, to string) {
		t.Helper()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("native_devices", "native_devices_away")
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	if err := px.srv.runPurges(t.Context(), time.Now()); err == nil {
		t.Fatal("purged without reading every phone")
	}
	if _, known, err := px.srv.lookupSession(t.Context(), c.Value); err != nil || !known {
		t.Errorf("a session ended before every reason was stored: %v", err)
	}
	if after := tokens(); before == 0 || after != before {
		t.Errorf("%d agent tokens, had %d", after, before)
	}
	rename("native_devices_away", "native_devices")
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	px.assertPurged(t)
}

// A phone that is being paired while the purge begins is either written before the purge
// looks, and hears of it, or it is refused. The pairing may run on another replica.
func TestPhonePairedWhileAPurgeBegins(t *testing.T) {
	for _, where := range []string{"same server", "another replica"} {
		t.Run(where, func(t *testing.T) {
			if where == "another replica" {
				dbbackend.RequirePostgres(t)
			}
			px := newPurgeFixture(t)
			pairing := px.srv
			if where == "another replica" {
				pairing = erasureReplica(t, px.srv)
				px.srv.shared, pairing.shared = px.srv.globalStore, pairing.globalStore
			}
			id := px.other.ID
			// As a registration or an approval that has passed its check and not written yet.
			pairing.pairingMu.Lock()
			release, err := pairing.holdUserPairing(t.Context(), id)
			check(px.orgFixture, err)
			if begun, err := pairing.erasureBegun(t.Context(), id); err != nil || begun {
				t.Fatalf("begun %v %v", begun, err)
			}
			setOrg(t, px.db, orgA, "deleted", false, `{}`)
			firstStepDone := make(chan struct{})
			dev := func(name string) state.NativeDevice {
				return state.NativeDevice{DeviceID: name + "-" + newID(px.orgFixture), Platform: "android", PushToken: "push-" + name, UserID: id, SecretHash: users.HashDeviceSecret(name)}
			}
			purgeStepHook = func(step int) error {
				if step != -1 {
					return nil
				}
				close(firstStepDone)
				// The purge has looked: both ways in refuse now.
				if err := pairing.persistNativeSSODevice(t.Context(), id, dev("late"), time.Now()); !errors.Is(err, errAccountErased) {
					t.Errorf("late sign-in: %v", err)
				}
				store, err := pairing.userStore(id)
				if err != nil {
					t.Error(err)
					return nil
				}
				rec := httptest.NewRecorder()
				if _, _, ok := pairing.persistNativeDevice(rec, httptest.NewRequest(http.MethodPost, "/x", nil), store, id, dev("late"), nil); ok || rec.Code != http.StatusUnauthorized {
					t.Errorf("late pairing: %v %d", ok, rec.Code)
				}
				return nil
			}
			defer func() { purgeStepHook = nil }()
			done := make(chan error, 1)
			go func() { done <- px.srv.runPurges(context.Background(), time.Now()) }()
			select {
			case <-firstStepDone:
				t.Error("the purge looked for phones while one was being written")
			case err := <-done:
				t.Fatalf("the purge ended early: %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			p := phone{secret: "a phone paired just in time"}
			d := dev("in-time")
			p.id, d.SecretHash = d.DeviceID, users.HashDeviceSecret(p.secret)
			store, err := pairing.userStore(id)
			check(px.orgFixture, err)
			check(px.orgFixture, store.UpsertNativeDeviceByID(d))
			release()
			pairing.pairingMu.Unlock()
			check(px.orgFixture, <-done)
			px.phonesHear(t, "paired just in time", []phone{p}, http.StatusUnauthorized, "device_revoked")
		})
	}
}

// keepErasedMarker stores what an erasure keeps of p, as a restore finds it beside p's row.
func (px *purgeFixture) keepErasedMarker(t *testing.T, p phone) {
	t.Helper()
	root := openTestStateDB(t, filepath.Join(px.srv.stateDir, "state.db"))
	hash := users.HashDeviceSecret(p.secret)
	if _, err := root.Exec(`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at) VALUES(?, '', ?, 86400, ?)`, "erased/"+hash, hash, time.Now().Add(24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
}

// forgetPhones is srv as it starts: no phone known, and the search for one used up already by
// a request with some other device ID.
func forgetPhones(t *testing.T, srv *Server) {
	t.Helper()
	srv.userMu.Lock()
	clear(srv.deviceIndex)
	srv.userMu.Unlock()
	srv.deviceRescan.allow("")
	if ok, _ := srv.deviceRescan.allow(""); ok {
		t.Fatal("the device index may still be rebuilt")
	}
	srv.livePhonesMu.Lock()
	srv.livePhonesAt = time.Time{}
	srv.livePhonesMu.Unlock()
}

// A living phone never hears that its account is gone, also when this server doesn't know it
// yet and an erasure kept its secret: the server looks for the phone itself first, everywhere.
func TestLivePhoneIsFoundBeforeItIsCalledErased(t *testing.T) {
	px := newPurgeFixture(t)
	phones := hostedPhones(t, px, px.other)
	restored := phones[:1]
	px.keepErasedMarker(t, restored[0])
	gone := []phone{{id: "gone-" + newID(px.orgFixture), secret: "the secret of an erased phone"}}
	px.keepErasedMarker(t, gone[0])
	servers := map[string]*Server{"this server": px.srv}
	if dbbackend.Postgres() {
		b := erasureReplica(t, px.srv)
		px.srv.shared, b.shared = px.srv.globalStore, b.globalStore
		servers["another replica"] = b
	}
	first := px.srv
	for name, srv := range servers {
		px.srv = srv
		forgetPhones(t, srv)
		px.phonesHear(t, name+", restored", restored, http.StatusOK, "")
		px.phonesHear(t, name+", erased", gone, http.StatusUnauthorized, "device_revoked")
		plainAnswer(t, srv, phone{id: gone[0].id, secret: restored[0].secret}) // its secret, another ID
	}
	px.srv = first

	const busy = "server is busy verifying credentials, try again shortly"
	// One account's phones can't be read: nobody is told to erase, and nothing else changes.
	db := openTestStateDB(t, filepath.Join(px.srv.userStateDir(px.other.ID), "state.db"))
	rename := func(from, to string) {
		t.Helper()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("native_devices", "native_devices_away")
	forgetPhones(t, px.srv)
	px.phonesHear(t, "unreadable, restored", restored, http.StatusServiceUnavailable, busy)
	px.phonesHear(t, "unreadable, erased", gone, http.StatusServiceUnavailable, busy)
	rename("native_devices_away", "native_devices")

	// Asking again and again, under any device ID, causes no second search meanwhile.
	px.srv.livePhonesMu.Lock()
	at := px.srv.livePhonesAt
	px.srv.livePhonesMu.Unlock()
	for range 3 {
		px.phonesHear(t, "asked again", []phone{{id: newID(px.orgFixture), secret: gone[0].secret}}, http.StatusServiceUnavailable, busy)
	}
	px.srv.livePhonesMu.Lock()
	again := px.srv.livePhonesAt
	px.srv.livePhonesAt = again.Add(-deviceRescanInterval)
	px.srv.livePhonesMu.Unlock()
	if !again.Equal(at) {
		t.Error("searched again at once")
	}
	px.phonesHear(t, "read again, restored", restored, http.StatusOK, "")
	px.phonesHear(t, "read again, erased", gone, http.StatusUnauthorized, "device_revoked")
}

// A phone whose row is back, as after restoring a backup, is judged by its account: it works
// while that exists, whatever an erasure kept, and hears of the next erasure again.
func TestRestoredPhoneIsJudgedByItsAccount(t *testing.T) {
	px := newPurgeFixture(t)
	phones := hostedPhones(t, px, px.other)[:1]
	root := openTestStateDB(t, filepath.Join(px.srv.stateDir, "state.db"))
	hash := users.HashDeviceSecret(phones[0].secret)
	px.keepErasedMarker(t, phones[0])
	px.phonesHear(t, "its account exists", phones, http.StatusOK, "")
	px.purgeOrgA(t, 0)
	px.phonesHear(t, "erased again", phones, http.StatusUnauthorized, "device_revoked")
	var until int64
	if err := root.QueryRow(`SELECT expires_at FROM revoked_native_devices WHERE device_id = ?`, "erased/"+hash).Scan(&until); err != nil || until < time.Now().Add(98*24*time.Hour).Unix() {
		t.Fatalf("kept until %d (%v), want 100 days from the later erasure", until, err)
	}
}
