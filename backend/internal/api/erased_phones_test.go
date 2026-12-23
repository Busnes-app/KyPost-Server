//go:build linux

package api

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// A phone whose row is back, as after restoring a backup, is judged by its account: it works
// while that exists, whatever an erasure kept, and hears of the next erasure again.
func TestRestoredPhoneIsJudgedByItsAccount(t *testing.T) {
	px := newPurgeFixture(t)
	phones := hostedPhones(t, px, px.other)[:1]
	root := openTestStateDB(t, filepath.Join(px.srv.stateDir, "state.db"))
	hash := users.HashDeviceSecret(phones[0].secret)
	if _, err := root.Exec(`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at) VALUES(?, '', ?, 86400, ?)`, "erased/"+hash, hash, time.Now().Add(24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	px.phonesHear(t, "its account exists", phones, http.StatusOK, "")
	px.purgeOrgA(t, 0)
	px.phonesHear(t, "erased again", phones, http.StatusUnauthorized, "device_revoked")
	var until int64
	if err := root.QueryRow(`SELECT expires_at FROM revoked_native_devices WHERE device_id = ?`, "erased/"+hash).Scan(&until); err != nil || until < time.Now().Add(98*24*time.Hour).Unix() {
		t.Fatalf("kept until %d (%v), want 100 days from the later erasure", until, err)
	}
}
