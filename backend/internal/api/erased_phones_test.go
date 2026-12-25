//go:build linux

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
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
				if id != "erased/"+hash || user != "" || at%86400 != 0 || at > day || at < day-86400 || until != at+101*86400 || live != 0 || again != 0 {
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
			px.srv.deviceLockout = newFailureLockout(deviceMaxFailures, deviceLockoutFor) // the wrong secrets above count
			for _, p := range phones {
				plainAnswer(t, px.srv, p)
			}
		})
	}
}

// A phone that was only asked to sign in again, because of a two-step reset, still learns that
// its account was erased afterwards.
func TestTwoStepResetThenErased(t *testing.T) {
	px := newPurgeFixture(t)
	p := hostedPhones(t, px, px.other)[:1]
	directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.mfa_reset", "ev-reset", 2, orgUser("member-a2", orgA, true)))
	px.phonesHear(t, "reset", p, http.StatusUnauthorized, "session_expired")
	directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-erase", 3, orgUser("member-a2", orgA, false)))
	px.phonesHear(t, "to be erased", p, http.StatusUnauthorized, "device_revoked")
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	if _, err := px.srv.users.Get(px.other.ID); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("the account is still there", err)
	}
	px.phonesHear(t, "erased", p, http.StatusUnauthorized, "device_revoked")
}

// An erasure starts the record of a phone whose sign-in had ended before again, so that it can't
// lapse before the last step replaces it. It can't go on while that is not stored.
func TestErasureRestartsTheRecordOfAnEndedPhone(t *testing.T) {
	px := newPurgeFixture(t)
	hostedPhones(t, px, px.other)
	directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.mfa_reset", "ev-reset", 2, orgUser("member-a2", orgA, true)))
	db := filepath.Join(px.srv.stateDir, "state.db")
	root := openTestStateDB(t, db)
	soon := time.Now().Add(48 * time.Hour).Unix()
	if _, err := root.Exec(`UPDATE revoked_native_devices SET expires_at = ?`, soon); err != nil {
		t.Fatal(err)
	}
	first := func() (n, at int64) {
		t.Helper()
		if err := root.QueryRow(`SELECT count(*), min(expires_at) FROM revoked_native_devices WHERE sign_in_again = 1`).Scan(&n, &at); err != nil {
			t.Fatal(err)
		}
		return n, at
	}
	repair := refuseWrites(t, db, "revoked_native_devices", "sign_in_again = 1")
	if err := px.srv.recordPurgedDevices(t.Context(), px.other.ID); err == nil {
		t.Fatal("the erasure goes on without it")
	}
	repair()
	check(px.orgFixture, px.srv.recordPurgedDevices(t.Context(), px.other.ID))
	if n, at := first(); n != 2 || at < time.Now().Add(99*24*time.Hour).Unix() {
		t.Fatalf("%d records, the first kept until %s", n, time.Unix(at, 0))
	}
}

// qrPhone pairs a phone of m by the code its signed-in browser shows, and approves it there.
func qrPhone(t *testing.T, px *purgeFixture, m orgMember) phone {
	t.Helper()
	srv := px.srv
	srv.serverBaseURL = "https://mail.example"
	srv.pinProbeHost, srv.pinProbeFailedAt = srv.serverBaseURL, time.Now() // no probe of that name
	token, csrf := "browser-"+m.ID, "browser-csrf"
	u, err := srv.users.Get(m.ID)
	check(px.orgFixture, err)
	now := time.Now()
	srv.sessMu.Lock()
	srv.sessions[token] = Session{UserID: m.ID, IssuedAt: now, ExpiresAt: now.Add(time.Hour), CSRFToken: csrf, SteppedUpAt: now, StepUpProof: testProof(srv, m.ID), CredentialGeneration: u.CredentialGeneration, SSOKySignOn: true,
		SSO: sso.SessionIdentity{Issuer: srv.ssoStore.Load().IssuerURL, ClientID: "kypost", Subject: m.SSOSub, SessionID: "sid-browser", IssuedAt: now}}
	srv.sessMu.Unlock()
	browser := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"pageStepUp":true}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec
	}
	var code struct {
		SubscriberID string `json:"subscriberId"`
		Token        string `json:"pairingToken"`
	}
	if rec := browser("/api/notifications/pairing"); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &code) != nil {
		t.Fatalf("QR code: %d %s", rec.Code, rec.Body)
	}
	rec, reg := registerToken(t, srv, code.SubscriberID, code.Token, "qr-"+newID(px.orgFixture))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("registration: %d %s", rec.Code, rec.Body)
	}
	if rec := browser("/api/notifications/native/pending/" + reg.DeviceID + "/approve"); rec.Code != http.StatusOK {
		t.Fatalf("approval: %d %s", rec.Code, rec.Body)
	}
	return phone{reg.DeviceID, reg.DeviceSecret}
}

// The apps erase an account's data on device_revoked. The members of an organisation hear it once
// it is deleted for good, never while it is suspended or its deletion is only scheduled.
func TestPhonesOfAnOrganisationThatCloses(t *testing.T) {
	px := newPurgeFixture(t)
	phones := []phone{hostedPhones(t, px, px.other)[0], qrPhone(t, px, px.other)}
	px.phonesHear(t, "active", phones, http.StatusOK, "")
	for _, status := range []string{"suspended", "deletion_scheduled"} {
		setOrg(t, px.db, orgA, status, true, `{}`)
		check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
		px.phonesHear(t, status, phones, http.StatusForbidden, "org_not_active")
		setOrg(t, px.db, orgA, "active", true, `{}`)
		px.phonesHear(t, "active after "+status, phones, http.StatusOK, "")
	}
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	px.phonesHear(t, "deleted", phones, http.StatusUnauthorized, "device_revoked")
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	px.phonesHear(t, "purged", phones, http.StatusUnauthorized, "device_revoked")
	for _, p := range phones {
		p.secret += "x"
		plainAnswer(t, px.srv, p)
	}
	px.phonesHear(t, "purged, after a wrong secret", phones, http.StatusUnauthorized, "device_revoked")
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
				if _, _, ok := pairing.persistNativeDevice(rec, httptest.NewRequest(http.MethodPost, "/x", nil), store, id, store.SubscriberID(), dev("late"), nil); ok || rec.Code != http.StatusUnauthorized {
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
// a request with some other device ID. On PostgreSQL the shared list says that it is complete
// and has no phone.
func forgetPhones(t *testing.T, srv *Server) {
	t.Helper()
	if dbbackend.Postgres() {
		onCatalog(t, `DELETE FROM kypost_catalog.devices`)
	}
	srv.userMu.Lock()
	clear(srv.deviceIndex)
	srv.userMu.Unlock()
	srv.deviceRescan.allow("")
	if ok, _ := srv.deviceRescan.allow(""); ok {
		t.Fatal("the device index may still be rebuilt")
	}
	srv.livePhonesMu.Lock()
	srv.livePhonesScan = nil
	srv.livePhonesMu.Unlock()
}

func lastPhoneScan(srv *Server) *phoneScan {
	srv.livePhonesMu.Lock()
	defer srv.livePhonesMu.Unlock()
	return srv.livePhonesScan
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
	last := lastPhoneScan(px.srv)
	for range 3 {
		px.phonesHear(t, "asked again", []phone{{id: newID(px.orgFixture), secret: gone[0].secret}}, http.StatusServiceUnavailable, busy)
	}
	if lastPhoneScan(px.srv) != last {
		t.Error("searched again at once")
	}
	last.at = last.at.Add(-deviceRescanInterval)
	px.phonesHear(t, "read again, restored", restored, http.StatusOK, "")
	px.phonesHear(t, "read again, erased", gone, http.StatusUnauthorized, "device_revoked")
}

// While the shared list is not complete, only a phone that is proven erased hears so. Every
// other one waits, also one that shows a living phone's secret under another ID.
func TestErasedPhoneWhileTheListIsUnfinished(t *testing.T) {
	if !dbbackend.Postgres() {
		t.Skip("the shared list is on PostgreSQL")
	}
	px := newPurgeFixture(t)
	living := hostedPhones(t, px, px.other)[0]
	gone := phone{id: "gone-" + newID(px.orgFixture), secret: "the secret of an erased phone"}
	never := phone{id: "never-" + newID(px.orgFixture), secret: "a secret nobody has"}
	px.keepErasedMarker(t, living)
	px.keepErasedMarker(t, gone)
	forgetPhones(t, px.srv)
	unlistAccount(t, px.srv, px.other.ID)
	wrongID := phone{id: gone.id, secret: living.secret}
	hear := func(step string, code int, reason string, phones ...phone) {
		t.Helper()
		px.phonesHear(t, step, phones, code, reason)
	}
	const busy = "server is busy verifying credentials, try again shortly"
	hear("unfinished, erased", http.StatusUnauthorized, "device_revoked", gone)
	hear("unfinished, others", http.StatusServiceUnavailable, busy, never, wrongID)

	// One account can't be read: that proves nothing about anybody.
	db := openTestStateDB(t, filepath.Join(px.srv.userStateDir(px.other.ID), "state.db"))
	if _, err := db.Exec(`ALTER TABLE native_devices RENAME TO native_devices_away`); err != nil {
		t.Fatal(err)
	}
	px.srv.livePhonesScan = nil
	hear("unfinished and unreadable", http.StatusServiceUnavailable, busy, gone, living, never, wrongID)
	onCatalog(t, `UPDATE kypost_catalog.devices_unlisted SET until=now()`)
	hear("the hour is over, still unreadable", http.StatusServiceUnavailable, busy, gone, living, wrongID)
	plainAnswer(t, px.srv, never)
	if _, err := db.Exec(`ALTER TABLE native_devices_away RENAME TO native_devices`); err != nil {
		t.Fatal(err)
	}
	px.srv.livePhonesScan = nil
	plainAnswer(t, px.srv, wrongID)
	hear("found by its secret and listed", http.StatusOK, "", living)
	owner, unfinished, err := dbbackend.DeviceAccount(t.Context(), px.srv.usersStateDir(), living.id)
	if owner != px.other.ID || unfinished || err != nil {
		t.Fatalf("listed for %q, %v, %v", owner, unfinished, err)
	}
	hear("readable, erased", http.StatusUnauthorized, "device_revoked", gone)
}

// A phone the list misses can ask as often as it likes while its account can't be listed: the
// account's hour ends when it would have, and unknown phones hear 401 again.
func TestRelistedAccountKeepsItsHour(t *testing.T) {
	dbbackend.RequirePostgres(t)
	px := newPurgeFixture(t)
	living := hostedPhones(t, px, px.other)[:1]
	never := phone{id: "never-" + newID(px.orgFixture), secret: "a secret nobody has"}
	px.keepErasedMarker(t, living[0])
	forgetPhones(t, px.srv)
	schema, _, err := dbbackend.SchemaName(px.srv.userStateDir(px.other.ID) + "/state.db")
	check(px.orgFixture, err)
	bystander, _, err := dbbackend.SchemaName(px.srv.userStateDir(px.a.ID) + "/state.db")
	check(px.orgFixture, err)
	db, err := dbbackend.Pool(bystander, false) // the account's own would hold its writer lock too
	check(px.orgFixture, err)
	t.Cleanup(func() { _ = db.Close() })
	// A write to the account's phones that doesn't end: they can be read but not listed.
	held, err := db.BeginTx(t.Context(), nil)
	check(px.orgFixture, err)
	defer func() { _ = held.Rollback() }()
	_, err = held.Exec(`LOCK TABLE ` + dbbackend.QuoteIdent(schema) + `.native_devices IN ROW EXCLUSIVE MODE`)
	check(px.orgFixture, err)
	const busy = "server is busy verifying credentials, try again shortly"
	row := func() (until time.Time, failed bool) {
		t.Helper()
		check(px.orgFixture, db.QueryRow(`SELECT until, failed FROM kypost_catalog.devices_unlisted WHERE schema = ?`, schema).Scan(&until, &failed))
		return until, failed
	}
	asksAgain := func(step string, failed bool) {
		t.Helper()
		end, _ := row()
		for range 3 {
			px.phonesHear(t, step, living, http.StatusServiceUnavailable, busy)
		}
		if now, is := row(); !now.Equal(end) || is != failed {
			t.Fatalf("%s: the wait ends at %v, failed %v; want %v, %v", step, now, is, end, failed)
		}
	}
	px.phonesHear(t, "entered", living, http.StatusServiceUnavailable, busy)
	if end, _ := row(); time.Until(end) < 59*time.Minute {
		t.Fatalf("a new row waits until %v, want its hour", end)
	}
	asksAgain("in its hour", false)
	if left, err := dbbackend.TrackDevices(t.Context(), px.srv.usersStateDir(), true); left != 1 || err != nil {
		t.Fatal(left, err)
	}
	asksAgain("tried and failed", true)
	px.phonesHear(t, "unknown, in the hour", []phone{never}, http.StatusServiceUnavailable, busy)
	onCatalog(t, `UPDATE kypost_catalog.devices_unlisted SET until = now() - interval '1 minute' WHERE schema = ?`, schema)
	asksAgain("after its hour", true)
	plainAnswer(t, px.srv, never)

	check(px.orgFixture, held.Rollback())
	px.phonesHear(t, "free again", living, http.StatusOK, "")
	plainAnswer(t, px.srv, never)
}

// oldAccount is a member of org A whose state, with one phone, is still the state.json from
// before SQLite.
func oldAccount(t *testing.T, px *purgeFixture, name string) (users.User, phone) {
	t.Helper()
	u, err := px.srv.users.CreateSSOUserIssuer(px.srv.ssoStore.Load().IssuerURL, name, users.RoleUser, name, name, name+"@signin.test", orgA)
	check(px.orgFixture, err)
	check(px.orgFixture, tenancy.BindUser(t.Context(), px.db, u.ID, orgA))
	p := phone{id: name + "-phone", secret: "secret of " + name}
	now := time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(map[string]any{"nativeDevices": []state.NativeDevice{{DeviceID: p.id, Platform: "android", PushToken: "push-" + name, UserID: u.ID, SecretHash: users.HashDeviceSecret(p.secret), RegisteredAt: now, UpdatedAt: now}}})
	check(px.orgFixture, err)
	dir := px.srv.userStateDir(u.ID)
	check(px.orgFixture, os.MkdirAll(dir, 0o700))
	check(px.orgFixture, os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600))
	return u, p
}

// An account nobody opened since before SQLite has its phones in state.json: they are read, and
// where that fails nobody is told to erase and nothing is purged.
func TestPhonesOfAnOldAccountCount(t *testing.T) {
	px := newPurgeFixture(t)
	gone := []phone{{id: "gone", secret: "the secret of an erased phone"}}
	px.keepErasedMarker(t, gone[0])

	broken, brokenPhone := oldAccount(t, px, "broken")
	px.keepErasedMarker(t, brokenPhone)
	path := filepath.Join(px.srv.userStateDir(broken.ID), "state.json")
	good, err := os.ReadFile(path)
	check(px.orgFixture, err)
	check(px.orgFixture, os.WriteFile(path, []byte("{"), 0o600))
	forgetPhones(t, px.srv)
	for _, p := range []phone{brokenPhone, gone[0]} {
		if code, reason := phoneAnswer(t, px.srv, p); code != http.StatusServiceUnavailable {
			t.Fatalf("unreadable state.json: %d %q, want 503", code, reason)
		}
	}
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	if err := px.srv.runPurges(t.Context(), time.Now()); err == nil {
		t.Fatal("purged without reading every phone")
	}
	check(px.orgFixture, os.WriteFile(path, good, 0o600))
	forgetPhones(t, px.srv)
	found, err := px.srv.livePhones(t.Context())
	check(px.orgFixture, err)
	if p := found[users.HashDeviceSecret(brokenPhone.secret)]; p.DeviceID != brokenPhone.id || p.UserID != broken.ID {
		t.Fatalf("found %+v, want the phone in state.json", p)
	}
	forgetPhones(t, px.srv)
	px.phonesHear(t, "found nowhere", gone, http.StatusUnauthorized, "device_revoked")

	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	forgetPhones(t, px.srv) // the last search still knows it, which means 503 for 30 seconds
	px.phonesHear(t, "purged", []phone{brokenPhone}, http.StatusUnauthorized, "device_revoked")

	// Never opened before its purge.
	px = newPurgeFixture(t)
	_, dormant := oldAccount(t, px, "dormant")
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	px.phonesHear(t, "purged unopened", []phone{dormant}, http.StatusUnauthorized, "device_revoked")
}

// A search that stalls holds nobody longer than the wait, and there is never a second one.
func TestPhoneSearchThatStalls(t *testing.T) {
	px := newPurgeFixture(t)
	gone := phone{id: "gone", secret: "the secret of an erased phone"}
	px.keepErasedMarker(t, gone)
	forgetPhones(t, px.srv)
	began, release := make(chan struct{}, 100), make(chan struct{})
	readLivePhonesHook = func(string) { began <- struct{}{}; <-release }
	wait := livePhonesWait
	livePhonesWait = 100 * time.Millisecond
	t.Cleanup(func() { readLivePhonesHook, livePhonesWait = nil, wait })
	var asking sync.WaitGroup
	for range 10 {
		asking.Go(func() {
			if _, err := px.srv.livePhones(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("while it stalls: %v", err)
			}
		})
	}
	asking.Wait()
	if n := len(began); n != 1 {
		t.Errorf("%d searches, want 1", n)
	}
	if code, _ := phoneAnswer(t, px.srv, gone); code != http.StatusServiceUnavailable {
		t.Errorf("while it stalls: %d, want 503", code)
	}
	scan := lastPhoneScan(px.srv)
	close(release)
	<-scan.done
	px.phonesHear(t, "it ended", []phone{gone}, http.StatusUnauthorized, "device_revoked")
	if lastPhoneScan(px.srv) != scan {
		t.Error("its result was not used")
	}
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

// On a live install, where stores have their production names, an account without a store counts
// as one: a purge that starts again must pass the accounts it already erased.
func TestAccountWithoutAStoreHasNoState(t *testing.T) {
	dbbackend.FreshDatabaseForTest(t)
	srv := newTestServer(t)
	t.Setenv("STATE_DIR", srv.stateDir)
	if srv.userHasState("somebody") {
		t.Fatal("an account that has no store counts as having one")
	}
	store, err := state.New(srv.userStateDir("somebody"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if !srv.userHasState("somebody") {
		t.Fatal("an account's store is not seen")
	}
}
