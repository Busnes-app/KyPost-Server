package state_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const (
	signInFP  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	signInDev = "phone"
)

var signInCaps = []string{"v4", "v6", "rfc9980"}

func ring(generation uint64) state.DeviceEnrollment {
	return state.DeviceEnrollment{Version: 6, Generation: generation, Fingerprint: signInFP}
}

// onBothLayouts runs fn against the per-user store and, with a database, the shared layout.
func onBothLayouts(t *testing.T, fn func(t *testing.T, open func(t *testing.T) *state.Store)) {
	t.Run("per user", func(t *testing.T) {
		fn(t, func(t *testing.T) *state.Store {
			s, err := state.New(t.TempDir())
			must(t, err)
			t.Cleanup(func() { _ = s.Close() })
			return s
		})
	})
	t.Run("shared", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		// One database, a user of its own for each store. Device IDs are unique across users.
		e, users := sharedv2test.Setup(t), 0
		fn(t, func(t *testing.T) *state.Store {
			users++
			s := openScope(t, e, "orgA", "user"+strconv.Itoa(users))
			t.Cleanup(func() {
				for _, id := range []string{signInDev, "other", "paired"} {
					_, err := s.RemoveNativeDevice(id)
					must(t, err)
				}
			})
			return s
		})
	})
}

func signInRow(secret string) state.NativeDevice {
	return state.NativeDevice{DeviceID: signInDev, Platform: "ios", PushToken: "tok", SecretHash: secret, SSOIssuer: "https://id", SSOSubject: "sub", SSOIssuedAt: time.Now().Unix()}
}

// bring puts a fresh phone into the wanted state the way production does.
func bring(t *testing.T, s *state.Store, want state.NativeSignInKeys) {
	t.Helper()
	switch want {
	case state.NativeSignInNone:
		row := signInRow("h")
		row.NativeSignIn = state.NativeSignInNoKeys // a caller cannot claim it
		must(t, s.UpsertNativeDeviceByID(row))
	default:
		must(t, s.AddNativeSignInDevice(signInRow("h")))
	}
	if want == state.NativeSignInOwnKeys {
		if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(1), signInCaps); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	for value := state.NativeSignInKeys(0); value > want; value-- {
		must(t, s.NativeSignInKeyWriteStarts(signInDev))
	}
	if want == state.NativeSignInMayHoldKeys {
		must(t, s.NativeSignInMayHoldKeys(signInDev))
	}
	expectSignIn(t, s, want)
}

func expectSignIn(t *testing.T, s *state.Store, want state.NativeSignInKeys) {
	t.Helper()
	d, ok, err := s.GetNativeDevice(signInDev)
	if err != nil || !ok || d.NativeSignIn != want {
		t.Fatalf("native_signin = %d (%v, %v), want %d", d.NativeSignIn, ok, err, want)
	}
}

func expectReady(t *testing.T, s *state.Store, generation uint64, want bool) {
	t.Helper()
	for _, hosted := range []bool{false, true} {
		if ready, err := s.PGPV6Ready(generation, signInFP, hosted); err != nil || ready != want {
			t.Fatalf("hosted=%v: ready = %v, %v; want %v", hosted, ready, err, want)
		}
	}
}

var signInStates = map[string]state.NativeSignInKeys{
	"none": state.NativeSignInNone, "no keys": state.NativeSignInNoKeys, "own keys": state.NativeSignInOwnKeys,
	"may hold keys": state.NativeSignInMayHoldKeys, "making keys": -1,
}

// Every way a value changes, and the ones that must leave it alone.
func TestNativeSignInMoves(t *testing.T) {
	const none, noKeys, own, may = state.NativeSignInNone, state.NativeSignInNoKeys, state.NativeSignInOwnKeys, state.NativeSignInMayHoldKeys
	const one, two = state.NativeSignInKeys(-1), state.NativeSignInKeys(-2) // running key writes
	onBothLayouts(t, func(t *testing.T, open func(*testing.T) *state.Store) {
		for _, tc := range []struct {
			name string
			do   func(t *testing.T, s *state.Store)
			want map[state.NativeSignInKeys]state.NativeSignInKeys
		}{
			{"enrollment delivery", func(t *testing.T, s *state.Store) { must(t, s.RecordNativeDeviceDelivery(signInDev, ring(1))) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{one: none, two: none, none: none, noKeys: none, own: none, may: none}},
			{"handed a copy it can open", func(t *testing.T, s *state.Store) { must(t, s.NativeSignInMayHoldKeys(signInDev)) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{one: may, two: may, none: none, noKeys: may, own: own, may: may}},
			{"starts to make the keys", func(t *testing.T, s *state.Store) { must(t, s.NativeSignInKeyWriteStarts(signInDev)) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{none: none, noKeys: one, one: two, two: two - 1, own: own, may: may}},
			{"failed to make the keys", func(t *testing.T, s *state.Store) { must(t, s.NativeSignInKeyWriteFailed(signInDev)) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{none: none, noKeys: noKeys, one: noKeys, two: one, own: own, may: may}},
			{"own confirmation", func(t *testing.T, s *state.Store) {
				d, _, _ := s.GetNativeDevice(signInDev)
				ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(1), signInCaps)
				if err != nil || ok != (d.NativeSignIn != none) {
					t.Fatalf("confirmed = %v, %v from %d", ok, err, d.NativeSignIn)
				}
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: own, two: own, none: none, noKeys: own, own: own, may: own}},
			{"key change", func(t *testing.T, s *state.Store) {
				_, err := s.ClearDeviceEnrollments()
				must(t, err)
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: one, two: two, none: none, noKeys: noKeys, own: own, may: may}},
			{"owner removes the copy", func(t *testing.T, s *state.Store) { must(t, s.ForgetNativeDeviceEnrollment(signInDev)) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{one: none, two: none, none: none, noKeys: none, own: none, may: none}},
			{"phone says no", func(t *testing.T, s *state.Store) { must(t, s.SetNativeDeviceEncryptionEnrolled(signInDev, false)) },
				map[state.NativeSignInKeys]state.NativeSignInKeys{one: one, two: two, none: none, noKeys: noKeys, own: own, may: may}},
			{"publishes an enrollment key", func(t *testing.T, s *state.Store) {
				_, err := s.SetNativeDeviceEnrollmentKey(signInDev, "KEY", "now", []int{6}, signInCaps)
				must(t, err)
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: one, two: two, none: none, noKeys: noKeys, own: own, may: may}},
			{"new push address", func(t *testing.T, s *state.Store) {
				if ok, err := s.SetNativeDevicePush(signInDev, "h", "fcm", "tok2", "", ""); err != nil || !ok {
					t.Fatal(ok, err)
				}
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: one, two: two, none: none, noKeys: noKeys, own: own, may: may}},
			{"same credential registers", func(t *testing.T, s *state.Store) {
				must(t, s.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: signInDev, Platform: "ios", SecretHash: "h"}))
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: one, two: two, none: none, noKeys: noKeys, own: own, may: may}},
			{"pairs again under its ID", func(t *testing.T, s *state.Store) {
				must(t, s.UpsertNativeDevice(state.NativeDevice{DeviceID: signInDev, Platform: "ios", SecretHash: "new", NativeSignIn: own}))
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: none, two: none, none: none, noKeys: none, own: none, may: none}},
			{"pairs again by push token", func(t *testing.T, s *state.Store) {
				must(t, s.UpsertNativeDevice(state.NativeDevice{DeviceID: "other", Platform: "ios", PushToken: "tok", SecretHash: "new", NativeSignIn: own}))
			}, map[state.NativeSignInKeys]state.NativeSignInKeys{one: none, two: none, none: none, noKeys: none, own: none, may: none}},
		} {
			for from, want := range tc.want {
				t.Run(tc.name, func(t *testing.T) {
					s := open(t)
					bring(t, s, from)
					tc.do(t, s)
					expectSignIn(t, s, want)
				})
			}
		}
	})
}

// A phone that never had mail keys holds nothing back; one that has older keys does, also
// after a key change has cleared what the server knew about it.
func TestNativeSignInAndReadiness(t *testing.T) {
	onBothLayouts(t, func(t *testing.T, open func(*testing.T) *state.Store) {
		for name, value := range signInStates {
			t.Run(name, func(t *testing.T) {
				s := open(t)
				bring(t, s, value)
				expectReady(t, s, 1, value == state.NativeSignInNoKeys || value == state.NativeSignInOwnKeys)
				// The account's keys change.
				_, err := s.ClearDeviceEnrollments()
				must(t, err)
				expectReady(t, s, 2, value == state.NativeSignInNoKeys)
				if value == state.NativeSignInOwnKeys || value == state.NativeSignInMayHoldKeys || value < 0 {
					// Older keys confirmed late change nothing; the new ones open the gate again.
					if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(1), signInCaps); err != nil || !ok {
						t.Fatal(ok, err)
					}
					expectReady(t, s, 2, false)
					if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(2), signInCaps); err != nil || !ok {
						t.Fatal(ok, err)
					}
					expectReady(t, s, 2, true)
				}
			})
		}
		t.Run("enrolls after signing in", func(t *testing.T) {
			s := open(t)
			bring(t, s, state.NativeSignInNoKeys)
			// Delivered, not confirmed: it may already hold keys, so it counts from here on.
			must(t, s.RecordNativeDeviceDelivery(signInDev, ring(1)))
			expectReady(t, s, 1, false)
			if ok, err := s.ConfirmNativeDeviceEnrollment(signInDev, ring(1), signInCaps); err != nil || !ok {
				t.Fatal(ok, err)
			}
			expectReady(t, s, 1, true)
			_, err := s.ClearDeviceEnrollments()
			must(t, err)
			expectReady(t, s, 2, false)
			// It can confirm only a delivery, like any enrolled phone.
			if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(2), signInCaps); err != nil || ok {
				t.Fatal(ok, err)
			}
			expectReady(t, s, 2, false)
		})
		// An older server delivered to a phone at 1 and left the value. Whatever clears that record
		// must not make the phone look keyless.
		for name, clearIt := range map[string]func(s *state.Store) error{
			"key change":    func(s *state.Store) error { _, err := s.ClearDeviceEnrollments(); return err },
			"phone says no": func(s *state.Store) error { return s.SetNativeDeviceEncryptionEnrolled(signInDev, false) },
			"owner removes": func(s *state.Store) error { return s.ForgetNativeDeviceEnrollment(signInDev) },
		} {
			t.Run("delivered by an older server, "+name, func(t *testing.T) {
				s := open(t)
				row := signInRow("h")
				row.Platform = "android"
				must(t, s.AddNativeSignInDevice(row))
				expectReady(t, s, 1, true)
				must(t, s.DeliverLikeAnOlderServer(signInDev, ring(1)))
				expectSignIn(t, s, state.NativeSignInNoKeys)
				expectReady(t, s, 1, false)
				must(t, clearIt(s))
				expectSignIn(t, s, state.NativeSignInNone)
				expectReady(t, s, 2, false)
			})
		}
		t.Run("never back to an older ring", func(t *testing.T) {
			s := open(t)
			bring(t, s, state.NativeSignInNoKeys)
			for _, step := range []struct {
				generation uint64
				ok         bool
			}{{2, true}, {1, false}, {2, true}} {
				if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(step.generation), signInCaps); err != nil || ok != step.ok {
					t.Fatal(step.generation, ok, err)
				}
				expectReady(t, s, 2, true)
			}
		})
		t.Run("Android without keys keeps its place when the owner removes a copy", func(t *testing.T) {
			s := open(t)
			row := signInRow("h")
			row.Platform = "android"
			must(t, s.AddNativeSignInDevice(row))
			must(t, s.ForgetNativeDeviceEnrollment(signInDev))
			expectSignIn(t, s, state.NativeSignInNoKeys)
		})
		for _, from := range []state.NativeSignInKeys{state.NativeSignInNoKeys, state.NativeSignInOwnKeys, state.NativeSignInMayHoldKeys, -1} {
			t.Run("copy removed by the owner", func(t *testing.T) {
				s := open(t)
				bring(t, s, from)
				must(t, s.ForgetNativeDeviceEnrollment(signInDev))
				if ok, err := s.ConfirmNativeSignInKeys(signInDev, ring(1), signInCaps); err != nil || ok {
					t.Fatal("re-opened its own gate", ok, err)
				}
				expectReady(t, s, 1, false)
			})
		}
		t.Run("beside an unconfirmed paired phone", func(t *testing.T) {
			s := open(t)
			bring(t, s, state.NativeSignInNoKeys)
			must(t, s.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "paired", Platform: "android", SSOSubject: "sub", SSOIssuedAt: time.Now().Unix()}))
			expectReady(t, s, 1, false)
		})
	})
}
