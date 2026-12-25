package backup

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/capsule"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// A copy of the receiving store holds no calendar key, with or without the tables for forwarding.
func TestIngressSnapshotForgetsCalendarKeys(t *testing.T) {
	dbbackend.SetURLForTest(t, "")
	for name, forwarding := range map[string]bool{"with forwarding": true, "without forwarding": false} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			live, copied := filepath.Join(t.TempDir(), "receiving", "ingress.db"), filepath.Join(t.TempDir(), "copy.db")
			g, err := ingress.Open(filepath.Dir(live), ingress.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100})
			if err != nil {
				t.Fatal(err)
			}
			if err := g.WantCalendarKey(ctx, "u", "o"); err != nil {
				t.Fatal(err)
			}
			if err := g.SetCalendarKey(ctx, ingress.CalendarKey{Owner: "u", Cell: "c", Account: "a", Version: 1, Key: []byte("CALENDAR-KEY"), Hash: "hash"}); err != nil {
				t.Fatal(err)
			}
			if err := g.Close(); err != nil {
				t.Fatal(err)
			}
			if !forwarding {
				db, err := sql.Open("sqlite", live)
				if err != nil {
					t.Fatal(err)
				}
				for _, table := range []string{"forward_jobs", "forward_arrivals", "forward_destinations", "forward_settings", "forward_attempts", "forward_redirect_grants", "forward_redirect_arrivals"} {
					if _, err := db.Exec(`DROP TABLE ` + table); err != nil {
						t.Fatal(err)
					}
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := snapshotMailDB(ctx, live, copied); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(copied); err != nil || bytes.Contains(data, []byte("CALENDAR-KEY")) {
				t.Fatal("the copy holds the key", err)
			}
			db, err := sql.Open("sqlite", copied)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var wanted, checked int
			var hash string
			if err := db.QueryRow(`SELECT wanted,checked,key_hash FROM calendar_keys WHERE owner='u'`).Scan(&wanted, &checked, &hash); err != nil || wanted != 1 || checked != 0 || hash != "" {
				t.Fatal(wanted, checked, hash, err)
			}
		})
	}
}

func TestForwardingSealedRestoreNeverRearmsOldMail(t *testing.T) {
	ctx := t.Context()
	s, u := nativeService(t)
	key := pinTestKey(t, s)
	life := sso.NewLifecycleStore(s.dirs.Config)
	a, found, err := life.NativeAssignment(u.NativeMailboxIssuer, u.SSOSub)
	if err != nil || !found {
		t.Fatal("missing native assignment", err)
	}
	addresses, err := life.NativeAddresses()
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(s.dirs.State, ingressBackupPath)
	limits := ingress.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}
	g, err := ingress.Open(filepath.Dir(live), limits)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.SetRoute(ctx, ingress.Route{Address: a.Address, Issuer: a.Owner.Issuer, Subject: a.Owner.Subject,
		Mailbox: u.ID, Generation: addresses[a.Address].Generation, Active: true, ValidUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const stamp, sender, target = "owners-proof", "sender@example.net", "verified@example.net"
	queueKey := bytes.Repeat([]byte{7}, 32)
	confirmation, err := g.RequestForwardConfirmation(ctx, u.ID, "", target, stamp, queueKey)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := g.ForwardChallenge(ctx, confirmation.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.ConfirmForwardDestination(ctx, confirmation.Token, challenge, stamp); err != nil {
		t.Fatal(err)
	}
	if err := g.UpdateForwardConsent(ctx, u.ID, confirmation.DestinationID, stamp, true, false, 0); err != nil {
		t.Fatal(err)
	}
	store, err := rules.New(filepath.Join(s.dirs.State, "users", u.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(rules.Rule{Name: "Arrivals", Enabled: true,
		Actions: []rules.Action{{Type: "redirect", Value: confirmation.DestinationID}}}); err != nil {
		t.Fatal(err)
	}
	list, seq, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SetForwardRedirects(ctx, u.ID, seq, rules.ForwardRoutingHash(list), map[string]ingress.ForwardRedirectProof{confirmation.DestinationID: {Authority: stamp, Required: true}}, nil); err != nil {
		t.Fatal(err)
	}
	pending, err := g.RequestForwardConfirmation(ctx, u.ID, "", "pending@example.net", stamp, queueKey)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := pgpmailtest.GenerateIdentity("One", a.Address)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("From: " + sender + "\r\nTo: " + a.Address + "\r\nSubject: original only\r\n\r\nNormal delivery.\r\n")
	sealedOriginal, err := pgpmail.EncryptStoredMIME(original, identity.ArmoredPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"queued", "accepted"} {
		scope := ingress.ForwardScope{Cell: "install", Owner: u.ID, Mailbox: u.ID, Gateway: ingress.LocalSMTPGateway,
			Delivery: id, Destination: confirmation.DestinationID, Revision: 1}
		job, err := ingress.SealForwardJob(scope, queueKey, bytes.Repeat([]byte("outbound copy only"), 1024))
		if err != nil {
			t.Fatal(err)
		}
		if err := g.BindNativeSMTP(ctx, id, sender, a.Address, u.ID); err != nil {
			t.Fatal(err)
		}
		if err := g.AcceptSettling(ctx, scope.Gateway, id, sender, original, map[string]ingress.Copy{
			u.ID: {Kind: ingress.CopyOwner, Raw: sealedOriginal, Verdict: &mailbox.Verdict{ForwardClean: true}},
		}, nil, nil, ingress.ScanClean, job); err != nil {
			t.Fatal(err)
		}
		if id == "accepted" {
			const returnPath = "return@example.net"
			if _, err := g.BeginForwardAttempt(ctx, scope, stamp, returnPath, queueKey); err != nil {
				t.Fatal(err)
			}
			if err := g.FinishForwardAttempt(ctx, scope, returnPath, "accepted"); err != nil {
				t.Fatal(err)
			}
		}
	}
	legacy := filepath.Join(t.TempDir(), "legacy.db")
	if err := state.SnapshotDBToFile(ctx, live, legacy); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", legacy)
	if err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err := db.QueryRow(`SELECT payload FROM forward_jobs WHERE delivery='queued'`).Scan(&ciphertext); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	unscrubbed, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	containsQueue := func(data []byte) bool { return bytes.Contains(data, ciphertext[8192:8256]) }
	if !containsQueue(unscrubbed) {
		t.Fatal("control did not find a ciphertext marker on an overflow page")
	}
	if err := os.WriteFile(filepath.Join(s.dirs.Secret, "forwarding.json"), []byte("operator-only relay profile"), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(res.LocalPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		name := "new-capsule"
		if old {
			name = "legacy-capsule-ingress"
		}
		t.Run(name, func(t *testing.T) {
			dbbackend.SetURLForTest(t, "")
			dir := filepath.Join(t.TempDir(), "staged")
			if _, _, err := capsule.Open(sealed, key, dir); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "private", "forwarding.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("backup included the operator relay profile", err)
			}
			path := filepath.Join(dir, "state", ingressBackupPath)
			if old {
				if err := os.WriteFile(filepath.Join(dir, "private", forwardProfileName), []byte("legacy relay profile"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, unscrubbed, 0600); err != nil {
					t.Fatal(err)
				}
			} else if data, err := os.ReadFile(path); err != nil || containsQueue(data) {
				t.Fatal("backup published queued ciphertext", err)
			}
			if native, err := QuarantineNativeRestore(dir); err != nil || !native {
				t.Fatal("native restore did not qualify", err)
			}
			if data, err := os.ReadFile(path); err != nil || containsQueue(data) {
				t.Fatal("restore published queued ciphertext", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "private", forwardProfileName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("restore retained a stale relay profile", err)
			}
			restored, err := ingress.OpenExisting(filepath.Dir(path), limits)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			settings, err := restored.ForwardSettings(ctx, u.ID)
			if err != nil || settings.Enabled || settings.Revision <= 1 || settings.DestinationID != confirmation.DestinationID || len(settings.Destinations) != 2 {
				t.Fatalf("restore lost preferences or restored authority: %+v, %v", settings, err)
			}
			if _, err := restored.ForwardChallenge(ctx, pending.Token); !errors.Is(err, ingress.ErrForwardChallenge) {
				t.Fatal("old verification link could still be redeemed", err)
			}
			if jobs, err := restored.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 0 {
				t.Fatal("restore queued old work", jobs, err)
			}
			if err := restored.BindNativeSMTP(ctx, "after-restore", sender, a.Address, u.ID); err != nil {
				t.Fatal(err)
			}
			if arrivals, err := restored.ForwardArrivals(ctx, "after-restore"); err != nil || len(arrivals) != 0 {
				t.Fatal("saved rules rearmed without consent", arrivals, err)
			}
			savedRules, err := rules.New(filepath.Join(dir, "state/users", u.ID))
			if err != nil {
				t.Fatal(err)
			}
			if restoredRules, err := savedRules.List(); err != nil || len(restoredRules) != 1 || restoredRules[0].Actions[0].Value != confirmation.DestinationID {
				t.Fatal("restore lost the redirect rule", restoredRules, err)
			}
			if err := restored.UpdateForwardConsent(ctx, u.ID, confirmation.DestinationID, stamp, true, false, settings.Revision); !errors.Is(err, ingress.ErrForwardDestination) {
				t.Fatal("restore retained destination verification", err)
			}
			newProof, err := restored.RequestForwardConfirmation(ctx, u.ID, confirmation.DestinationID, target, "new-authority", queueKey)
			if err != nil {
				t.Fatal(err)
			}
			newChallenge, err := restored.ForwardChallenge(ctx, newProof.Token)
			if err != nil {
				t.Fatal(err)
			}
			if err := restored.ConfirmForwardDestination(ctx, newProof.Token, newChallenge, "new-authority"); err != nil {
				t.Fatal(err)
			}
			if err := restored.UpdateForwardConsent(ctx, u.ID, confirmation.DestinationID, "new-authority", true, false, settings.Revision); err != nil {
				t.Fatal(err)
			}
			m, err := mailbox.Open(filepath.Join(dir, "state/users", u.ID, "mailbox"), a.Owner, a.Limits)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			for _, id := range []string{"queued", "accepted"} {
				if err := restored.ImportForwarding(ctx, id, "INBOX", func(mailbox.Owner) (*mailbox.Store, error) { return m, nil }); err != nil {
					t.Fatal(err)
				}
			}
			messages, err := m.List(ctx, "INBOX", 0, 10)
			if err != nil || len(messages) != 2 {
				t.Fatal("old receipts did not both file locally", messages, err)
			}
			for _, message := range messages {
				got, err := m.Raw(ctx, "INBOX", message.ID)
				if err != nil || !bytes.Equal(got, sealedOriginal) {
					t.Fatal("restore changed the owner-sealed original", err)
				}
			}
		})
	}
	if jobs, err := g.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 1 || jobs[0].Delivery != "queued" {
		t.Fatal("backup changed the live queue", jobs, err)
	}
}
