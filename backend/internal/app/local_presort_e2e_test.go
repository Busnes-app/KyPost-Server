//go:build linux

package app

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Proves end-to-end that installing the server-side local sorter (installLocalSorter,
// as runServer does) makes same-cell Krotri-to-Krotri mail visible in the Primary tab
// via GET /api/inbox while kypost-daemon is stopped, and that starting the daemon
// afterward keeps it in Primary with exact-once push, decision, and unread count
// across internal plaintext (keyed), internal encrypted (E2E PGP), keyless hosted
// owner, and self-hosted single-tenant modes.
func TestRunServerLocalPreSortVisibleBeforeAndAfterDaemon(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hosted    bool
		keyed     bool
		encrypted bool
	}{
		{"hosted-keyed-plaintext", true, true, false},
		{"hosted-keyed-encrypted", true, true, true},
		{"hosted-keyless-plaintext", true, false, false},
		{"self-hosted-single-tenant-plaintext", false, false, false},
		{"self-hosted-single-tenant-encrypted", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var r *receivingRuntime
			var created []users.User
			if tc.hosted {
				r, created = importFixture(t, receivingOrgA, receivingOrgB)
			} else {
				r, created = receivingFixtureIn(t, "", "")
			}
			alice, bob := created[0], created[1]
			if tc.keyed {
				key, err := pgpmailtest.GenerateIdentity("Two", "two@example.test")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.accounts.SetPGPIdentityClientProtected(bob.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "test", time.Now().Format(time.RFC3339), nil); err != nil {
					t.Fatal(err)
				}
				bob, _ = r.accounts.Get(bob.ID)
			}

			secretDir := t.TempDir()
			t.Setenv("CONFIG_DIR", r.configDir)
			t.Setenv("STATE_DIR", r.stateDir)
			t.Setenv("SECRET_DIR", secretDir)
			t.Setenv("LOG_DIR", t.TempDir())

			logger, err := logging.NewWithOutput(io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfgPath := filepath.Join(r.configDir, "config.yaml")
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}

			d := runDeps{
				nativeMail:        true,
				aiSortingOffCause: config.AIOffSetting,
				cfg:               cfg,
				configPath:        cfgPath,
				configDir:         r.configDir,
				stateDir:          r.stateDir,
				logger:            logger,
				store:             r.state,
				users:             r.accounts,
				health:            health.NewService(),
				tenancy:           r.tenancy,
			}
			var orgGate *tenancy.Gate
			if tc.hosted {
				orgGate = &tenancy.Gate{DB: r.tenancy}
			}

			// Exactly what runServer does: install local sorter without starting any poller.
			_, stopLocal, err := installLocalSorter(d)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(stopLocal)

			// Configure Bob's notification settings & pull-mode device so both GET /api/inbox
			// auth and daemon push counts are observable without external network calls.
			bobSettings, err := config.LoadUserLabelSettings(config.UserSettingsPath(r.configDir, bob.ID), cfg)
			if err != nil {
				t.Fatal(err)
			}
			bobSettings.Notifications = config.UserNotificationSettings{Mode: "all"}
			if err := config.SaveUserSettings(config.UserSettingsPath(r.configDir, bob.ID), bobSettings); err != nil {
				t.Fatal(err)
			}
			bobState, err := state.OpenNative(config.UserDir(r.stateDir, bob.ID), bob.NativeMailboxSource)
			if err != nil {
				t.Fatal(err)
			}
			deviceSecret := rand.Text()
			nowUnix := time.Now().Unix()
			if err := bobState.UpsertNativeDevice(state.NativeDevice{
				DeviceID:      "bob-phone",
				UserID:        bob.ID,
				Platform:      "android",
				PushToken:     "synthetic",
				SecretHash:    users.HashDeviceSecret(deviceSecret),
				ExpiresAt:     nowUnix + 3600,
				HardExpiresAt: nowUnix + 7200,
				SSOSubject:    bob.SSOSub,
				SSOIssuedAt:   nowUnix,
			}); err != nil {
				t.Fatal(err)
			}
			if err := bobState.SetNativeDeliveryMode(state.DeliveryModePull); err != nil {
				t.Fatal(err)
			}
			_ = bobState.Close()

			// Build API server on loopback for GET /api/inbox visibility check (daemon still STOPPED).
			t.Setenv("WEB_PORT", strconv.Itoa(freeTCPPort(t)))
			t.Setenv("TLS_CERT_FILE", "")
			t.Setenv("TLS_KEY_FILE", "")
			srv := api.NewServer(cfg, logger, d.health, r.accounts, nil, nil)
			srv.EnableNativeMail()
			if tc.hosted {
				srv.UseTenancy(r.tenancy, "", nil)
			}
			srv.Prepare()
			serveDone := make(chan error, 1)
			go func() { serveDone <- srv.Serve() }()
			t.Cleanup(func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutCtx)
				<-serveDone
			})
			origin := "http://127.0.0.1:" + os.Getenv("WEB_PORT")
			httpClient := &http.Client{Timeout: 5 * time.Second}
			for deadline := time.Now().Add(5 * time.Second); ; {
				resp, err := httpClient.Get(origin + "/healthz")
				if err == nil {
					_ = resp.Body.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("API startup timeout: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			fetchInbox := func() map[string][]struct {
				MessageID string `json:"messageId"`
				Status    string `json:"status"`
			} {
				req, err := http.NewRequest(http.MethodGet, origin+"/api/inbox?limit=50&bodies=0", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Kypost-Device-Id", "bob-phone")
				req.Header.Set("X-Kypost-Device-Secret", deviceSecret)
				resp, err := httpClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET /api/inbox status=%d body=%s", resp.StatusCode, string(bodyBytes))
				}
				var out struct {
					ByTab map[string][]struct {
						MessageID string `json:"messageId"`
						Status    string `json:"status"`
					} `json:"byTab"`
				}
				if err := json.Unmarshal(bodyBytes, &out); err != nil {
					t.Fatal(err)
				}
				return out.ByTab
			}

			sender := sso.NativeOutbound{
				ConfigDir:  r.configDir,
				StateRoot:  r.stateDir,
				SecretDir:  secretDir,
				Accounts:   r.accounts,
				Domains:    r.domains,
				Settings:   sso.NewStore(r.configDir),
				Logger:     logger,
				SendLedger: r.state,
				Feedback:   r.state,
				Safety:     r.state,
			}
			if tc.hosted {
				t.Setenv("KYPOST_SEND_EXTERNAL_DOMAINS", "")
				sender.Orgs = orgGate
				sender.CheckEncryption = func(context.Context, mailbox.OutboundJob) error { return nil }
				sender.Sealed = func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil }
				sender.Admission = func(context.Context, string, users.User, []string, string, config.SendQuota, time.Time) (time.Duration, error) {
					return 0, nil
				}
			}

			sendOne := func(subject, body string) {
				var raw []byte
				if tc.encrypted {
					raw = []byte("From: one@example.test\r\nTo: two@example.test\r\nSubject: " + pgpmail.OuterPlaceholderSubject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b1\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nopaque-" + body + "\r\n-----END PGP MESSAGE-----\r\n--b1--\r\n")
				} else {
					raw = []byte("From: one@example.test\r\nTo: two@example.test\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + body + "\r\n")
				}
				id, err := fsutil.NewUUIDv4()
				if err != nil {
					t.Fatal(err)
				}
				job := mailbox.OutboundJob{
					From:            "one@example.test",
					NativeSendEpoch: alice.NativeSendEpoch,
					PGPRevision:     alice.PGPRevision,
					Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"two@example.test"}, Raw: raw}},
					Sent:            raw,
				}
				res, err := sender.Send(ctx, alice.ID, id, job)
				if err != nil || !res.Accepted {
					t.Fatalf("Send failed: res=%+v err=%v", res, err)
				}
			}

			// 1) Daemon STOPPED: send message #1 -> immediately visible in Primary, NOT Uncategorized.
			sendOne("with-daemon-stopped", "hello-stopped")
			byTab := fetchInbox()
			if len(byTab["Primary"]) != 1 || byTab["Primary"][0].Status != "unread" || len(byTab["Uncategorized"]) != 0 {
				t.Fatalf("with daemon stopped: Primary=%+v Uncategorized=%+v; want 1 unread in Primary, 0 in Uncategorized", byTab["Primary"], byTab["Uncategorized"])
			}

			// 2) Daemon STARTS: run two poll ticks -> still 1 unread in Primary, 1 decision, 1 push.
			daemonPoller, err := processor.New(cfg, logger, r.state, r.accounts, r.stateDir, r.configDir, d.health, newClassifierClient(cfg), nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(daemonPoller.Stop)
			daemonPoller.DisableAISorting()
			daemonPoller.EnableNativeMail()
			if tc.hosted {
				daemonPoller.SetOrgGate(orgGate)
			}
			daemonPoller.TriggerNow()
			daemonPoller.TriggerNow()

			byTab = fetchInbox()
			if len(byTab["Primary"]) != 1 || byTab["Primary"][0].Status != "unread" || len(byTab["Uncategorized"]) != 0 {
				t.Fatalf("after daemon start: Primary=%+v Uncategorized=%+v; want 1 unread in Primary", byTab["Primary"], byTab["Uncategorized"])
			}
			bobStateRead, err := state.OpenReadOnly(config.UserDir(r.stateDir, bob.ID))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = bobStateRead.Close() })
			if queued, _, err := bobStateRead.PullNotificationsAfterStrict("bob-phone", 0); err != nil || len(queued) != 1 {
				t.Fatalf("after daemon start: pushes=%d err=%v; want 1", len(queued), err)
			}
			if decisions, err := bobStateRead.DecisionsStrict(0); err != nil || len(decisions) != 1 {
				t.Fatalf("after daemon start: decisions=%d err=%v; want 1", len(decisions), err)
			}

			// 3) Reverse order (daemon running at delivery, ticks twice BEFORE /api/inbox fetch):
			sendOne("with-daemon-running", "hello-running")
			daemonPoller.TriggerNow()
			daemonPoller.TriggerNow()

			byTab = fetchInbox()
			if len(byTab["Primary"]) != 2 || len(byTab["Uncategorized"]) != 0 {
				t.Fatalf("reverse order: Primary=%d Uncategorized=%d; want 2 in Primary, 0 in Uncategorized", len(byTab["Primary"]), len(byTab["Uncategorized"]))
			}
			if queued, _, err := bobStateRead.PullNotificationsAfterStrict("bob-phone", 0); err != nil || len(queued) != 2 {
				t.Fatalf("reverse order: pushes=%d err=%v; want 2", len(queued), err)
			}
			if decisions, err := bobStateRead.DecisionsStrict(0); err != nil || len(decisions) != 2 {
				t.Fatalf("reverse order: decisions=%d err=%v; want 2", len(decisions), err)
			}
		})
	}
}

// Proves that reloading config.yaml updates the active local-delivery sorter in
// every process mode: --mode server, --mode daemon (both standby and elected
// runDaemonRole), and --mode all (shared poller).
func TestLocalSorterReloadEveryMode(t *testing.T) {
	for _, mode := range []string{"server", "daemon-standby", "daemon-elected", "all"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			r, created := receivingFixtureIn(t, "", "")
			alice, bob := created[0], created[1]

			secretDir := t.TempDir()
			t.Setenv("CONFIG_DIR", r.configDir)
			t.Setenv("STATE_DIR", r.stateDir)
			t.Setenv("SECRET_DIR", secretDir)
			t.Setenv("LOG_DIR", t.TempDir())

			logger, err := logging.NewWithOutput(io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.Labels.Allowlist = []string{"Primary", "Promotions"}
			cfgPath := filepath.Join(r.configDir, "config.yaml")
			if err := config.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}

			// Keep Bob's per-user allowlist empty so it seeds from the live global config.
			bobSettingsPath := config.UserSettingsPath(r.configDir, bob.ID)
			if err := config.SaveUserSettings(bobSettingsPath, config.UserSettings{}); err != nil {
				t.Fatal(err)
			}

			d := runDeps{
				nativeMail:        true,
				aiSortingOffCause: config.AIOffSetting,
				cfg:               cfg,
				configPath:        cfgPath,
				configDir:         r.configDir,
				stateDir:          r.stateDir,
				logger:            logger,
				store:             r.state,
				users:             r.accounts,
				health:            health.NewService(),
			}

			var (
				localSorter   *processor.Poller
				electedPoller *processor.Poller
				allPoller     *processor.Poller
			)
			switch mode {
			case "server":
				var stopLocal func()
				localSorter, stopLocal, err = installLocalSorter(d)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(stopLocal)
				_ = newAPIServer(d, localSorter.UpdateConfig)
			case "daemon-standby":
				var stopLocal func()
				localSorter, stopLocal, err = installLocalSorter(d)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(stopLocal)
			case "daemon-elected":
				var stopLocal func()
				localSorter, stopLocal, err = installLocalSorter(d)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(stopLocal)
				electedPoller, err = processor.New(d.cfg, d.logger, d.store, d.users, d.stateDir, d.configDir, d.health, newClassifierClient(d.cfg), nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(electedPoller.Stop)
				electedPoller.DisableAISorting()
				electedPoller.EnableNativeMail()
				electedPoller.SetConfigPath(d.configPath)
				electedPoller.SetOnConfigUpdated(localSorter.UpdateConfig)
			case "all":
				allPoller, err = processor.New(d.cfg, d.logger, d.store, d.users, d.stateDir, d.configDir, d.health, newClassifierClient(d.cfg), nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(allPoller.Stop)
				allPoller.DisableAISorting()
				allPoller.EnableNativeMail()
				allPoller.SetConfigPath(d.configPath)
				t.Cleanup(mailbox.InstallSorter(allPoller.SortIncoming))
				t.Cleanup(mailbox.InstallLocalSorter(allPoller.SortLocalIncoming))
				_ = newAPIServer(d, allPoller.UpdateConfig)
			}

			sender := sso.NativeOutbound{
				ConfigDir:  r.configDir,
				StateRoot:  r.stateDir,
				SecretDir:  secretDir,
				Accounts:   r.accounts,
				Domains:    r.domains,
				Settings:   sso.NewStore(r.configDir),
				Logger:     logger,
				SendLedger: r.state,
				Feedback:   r.state,
				Safety:     r.state,
			}

			sendAndReadLabels := func(subject string) []string {
				raw := []byte("From: one@example.test\r\nTo: two@example.test\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nbody-" + subject + "\r\n")
				id, err := fsutil.NewUUIDv4()
				if err != nil {
					t.Fatal(err)
				}
				res, err := sender.Send(ctx, alice.ID, id, mailbox.OutboundJob{
					From:            "one@example.test",
					NativeSendEpoch: alice.NativeSendEpoch,
					PGPRevision:     alice.PGPRevision,
					Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"two@example.test"}, Raw: raw}},
					Sent:            raw,
				})
				if err != nil || !res.Accepted {
					t.Fatalf("Send(%s): res=%+v err=%v", subject, res, err)
				}
				a := assignment(t, r, bob)
				box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
				if err != nil {
					t.Fatal(err)
				}
				defer box.Close()
				list, err := box.List(ctx, "INBOX", 0, 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range list {
					if m.Subject == subject {
						return m.Labels
					}
				}
				t.Fatalf("message %q not found in bob INBOX: %+v", subject, list)
				return nil
			}

			if labels := sendAndReadLabels("before-reload"); !slices.Contains(labels, "Primary") {
				t.Fatalf("%s before reload: labels=%v, want Primary", mode, labels)
			}

			// Reload global config with a new fallback label.
			updated := cfg
			updated.Labels.Allowlist = []string{"Urgent", "Promotions"}
			if err := config.Save(cfgPath, updated); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "server":
				localSorter.UpdateConfig(updated)
			case "daemon-elected":
				electedPoller.TriggerNow()
				// Reset Bob's settings to unseeded so the next delivery proves
				// localSorter itself received the reloaded global config (not a
				// cached copy written to Bob's settings.json by electedPoller).
				if err := config.SaveUserSettings(bobSettingsPath, config.UserSettings{}); err != nil {
					t.Fatal(err)
				}
			case "all":
				allPoller.UpdateConfig(updated)
			case "daemon-standby":
				// Standby daemon has no poller tick or API callback; SortLocalIncoming
				// reloads config.yaml automatically when the file/table stamp changes.
			}

			if labels := sendAndReadLabels("after-reload"); !slices.Contains(labels, "Urgent") {
				t.Fatalf("%s after reload: labels=%v, want Urgent", mode, labels)
			}
		})
	}
}
