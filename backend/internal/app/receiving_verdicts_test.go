//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/emersion/go-msgauth/dkim"

	classifier "github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func TestHostedPresealVerdicts(t *testing.T) {
	ctx := t.Context()
	const recipient = "one@example.test"
	var r *receivingRuntime
	t.Cleanup(mailbox.InstallSeal(func(ctx context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return processor.IncomingSeal(r.accounts, r.stateDir, r.state, nil)(ctx, owner, raw)
	}))
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	if err := r.holding.SetTenancy(ctx, func(ctx context.Context, issuer, subject string) (string, error) {
		return tenancy.SubjectOrg(ctx, r.tenancy, issuer, subject)
	}); err != nil {
		t.Fatal(err)
	}
	u := created[0]
	key, err := pgpmailtest.GenerateIdentity("One", recipient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.accounts.SetPGPIdentityClientProtected(u.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "test", time.Now().Format(time.RFC3339), nil); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.OutOfOfficeRemote = true
	cfg.Labels.Allowlist = []string{"Primary", "Promotions"}
	configPath := filepath.Join(r.configDir, "config.yaml")
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	settingsPath := config.UserSettingsPath(r.configDir, u.ID)
	settings, err := config.LoadUserLabelSettings(settingsPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	settings.Labels.AutoApplyEnabled = true
	settings.OutOfOffice = config.OutOfOffice{Enabled: true, Remote: config.RemoteOn, LocalMessage: "local vacation", RemoteMessage: "remote vacation", Period: "vacation"}
	if err := config.SaveUserSettings(settingsPath, settings); err != nil {
		t.Fatal(err)
	}
	secretDir := t.TempDir()
	t.Setenv("SECRET_DIR", secretDir)
	relayKeyPath := filepath.Join(secretDir, "native-relay.key")
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(r.configDir, "native-relay.json"), relayKeyPath,
		mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: u.NativeMailboxIssuer, Host: "127.0.0.1", Port: 2465, Username: "fixture", Password: "fixture"}); err != nil {
		t.Fatal(err)
	}

	nonce := hex.EncodeToString(randomHostedBytes(t, 8))
	marker := "private-preseal-" + strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return 'g' + r - '0'
		}
		return r
	}, nonce)
	checkWAL := watchHostedWAL(t, nonce, marker)
	var logBytes bytes.Buffer
	logger, err := logging.NewWithOutput(&logBytes)
	if err != nil {
		t.Fatal(err)
	}
	was := slog.Default()
	slog.SetDefault(slog.New(logger.Handler()))
	t.Cleanup(func() { slog.SetDefault(was) })
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var prompt struct {
			Prompt string
			Format json.RawMessage
		}
		if err := json.NewDecoder(req.Body).Decode(&prompt); err != nil || len(prompt.Format) != 0 && !strings.Contains(prompt.Prompt, marker) {
			t.Error("local classifier did not see the plaintext")
		}
		_, _ = fmt.Fprint(w, `{"response":"Promotions"}`)
	}))
	defer llm.Close()
	p, err := processor.New(cfg, logger, r.state, r.accounts, r.stateDir, r.configDir, &health.Service{}, classifier.NewHTTPClient(llm.URL, "", "", "", time.Second), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	p.SetOrgGate(&tenancy.Gate{DB: r.tenancy})
	p.SetMemberKeys(api.MemberKeys(logger, r.accounts, r.state, r.tenancy, r.configDir, r.stateDir))
	r.hostedPoller = p
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.hostedLookupTXT = func(_ context.Context, name string) ([]string, error) {
		switch strings.TrimSuffix(name, ".") {
		case "test._domainkey.outside.test", "test._domainkey.example.test":
			return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}, nil
		default:
			return nil, errors.New("test TXT record not found")
		}
	}
	a := assignment(t, r, u)
	box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if err := box.CreateFolder(ctx, "Projects"); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.New(config.UserDir(r.stateDir, u.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct{ match, action, folder string }{{"move-me", "move", "Projects"}, {"junk-me", "spam", ""}} {
		if _, err := rs.Upsert(rules.Rule{Name: v.match, Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: v.match}}}, Actions: []rules.Action{{Type: v.action, Value: v.folder}, {Type: "stop"}}}); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		id, sender, body, folder string
		suspect, tampered        bool
		eligible                 bool
		replies                  int
	}{
		{"forged", "forged@outside.test", "move-me", "Projects", false, true, false, 0},
		{"scanner", "scanner@outside.test", "move-me", "Junk", true, false, false, 0},
		{"rule-junk", "rule@outside.test", "junk-me", "Junk", false, false, false, 0},
		{"trial", "trial@outside.test", "plain", "INBOX", false, false, true, 0},
		{"valid", "valid@outside.test", "plain", "INBOX", false, false, true, 1},
		{"unsigned-to", "unsigned@outside.test", "plain", "INBOX", false, false, false, 1},
		{"old-period", "old@outside.test", "plain", "INBOX", false, false, true, 1},
		{"other-org", "two@example.test", "plain", "INBOX", false, false, false, 1},
		{"suspended", "suspended@outside.test", "plain", "INBOX", false, false, true, 1},
	} {
		t.Run(tc.id, func(t *testing.T) {
			if tc.id == "valid" {
				old, err := tenancy.LookupOrg(ctx, r.tenancy, receivingOrgA)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				if err := tenancy.ApplyOrg(ctx, r.tenancy, suitedir.Org{ID: receivingOrgA, Status: suitedir.OrgActive, Enabled: true, Revision: old.Revision + 1, HomeRegion: old.HomeRegion}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix()}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.id == "other-org" {
				cfg.OutOfOfficeRemote = false
				if err := config.Save(configPath, cfg); err != nil {
					t.Fatal(err)
				}
			}
			raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nReply-To: ignored@outside.test\r\nMessage-ID: <%s@outside.test>\r\nSubject: %s\r\n\r\n%s %s\r\n%s\r\n", tc.sender, recipient, tc.id, marker, tc.body, marker, hex.EncodeToString(randomHostedBytes(t, 256)))
			_, domain, _ := strings.Cut(tc.sender, "@")
			var signed bytes.Buffer
			headers := []string{"From", "Message-ID", "Subject"}
			if tc.id != "unsigned-to" {
				headers = append(headers, "To")
			}
			if err := dkim.Sign(&signed, strings.NewReader(raw), &dkim.SignOptions{Domain: domain, Selector: "test", Signer: priv, HeaderKeys: headers}); err != nil {
				t.Fatal(err)
			}
			wire := signed.Bytes()
			if tc.tampered {
				wire = append(wire, []byte("changed after signing\r\n")...)
			}
			if err := r.bind(ctx, tc.id, tc.sender, recipient); err != nil {
				t.Fatal(err)
			}
			t.Setenv("KYPOST_RECEIVING_RSPAMD", "false")
			accept := func() error { return r.accept(ctx, tc.id, tc.sender, bytes.NewReader(wire)) }
			if tc.suspect {
				scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = fmt.Fprint(w, `{"action":"add header","is_skipped":false}`)
				}))
				defer scanner.Close()
				d, err := r.holding.Get(ctx, receivingGateway, tc.id)
				if err != nil {
					t.Fatal(err)
				}
				proofs, err := r.verifyDomains(ctx, []string{recipient})
				if err != nil {
					t.Fatal(err)
				}
				scan, err := scanReceivingSpam(ctx, wire, d, "192.0.2.1", "mx.outside.test", scanner.URL)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.commitAccept(ctx, d, tc.sender, "", wire, proofs, scan.verdict, r.receiptProvenance(ctx, wire, scan.Authentication, "")); err != nil {
					t.Fatal(err)
				}
			} else if err := accept(); err != nil {
				t.Fatal(err)
			}
			d, err := r.holding.Get(ctx, receivingGateway, tc.id)
			c := d.Copies[a.Owner.Mailbox]
			if err != nil || len(d.Raw) != 0 || c.Kind != ingress.CopyOwner || c.Verdict == nil || (c.Verdict.AutoReplyPeriod != "") != tc.eligible || c.Verdict.ForwardClean || bytes.Contains(c.Raw, []byte(marker)) {
				t.Fatalf("invalid hosted edge copy: %s verdict %+v: %v", c.Kind, c.Verdict, err)
			}
			if tc.id == "old-period" {
				settings.OutOfOffice.Period = "next-vacation"
				if err := config.SaveUserSettings(settingsPath, settings); err != nil {
					t.Fatal(err)
				}
			}
			if tc.id == "other-org" {
				cfg.OutOfOfficeRemote = true
				if err := config.Save(configPath, cfg); err != nil {
					t.Fatal(err)
				}
			}
			if tc.id == "suspended" {
				setOrg(t, r.tenancy, receivingOrgA, suitedir.OrgSuspended)
				t.Cleanup(func() { setOrg(t, r.tenancy, receivingOrgA, suitedir.OrgActive) })
			}
			r.importPass(ctx, "test-worker", nil, logger)
			list, err := box.List(ctx, tc.folder, 0, 10)
			if err != nil || len(list) == 0 || !strings.Contains(list[0].Sender, tc.sender) {
				t.Fatalf("sealed message did not land in %s: %v", tc.folder, err)
			}
			if got, err := box.Raw(ctx, tc.folder, list[0].ID); err != nil || !bytes.Equal(got, c.Raw) {
				t.Fatalf("import did not keep edge ciphertext: %v", err)
			}
			if tc.folder == "INBOX" && !slices.Contains(list[0].Labels, "Promotions") {
				t.Fatalf("classifier labels: %v", list[0].Labels)
			}
			if err := accept(); err != nil {
				t.Fatal("replay:", err)
			}
			r.importPass(ctx, "test-worker", nil, logger)
			ids, err := box.PendingOutbound(ctx, 10)
			if err != nil || len(ids) != tc.replies {
				t.Fatalf("queued %d replies, want %d: %v; %s", len(ids), tc.replies, err, logBytes.String())
			}
			if len(ids) > 0 {
				key, err := cryptutil.LoadKey(relayKeyPath)
				if err != nil {
					t.Fatal(err)
				}
				job, _, _, err := box.ReadOutbound(ctx, key, ids[0])
				if err != nil || len(job.Deliveries) != 1 || !slices.Equal(job.Deliveries[0].Recipients, []string{"valid@outside.test"}) {
					t.Fatal("wrong automatic reply destination:", err)
				}
				reply, err := imapadapter.ParseRawContent(job.Sent)
				if err != nil || strings.TrimSpace(reply.Text) != "remote vacation" || bytes.Contains(job.Sent, []byte(marker)) || bytes.Contains(job.Sent, []byte("In-Reply-To:")) || bytes.Contains(job.Sent, []byte("References:")) {
					t.Fatal("wrong automatic reply contents:", err)
				}
			}
		})
	}
	t.Run("key-added-between-accept-and-import", func(t *testing.T) {
		keyless := created[1]
		a := assignment(t, r, keyless)
		rs, err := rules.New(config.UserDir(r.stateDir, keyless.ID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Upsert(rules.Rule{Name: "Keyless Junk", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: "junk-me"}}}, Actions: []rules.Action{{Type: "spam"}, {Type: "stop"}}}); err != nil {
			t.Fatal(err)
		}
		const id, sender = "keyless", "sender@outside.test"
		raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\njunk-me %s\r\n", sender, a.Address, marker, marker)
		t.Setenv("KYPOST_RECEIVING_RSPAMD", "false")
		if err := r.bind(ctx, id, sender, a.Address); err != nil {
			t.Fatal(err)
		}
		if err := r.accept(ctx, id, sender, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		d, err := r.holding.Get(ctx, receivingGateway, id)
		c := d.Copies[a.Owner.Mailbox]
		if err != nil || c.Kind != ingress.CopyOrg || c.Verdict == nil || c.Verdict.Folder != "Junk" {
			t.Fatalf("keyless copy lost its verdict: %v", err)
		}
		if _, err := r.accounts.SetPGPIdentityClientProtected(keyless.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "test", time.Now().Format(time.RFC3339), nil); err != nil {
			t.Fatal(err)
		}
		r.importPass(ctx, "test-worker", nil, logger)
		box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		defer box.Close()
		list, err := box.List(ctx, "Junk", 0, 10)
		if err != nil || len(list) != 1 {
			t.Fatalf("keyless edge verdict did not file the newly sealed copy: %v", err)
		}
	})
	t.Run("encrypted-through-mx", func(t *testing.T) {
		a := assignment(t, r, u)
		const id, sender, encCanary = "enc-mx", "pgp-sender@outside.test", "ciphertext-opaque-8812"
		// RFC 3156 PGP/MIME message carrying the body-rule keyword "junk-me" inside
		// ciphertext only: outer headers have no matching rule, so it must NOT trigger
		// the body rule and must land directly in INBOX labelled Primary at import.
		raw := fmt.Sprintf(
			"From: %s\r\nTo: %s\r\nSubject: Encrypted message\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"mxenc\"\r\n\r\n--mxenc\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--mxenc\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\njunk-me %s\r\n-----END PGP MESSAGE-----\r\n--mxenc--\r\n",
			sender, a.Address, encCanary,
		)
		t.Setenv("KYPOST_RECEIVING_RSPAMD", "false")
		if err := r.bind(ctx, id, sender, a.Address); err != nil {
			t.Fatal(err)
		}
		if err := r.accept(ctx, id, sender, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		d, err := r.holding.Get(ctx, receivingGateway, id)
		c := d.Copies[a.Owner.Mailbox]
		if err != nil || c.Verdict == nil || c.Verdict.Folder != "" || c.Verdict.Label != "Primary" || !slices.Equal(c.Verdict.Labels, []string{"Primary"}) {
			t.Fatalf("encrypted MX verdict = %+v, err=%v; want INBOX + Primary", c.Verdict, err)
		}
		if c.Verdict.ForwardClean || c.Verdict.AutoReplyPeriod != "" {
			t.Fatalf("encrypted MX verdict must never forward or auto-reply: %+v", c.Verdict)
		}
		if bytes.Contains(logBytes.Bytes(), []byte(encCanary)) {
			t.Fatal("encrypted ciphertext canary appeared in logs")
		}
		r.importPass(ctx, "test-worker", nil, logger)
		box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		defer box.Close()
		list, err := box.List(ctx, "INBOX", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range list {
			if strings.Contains(m.Sender, sender) && slices.Contains(m.Labels, "Primary") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("encrypted MX message not immediately labelled Primary in INBOX: %+v", list)
		}
	})
	t.Run("non-pgp-multipart-encrypted-runs-body-rules", func(t *testing.T) {
		a := assignment(t, r, u)
		const id, sender = "fake-enc-mx", "spoof-enc@outside.test"
		raw := fmt.Sprintf(
			"From: %s\r\nTo: %s\r\nSubject: Notice\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"fakeenc\"\r\n\r\n--fakeenc\r\nContent-Type: text/plain\r\n\r\njunk-me %s\r\n--fakeenc--\r\n",
			sender, a.Address, marker,
		)
		t.Setenv("KYPOST_RECEIVING_RSPAMD", "false")
		if err := r.bind(ctx, id, sender, a.Address); err != nil {
			t.Fatal(err)
		}
		if err := r.accept(ctx, id, sender, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		d, err := r.holding.Get(ctx, receivingGateway, id)
		c := d.Copies[a.Owner.Mailbox]
		if err != nil || c.Verdict == nil || c.Verdict.Folder != "Junk" {
			t.Fatalf("non-PGP multipart/encrypted verdict = %+v, err=%v; want Folder=Junk", c.Verdict, err)
		}
		if c.Verdict.ForwardClean || c.Verdict.AutoReplyPeriod != "" {
			t.Fatalf("non-PGP multipart/encrypted verdict must not forward or auto-reply: %+v", c.Verdict)
		}
		r.importPass(ctx, "test-worker", nil, logger)
		box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		defer box.Close()
		junkList, err := box.List(ctx, "Junk", 0, 20)
		if err != nil {
			t.Fatal(err)
		}
		foundJunk := false
		for _, m := range junkList {
			if strings.Contains(m.Sender, sender) {
				foundJunk = true
				break
			}
		}
		if !foundJunk {
			t.Fatalf("non-PGP multipart/encrypted message did not land in Junk: %+v", junkList)
		}
		inboxList, err := box.List(ctx, "INBOX", 0, 20)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range inboxList {
			if strings.Contains(m.Sender, sender) {
				t.Fatalf("non-PGP multipart/encrypted message unexpectedly landed in INBOX: %+v", m)
			}
		}
	})
	for _, root := range []string{r.stateDir, r.configDir} {
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(path)
			if bytes.Contains(b, []byte(marker)) {
				t.Errorf("mail plaintext in %s", path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Contains(logBytes.Bytes(), []byte(marker)) {
		t.Error("mail plaintext in logs")
	}
	checkWAL()
}

func randomHostedBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func watchHostedWAL(t *testing.T, nonce, marker string) func() {
	t.Helper()
	if !dbbackend.OnPostgresTest() {
		return func() {}
	}
	db, err := sql.Open("pgx", os.Getenv(dbbackend.EnvTestURL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	slot := "hosted_preseal_" + nonce
	if _, err := db.Exec("SELECT pg_create_physical_replication_slot($1, true)", slot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("SELECT pg_drop_replication_slot($1)", slot); err != nil {
			t.Error(err)
		}
	})
	return func() {
		t.Helper()
		if _, err := db.Exec("SELECT pg_switch_wal()"); err != nil {
			t.Fatal(err)
		}
		var found bool
		if err := db.QueryRow(`SELECT EXISTS (SELECT FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$'
			AND position(convert_to($1, 'UTF8') in pg_read_binary_file('pg_wal/' || name)) > 0)`, marker).Scan(&found); err != nil || found {
			t.Fatalf("WAL plaintext marker found=%t: %v", found, err)
		}
	}
}
