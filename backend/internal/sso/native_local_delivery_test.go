//go:build linux

package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type localPairFixture struct {
	sender    NativeOutbound
	life      *LifecycleStore
	alice     users.User
	bob       users.User
	aliceBox  NativeAssignment
	bobBox    NativeAssignment
	configDir string
	stateRoot string
	secretDir string
}

func newLocalPairFixture(t *testing.T, bobLimits mailbox.Limits) localPairFixture {
	t.Helper()
	ctx := context.Background()
	cfgDir, root, secrets := t.TempDir(), t.TempDir(), t.TempDir()
	accounts, err := users.LoadOrMigrate(ctx, cfgDir, filepath.Join(cfgDir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	life := NewLifecycleStore(cfgDir)
	domains := provenNativeDomain(t, cfgDir)
	// No native-relay.json and no native-relay.key created.
	settings := NewStore(cfgDir)
	if err := settings.Save(SSOSettings{Enabled: true, IssuerURL: nativeIssuer}); err != nil {
		t.Fatal(err)
	}
	nativeDesired(t, life, "alice", "alice@example.test", 1, true)
	alice, err := life.AllocateNativeAccount(ctx, root, nativeIssuer, "alice", domains, accounts, nativeLimits, "")
	if err != nil {
		t.Fatal(err)
	}
	nativeDesired(t, life, "bob", "bob@example.test", 1, true)
	bob, err := life.AllocateNativeAccount(ctx, root, nativeIssuer, "bob", domains, accounts, bobLimits, "")
	if err != nil {
		t.Fatal(err)
	}
	aliceBox, ok, err := life.NativeMailboxAssignment(alice.ID)
	if err != nil || !ok {
		t.Fatalf("alice assignment: %v %v", ok, err)
	}
	bobBox, ok, err := life.NativeMailboxAssignment(bob.ID)
	if err != nil || !ok {
		t.Fatalf("bob assignment: %v %v", ok, err)
	}
	sender := NativeOutbound{
		ConfigDir: cfgDir,
		StateRoot: root,
		SecretDir: secrets,
		Accounts:  accounts,
		Domains:   domains,
		Settings:  settings,
	}
	return localPairFixture{
		sender:    sender,
		life:      life,
		alice:     alice,
		bob:       bob,
		aliceBox:  aliceBox,
		bobBox:    bobBox,
		configDir: cfgDir,
		stateRoot: root,
		secretDir: secrets,
	}
}

func makeRaw(from, to, subject, body string) []byte {
	return []byte("From: " + from + "\r\nTo: " + to + "\r\nSubject: " + subject + "\r\n\r\n" + body + "\r\n")
}

func openBox(t *testing.T, stateRoot string, a NativeAssignment) *mailbox.Store {
	t.Helper()
	box, err := mailbox.OpenExisting(filepath.Join(a.Dir(stateRoot), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	return box
}

func inboxCountAndBody(t *testing.T, box *mailbox.Store, folder string) (int, []byte) {
	t.Helper()
	ctx := context.Background()
	msgs, err := box.List(ctx, folder, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) == 0 {
		return 0, nil
	}
	raw, err := box.Raw(ctx, folder, msgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return len(msgs), raw
}

// Pure same-cell native-to-native delivery works without native-relay.json, handles
// self-send without deadlock, respects plus addressing, and is idempotent on replay.
func TestNativeLocalDeliveryWithoutRelay(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)

	raw := makeRaw("alice@example.test", "bob@example.test", "hello bob", "local body")
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	job := mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
		Sent:            raw,
	}
	res, err := fx.sender.Send(ctx, fx.alice.ID, id, job)
	if err != nil || !res.Accepted || !res.SentSaved {
		t.Fatalf("local Send without relay: res=%+v err=%v", res, err)
	}

	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	n, gotRaw := inboxCountAndBody(t, bobStore, "INBOX")
	if n != 1 || !bytes.Contains(gotRaw, []byte("local body")) {
		t.Fatalf("bob INBOX: count=%d raw=%q", n, string(gotRaw))
	}
	hasReceipt, err := bobStore.HasReceipt(ctx, mailbox.LocalDeliveryGateway, id+":0")
	if err != nil || !hasReceipt {
		t.Fatalf("bob native-local receipt missing: has=%v err=%v", hasReceipt, err)
	}

	aliceStore := openBox(t, fx.stateRoot, fx.aliceBox)
	sentN, _ := inboxCountAndBody(t, aliceStore, "Sent")
	if sentN != 1 {
		t.Fatalf("alice Sent count = %d, want 1", sentN)
	}

	// Idempotent replay with the exact same (id, seq, raw) must not duplicate Bob's mail.
	if err := fx.sender.deliverLocal(ctx, nativeOutboundClaim{
		id:       id,
		sequence: 0,
		from:     "alice@example.test",
		delivery: mailbox.OutboundDelivery{Recipients: []string{"bob@example.test"}, Raw: raw, Local: true},
	}, raw); err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if n2, _ := inboxCountAndBody(t, bobStore, "INBOX"); n2 != 1 {
		t.Fatalf("replay duplicated message: count=%d", n2)
	}

	// Self-send (alice -> alice) must not deadlock and files both INBOX and Sent.
	selfID, _ := fsutil.NewUUIDv4()
	selfRaw := makeRaw("alice@example.test", "alice@example.test", "note to self", "self body")
	selfRes, err := fx.sender.Send(ctx, fx.alice.ID, selfID, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"alice@example.test"}, Raw: selfRaw}},
		Sent:            selfRaw,
	})
	if err != nil || !selfRes.Accepted || !selfRes.SentSaved {
		t.Fatalf("self-send: res=%+v err=%v", selfRes, err)
	}
	if inN, _ := inboxCountAndBody(t, aliceStore, "INBOX"); inN != 1 {
		t.Fatalf("alice INBOX count after self-send = %d, want 1", inN)
	}

	// Plus addressing: succeeds by default, refused permanently (550) when Bob turns off plus addressing.
	plusID, _ := fsutil.NewUUIDv4()
	plusRaw := makeRaw("alice@example.test", "bob+news@example.test", "tagged", "plus body")
	if res, err := fx.sender.Send(ctx, fx.alice.ID, plusID, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob+news@example.test"}, Raw: plusRaw}},
	}); err != nil || !res.Accepted {
		t.Fatalf("plus addressing allowed: res=%+v err=%v", res, err)
	}
	if err := config.SaveUserSettings(config.UserSettingsPath(fx.configDir, fx.bob.ID), config.UserSettings{
		RefusePlusAddresses: true,
	}); err != nil {
		t.Fatal(err)
	}
	plusDeniedID, _ := fsutil.NewUUIDv4()
	_, err = fx.sender.Send(ctx, fx.alice.ID, plusDeniedID, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob+news@example.test"}, Raw: plusRaw}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("plus disabled: got %v, want 550", err)
	}
	statuses, _, err := fx.sender.Status(ctx, fx.alice.ID, plusDeniedID)
	if err != nil || len(statuses) != 1 || statuses[0].State != "failed" {
		t.Fatalf("plus disabled outbox status = %+v err=%v, want failed", statuses, err)
	}
}

// Mail to a colleague whose mailbox is still being made waits, as mail from outside does.
func TestNativeLocalDeliveryWaitsForANewMailbox(t *testing.T) {
	ctx := context.Background()
	for _, step := range []string{"storage", "account"} {
		t.Run(step, func(t *testing.T) {
			fx := newLocalPairFixture(t, nativeLimits)
			nativeDesired(t, fx.life, "carol", "carol@example.test", 1, true)
			at(t, step, died)
			allocate := func() error {
				_, err := fx.life.AllocateNativeAccount(ctx, fx.stateRoot, nativeIssuer, "carol", fx.sender.Domains, fx.sender.Accounts, nativeLimits, "")
				return err
			}
			if err := allocate(); !errors.Is(err, errServerDied) {
				t.Fatal(err)
			}
			raw := makeRaw("alice@example.test", "carol@example.test", "welcome", "first mail")
			send := func() error {
				id, err := fsutil.NewUUIDv4()
				if err != nil {
					t.Fatal(err)
				}
				_, err = fx.sender.Send(ctx, fx.alice.ID, id, mailbox.OutboundJob{
					From:            "alice@example.test",
					NativeSendEpoch: fx.alice.NativeSendEpoch,
					PGPRevision:     fx.alice.PGPRevision,
					Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"carol@example.test"}, Raw: raw}},
				})
				return err
			}
			var te *textproto.Error
			if err := send(); !errors.As(err, &te) || te.Code != 451 {
				t.Fatalf("got %v, want 451", err)
			}
			if step == "account" { // somebody deactivated meanwhile gets no mail, now or later
				u, err := fx.sender.Accounts.GetBySSOSubIssuer(nativeIssuer, "carol")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fx.sender.Accounts.Deactivate(u.ID); err != nil {
					t.Fatal(err)
				}
				if err := send(); !errors.As(err, &te) || te.Code != 550 {
					t.Fatalf("deactivated: got %v, want 550", err)
				}
				if _, err := fx.sender.Accounts.Reactivate(u.ID); err != nil {
					t.Fatal(err)
				}
			}
			if err := allocate(); err != nil {
				t.Fatal(err)
			}
			if err := send(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Local delivery passes through mailbox.Store.Import's E2EE incoming seal and fails
// closed with permanent 552 on ErrSealTooLarge (never storing plaintext).
func TestNativeLocalDeliveryRespectsIncomingSeal(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)

	sealedMarker := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: sealed\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nCIPHERTEXT\r\n-----END PGP MESSAGE-----\r\n")
	var sealCalls int
	var failTooLarge bool
	remove := mailbox.InstallSeal(func(_ context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if owner.Mailbox == fx.bobBox.Owner.Mailbox {
			sealCalls++
			if failTooLarge {
				return nil, nil, func() {}, mailbox.ErrSealTooLarge
			}
			return sealedMarker, nil, func() {}, nil
		}
		return raw, nil, func() {}, nil
	})
	defer remove()

	raw := makeRaw("alice@example.test", "bob@example.test", "secret", "cleartext-must-not-land")
	id, _ := fsutil.NewUUIDv4()
	res, err := fx.sender.Send(ctx, fx.alice.ID, id, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
	})
	if err != nil || !res.Accepted {
		t.Fatalf("sealed local send: res=%+v err=%v", res, err)
	}
	if sealCalls != 1 {
		t.Fatalf("sealCalls = %d, want 1", sealCalls)
	}
	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	_, gotRaw := inboxCountAndBody(t, bobStore, "INBOX")
	if bytes.Contains(gotRaw, []byte("cleartext-must-not-land")) || !bytes.Contains(gotRaw, []byte("BEGIN PGP MESSAGE")) {
		t.Fatalf("stored message was not sealed: %q", string(gotRaw))
	}

	failTooLarge = true
	id2, _ := fsutil.NewUUIDv4()
	_, err = fx.sender.Send(ctx, fx.alice.ID, id2, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 552 {
		t.Fatalf("ErrSealTooLarge: got %v, want 552", err)
	}
	if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != 1 {
		t.Fatalf("ErrSealTooLarge stored message anyway: count=%d", n)
	}
}

// Local delivery enforces the recipient's per-mailbox quota (452 retryable when full).
func TestNativeLocalDeliveryRespectsMailboxQuota(t *testing.T) {
	ctx := context.Background()
	tinyLimits := mailbox.Limits{MessageBytes: 1024, PayloadBytes: 1024, Records: 100}
	fx := newLocalPairFixture(t, tinyLimits)

	chunk := makeRaw("alice@example.test", "bob@example.test", "chunk", strings.Repeat("x", 600))
	id1, _ := fsutil.NewUUIDv4()
	if _, err := fx.sender.Send(ctx, fx.alice.ID, id1, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: chunk}},
	}); err != nil {
		t.Fatalf("first within-quota delivery: %v", err)
	}

	id2, _ := fsutil.NewUUIDv4()
	_, err := fx.sender.Send(ctx, fx.alice.ID, id2, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: chunk}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 452 {
		t.Fatalf("quota overflow: got %v, want 452", err)
	}
	statuses, _, err := fx.sender.Status(ctx, fx.alice.ID, id2)
	if err != nil || len(statuses) != 1 || statuses[0].State != "retryable" {
		t.Fatalf("quota overflow status = %+v err=%v, want retryable", statuses, err)
	}
	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != 1 {
		t.Fatalf("quota overflow stored second message: count=%d", n)
	}
}

// Local delivery respects personal sender blocks: drops silently, increments
// mail_block_days, and returns accepted so the blocked sender learns nothing.
func TestNativeLocalDeliveryRespectsSenderBlocks(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)

	holding, err := ingress.Open(filepath.Join(fx.stateRoot, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer holding.Close()
	scope := ingress.MailBlockScope{Account: fx.bob.ID}
	if _, err := holding.PutMailBlock(ctx, scope, "address", "alice@example.test"); err != nil {
		t.Fatal(err)
	}

	raw := makeRaw("alice@example.test", "bob@example.test", "blocked", "should drop")
	id, _ := fsutil.NewUUIDv4()
	res, err := fx.sender.Send(ctx, fx.alice.ID, id, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
	})
	if err != nil || !res.Accepted {
		t.Fatalf("blocked local send must accept silently: res=%+v err=%v", res, err)
	}
	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != 0 {
		t.Fatalf("blocked message reached bob INBOX: count=%d", n)
	}
	_, days, err := holding.MailBlocks(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, d := range days {
		total += d.Count
	}
	if total != 1 {
		t.Fatalf("mail_block_days total = %d, want 1", total)
	}
}

// Mixed local + external send splits local and remote slots independently:
//   - without native-relay.json, mixed send fails closed at enqueue (ErrDomainRelay);
//   - with native-relay.json (even pointing to an unreachable relay), slot 0 (Bob) delivers
//     locally while slot 1 (external) still attempts the SMTP relay;
//   - a deactivated local user fails locally with permanent 550 and never falls back to SMTP.
func TestNativeLocalDeliveryMixedLocalAndExternal(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)

	raw := makeRaw("alice@example.test", "bob@example.test, outside@other.test", "mixed", "hello both")
	idNoRelay, _ := fsutil.NewUUIDv4()
	_, err := fx.sender.Send(ctx, fx.alice.ID, idNoRelay, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test", "outside@other.test"}, Raw: raw}},
	})
	if !errors.Is(err, mailmsg.ErrDomainRelay) {
		t.Fatalf("mixed without relay: got %v, want ErrDomainRelay", err)
	}

	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(fx.configDir, "native-relay.json"), filepath.Join(fx.secretDir, "native-relay.key"), mailmsg.DomainRelay{
		Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 1, Username: "relay", Password: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	idMixed, _ := fsutil.NewUUIDv4()
	res0, err := fx.sender.Send(ctx, fx.alice.ID, idMixed, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test", "outside@other.test"}, Raw: raw}},
		Sent:            raw,
	})
	if err != nil || !res0.Accepted || !res0.Independent || res0.Deliveries != 2 {
		t.Fatalf("mixed slot 0 (local bob): res=%+v err=%v", res0, err)
	}
	// Slot 1 (outside@other.test) tries the unreachable SMTP relay and fails transport (not local).
	res1, err := fx.sender.Submit(ctx, fx.alice.ID, idMixed, 1)
	if err == nil || res1.Accepted {
		t.Fatalf("mixed slot 1 (external) unexpectedly succeeded against closed port: res=%+v err=%v", res1, err)
	}

	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != 1 {
		t.Fatalf("bob INBOX = %d, want 1", n)
	}

	// Deactivated local user fails locally with permanent 550 (never falls back to SMTP).
	if _, err := fx.sender.Accounts.Deactivate(fx.bob.ID); err != nil {
		t.Fatal(err)
	}
	idDead, _ := fsutil.NewUUIDv4()
	_, err = fx.sender.Send(ctx, fx.alice.ID, idDead, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("deactivated local user: got %v, want 550", err)
	}
}

// Multi-tenant end-to-end with real tenancy.Gate + sendadmit.Admitter:
//   - unpaid trial orgA can send locally to orgB on an established domain without native-relay.json,
//     paying ordinary send quota while spending zero external cell budget;
//   - unpaid trial orgA is still refused external_send_blocked for external recipients;
//   - recipient org deletion_scheduled gets permanent 550, suspended gets retryable 451,
//     and org storage pool overrun gets 452/552.
func TestNativeLocalDeliveryHostedPaidGateAndRealOrgGate(t *testing.T) {
	ctx := context.Background()
	const (
		orgA = "11111111-1111-4111-8111-111111111111"
		orgB = "22222222-2222-4222-8222-222222222222"
	)
	cfgDir, root, secrets := t.TempDir(), t.TempDir(), t.TempDir()
	accounts, err := users.LoadOrMigrate(ctx, cfgDir, filepath.Join(cfgDir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	life := NewLifecycleStore(cfgDir)
	domains := provenNativeDomain(t, cfgDir)
	hostedDomainsFixture(t, cfgDir)

	hostedDesired(t, life, "alice", "alice@login.test", "alice@example.test", 1)
	alice, err := life.AllocateNativeAccount(ctx, root, nativeIssuer, "alice", domains, accounts, nativeLimits, orgA)
	if err != nil {
		t.Fatal(err)
	}
	hostedDesired(t, life, "bob", "bob@login.test", "bob@example.test", 1)
	bob, err := life.AllocateNativeAccount(ctx, root, nativeIssuer, "bob", domains, accounts, nativeLimits, orgB)
	if err != nil {
		t.Fatal(err)
	}
	bobBox, ok, err := life.NativeMailboxAssignment(bob.ID)
	if err != nil || !ok {
		t.Fatalf("bob assignment: %v %v", ok, err)
	}

	cache, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	ledger, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()

	now := time.Now()
	applyOrg := func(id, status, region string, rev int64) {
		if err := tenancy.ApplyOrg(ctx, cache, suitedir.Org{
			ID:         id,
			Status:     status,
			HomeRegion: region,
			Enabled:    true,
			Revision:   rev,
			Quotas:     json.RawMessage(`{}`),
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	applyOrg(orgA, suitedir.OrgActive, "eu-central-1", 1)
	applyOrg(orgB, suitedir.OrgActive, "eu-central-1", 1)
	if err := tenancy.BindSubject(ctx, cache, nativeIssuer, "alice", orgA); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindSubject(ctx, cache, nativeIssuer, "bob", orgB); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindUser(ctx, cache, alice.ID, orgA); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindUser(ctx, cache, bob.ID, orgB); err != nil {
		t.Fatal(err)
	}
	seqB, _, err := tenancy.NextStorageSeq(ctx, cache, orgB)
	if err != nil {
		t.Fatal(err)
	}
	if err := tenancy.SetGrant(ctx, cache, orgB, seqB, tenancy.Grant{Ceiling: 1 << 20, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	admitter := sendadmit.Admitter{Store: ledger, Tenancy: cache, LocalDomains: domains.InternalSendDomains()}
	sender := NativeOutbound{
		ConfigDir:       cfgDir,
		StateRoot:       root,
		SecretDir:       secrets,
		Accounts:        accounts,
		Domains:         domains,
		Settings:        NewStore(cfgDir),
		SendLedger:      ledger,
		Orgs:            &tenancy.Gate{DB: cache, Cells: []string{"eu-central-1"}},
		CheckEncryption: func(context.Context, mailbox.OutboundJob) error { return nil },
		Sealed:          func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil },
		Admission:       admitter.AdmitFrom,
		Install:         config.HostedSendQuota,
	}

	signer, txt := testCellSigner(t, secrets)
	sender.CellSigner, sender.Feedback = signer, ledger
	assertCopy := func(raw []byte, stream, recipient string) string {
		t.Helper()
		signed := imapadapter.DKIMSignedHeadersWithLookup(raw, signer.Domain(), func(name string) ([]string, error) {
			return txt[strings.TrimSuffix(name, ".")], nil
		}, "x-kypost-delivery-id", "feedback-id", "from")
		token := signed["x-kypost-delivery-id"]
		if !directfeedback.ValidID(token) || signed["feedback-id"] != stream+":a:kypost:krotri" {
			t.Fatalf("missing platform-signed feedback fields: %v", signed)
		}
		d, err := ledger.DirectDelivery(ctx, token)
		if err != nil || d.UserID != alice.ID || d.OrgID != orgA || d.Recipient != recipient {
			t.Fatalf("delivery binding: %+v %v", d, err)
		}
		return token
	}

	// Unpaid orgA -> orgB on established domain succeeds locally without native-relay.json.
	rawLocal := makeRaw("alice@example.test", "bob@example.test", "trial local", "hello across orgs")
	idLocal, _ := fsutil.NewUUIDv4()
	res, err := sender.Send(ctx, alice.ID, idLocal, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
		Sent:            rawLocal,
	})
	if err != nil || !res.Accepted || !res.SentSaved {
		t.Fatalf("unpaid hosted local send: res=%+v err=%v", res, err)
	}
	bobStore := openBox(t, root, bobBox)
	n, delivered := inboxCountAndBody(t, bobStore, "INBOX")
	if n != 1 {
		t.Fatalf("bob INBOX = %d, want 1", n)
	}
	assertCopy(delivered, "user", "bob@example.test")

	// Unpaid orgA -> external recipient is still refused with ExternalSendError.
	rawExt := makeRaw("alice@example.test", "outside@elsewhere.test", "trial ext", "blocked")
	idExt, _ := fsutil.NewUUIDv4()
	_, err = sender.Send(ctx, alice.ID, idExt, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"outside@elsewhere.test"}, Raw: rawExt}},
	})
	var extErr *tenancy.ExternalSendError
	if !errors.As(err, &extErr) {
		t.Fatalf("unpaid external send: got %v, want *tenancy.ExternalSendError", err)
	}

	// A delivery that fails after the pool reservation gives the bytes back.
	before, err := tenancy.StorageGrant(ctx, cache, orgB)
	if err != nil {
		t.Fatal(err)
	}
	remove := mailbox.InstallSeal(func(context.Context, mailbox.Owner, []byte) ([]byte, []string, func(), error) {
		return nil, nil, func() {}, mailbox.ErrSealTooLarge
	})
	idFail, _ := fsutil.NewUUIDv4()
	_, err = sender.Send(ctx, alice.ID, idFail, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
	})
	remove()
	if err == nil {
		t.Fatal("failed import was accepted")
	}
	if after, err := tenancy.StorageGrant(ctx, cache, orgB); err != nil || after.Used != before.Used || after.Admitted != before.Admitted {
		t.Fatalf("failed import kept its pool reservation: before=%+v after=%+v err=%v", before, after, err)
	}

	// The app turned off for the recipient -> retryable 451, like a suspended org below.
	bobID := ""
	all, err := sender.Accounts.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		if u.OrgID == orgB {
			bobID = u.ID
		}
	}
	if _, err := sender.Accounts.SetPaused(bobID, true); err != nil {
		t.Fatal(err)
	}
	idOff, _ := fsutil.NewUUIDv4()
	_, err = sender.Send(ctx, alice.ID, idOff, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
	})
	if off := new(textproto.Error); !errors.As(err, &off) || off.Code != 451 {
		t.Fatalf("app off for the recipient: got %v, want 451", err)
	}
	if _, err := sender.Accounts.SetPaused(bobID, false); err != nil {
		t.Fatal(err)
	}

	// Bob blocks Alice for himself: his own mailbox drops her mail. Once others read it too,
	// only the organisation's blocks count, as for mail from outside.
	holding, err := ingress.Open(filepath.Join(root, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer holding.Close()
	own, whole := ingress.MailBlockScope{Org: orgB, Account: bob.ID}, ingress.MailBlockScope{Org: orgB}
	arrives := func(what string, want int) {
		t.Helper()
		id, _ := fsutil.NewUUIDv4()
		res, err := sender.Send(ctx, alice.ID, id, mailbox.OutboundJob{
			From:            "alice@example.test",
			NativeSendEpoch: alice.NativeSendEpoch,
			PGPRevision:     alice.PGPRevision,
			Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
		})
		if err != nil || !res.Accepted {
			t.Fatalf("%s: res=%+v err=%v", what, res, err)
		}
		if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != want {
			t.Fatalf("%s: bob INBOX = %d, want %d", what, n, want)
		}
	}
	dropped := func(what string, scope ingress.MailBlockScope, want int64) {
		t.Helper()
		_, days, err := holding.MailBlocks(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		for _, d := range days {
			total += d.Count
		}
		if total != want {
			t.Fatalf("%s: %d drops counted, want %d", what, total, want)
		}
	}
	if _, err := holding.PutMailBlock(ctx, own, "address", "alice@example.test"); err != nil {
		t.Fatal(err)
	}
	arrives("own mailbox, own block", 1)
	dropped("own mailbox, own block", own, 1)
	if err := tenancy.SetMailboxMembers(ctx, cache, bobBox.Owner.Mailbox, []string{"carol"}); err != nil {
		t.Fatal(err)
	}
	arrives("shared mailbox, own block", 2)
	dropped("shared mailbox, own block", own, 1)
	block, err := holding.PutMailBlock(ctx, whole, "address", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	arrives("shared mailbox, organisation block", 2)
	dropped("shared mailbox, organisation block", own, 1) // drops are counted for a person, and this is nobody's own
	if err := holding.RemoveMailBlock(ctx, whole, block.ID); err != nil {
		t.Fatal(err)
	}

	// Recipient org suspended -> retryable 451.
	applyOrg(orgB, suitedir.OrgSuspended, "eu-central-1", 2)
	idSusp, _ := fsutil.NewUUIDv4()
	_, err = sender.Send(ctx, alice.ID, idSusp, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 451 {
		t.Fatalf("suspended recipient org: got %v, want 451", err)
	}

	// Recipient org deletion_scheduled -> permanent 550.
	applyOrg(orgB, suitedir.OrgDeletionScheduled, "eu-central-1", 3)
	idDel, _ := fsutil.NewUUIDv4()
	_, err = sender.Send(ctx, alice.ID, idDel, mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: alice.NativeSendEpoch,
		PGPRevision:     alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: rawLocal}},
	})
	if !errors.As(err, &te) || te.Code != 550 {
		t.Fatalf("deletion_scheduled recipient org: got %v, want 550", err)
	}
	if n, _ := inboxCountAndBody(t, bobStore, "INBOX"); n != 2 {
		t.Fatalf("refused org mail landed in bob INBOX: count=%d", n)
	}

	// KyIdentity's authenticated domain feed identifies the other cell.
	if err := tenancy.SetSendDomains(ctx, cache, []string{"other-cell.test"}, now); err != nil {
		t.Fatal(err)
	}
	cross := []string{"user@other-cell.test", "alias@other-cell.test"}
	wire := makeRaw("alice@example.test", cross[0], "cross-cell", "hello")
	job := mailbox.OutboundJob{From: "alice@example.test", Deliveries: []mailbox.OutboundDelivery{{Recipients: cross, Raw: wire}}, NativeSendEpoch: alice.NativeSendEpoch, PGPRevision: alice.PGPRevision, System: true}
	relayPath := filepath.Join(cfgDir, "native-relay.json")
	for _, mode := range []string{"relay", "direct"} {
		t.Run("cross-cell-"+mode, func(t *testing.T) {
			profile := mailmsg.DomainRelay{Issuer: nativeIssuer, Domains: []string{"example.test"}, Host: "mx.example.test"}
			if mode == "direct" {
				profile.Mode, profile.SourceIP = "direct", "8.8.4.4"
			} else {
				profile.Username, profile.Password, profile.Port = "sender", "relay-secret", 465
			}
			configured, err := mailmsg.SaveDomainRelay(ctx, relayPath, sender.keyPath(), profile)
			if err != nil {
				t.Fatal(err)
			}
			for _, record := range configured.DKIMRecords(now) {
				txt[record.RecordName] = []string{record.RecordValue}
			}
			var seen []string
			capture := func(from string, to []string, raw []byte) error {
				if len(seen) >= len(cross) || !slices.Equal(to, []string{cross[len(seen)]}) {
					t.Fatalf("cross-cell slot: %v after %v", to, seen)
				}
				token := assertCopy(raw, "system", to[0])
				if mode == "direct" {
					if from != "b+"+token+"@"+signer.Domain() || imapadapter.DKIMSignedHeadersWithLookup(raw, "example.test", func(name string) ([]string, error) {
						return txt[strings.TrimSuffix(name, ".")], nil
					}, "x-kypost-delivery-id")["x-kypost-delivery-id"] != token {
						t.Fatalf("cross-cell direct copy lacks customer signature or cell envelope: %s", from)
					}
				}
				seen = append(seen, token)
				return nil
			}
			mailmsg.SetRelayTransportForTest(func(from string, to []string, raw []byte) (string, error) { return "", capture(from, to, raw) })
			mailmsg.SetDirectTransportForTest(capture)
			t.Cleanup(func() {
				mailmsg.SetRelayTransportForTest(nil)
				mailmsg.SetDirectTransportForTest(nil)
			})
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				t.Fatal(err)
			}
			if result, err := sender.Send(ctx, alice.ID, id, job); err != nil || !result.Accepted || result.Deliveries != 2 {
				t.Fatal("cross-cell foreground send", result, err)
			}
			if result, err := sender.Submit(ctx, alice.ID, id, 1); err != nil || !result.Accepted {
				t.Fatal("cross-cell follow-on", result, err)
			}
			if len(seen) != 2 || seen[0] == seen[1] {
				t.Fatal("cross-cell recipients shared an attribution token", seen)
			}
		})
	}

}

// A sender cannot use local delivery to spoof an address it does not own, or to
// send with a stale send epoch; nothing lands in the recipient's mailbox.
func TestNativeLocalDeliveryRefusesUnauthenticatedSender(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)
	raw := makeRaw("bob@example.test", "bob@example.test", "spoof", "spoofed-body")
	deliveries := []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}

	id, _ := fsutil.NewUUIDv4()
	if _, err := fx.sender.Send(ctx, fx.alice.ID, id, mailbox.OutboundJob{
		From: "bob@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision, Deliveries: deliveries,
	}); err == nil {
		t.Fatal("alice sent From bob's address over local delivery")
	}
	id2, _ := fsutil.NewUUIDv4()
	if _, err := fx.sender.Send(ctx, fx.alice.ID, id2, mailbox.OutboundJob{
		From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch + 1, PGPRevision: fx.alice.PGPRevision, Deliveries: deliveries,
	}); err == nil {
		t.Fatal("stale send epoch accepted over local delivery")
	}
	if n, _ := inboxCountAndBody(t, openBox(t, fx.stateRoot, fx.bobBox), "INBOX"); n != 0 {
		t.Fatalf("refused sends landed in bob INBOX: count=%d", n)
	}
}

// An unreadable block store retries the delivery (451) instead of skipping blocks.
func TestNativeLocalDeliveryBlockStoreErrorRetries(t *testing.T) {
	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)
	fx.sender.LocalBlocked = func(context.Context, NativeAssignment, string, string, []byte) (bool, error) {
		return false, errors.New("block store unreadable")
	}
	raw := makeRaw("alice@example.test", "bob@example.test", "hi", "body")
	id, _ := fsutil.NewUUIDv4()
	_, err := fx.sender.Send(ctx, fx.alice.ID, id, mailbox.OutboundJob{
		From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision,
		Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
	})
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 451 {
		t.Fatalf("block store error: got %v, want 451", err)
	}
	if n, _ := inboxCountAndBody(t, openBox(t, fx.stateRoot, fx.bobBox), "INBOX"); n != 0 {
		t.Fatalf("message imported despite unreadable block store: count=%d", n)
	}
}

func testCellSigner(t *testing.T, dir string) (mailmsg.FeedbackSigner, map[string][]string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, tenancy.FeedbackDKIMKeyFile)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := mailmsg.LoadFeedbackSigner(path, "a.fb.krotrimail.com", "a", "platform")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer, map[string][]string{"platform._domainkey." + signer.Domain(): {"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}}
}

// Which blocks count is decided by the server, not by the recipient's account: on a hosted one
// an account without an organisation is refused, as for mail from outside, also while there are
// no blocks at all. A server for one organisation has a gate without a database.
func TestLocalMailBlockNeedsTheRecipientsOrganisation(t *testing.T) {
	db, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	to := NativeAssignment{Owner: mailbox.Owner{Issuer: "https://id.example.test", Subject: "bob", Mailbox: "bob"}}
	for name, tc := range map[string]struct {
		orgs    *tenancy.Gate
		org     string
		refused bool
	}{
		"hosted, no organisation":          {&tenancy.Gate{DB: db}, "", true},
		"one organisation":                 {&tenancy.Gate{}, "", false},
		"no gate":                          {nil, "", false},
		"an organisation, and no database": {&tenancy.Gate{}, "org", true},
	} {
		s := NativeOutbound{StateRoot: t.TempDir(), Orgs: tc.orgs}
		for _, record := range []bool{true, false} {
			blocked, err := s.checkLocalMailBlock(t.Context(), to, tc.org, "a@example.test", []byte("From: a@example.test\r\n\r\nx"), record)
			if blocked || (err != nil) != tc.refused {
				t.Errorf("%s: blocked=%v err=%v, want refused=%v", name, blocked, err, tc.refused)
			}
		}
	}
}
