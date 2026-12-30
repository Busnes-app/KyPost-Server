package processor

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

const sealMarker = "merger-terms-91c4"

var sealRaw = []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: " + sealMarker + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + strings.Repeat(sealMarker+" body line\r\n", 300))

func isSealed(raw []byte) bool {
	parsed, err := imapadapter.ParseRawContent(raw)
	return err == nil && parsed.Content.PGPEncrypted && !bytes.Contains(raw, []byte(sealMarker))
}

// The seal encrypts to the owner's key, keeps already-encrypted mail, refuses an owner it
// cannot read, stores as received when the policy is off or there is no usable key.
func TestIncomingSeal(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	if err := p.users.LinkSSOIssuer(issuer, uc.id, "alice-sub", "alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, nil)
	seal := func(ctx context.Context, owner mailbox.Owner, raw []byte) ([]byte, error) {
		got, _, release, err := sealFn(ctx, owner, raw)
		if release != nil {
			release()
		}
		return got, err
	}
	ctx := context.Background()
	owner := mailbox.Owner{Issuer: issuer, Subject: "alice-sub", Mailbox: uc.id}

	sealed, err := seal(ctx, owner, sealRaw)
	if err != nil || !isSealed(sealed) {
		t.Fatalf("keyed owner's mail not sealed: %v", err)
	}
	if again, err := seal(ctx, owner, sealed); err != nil || !bytes.Equal(again, sealed) {
		t.Fatalf("already encrypted mail re-wrapped: %v", err)
	}
	if _, err := seal(ctx, mailbox.Owner{Issuer: issuer, Subject: "nobody", Mailbox: "x"}, sealRaw); err == nil {
		t.Fatal("an unreadable owner was not refused")
	}
	if got, _, err := sealTo(ctx, users.User{}, sealRaw, nil, nil); !errors.Is(err, errNoIncomingKey) || got != nil {
		t.Fatalf("keyless account: %v", err)
	}
	if err := p.globalStore.SetSetting(state.EncryptionPolicySetting, `{"key":"required","incoming":"off"}`); err != nil {
		t.Fatal(err)
	}
	if got, err := seal(ctx, owner, sealRaw); err != nil || !bytes.Equal(got, sealRaw) {
		t.Fatalf("policy off still sealed: %v", err)
	}
}

func TestArrivalSealProvenance(t *testing.T) {
	identity, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	u := users.User{Active: true, PGPPublicKey: identity.ArmoredPublicKey, PGPFingerprint: identity.Fingerprint, PGPPrivateKeyWrapped: `{"v":1}`}
	const marker = `x-kypost-seal="arrival-v1"`
	// No real Subject: even this mail needs a protected outer wrapper. A
	// sender's header stays intact inside the original and does not set provenance.
	raw := []byte("From: bob@example.com\r\nX-KyPost-Seal: forged\r\nContent-Type: text/plain\r\n\r\nArrival test body.\r\n")
	for _, arrival := range []bool{true, false} {
		ctx := context.Background()
		if arrival {
			ctx = mailbox.SealAtArrival(ctx)
		}
		sealed, _, err := sealTo(ctx, u, raw, func(string) func(context.Context) (*state.Store, error) { return nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(sealed, []byte(marker)) || bytes.Contains(sealed, raw) {
			t.Fatal("arrival marker or original escaped the ciphertext")
		}
		armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(sealed)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := pgpmailtest.DecryptMIME(armored, identity, nil)
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := bytes.Cut(opened.Content, []byte("\r\n\r\n"))
		if bytes.Contains(head, []byte(marker)) != arrival || !bytes.Contains(opened.Content, raw) {
			t.Fatalf("arrival=%v: wrong provenance or original changed", arrival)
		}
		body, _, _, err := pgpmailtest.ParseContent(opened.Content)
		if err != nil || strings.TrimSpace(body) != "Arrival test body." {
			t.Fatalf("arrival=%v: body=%q err=%v", arrival, body, err)
		}
		if got, _, err := sealTo(mailbox.SealAtArrival(ctx), u, sealed, nil, nil); got != nil || err != nil {
			t.Fatalf("encrypted mail was not left unchanged: %v", err)
		}
	}
}

// Only the account's own copy records who got it readable, and only inside the ciphertext.
func TestOwnCopySealNamesItsReaders(t *testing.T) {
	identity, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	u := users.User{Active: true, PGPPublicKey: identity.ArmoredPublicKey, PGPFingerprint: identity.Fingerprint, PGPPrivateKeyWrapped: `{"v":1}`}
	const name = "X-KyPost-Readable-Recipients: "
	open := func(ctx context.Context, headers string) string {
		t.Helper()
		sealed, _, err := sealTo(ctx, u, []byte("From: alice@example.com\r\n"+headers+"\r\nSent body.\r\n"), func(string) func(context.Context) (*state.Store, error) { return nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(sealed, []byte(name)) {
			t.Fatal("the record is outside the ciphertext")
		}
		armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(sealed)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := pgpmailtest.DecryptMIME(armored, identity, nil)
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := strings.Cut(string(opened.Content), "\r\n\r\n")
		_, value, _ := strings.Cut(head, name)
		value, _, _ = strings.Cut(value, "\r\n")
		return value
	}
	own, sent := mailbox.OwnCopy(context.Background()), "To: \"Smith, Bob\" <bob@example.com>\r\nCc: carol@example.com\r\nBcc: dan@example.com\r\n"
	for headers, want := range map[string]string{
		sent:                            "bob@example.com, carol@example.com, dan@example.com",
		"Subject: Hello\r\n" + sent:     "bob@example.com, carol@example.com, dan@example.com",
		"To: Bob <bob\r\nCc: c@d.e\r\n": "unknown, c@d.e",
		"Subject: Not sent\r\n":         "",
	} {
		if got := open(own, headers); got != want {
			t.Errorf("%q: recorded %q, want %q", headers, got, want)
		}
	}
	for name, ctx := range map[string]context.Context{"received": context.Background(), "at arrival": mailbox.SealAtArrival(context.Background())} {
		if got := open(ctx, sent); got != "" {
			t.Errorf("%s: received mail records %q", name, got)
		}
	}
}

// Mail stored while the owner had no key is sealed in place once they have one: a
// bounded batch a tick, resuming from the cursor, across folders, idempotent, and with
// nothing left in plaintext in the rows or the files.
func TestSealBacklog(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}
	store, err := mailbox.Open(dir, owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i, folder := range []string{"INBOX", "INBOX", "Archive"} {
		if folder == "INBOX" {
			id, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: string(rune('a' + i)), Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw))
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
			continue
		}
		if err := client.ImportMessage(ctx, folder, sealRaw, mailbox.ImportMeta{}); err != nil {
			t.Fatal(err)
		}
		refs, _ := client.MessagesAfter(ctx, ids[len(ids)-1], 1)
		ids = append(ids, refs[0].ID)
	}
	uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
	cache, err := mailcache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sealedCount := func() (n int) {
		refs, err := client.MessagesAfter(ctx, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range refs {
			raw, err := client.GetRawMessage(ctx, r.Folder, int(r.ID))
			if err != nil {
				t.Fatal(err)
			}
			if isSealed(raw) {
				n++
			}
		}
		return n
	}
	backlogBatch = 2
	t.Cleanup(func() { backlogBatch = 100 })
	for want := range []int{2, 3, 3} {
		if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
			t.Fatal(err)
		}
		if got := sealedCount(); got != []int{2, 3, 3}[want] {
			t.Fatalf("tick %d sealed %d", want, got)
		}
	}
	before, err := client.GetRawMessage(ctx, "Archive", int(ids[2]))
	if err != nil {
		t.Fatal(err)
	}
	// A rescan from zero (a new source) skips sealed mail: the bytes stay as they are.
	if err := os.Remove(filepath.Join(p.userStateDir(uc.id), "sealed-backlog-"+uc.id+".json")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if after, _ := client.GetRawMessage(ctx, "Archive", int(ids[2])); !bytes.Equal(before, after) {
		t.Fatal("sweep re-encrypted sealed mail")
	}
	list, err := store.List(ctx, "INBOX", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if strings.Contains(m.Subject, sealMarker) {
			t.Fatal("plaintext subject left in the row")
		}
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil && bytes.Contains(b, []byte(sealMarker)) {
			t.Errorf("plaintext left in %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// With the admin policy off the sweep leaves mail as received.
func TestSealBacklogPolicyOff(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "k", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw))
	if err != nil {
		t.Fatal(err)
	}
	uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
	cache, _ := mailcache.New(t.TempDir())
	if err := p.globalStore.SetSetting(state.EncryptionPolicySetting, `{"key":"required","incoming":"off"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if raw, _ := client.GetRawMessage(ctx, "INBOX", int(id)); !bytes.Equal(raw, sealRaw) {
		t.Fatal("swept with the policy off")
	}
}

// movingMail moves message id to Archive between the sweep's listing and its read.
type movingMail struct {
	*mailbox.Client
	store *mailbox.Store
	id    int64
	moved bool
}

func (m *movingMail) GetRawMessage(ctx context.Context, folder string, id int) ([]byte, error) {
	if int64(id) == m.id && !m.moved {
		m.moved = true
		if err := m.store.Move(ctx, folder, m.id, "Archive"); err != nil {
			return nil, err
		}
	}
	return m.Client.GetRawMessage(ctx, folder, id)
}

// The sweep seals received and imported mail only, keeps the import digest so the same
// file is not imported twice, drops the plaintext subject from the cache, and does not
// skip a message moved between listing and reading.
func TestSealBacklogScope(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	received, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "m", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(bytes.Replace(sealRaw, []byte("10:00"), []byte("11:00"), 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.ImportMessage(ctx, "Archive", sealRaw, mailbox.ImportMeta{}); err != nil {
		t.Fatal(err)
	}
	draft, err := store.Append(ctx, "Drafts", bytes.NewReader(sealRaw), true)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	cache, err := mailcache.New(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Upsert("INBOX", []mailcache.Entry{{UID: int(received), MessageID: "1", Subject: sealMarker, Sender: "bob@example.com"}}); err != nil {
		t.Fatal(err)
	}
	uc.mailbox, uc.primary = uc.id, uc.store
	uc.mail = &movingMail{Client: client, store: store, id: received}
	for range 2 {
		if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := client.GetRawMessage(ctx, "Archive", int(received)); err != nil || !isSealed(raw) {
		t.Fatalf("moved message skipped by the sweep: %v", err)
	}
	if raw, _ := client.GetRawMessage(ctx, "Drafts", int(draft)); !bytes.Equal(raw, sealRaw) {
		t.Fatal("the sweep rewrote a draft")
	}
	if err := client.ImportMessage(ctx, "Archive", sealRaw, mailbox.ImportMeta{}); !errors.Is(err, mailbox.ErrDuplicate) {
		t.Fatalf("re-import after the sweep: %v, want a duplicate", err)
	}
	if refs, _ := client.MessagesAfter(ctx, 0, 10); len(refs) != 2 {
		t.Fatalf("re-import after the sweep made a duplicate: %d messages", len(refs))
	}
	if b, err := os.ReadFile(filepath.Join(cacheDir, "mailcache.json")); err != nil || bytes.Contains(b, []byte(sealMarker)) {
		t.Fatalf("plaintext subject left in the mail cache: %v", err)
	}
}

// failOnceCache fails its first Remove, as a crash or a full disk would after the
// replacement committed.
type failOnceCache struct {
	*mailcache.Store
	failed bool
}

func (c *failOnceCache) Remove(mailbox string, uid int) error {
	if !c.failed {
		c.failed = true
		return errors.New("disk full")
	}
	return c.Store.Remove(mailbox, uid)
}

// Once a message is sealed nothing keeps its plaintext subject: not the mail cache (even
// when its removal failed after the replacement committed), not the decision history,
// not a content-preview pull notification.
func TestSealBacklogResidue(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "r", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw))
	if err != nil {
		t.Fatal(err)
	}
	msgID := strconv.FormatInt(id, 10)
	uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
	// What the poller recorded while the mail was plaintext.
	if err := uc.store.AddDecision(state.Decision{MessageID: msgID, Sender: "bob@example.com", Subject: sealMarker, Label: "Primary", Status: "classified"}); err != nil {
		t.Fatal(err)
	}
	ref := imapadapter.MessageReference(client, msgID)
	if err := uc.store.EnqueuePullNotification(state.PullNotification{Title: "bob@example.com", Body: sealMarker, Data: map[string]string{"messageId": ref, "url": "/read", "subject": sealMarker, "emailSubject": sealMarker}}); err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	inner, err := mailcache.New(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.Upsert("INBOX", []mailcache.Entry{{UID: int(id), MessageID: msgID, Subject: sealMarker, Sender: "bob@example.com"}}); err != nil {
		t.Fatal(err)
	}
	cache := &failOnceCache{Store: inner}
	if _, err := p.sealBacklog(ctx, uc, cache); err == nil {
		t.Fatal("cache removal failure not reported")
	}
	if raw, _ := client.GetRawMessage(ctx, "INBOX", int(id)); !isSealed(raw) {
		t.Fatal("replacement did not commit before the cache failure")
	}
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(cacheDir, "mailcache.json")); err != nil || bytes.Contains(b, []byte(sealMarker)) {
		t.Fatalf("retried sweep left the plaintext subject cached: %v", err)
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions: %v %d", err, len(decisions))
	}
	if strings.Contains(decisions[0].Subject, sealMarker) {
		t.Fatal("decision history keeps the plaintext subject")
	}
	queued, _, err := uc.store.PullNotificationsAfterStrict("", 0)
	if err != nil || len(queued) != 1 {
		t.Fatalf("pull notifications: %v %d", err, len(queued))
	}
	if b, _ := json.Marshal(queued[0]); bytes.Contains(b, []byte(sealMarker)) || queued[0].Data["messageId"] != ref {
		t.Fatalf("pull notification keeps the plaintext subject or lost its reference: %s", b)
	}
}

// A sync that read a message's overview before the sweep sealed it, and writes after the
// sweep dropped its cache entry, cannot cache the plaintext subject again.
func TestSealBacklogStaleSync(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "s", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw))
	if err != nil {
		t.Fatal(err)
	}
	uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
	cacheDir := t.TempDir()
	cache, err := mailcache.New(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	// Read before the seal, written after it.
	stale := mailcache.Overview{UID: int(id), Subject: sealMarker, Sender: "bob@example.com", AtUTC: "2026-09-01T10:00:00Z"}
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Sync("INBOX", 50, []mailcache.Overview{stale}, 0); err != nil {
		t.Fatal(err)
	}
	if err := cache.Upsert("INBOX", []mailcache.Entry{{UID: int(id), MessageID: strconv.FormatInt(id, 10), Subject: sealMarker, Sender: "bob@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(cacheDir, "mailcache.json")); err != nil || bytes.Contains(b, []byte(sealMarker)) {
		t.Fatalf("a stale sync cached the plaintext subject again: %v", err)
	}
}

// replacingKey tries to delete the owner's key between the sweep's read and its commit.
type replacingKey struct {
	*mailbox.Client
	try func() error
	err error
}

func (m *replacingKey) ReplaceRawMessageCAS(ctx context.Context, folder string, uid int, sum string, raw []byte) (int, error) {
	if m.err == nil {
		m.err = m.try()
	}
	return m.Client.ReplaceRawMessageCAS(ctx, folder, uid, sum, raw)
}

// The key cannot be deleted or replaced while the sweep encrypts mail to it, and the
// reservation is released when the sweep ends.
func TestSealBacklogFencesKeyReplacement(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "f", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw)); err != nil {
		t.Fatal(err)
	}
	mail := &replacingKey{Client: client, try: func() error {
		_, err := p.users.ClearPGPIdentity(uc.id, nil)
		return err
	}}
	uc.mail, uc.mailbox, uc.primary = mail, uc.id, uc.store
	cache, _ := mailcache.New(t.TempDir())
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(mail.err, users.ErrIncomingEncryptionPending) {
		t.Fatalf("key deleted mid-sweep: %v", mail.err)
	}
	if u, _ := p.users.Get(uc.id); u.IncomingEncryptionPending || u.PGPFingerprint == "" {
		t.Fatalf("job reservation taken or key lost: pending=%v", u.IncomingEncryptionPending)
	}
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatalf("key still fenced after the sweep: %v", err)
	}
}

// pausingMail stops the sweep inside its first commit until resume closes.
type pausingMail struct {
	*mailbox.Client
	paused, resume chan struct{}
	once           sync.Once
}

func (m *pausingMail) ReplaceRawMessageCAS(ctx context.Context, folder string, uid int, sum string, raw []byte) (int, error) {
	m.once.Do(func() { close(m.paused); <-m.resume })
	return m.Client.ReplaceRawMessageCAS(ctx, folder, uid, sum, raw)
}

// sweepMailbox opens a native mailbox for uc's owner holding one plaintext delivery.
func sweepMailbox(t *testing.T, uc userCtx, delivery string) *mailbox.Client {
	t.Helper()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Import(context.Background(), mailbox.Receipt{Gateway: "maddy", Delivery: delivery, Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(sealRaw)); err != nil {
		t.Fatal(err)
	}
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// Two of an owner's mailboxes swept at once each hold the key: the one that finishes
// first does not free it while the other is still committing mail encrypted to it.
func TestSealBacklogConcurrentMailboxesHoldKey(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	slow := &pausingMail{Client: sweepMailbox(t, uc, "slow"), paused: make(chan struct{}), resume: make(chan struct{})}
	primary, extra := uc, uc
	primary.mail, primary.mailbox, primary.primary = slow, uc.id, uc.store
	fast := sweepMailbox(t, uc, "fast")
	extra.mail, extra.mailbox, extra.primary = fast, "extra-1", uc.store
	cache, _ := mailcache.New(t.TempDir())
	done := make(chan error, 1)
	go func() { _, err := p.sealBacklog(ctx, primary, cache); done <- err }()
	<-slow.paused
	if _, err := p.sealBacklog(ctx, extra, cache); err != nil {
		t.Fatal(err)
	}
	// The second sweep really ran (no skip behind the first) and committed under the key.
	if refs, err := fast.MessagesAfter(ctx, 0, 1); err != nil || len(refs) != 1 {
		t.Fatalf("fast mailbox: %v", err)
	} else if raw, err := fast.GetRawMessage(ctx, refs[0].Folder, int(refs[0].ID)); err != nil || !isSealed(raw) {
		close(slow.resume)
		<-done
		t.Fatalf("the second mailbox's sweep did not run beside the first: %v", err)
	}
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); !errors.Is(err, users.ErrIncomingEncryptionPending) {
		close(slow.resume)
		<-done
		t.Fatalf("key deleted while another sweep was committing: %v", err)
	}
	close(slow.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatalf("key still fenced after every sweep ended: %v", err)
	}
}

// A file or IMAP import (Client.ImportMessage, no receiving fence) holds the owner's key
// from the seal's lookup through the mailbox commit: replacement fails in between, and
// succeeds once the message is stored.
func TestImportFencesKeyReplacement(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	if err := p.users.LinkSSOIssuer(issuer, uc.id, "alice-sub", "alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	defer mailbox.InstallSeal(IncomingSeal(p.users, p.stateDir, p.globalStore, nil))()
	midCommit := errors.New("pool check not reached")
	mailbox.SetPoolCheck(func(context.Context, mailbox.Owner, int64) error {
		// Runs in append after the seal and before the commit.
		_, midCommit = p.users.ClearPGPIdentity(uc.id, nil)
		return nil
	})
	defer mailbox.SetPoolCheck(nil)
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: issuer, Subject: "alice-sub", Mailbox: uc.id}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.ImportMessage(ctx, "INBOX", sealRaw, mailbox.ImportMeta{}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(midCommit, users.ErrIncomingEncryptionPending) {
		t.Fatalf("key replaced between the owner lookup and the import commit: %v", midCommit)
	}
	refs, err := client.MessagesAfter(ctx, 0, 10)
	if err != nil || len(refs) != 1 {
		t.Fatalf("import not stored: %v", err)
	}
	if raw, err := client.GetRawMessage(ctx, refs[0].Folder, int(refs[0].ID)); err != nil || !isSealed(raw) {
		t.Fatalf("import not sealed: %v", err)
	}
	mailbox.SetPoolCheck(nil)
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatalf("key still fenced after the import committed: %v", err)
	}
}

// A cursor left by a mailbox with another source (recreated or restored, so IDs repeat)
// is reset before its owed cleanup: an unrelated message with the reused ID keeps its
// decision subject.
func TestSealBacklogMismatchedCursorSkipsPending(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	uc.mail, uc.mailbox, uc.primary = sweepMailbox(t, uc, "c"), uc.id, uc.store
	const reused = "999"
	if err := uc.store.AddDecision(state.Decision{MessageID: reused, Sender: "carol@example.com", Subject: "unrelated-subject", Label: "Primary", Status: "classified"}); err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(backlogCursor{Source: "an-earlier-mailbox", After: 0, Pending: 999})
	path := filepath.Join(p.userStateDir(uc.id), "sealed-backlog-"+uc.mailbox+".json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	cache, _ := mailcache.New(t.TempDir())
	if _, err := p.sealBacklog(context.Background(), uc, cache); err != nil {
		t.Fatal(err)
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range decisions {
		if d.MessageID == reused && d.Subject != "unrelated-subject" {
			t.Fatalf("a stale cursor redacted another mailbox's message: %q", d.Subject)
		}
	}
}

// lostMail gives no body of the messages in failed, and says which of them count as lost.
type lostMail struct {
	*mailbox.Client
	failed map[int64]error
}

func (m lostMail) GetRawMessage(ctx context.Context, folder string, id int) ([]byte, error) {
	if err := m.failed[int64(id)]; err != nil {
		return nil, err
	}
	return m.Client.GetRawMessage(ctx, folder, id)
}

func (m lostMail) LostMessages(context.Context) (ids []int64, err error) {
	for id, err := range m.failed {
		if errors.Is(err, imapadapter.ErrBodyLost) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// One tick's batch holds the messages that are back and the ones not looked at yet, half and
// half: neither waits for the other.
func TestSealBacklogSharesItsBatch(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	client := sweepMailbox(t, uc, "b")
	for i := range 7 {
		if err := client.ImportMessage(ctx, "Archive", bytes.Replace(sealRaw, []byte("10:00"), fmt.Appendf(nil, "1%d:00", i+1), 1), mailbox.ImportMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := client.MessagesAfter(ctx, 0, 10)
	if err != nil || len(refs) != 8 {
		t.Fatalf("mailbox: %d messages: %v", len(refs), err)
	}
	mail := lostMail{client, map[int64]error{}}
	for _, r := range refs[:4] {
		mail.failed[r.ID] = imapadapter.ErrBodyLost
	}
	uc.mail, uc.mailbox, uc.primary = mail, uc.id, uc.store
	cache, _ := mailcache.New(t.TempDir())
	backlogBatch = 4
	t.Cleanup(func() { backlogBatch = 100 })
	if _, err := p.sealBacklog(ctx, uc, cache); err != nil { // steps over the four
		t.Fatal(err)
	}
	clear(mail.failed)
	for tick, want := range []string{"[0 1 4 5]", "[0 1 2 3 4 5 6 7]"} {
		if _, err := p.sealBacklog(ctx, uc, cache); err != nil {
			t.Fatal(err)
		}
		var sealed []int
		for i, r := range refs {
			raw, err := client.GetRawMessage(ctx, r.Folder, int(r.ID))
			if err != nil {
				t.Fatal(err)
			}
			if isSealed(raw) {
				sealed = append(sealed, i)
			}
		}
		if fmt.Sprint(sealed) != want {
			t.Fatalf("encrypted after tick %d: %v, want %s", tick+1, sealed, want)
		}
	}
}

// A lost body is stepped over, also when the message was about to be replaced, and encrypted
// once it is back. A body that only cannot be read now stops the sweep, as before.
func TestSealBacklogStepsOverALostBody(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	client := sweepMailbox(t, uc, "l")
	for i := range 3 {
		if err := client.ImportMessage(ctx, "Archive", bytes.Replace(sealRaw, []byte("10:00"), fmt.Appendf(nil, "1%d:00", i+1), 1), mailbox.ImportMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := client.MessagesAfter(ctx, 0, 10)
	if err != nil || len(refs) != 4 {
		t.Fatalf("mailbox: %d messages: %v", len(refs), err)
	}
	mail := lostMail{client, map[int64]error{refs[1].ID: errors.New("bucket does not answer")}}
	uc.mail, uc.mailbox, uc.primary = mail, uc.id, uc.store
	cache, _ := mailcache.New(t.TempDir())
	sealed := func() (out []bool) {
		for _, r := range refs {
			raw, err := client.GetRawMessage(ctx, r.Folder, int(r.ID))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, isSealed(raw))
		}
		return out
	}
	step := func(what string, fails bool, want ...bool) {
		t.Helper()
		if _, err := p.sealBacklog(ctx, uc, cache); (err != nil) != fails || !slices.Equal(sealed(), want) {
			t.Fatalf("%s: %v, sealed %v, want %v", what, err, sealed(), want)
		}
	}
	// What the wake loop hears: a message that stays lost, or is deleted then, leaves nothing.
	settled := func(what string) {
		t.Helper()
		if res, err := p.sealBacklog(ctx, uc, cache); err != nil || res != passClean {
			t.Fatalf("%s: result %d, %v, want a settled mailbox", what, res, err)
		}
	}
	step("an outage", true, true, false, false, false)
	mail.failed[refs[1].ID] = fmt.Errorf("%w: gone", imapadapter.ErrBodyLost)
	step("a lost body", false, true, false, true, true)
	step("still lost", false, true, false, true, true)
	settled("still lost")
	delete(mail.failed, refs[1].ID)
	step("back", false, true, true, true, true)
	settled("back")

	var cur backlogCursor
	path := filepath.Join(p.userStateDir(uc.id), "sealed-backlog-"+uc.mailbox+".json")
	body, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(body, &cur) != nil || len(cur.Lost) != 0 || cur.After != refs[3].ID {
		t.Fatalf("cursor after the repair: %+v: %v", cur, err)
	}
	// A crash between the replacement and its cleanup, then the body is lost: it goes on.
	cur.Pending = refs[2].ID
	if body, err = json.Marshal(cur); err == nil {
		err = os.WriteFile(path, body, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	mail.failed[refs[2].ID] = imapadapter.ErrBodyLost
	step("a lost body with cleanup owed", false, true, true, true, true)

	cur.Pending, cur.Lost = 0, []int64{refs[3].ID + 1} // an ID no message has: deleted
	if body, err = json.Marshal(cur); err == nil {
		err = os.WriteFile(path, body, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	settled("lost, then deleted")
}

// failingReplace refuses every replacement before it commits (a quota the encrypted copy
// no longer fits, say).
type failingReplace struct{ *mailbox.Client }

func (failingReplace) ReplaceRawMessageCAS(context.Context, string, int, string, []byte) (int, error) {
	return 0, errors.New("over quota")
}

// A replacement that failed before its commit leaves the message plaintext: the next
// tick's owed cleanup keeps its decision subject and cache entry rather than blanking them.
func TestSealBacklogFailedReplaceKeepsResidue(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	ctx := context.Background()
	client := sweepMailbox(t, uc, "q")
	refs, err := client.MessagesAfter(ctx, 0, 1)
	if err != nil || len(refs) != 1 {
		t.Fatalf("mailbox: %v", err)
	}
	msgID := strconv.FormatInt(refs[0].ID, 10)
	uc.mail, uc.mailbox, uc.primary = failingReplace{client}, uc.id, uc.store
	if err := uc.store.AddDecision(state.Decision{MessageID: msgID, Sender: "bob@example.com", Subject: sealMarker, Label: "Primary", Status: "classified"}); err != nil {
		t.Fatal(err)
	}
	cache, _ := mailcache.New(t.TempDir())
	for range 2 {
		if _, err := p.sealBacklog(ctx, uc, cache); err == nil {
			t.Fatal("failed replacement not reported")
		}
	}
	if raw, _ := client.GetRawMessage(ctx, refs[0].Folder, int(refs[0].ID)); isSealed(raw) {
		t.Fatal("message sealed despite the failing replacement")
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil || len(decisions) != 1 || decisions[0].Subject != sealMarker {
		t.Fatalf("a plaintext message's decision subject was blanked: %v %+v", err, decisions)
	}
}

// A shared mailbox's mail is encrypted to the owner and every current member with a usable
// key, never to an account of another org, a removed member or a keyless member.
func TestIncomingSealFansOutToMembers(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	people := map[string]*pgpmail.Identity{}
	ids := map[string]string{}
	for _, x := range []struct{ name, org string }{{"owner", "org-a"}, {"carol", "org-a"}, {"dave", "org-a"}, {"erin", "org-b"}, {"keyless", "org-a"}} {
		u, err := p.users.CreateSSOUserIssuer(issuer, x.name, users.RoleUser, x.name+"-sub", x.name, x.name+"@example.com", x.org)
		if err != nil {
			t.Fatal(err)
		}
		ids[x.name] = u.ID
		if x.name == "keyless" {
			continue
		}
		id, err := pgpmailtest.GenerateIdentity(x.name, x.name+"@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.users.SetPGPIdentityClientProtected(u.ID, id.Fingerprint, id.KeyID, id.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil); err != nil {
			t.Fatal(err)
		}
		people[x.name] = id
	}
	members := []string{ids["carol"], ids["dave"], ids["erin"], ids["keyless"], "deleted-user"}
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, func(_ context.Context, mailbox string) ([]string, error) {
		if mailbox != "mbx-shared" {
			return nil, nil
		}
		return members, nil
	})
	owner := mailbox.Owner{Issuer: issuer, Subject: "owner-sub", Mailbox: "mbx-shared"}
	readers := func() []string {
		t.Helper()
		sealed, _, release, err := sealFn(context.Background(), owner, sealRaw)
		if err != nil {
			t.Fatal(err)
		}
		release()
		if !isSealed(sealed) {
			t.Fatal("shared mailbox mail not sealed")
		}
		s := string(sealed)
		armored := s[strings.Index(s, "-----BEGIN PGP MESSAGE-----"):]
		armored = armored[:strings.Index(armored, "-----END PGP MESSAGE-----")+len("-----END PGP MESSAGE-----")]
		var out []string
		for _, name := range slices.Sorted(maps.Keys(people)) {
			if _, err := pgpmailtest.DecryptMIME(armored, people[name], nil); err == nil {
				out = append(out, name)
			}
		}
		return out
	}
	if got := readers(); !slices.Equal(got, []string{"carol", "dave", "owner"}) {
		t.Fatalf("readers %v", got)
	}
	members = []string{ids["carol"]} // dave leaves
	if got := readers(); !slices.Equal(got, []string{"carol", "owner"}) {
		t.Fatalf("readers after dave left %v", got)
	}
}

// signingOnlyKey is an armored public certificate with no encryption key.
func signingOnlyKey(t *testing.T, email string) (armored, fingerprint, keyID string) {
	t.Helper()
	e, err := openpgp.NewEntity("Signer", "", email, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Subkeys = nil
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String(), strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), e.PrimaryKey.KeyIdString()
}

// A member whose certificate cannot encrypt is left out; the owner still gets sealed mail.
func TestIncomingSealSkipsMemberKeyThatCannotEncrypt(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	owner, err := p.users.CreateSSOUserIssuer(issuer, "owner", users.RoleUser, "owner-sub", "owner", "owner@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgpmailtest.GenerateIdentity("owner", "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.users.SetPGPIdentityClientProtected(owner.ID, id.Fingerprint, id.KeyID, id.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
	signer, err := p.users.CreateSSOUserIssuer(issuer, "signer", users.RoleUser, "signer-sub", "signer", "signer@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	armored, fp, keyID := signingOnlyKey(t, "signer@example.com")
	if _, err := p.users.SetPGPIdentityClientProtected(signer.ID, fp, keyID, armored, `{"v":1}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, func(context.Context, string) ([]string, error) { return []string{signer.ID}, nil })
	sealed, _, release, err := sealFn(context.Background(), mailbox.Owner{Issuer: issuer, Subject: "owner-sub", Mailbox: "mbx-shared"}, sealRaw)
	if err != nil {
		t.Fatalf("a signing-only member blocked the mailbox's mail: %v", err)
	}
	release()
	if !isSealed(sealed) {
		t.Fatal("not sealed")
	}
	s := string(sealed)
	a := s[strings.Index(s, "-----BEGIN PGP MESSAGE-----"):]
	a = a[:strings.Index(a, "-----END PGP MESSAGE-----")+len("-----END PGP MESSAGE-----")]
	if _, err := pgpmailtest.DecryptMIME(a, id, nil); err != nil {
		t.Fatalf("owner cannot decrypt: %v", err)
	}
}

// The members are read before the owner's key hold is taken: a delivery never waits for a
// member's hold while it keeps the owner's, so concurrent deliveries cannot fill the hold
// pool with owner holds. Shown by changing the owner's key from inside the member lookup,
// which a live owner hold would refuse.
func TestIncomingSealReadsMembersBeforeHoldingTheOwner(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	owner, err := p.users.CreateSSOUserIssuer(issuer, "owner", users.RoleUser, "owner-sub", "owner", "owner@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	var current *pgpmail.Identity
	setKey := func() error {
		id, err := pgpmailtest.GenerateIdentity("owner", "owner@example.com")
		if err != nil {
			return err
		}
		_, err = p.users.SetPGPIdentityClientProtected(owner.ID, id.Fingerprint, id.KeyID, id.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
		if err == nil {
			current = id
		}
		return err
	}
	if err := setKey(); err != nil {
		t.Fatal(err)
	}
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, func(context.Context, string) ([]string, error) {
		if err := setKey(); err != nil {
			t.Errorf("the owner's key was held during the member lookup: %v", err)
		}
		return nil, nil
	})
	sealed, _, release, err := sealFn(context.Background(), mailbox.Owner{Issuer: issuer, Subject: "owner-sub", Mailbox: "mbx-shared"}, sealRaw)
	if err != nil {
		t.Fatal(err)
	}
	release()
	s := string(sealed)
	a := s[strings.Index(s, "-----BEGIN PGP MESSAGE-----"):]
	a = a[:strings.Index(a, "-----END PGP MESSAGE-----")+len("-----END PGP MESSAGE-----")]
	if _, err := pgpmailtest.DecryptMIME(a, current, nil); err != nil {
		t.Fatalf("not sealed to the key read under the hold: %v", err)
	}
}

// A v4 owner and a member whose stored key is a v6 certificate: the versions cannot mix,
// so the member is left out and the owner still gets sealed mail.
func TestIncomingSealLeavesOutAMemberOfAnotherKeyVersion(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	owner, err := p.users.CreateSSOUserIssuer(issuer, "owner", users.RoleUser, "owner-sub", "owner", "owner@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgpmailtest.GenerateIdentity("owner", "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.users.SetPGPIdentityClientProtected(owner.ID, id.Fingerprint, id.KeyID, id.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
	member, err := p.users.CreateSSOUserIssuer(issuer, "six", users.RoleUser, "six-sub", "six", "six@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	v6, err := pgpmailtest.GenerateV6PublicKey("six", "six@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pgpmail.InspectPQCKey(v6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.users.SetPGPIdentityClientProtected(member.ID, info.Fingerprint, info.Fingerprint[len(info.Fingerprint)-16:], v6, `{"v":1}`, "imported", "now", nil); err != nil {
		t.Fatal(err)
	}
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, func(context.Context, string) ([]string, error) { return []string{member.ID}, nil })
	sealed, _, release, err := sealFn(context.Background(), mailbox.Owner{Issuer: issuer, Subject: "owner-sub", Mailbox: "mbx-shared"}, sealRaw)
	if err != nil {
		t.Fatalf("a v6 member blocked the mailbox's mail: %v", err)
	}
	release()
	s := string(sealed)
	a := s[strings.Index(s, "-----BEGIN PGP MESSAGE-----"):]
	a = a[:strings.Index(a, "-----END PGP MESSAGE-----")+len("-----END PGP MESSAGE-----")]
	if _, err := pgpmailtest.DecryptMIME(a, id, nil); err != nil {
		t.Fatalf("owner cannot decrypt: %v", err)
	}
}

// An own copy needs the owner's key: a member's key alone would leave the owner a
// copy it can never read. Without a usable one it is refused, so the retry and its
// end start; received mail still goes to the member. A keyless owner's own copy
// stays as it is.
func TestOwnCopyNeedsTheOwnersKey(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	add := func(name string) (users.User, *pgpmail.Identity) {
		u, err := p.users.CreateSSOUserIssuer(issuer, name, users.RoleUser, name+"-sub", name, name+"@example.com", "org-a")
		if err != nil {
			t.Fatal(err)
		}
		id, err := pgpmailtest.GenerateIdentity(name, name+"@example.com")
		if err != nil {
			t.Fatal(err)
		}
		return u, id
	}
	setKey := func(u users.User, armored, fingerprint, keyID string) {
		t.Helper()
		if _, err := p.users.SetPGPIdentityClientProtected(u.ID, fingerprint, keyID, armored, `{"v":1}`, "generated", "now", nil); err != nil {
			t.Fatal(err)
		}
	}
	owner, ownerKey := add("own-owner")
	member, memberKey := add("own-member")
	setKey(member, memberKey.ArmoredPublicKey, memberKey.Fingerprint, memberKey.KeyID)
	sealFn := IncomingSeal(p.users, p.stateDir, p.globalStore, func(context.Context, string) ([]string, error) { return []string{member.ID}, nil })
	box := mailbox.Owner{Issuer: issuer, Subject: "own-owner-sub", Mailbox: "mbx-shared"}
	own := mailbox.OwnCopy(context.Background())
	readable := func(sealed []byte, id *pgpmail.Identity) bool {
		text := string(sealed)
		i, j := strings.Index(text, "-----BEGIN PGP MESSAGE-----"), strings.Index(text, "-----END PGP MESSAGE-----")
		if i < 0 || j < 0 {
			return false
		}
		_, err := pgpmailtest.DecryptMIME(text[i:j+len("-----END PGP MESSAGE-----")], id, nil)
		return err == nil
	}

	kept, _, release, err := sealFn(own, box, sealRaw)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if string(kept) != string(sealRaw) {
		t.Fatal("a keyless owner's own copy was sealed to a member alone")
	}

	signing, fingerprint, keyID := signingOnlyKey(t, "own-owner@example.com")
	for name, set := range map[string]func(){
		"key that does not parse": func() { setKey(owner, "-----BEGIN PGP PUBLIC KEY BLOCK-----", "FPR", "KEYID") },
		"key that cannot encrypt": func() { setKey(owner, signing, fingerprint, keyID) },
	} {
		set()
		if sealed, _, _, err := sealFn(own, box, sealRaw); !errors.Is(err, mailbox.ErrOwnCopyUnsealable) {
			t.Fatalf("%s: own copy answered %v, readable by the member alone: %v", name, err, readable(sealed, memberKey))
		}
		if current, err := p.users.Get(owner.ID); err != nil || OwnCopyKey(current) == nil {
			t.Fatalf("%s: OwnCopyKey accepts it (%v)", name, err)
		}
		received, _, release, err := sealFn(context.Background(), box, sealRaw)
		if err != nil {
			t.Fatalf("%s: received mail: %v", name, err)
		}
		release()
		if !readable(received, memberKey) {
			t.Fatalf("%s: received mail no longer reaches the member", name)
		}
	}

	setKey(owner, ownerKey.ArmoredPublicKey, ownerKey.Fingerprint, ownerKey.KeyID)
	sealed, _, release, err := sealFn(own, box, sealRaw)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if !readable(sealed, ownerKey) || !readable(sealed, memberKey) {
		t.Fatalf("with a usable owner key: owner reads %v, member reads %v", readable(sealed, ownerKey), readable(sealed, memberKey))
	}
}

// Setting up a key while a large own copy of an account without one is being stored:
// refused as busy until the copy is committed, then it works. Never a readable copy
// stored after the account became end-to-end encrypted.
func TestKeySetupWaitsForALargeOwnCopy(t *testing.T) {
	p, _, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	u, err := p.users.CreateSSOUserIssuer(issuer, "late-key", users.RoleUser, "late-key-sub", "late-key", "late-key@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgpmailtest.GenerateIdentity("late-key", "late-key@example.com")
	if err != nil {
		t.Fatal(err)
	}
	setUp := func() error {
		_, err := p.users.SetPGPIdentityClientProtected(u.ID, id.Fingerprint, id.KeyID, id.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
		return err
	}
	box, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: issuer, Subject: "late-key-sub", Mailbox: "late-key-box"},
		mailbox.Limits{MessageBytes: 12 << 20, PayloadBytes: 64 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	t.Cleanup(mailbox.InstallSeal(IncomingSeal(p.users, p.stateDir, p.globalStore, nil)))
	// The pool is asked after the copy was judged and before it is committed.
	var during error
	asked := false
	mailbox.SetPoolCheck(func(context.Context, mailbox.Owner, int64) error {
		asked, during = true, setUp()
		return nil
	})
	t.Cleanup(func() { mailbox.SetPoolCheck(nil) })
	raw := append([]byte("From: late-key@example.com\r\nTo: b@example.com\r\nSubject: large\r\n\r\n"), strings.Repeat("A large message.\r\n", 10<<20/18)...)
	if _, err := box.Append(context.Background(), "Sent", bytes.NewReader(raw), false); err != nil {
		t.Fatal(err)
	}
	if !asked || !errors.Is(during, users.ErrIncomingEncryptionPending) {
		t.Fatalf("key setup while the copy was being stored (asked %v): %v, want refused as busy", asked, during)
	}
	if err := setUp(); err != nil {
		t.Fatalf("key setup after the commit: %v", err)
	}
}
