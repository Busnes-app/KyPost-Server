package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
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
	seal := IncomingSeal(p.users, p.stateDir, p.globalStore)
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
	if got, err := sealTo(users.User{}, sealRaw, nil); !errors.Is(err, errNoIncomingKey) || got != nil {
		t.Fatalf("keyless account: %v", err)
	}
	if err := p.globalStore.SetSetting(state.EncryptionPolicySetting, `{"key":"required","incoming":"off"}`); err != nil {
		t.Fatal(err)
	}
	if got, err := seal(ctx, owner, sealRaw); err != nil || !bytes.Equal(got, sealRaw) {
		t.Fatalf("policy off still sealed: %v", err)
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
		if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
		if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
	if err := p.sealBacklog(ctx, uc, cache); err == nil {
		t.Fatal("cache removal failure not reported")
	}
	if raw, _ := client.GetRawMessage(ctx, "INBOX", int(id)); !isSealed(raw) {
		t.Fatal("replacement did not commit before the cache failure")
	}
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Sync("INBOX", 50, []mailcache.Overview{stale}, 0); err != nil {
		t.Fatal(err)
	}
	if err := cache.Upsert("INBOX", []mailcache.Entry{{UID: int(id), MessageID: strconv.FormatInt(id, 10), Subject: sealMarker, Sender: "bob@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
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
	if err := p.sealBacklog(ctx, uc, cache); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(mail.err, users.ErrIncomingEncryptionPending) {
		t.Fatalf("key deleted mid-sweep: %v", mail.err)
	}
	if u, _ := p.users.Get(uc.id); u.IncomingEncryptionPending || u.PGPFingerprint == "" {
		t.Fatalf("reservation left held or key lost: pending=%v", u.IncomingEncryptionPending)
	}
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatalf("key still fenced after the sweep: %v", err)
	}
}
