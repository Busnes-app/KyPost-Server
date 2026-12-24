//go:build linux

package processor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

const copiesIssuer = "https://identity.example.test"

// copiesFixture is an end-to-end encrypted account whose mailbox holds own copies stored
// readable, as before own copies were sealed.
type copiesFixture struct {
	p      *Poller
	uc     userCtx
	store  *mailbox.Store
	client *mailbox.Client
	cache  *mailcache.Store
	unseal func()
	ids    map[string]int64
	raw    map[string][]byte
	stored func() map[string][]byte // every body object there is
}

func ownCopyRaw(name string) []byte {
	return fmt.Appendf(nil, "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: %s\r\nMessage-ID: <%s@example.com>\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nreadable %s\r\n", name, name, name)
}

func newCopiesFixture(t *testing.T, objects bool) *copiesFixture {
	t.Helper()
	p, uc, _ := incomingPollerForTest(t)
	u, err := p.users.CreateSSOUserIssuer(copiesIssuer, "copies", users.RoleUser, "copies-sub", "copies", "alice@example.com", "org-a")
	if err != nil {
		t.Fatal(err)
	}
	f := &copiesFixture{p: p, ids: map[string]int64{}, raw: map[string][]byte{}}
	f.setKey(t, u.ID)
	st, err := p.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if objects {
		cell := objecttest.Cell()
		o, _ := objecttest.NewFake(t, true, cell)
		scope := mailbox.BodyScope{Cell: cell, Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}
		mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) { return o, scope, nil })
		t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
		f.stored = func() map[string][]byte {
			out := map[string][]byte{}
			keys, err := o.List(t.Context(), o.BodyPrefix(scope.Cell, scope.Org, u.ID))
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range keys {
				if b, _, err := o.Read(t.Context(), key); err == nil {
					out[key] = b
				}
			}
			return out
		}
	}
	owner := mailbox.Owner{Issuer: copiesIssuer, Subject: "copies-sub", Mailbox: u.ID}
	if f.store, err = mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	if f.client, err = mailbox.NewClient(f.store, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if f.cache, err = mailcache.New(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	f.uc = userCtx{id: u.ID, username: u.Username, mail: f.client, store: st, primary: st, mailbox: u.ID, settings: uc.settings}
	for _, name := range []string{"sent", "draft", "archived", "notice"} {
		folder := map[string]string{"draft": "Drafts", "notice": "INBOX"}[name]
		if folder == "" {
			folder = "Sent"
		}
		f.raw[name] = ownCopyRaw(name)
		if f.ids[name], err = f.store.Append(t.Context(), folder, bytes.NewReader(f.raw[name]), name == "draft"); err != nil {
			t.Fatal(err)
		}
	}
	f.raw["received"] = ownCopyRaw("received")
	if f.ids["received"], err = f.store.Import(t.Context(), mailbox.Receipt{Gateway: "maddy", Delivery: "d1", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(f.raw["received"])); err != nil {
		t.Fatal(err)
	}
	f.move(t, "archived", "Sent", "Archive")
	f.move(t, "received", "INBOX", "Sent")
	f.seal()
	t.Cleanup(func() { f.unseal() })
	p.SetStoredCopies(config.StoredCopiesOn)
	return f
}

func (f *copiesFixture) seal() {
	f.unseal = mailbox.InstallSeal(IncomingSeal(f.p.users, f.p.stateDir, f.p.globalStore, nil))
}

// storeReadable stores one more copy as an earlier version does.
func (f *copiesFixture) storeReadable(t *testing.T, name string, store func(raw []byte) error) {
	t.Helper()
	f.unseal()
	defer f.seal()
	f.raw[name] = ownCopyRaw(name)
	if err := store(f.raw[name]); err != nil {
		t.Fatal(err)
	}
	list, err := f.store.List(t.Context(), "Sent", 0, 1)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	f.ids[name] = list[0].ID
	if raw, err := f.store.Raw(t.Context(), "Sent", list[0].ID); err != nil || !bytes.Equal(raw, f.raw[name]) {
		t.Fatalf("%s is not stored readable (%v)", name, err)
	}
}

// storeCopy stores raw in Sent as it is.
func (f *copiesFixture) storeCopy(t *testing.T, name string, raw []byte) {
	t.Helper()
	f.unseal()
	defer f.seal()
	id, err := f.store.Append(t.Context(), "Sent", bytes.NewReader(raw), false)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	f.raw[name], f.ids[name] = raw, id
}

func (f *copiesFixture) setKey(t *testing.T, id string) {
	t.Helper()
	key, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.users.SetPGPIdentityClientProtected(id, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
}

func (f *copiesFixture) move(t *testing.T, name, from, to string) {
	t.Helper()
	if err := f.store.Move(context.Background(), from, f.ids[name], to); err != nil {
		t.Fatal(err)
	}
}

func (f *copiesFixture) pass(t *testing.T) bool {
	t.Helper()
	more, err := f.p.sealStoredCopies(t.Context(), f.uc, f.cache)
	if err != nil {
		t.Fatal(err)
	}
	return more
}

var copyFolders = []string{"INBOX", "Sent", "Drafts", "Archive"}

// rows is every message without what sealing may change.
func (f *copiesFixture) rows(t *testing.T) map[int64]mailbox.Message {
	t.Helper()
	out := map[int64]mailbox.Message{}
	for _, folder := range copyFolders {
		list, err := f.store.List(context.Background(), folder, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range list {
			m.Subject, m.Size = "", 0
			out[m.ID] = m
		}
	}
	return out
}

// sealed checks that exactly the named copies are stored encrypted and all others as before.
func (f *copiesFixture) sealed(t *testing.T, when string, want ...string) {
	t.Helper()
	encrypted := map[string]bool{}
	for _, name := range want {
		encrypted[name] = true
	}
	rows := f.rows(t)
	for name, id := range f.ids {
		m, there := rows[id]
		if !there {
			continue
		}
		raw, err := f.store.Raw(context.Background(), m.Folder, id)
		if err != nil {
			t.Fatal(err)
		}
		if isSealed(raw) != encrypted[name] || !encrypted[name] && !bytes.Equal(raw, f.raw[name]) {
			t.Errorf("%s: %s sealed %v, want %v", when, name, isSealed(raw), encrypted[name])
		}
	}
}

func (f *copiesFixture) counts(t *testing.T) storedCopyCounts {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.p.userStateDir(f.uc.id), "stored-copies-"+f.uc.id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var cur storedCopyCursor
	if err := json.Unmarshal(b, &cur); err != nil {
		t.Fatal(err)
	}
	return cur.Counts
}

// originals counts the objects that hold name's readable bytes.
func (f *copiesFixture) originals(name string) (n int) {
	for _, b := range f.stored() {
		if bytes.Equal(b, f.raw[name]) {
			n++
		}
	}
	return n
}

// The pass seals what the account wrote itself, wherever it is now, and nothing else. The
// messages stay as they are but for their body, and every original can be got back.
func TestStoredCopiesAreCountedThenSealed(t *testing.T) {
	f := newCopiesFixture(t, true)
	before := f.rows(t)
	f.p.SetStoredCopies(config.StoredCopiesOff)
	f.pass(t)
	f.p.SetStoredCopies(config.StoredCopiesCount)
	f.pass(t)
	f.sealed(t, "counted")
	if c := f.counts(t); c != (storedCopyCounts{Readable: 3}) {
		t.Fatalf("counted %+v", c)
	}
	f.p.SetStoredCopies(config.StoredCopiesOn)
	for range 2 {
		f.pass(t)
		f.sealed(t, "on", "sent", "draft", "archived")
	}
	if c := f.counts(t); c != (storedCopyCounts{Readable: 3, Sealed: 3}) {
		t.Fatalf("sealed %+v", c)
	}
	after := f.rows(t)
	for id, m := range before {
		if fmt.Sprintf("%+v", after[id]) != fmt.Sprintf("%+v", m) {
			t.Errorf("message changed beside its body:\n%+v\n%+v", m, after[id])
		}
	}
	for _, name := range []string{"sent", "draft", "archived"} {
		if got, err := f.store.DeletedOriginal(t.Context(), f.ids[name]); err != nil || !bytes.Equal(got, f.raw[name]) || f.originals(name) != 1 {
			t.Errorf("%s: original %q (%v), %d of them", name, got, err, f.originals(name))
		}
	}
	if _, err := f.store.DeletedOriginal(t.Context(), f.ids["received"]); !errors.Is(err, mailbox.ErrNotFound) {
		t.Errorf("an original for received mail: %v", err)
	}
	// One an earlier version stores readable afterwards is found by its higher ID.
	f.storeReadable(t, "late", func(raw []byte) error {
		_, err := f.store.Append(t.Context(), "Sent", bytes.NewReader(raw), false)
		return err
	})
	f.pass(t)
	f.sealed(t, "later", "sent", "draft", "archived", "late")
}

// The summary is what an operator gets from count. It comes once, also when the last batch was
// full, so that only the next tick finds nothing left.
func TestStoredCopiesSummaryAfterAFullLastBatch(t *testing.T) {
	for _, mode := range []string{config.StoredCopiesCount, config.StoredCopiesOn} {
		t.Run(mode, func(t *testing.T) {
			f := newCopiesFixture(t, true)
			f.p.SetStoredCopies(mode)
			refs, err := f.client.StoredCopiesAfter(t.Context(), 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			for i := len(refs); i < 2*storedCopyBatch; i++ {
				f.storeCopy(t, fmt.Sprintf("more-%d", i), ownCopyRaw(fmt.Sprintf("more-%d", i)))
			}
			var out bytes.Buffer
			if f.p.log, err = logging.NewWithOutput(&out); err != nil {
				t.Fatal(err)
			}
			for tick, want := range []struct {
				more  bool
				lines int
			}{{true, 0}, {true, 0}, {false, 1}, {false, 1}} {
				if more, lines := f.pass(t), strings.Count(out.String(), "own copies stored readable"); more != want.more || lines != want.lines {
					t.Fatalf("tick %d: more %v and %d summaries, want %v and %d", tick+1, more, lines, want.more, want.lines)
				}
			}
			c := f.counts(t)
			if want := fmt.Sprintf(`"readable":"%d"`, c.Readable); c.Readable != 2*storedCopyBatch-1 || !strings.Contains(out.String(), want) || (mode == config.StoredCopiesOn) != (c.Sealed == c.Readable) {
				t.Fatalf("counted %+v, logged %s", c, out.String())
			}
		})
	}
}

// Without object storage there is no way back, so on only counts. An account without its own
// key keeps its copies as they are and isn't counted.
func TestStoredCopiesNeedAWayBackAndAKey(t *testing.T) {
	t.Run("no object storage", func(t *testing.T) {
		f := newCopiesFixture(t, false)
		f.pass(t)
		f.sealed(t, "no object storage")
		if c := f.counts(t); c != (storedCopyCounts{Readable: 3}) {
			t.Fatalf("counted %+v", c)
		}
	})
	t.Run("no key", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		if _, err := f.p.users.ClearPGPIdentity(f.uc.id, nil); err != nil {
			t.Fatal(err)
		}
		f.pass(t)
		f.sealed(t, "no key")
		if _, err := os.Stat(filepath.Join(f.p.userStateDir(f.uc.id), "stored-copies-"+f.uc.id+".json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an account without a key has a cursor (%v)", err)
		}
	})
}

// A few messages a tick, none once the tick runs late, and none after the key changed.
func TestStoredCopiesStopAndResume(t *testing.T) {
	storedCopyBatch = 1
	t.Cleanup(func() { storedCopyBatch = 25 })
	f := newCopiesFixture(t, true)
	f.p.tickBegan.Store(time.Now().Add(-time.Hour).UnixNano())
	if !f.pass(t) {
		t.Fatal("a late tick says nothing is left")
	}
	f.sealed(t, "late tick")
	f.p.tickBegan.Store(time.Now().UnixNano())
	if !f.pass(t) {
		t.Fatal("first message: nothing left")
	}
	f.sealed(t, "one", "sent")
	f.setKey(t, f.uc.id) // the rest goes to the new key, like mail that arrives now
	for f.pass(t) {
	}
	f.sealed(t, "key changed", "sent", "draft", "archived")
	u, err := f.p.users.Get(f.uc.id)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"sent": false, "draft": true} {
		folder := map[string]string{"sent": "Sent", "draft": "Drafts"}[name]
		if raw, err := f.store.Raw(t.Context(), folder, f.ids[name]); err != nil || pgpmail.AddressedTo(raw, u.PGPPublicKey) != want {
			t.Fatalf("%s sealed to the new key %v (%v), want %v", name, !want, err, want)
		}
	}
}

// hookedCopies runs a hook around one call of the mailbox.
type hookedCopies struct {
	*mailbox.Client
	before  func()
	shared  int64 // a message members can read
	sealed  func(out []byte) []byte
	replace func(next func() error) error
	raw     func(id int) error // fails reading a message
	seal    func(raw []byte) error
}

func (h *hookedCopies) GetRawMessage(ctx context.Context, folder string, id int) ([]byte, error) {
	if h.raw != nil {
		if err := h.raw(id); err != nil {
			return nil, err
		}
	}
	return h.Client.GetRawMessage(ctx, folder, id)
}

func (h *hookedCopies) CopyGranted(ctx context.Context, id int64) (bool, error) {
	if id == h.shared {
		return true, nil
	}
	return h.Client.CopyGranted(ctx, id)
}

func (h *hookedCopies) SealStoredCopy(ctx context.Context, raw []byte) (bool, []byte, func(), error) {
	if h.before != nil {
		h.before()
	}
	if h.seal != nil {
		if err := h.seal(raw); err != nil {
			return false, nil, func() {}, err
		}
	}
	ok, out, release, err := h.Client.SealStoredCopy(ctx, raw)
	if h.sealed != nil {
		out = h.sealed(out)
	}
	return ok, out, release, err
}

func (h *hookedCopies) ReplaceStoredCopy(ctx context.Context, folder string, id int64, sum string, sealed []byte) error {
	next := func() error { return h.Client.ReplaceStoredCopy(ctx, folder, id, sum, sealed) }
	if h.replace != nil {
		return h.replace(next)
	}
	return next()
}

// The key replaced after the pass read the account: that pass stops, the next goes on with it.
func TestStoredCopiesStopOnAKeyChangeUnderWay(t *testing.T) {
	f := newCopiesFixture(t, true)
	h := &hookedCopies{Client: f.client}
	h.before = func() { f.setKey(t, f.uc.id) }
	f.uc.mail = h
	if !f.pass(t) {
		t.Fatal("the pass says nothing is left")
	}
	f.sealed(t, "key replaced meanwhile")
	if n := f.originals("sent"); n != 0 {
		t.Fatalf("%d originals", n)
	}
	h.before = nil
	f.pass(t)
	f.sealed(t, "next tick", "sent", "draft", "archived")
}

// Imported Sent and Drafts copies are own copies too, but one that members of a shared mailbox
// can read stays as it is and is counted.
func TestStoredCopiesLeaveSharedOnesAlone(t *testing.T) {
	f := newCopiesFixture(t, true)
	for _, name := range []string{"imported", "shared"} {
		f.storeReadable(t, name, func(raw []byte) error {
			return f.client.ImportMessage(t.Context(), "Sent", raw, mailbox.ImportMeta{})
		})
	}
	f.uc.mail = &hookedCopies{Client: f.client, shared: f.ids["shared"]}
	f.pass(t)
	f.sealed(t, "shared", "sent", "draft", "archived", "imported")
	if c := f.counts(t); c != (storedCopyCounts{Readable: 4, Sealed: 4, Shared: 1}) {
		t.Fatalf("counts %+v", c)
	}
}

// Only a copy that is encrypted and nothing else is passed over as such. One that says it is,
// but holds readable text or a broken encrypted part, is left alone and counted as unclear.
const inlinePGP = "-----BEGIN PGP MESSAGE-----\r\n\r\nwcBMA0\r\n-----END PGP MESSAGE-----\r\n"

func TestStoredCopiesDontTrustAnEncryptedLabel(t *testing.T) {
	f := newCopiesFixture(t, true)
	u, err := f.p.users.Get(f.uc.id)
	if err != nil {
		t.Fatal(err)
	}
	good := must1(pgpmail.EncryptStoredMIME(ownCopyRaw("x"), u.PGPPublicKey))
	header, body, ok := bytes.Cut(good, []byte("\r\n\r\n"))
	if !ok {
		t.Fatal("no header end")
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	broken := bytes.Replace(body, []byte("-----BEGIN PGP MESSAGE-----"), []byte("-----BEGIN PGP MESSAGE-----\r\n\r\nAAAA"), 1)
	unclear := 0
	for name, raw := range map[string][]byte{
		"encrypted":              good,
		"text before":            join(header, []byte("\r\n\r\nreadable text\r\n"), body),
		"text before, broken":    join(header, []byte("\r\n\r\nreadable text\r\n"), broken),
		"broken":                 join(header, []byte("\r\n\r\n"), broken),
		"text after":             join(good, []byte("\r\nreadable text\r\n")),
		"text after the version": bytes.Replace(good, []byte("\r\n\r\nVersion: 1"), []byte("\r\n\r\nVersion: 1\r\nreadable text"), 1),
		"armor in the text":      []byte("Subject: s\r\n\r\nreadable text\r\n\r\n" + inlinePGP),
		"armor, base64":          []byte("Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(inlinePGP)) + "\r\n"),
		"armor in html":          []byte("Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<pre>" + inlinePGP + "</pre>\r\n"),
		"only the content type":  []byte("Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nreadable text\r\n--b--\r\n"),
	} {
		f.storeCopy(t, name, raw)
		if name != "encrypted" {
			unclear++
		}
	}
	f.pass(t)
	for name, want := range f.raw {
		if name == "sent" || name == "draft" || name == "archived" {
			continue
		}
		m := f.rows(t)[f.ids[name]]
		if raw, err := f.store.Raw(t.Context(), m.Folder, m.ID); err != nil || !bytes.Equal(raw, want) {
			t.Errorf("%s was changed (%v)", name, err)
		}
	}
	if c := f.counts(t); c != (storedCopyCounts{Readable: 3, Sealed: 3, Unclear: unclear}) {
		t.Fatalf("counts %+v, want %d unclear", c, unclear)
	}
}

// A copy that can't be sealed for a reason of its own is counted and never holds up the ones
// behind it. An error that can go away does hold the pass, and nothing is counted for it.
func TestOneStoredCopyNeverStopsTheOthers(t *testing.T) {
	for name, tc := range map[string]struct {
		raw, seal error
		passes    int
		want      storedCopyCounts
	}{
		"larger than a limit lowered since": {raw: mailmsg.ErrMessageTooLarge, passes: 1, want: storedCopyCounts{Readable: 2, Sealed: 2, NoRoom: 1}},
		"live but never there":              {raw: imapadapter.ErrMessageNotFound, passes: storedCopyTries, want: storedCopyCounts{Readable: 2, Sealed: 2, Lost: 1}},
		"can't be encrypted":                {seal: sealError{errors.New("bad")}, passes: storedCopyTries, want: storedCopyCounts{Readable: 3, Sealed: 2, Kept: 1}},
		"no plausible size":                 {seal: mailbox.ErrSealedSize, passes: storedCopyTries, want: storedCopyCounts{Readable: 3, Sealed: 2, Kept: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCopiesFixture(t, true)
			f.uc.mail = &hookedCopies{
				Client: f.client,
				raw: func(id int) error {
					if int64(id) == f.ids["sent"] {
						return tc.raw
					}
					return nil
				},
				seal: func(raw []byte) error {
					if bytes.Equal(raw, f.raw["sent"]) {
						return tc.seal
					}
					return nil
				},
			}
			for n := range tc.passes {
				if n > 0 { // held up, and nothing counted, until the last try
					f.sealed(t, "held up")
					if c := f.counts(t); c != (storedCopyCounts{}) {
						t.Fatalf("counted after %d tries: %+v", n, c)
					}
				}
				f.pass(t)
			}
			f.sealed(t, "after the pass", "draft", "archived")
			if c := f.counts(t); c != tc.want {
				t.Fatalf("counts %+v, want %+v", c, tc.want)
			}
		})
	}

	t.Run("encrypted at the second try", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		fails := 1
		f.uc.mail = &hookedCopies{Client: f.client, seal: func([]byte) error {
			if fails--; fails >= 0 {
				return sealError{errors.New("for now")}
			}
			return nil
		}}
		f.pass(t)
		f.pass(t)
		f.sealed(t, "second try", "sent", "draft", "archived")
	})

	// Moved between the listing and each read, it is still found and sealed in the same pass.
	t.Run("moved twice", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		way := [][2]string{{"Sent", "Archive"}, {"Archive", "INBOX"}}
		f.uc.mail = &hookedCopies{Client: f.client, raw: func(id int) error {
			if int64(id) == f.ids["sent"] && len(way) > 0 {
				f.move(t, "sent", way[0][0], way[0][1])
				way = way[1:]
			}
			return nil
		}}
		f.pass(t)
		f.sealed(t, "after the pass", "sent", "draft", "archived")
		if c := f.counts(t); c != (storedCopyCounts{Readable: 3, Sealed: 3}) {
			t.Fatalf("counts %+v", c)
		}
	})
	t.Run("deleted since listed", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		f.uc.mail = &hookedCopies{Client: f.client, raw: func(id int) error {
			if int64(id) == f.ids["sent"] {
				return f.store.Delete(t.Context(), "Sent", int64(id))
			}
			return nil
		}}
		f.pass(t)
		f.sealed(t, "after the pass", "draft", "archived")
		if c := f.counts(t); c != (storedCopyCounts{Readable: 2, Sealed: 2}) {
			t.Fatalf("counts %+v", c)
		}
	})

	t.Run("an outage", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		out := errors.New("no answer")
		f.uc.mail = &hookedCopies{Client: f.client, raw: func(int) error { return out }}
		if _, err := f.p.sealStoredCopies(t.Context(), f.uc, f.cache); !errors.Is(err, out) {
			t.Fatal(err)
		}
		f.sealed(t, "during the outage")
		f.uc.mail = f.client
		f.pass(t)
		f.sealed(t, "after it", "sent", "draft", "archived")
	})

	// The limit was lowered between a crash and the next pass.
	t.Run("owed by a stopped pass", func(t *testing.T) {
		f := newCopiesFixture(t, true)
		stop := errors.New("stopped")
		f.uc.mail = &hookedCopies{Client: f.client, replace: func(func() error) error { return stop }}
		if _, err := f.p.sealStoredCopies(t.Context(), f.uc, f.cache); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		f.uc.mail = &hookedCopies{Client: f.client, raw: func(id int) error {
			if int64(id) == f.ids["sent"] {
				return mailmsg.ErrMessageTooLarge
			}
			return nil
		}}
		f.pass(t)
		f.sealed(t, "after the pass", "draft", "archived")
	})
}

// A pass that stops right after replacing a copy owes the removal of its old subject. The next
// pass does it whatever mode it runs in, and also after a time with the pass off.
func TestStoredCopiesFinishWhatAStoppedPassOwes(t *testing.T) {
	for name, modes := range map[string][]string{
		"on":             {config.StoredCopiesOn},
		"count":          {config.StoredCopiesCount},
		"off, then on":   {config.StoredCopiesOff, config.StoredCopiesOn},
		"count, then on": {config.StoredCopiesCount, config.StoredCopiesOn},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCopiesFixture(t, true)
			if err := f.uc.store.AddDecision(state.Decision{MessageID: strconv.FormatInt(f.ids["sent"], 10), Subject: "the old subject", Status: "x", AtUTC: "2026-12-01T00:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			named := func() bool {
				t.Helper()
				ds, err := f.uc.store.DecisionsStrict(10)
				if err != nil || len(ds) != 1 {
					t.Fatal(ds, err)
				}
				return ds[0].Subject != ""
			}
			stopped := errors.New("stopped")
			f.uc.mail = &hookedCopies{Client: f.client, replace: func(next func() error) error {
				if err := next(); err != nil {
					t.Error(err)
				}
				return stopped
			}}
			if _, err := f.p.sealStoredCopies(t.Context(), f.uc, f.cache); !errors.Is(err, stopped) {
				t.Fatal(err)
			}
			f.uc.mail = f.client
			if !named() {
				t.Fatal("nothing owed: the test shows nothing")
			}
			for _, mode := range modes {
				f.p.SetStoredCopies(mode)
				f.pass(t)
				if mode != config.StoredCopiesOff && named() {
					t.Fatalf("mode %s left the old subject", mode)
				}
			}
			if last := modes[len(modes)-1]; last == config.StoredCopiesOn {
				f.sealed(t, "in the end", "sent", "draft", "archived")
			}
		})
	}
}

// What happens to a message while it is being sealed wins, and a pass that stops at any step
// leaves the readable original or the sealed copy.
func TestStoredCopiesInterrupted(t *testing.T) {
	stopped := errors.New("stopped here")
	for name, c := range map[string]struct {
		during func(*testing.T, *copiesFixture, func() error) error
		first  []string // sealed after the interrupted pass
		gone   bool
	}{
		"before replacing": {func(*testing.T, *copiesFixture, func() error) error { return stopped }, nil, false},
		"after replacing": {func(t *testing.T, _ *copiesFixture, next func() error) error {
			if err := next(); err != nil {
				t.Error(err)
			}
			return stopped
		}, []string{"sent"}, false},
		"moved": {func(t *testing.T, f *copiesFixture, next func() error) error {
			f.move(t, "sent", "Sent", "Archive")
			return next()
		}, nil, false},
		"deleted": {func(t *testing.T, f *copiesFixture, next func() error) error {
			if err := f.store.Delete(context.Background(), "Sent", f.ids["sent"]); err != nil {
				t.Error(err)
			}
			return next()
		}, nil, true},
		"sealed by another replica": {func(t *testing.T, f *copiesFixture, next func() error) error {
			if err := next(); err != nil {
				t.Error(err)
			}
			return next()
		}, []string{"sent"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCopiesFixture(t, true)
			h := &hookedCopies{Client: f.client}
			f.uc.mail = h
			h.replace = func(next func() error) error { h.replace = nil; return c.during(t, f, next) }
			if _, err := f.p.sealStoredCopies(t.Context(), f.uc, f.cache); err != nil && !errors.Is(err, stopped) {
				t.Fatal(err)
			}
			f.sealed(t, "interrupted", c.first...)
			for range 2 {
				f.pass(t)
			}
			f.sealed(t, "resumed", "sent", "draft", "archived")
			want := 1
			if c.gone {
				want = 0
			}
			if n := f.originals("sent"); n != want {
				t.Fatalf("%d originals, want %d", n, want)
			}
		})
	}
}

// A sealed copy that doesn't parse, or that the owner's key can't open, replaces nothing.
func TestStoredCopiesCheckWhatTheyStore(t *testing.T) {
	for name, broken := range map[string]func(*copiesFixture) func([]byte) []byte{
		"not encrypted": func(*copiesFixture) func([]byte) []byte {
			return func([]byte) []byte { return []byte("Subject: x\r\n\r\nx\r\n") }
		},
		"damaged": func(*copiesFixture) func([]byte) []byte {
			return func(out []byte) []byte { return bytes.Replace(out, []byte("-----END PGP MESSAGE-----"), nil, 1) }
		},
		"for another key": func(*copiesFixture) func([]byte) []byte {
			id, err := pgpmailtest.GenerateIdentity("Mallory", "mallory@example.com")
			if err != nil {
				panic(err)
			}
			return func([]byte) []byte { return must1(pgpmail.EncryptStoredMIME(ownCopyRaw("x"), id.ArmoredPublicKey)) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCopiesFixture(t, true)
			f.uc.mail = &hookedCopies{Client: f.client, sealed: broken(f)}
			f.pass(t)
			f.sealed(t, name)
			if c := f.counts(t); c != (storedCopyCounts{Readable: 3, Kept: 3}) || f.originals("sent") != 0 {
				t.Fatalf("counts %+v, %d originals", c, f.originals("sent"))
			}
		})
	}
}

// Two replicas on the same mailbox at once: every copy is sealed, and its original is kept.
func TestStoredCopiesByTwoReplicas(t *testing.T) {
	f := newCopiesFixture(t, true)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 6 {
				_, _ = f.p.sealStoredCopies(context.Background(), f.uc, f.cache)
			}
		})
	}
	wg.Wait()
	for f.pass(t) {
	}
	f.sealed(t, "both", "sent", "draft", "archived")
	for _, name := range []string{"sent", "draft", "archived"} {
		if got, err := f.store.DeletedOriginal(t.Context(), f.ids[name]); err != nil || !bytes.Equal(got, f.raw[name]) {
			t.Errorf("%s: original %q (%v)", name, got, err)
		}
	}
}
