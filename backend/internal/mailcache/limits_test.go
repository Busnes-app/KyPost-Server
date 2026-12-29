package mailcache

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

func storedDocument(t *testing.T, s *Store) mailCacheFile {
	t.Helper()
	b, err := vol.OpenDocument(s.path()).Read()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxDocument {
		t.Fatalf("the document has %d bytes, over the %d it may be read with", len(b), maxDocument)
	}
	var file mailCacheFile
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestEncodedSize(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 4096)
	for i := range noise {
		noise[i] = byte(random.Uint32())
	}
	for _, s := range []string{"", "plain", "\"\\\n\r\t\b\f\x00\x1f\x7f", "<a href='x'>&</a>", "größer 日本 😀", "\u2028\u2029\ufffd", "\xff\xc3", string(noise)} {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := EncodedSize(s), len(b)-2; got != want {
			t.Errorf("EncodedSize(%.40q) = %d, encoding/json writes %d", s, got, want)
		}
	}
}

// A text over MaxText leaves the document; its message stays in the list, warm, with the
// preview, and a smaller text later takes the mark away.
func TestLargeTextBecomesAMark(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Sync("INBOX", 3, []Overview{ov(1, "small", "unread"), ov(2, "edge", "unread"), ov(3, "large", "unread")}, 0); err != nil {
		t.Fatal(err)
	}
	edge := strings.Repeat("e", MaxText)
	large := "first line\nsecond line " + strings.Repeat("x", MaxText)
	if err := s.Upsert("INBOX", []Entry{entry(1, "small", "unread", "hello"), entry(2, "edge", "unread", edge), entry(3, "large", "unread", large)}); err != nil {
		t.Fatal(err)
	}
	check := func(entries []Entry) {
		t.Helper()
		if len(entries) != 3 || entries[0].Body != "hello" || entries[0].BodyLarge || entries[1].Body != edge || entries[1].BodyLarge {
			t.Fatalf("a text within the limit changed")
		}
		e := entries[2]
		if e.Body != "" || !e.BodyLarge || !strings.HasPrefix(e.Preview, "first line second line xx") || e.Subject != "large" {
			t.Fatalf("large message: text %d bytes, mark %v, preview %.30q, subject %q", len(e.Body), e.BodyLarge, e.Preview, e.Subject)
		}
	}
	entries, warm := mustSnapshot(t, s, "INBOX", 3)
	if !warm {
		t.Fatal("a marked message is read again with every list")
	}
	check(entries)

	// A changed flag, and a second window that borrows from this one, keep the mark.
	result, err := s.Sync("INBOX", 3, []Overview{ov(1, "small", "unread"), ov(2, "edge", "unread"), ov(3, "large", "read")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	check(result.New)
	if result, err = s.Sync(WindowKey("INBOX", 10), 10, []Overview{ov(1, "small", "unread"), ov(2, "edge", "unread"), ov(3, "large", "read")}, 0); err != nil {
		t.Fatal(err)
	}
	check(result.New)

	if err := s.Upsert("INBOX", []Entry{entry(3, "large", "read", "short now")}); err != nil {
		t.Fatal(err)
	}
	if entries, _ = mustSnapshot(t, s, "INBOX", 3); entries[2].Body != "short now" || entries[2].BodyLarge || entries[2].Preview != "" {
		t.Fatalf("the mark outlived the large text: %+v", entries[2])
	}
}

// Many texts just under MaxText share MaxTexts over all folders: the largest go first,
// among equals the older, and every message stays.
func TestTextsOfADocumentAreLimitedTogether(t *testing.T) {
	s := newTestStore(t)
	const perFolder = 40
	for _, folder := range []string{"INBOX", "Archive"} {
		var overviews []Overview
		var entries []Entry
		for uid := 1; uid <= perFolder; uid++ {
			overviews = append(overviews, ov(uid, "m", "unread"))
			body := strings.Repeat("b", MaxText-1)
			if uid == 1 {
				body = "short"
			}
			entries = append(entries, entry(uid, "m", "unread", body))
		}
		if _, err := s.Sync(folder, perFolder, overviews, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Upsert(folder, entries); err != nil {
			t.Fatal(err)
		}
	}
	file := storedDocument(t, s)
	texts, marked := 0, 0
	for _, folder := range []string{"INBOX", "Archive"} {
		win := file.Mailboxes[folder]
		if win == nil || len(win.Entries) != perFolder {
			t.Fatalf("%s lost messages", folder)
		}
		if win.Entries[0].Body != "short" {
			t.Errorf("%s: a short text went before the large ones", folder)
		}
		last := false
		for _, e := range win.Entries[1:] {
			texts += EncodedSize(e.Body)
			if e.BodyLarge {
				marked++
				if last {
					t.Errorf("%s: message %d lost its text, an older one kept it", folder, e.UID)
				}
			}
			last = e.Body != ""
		}
		if entries, warm := mustSnapshot(t, s, folder, perFolder); !warm || len(entries) != perFolder {
			t.Errorf("%s: %d messages, warm %v", folder, len(entries), warm)
		}
	}
	if texts > MaxTexts || texts < MaxTexts-2*MaxText || marked == 0 {
		t.Fatalf("%d bytes of texts kept, %d marked; the limit is %d", texts, marked, MaxTexts)
	}
}

// Characters that JSON writes longer count with that length.
func TestTextsAreCountedAsStored(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Sync("INBOX", 1, []Overview{ov(1, "m", "unread")}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert("INBOX", []Entry{entry(1, "m", "unread", strings.Repeat("<", MaxText/3))}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := mustSnapshot(t, s, "INBOX", 1); !entries[0].BodyLarge {
		t.Fatal("a text of twice MaxText as stored was kept")
	}
}

// Encrypted and Sent messages, sealed ones, and a person who turned stored texts off never
// get a mark or a preview: a preview is a piece of the text.
func TestNoPreviewWhereNoTextIsKept(t *testing.T) {
	secret := "secret " + strings.Repeat("x", MaxText)
	stored := func(t *testing.T, s *Store) {
		t.Helper()
		b, err := os.ReadFile(s.path())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte(`"bodyLarge":true`)) {
			t.Fatal("the document holds a preview or a mark")
		}
	}
	add := func(t *testing.T, s *Store, folder string, e Entry) {
		t.Helper()
		if _, err := s.Sync(folder, 1, []Overview{ov(1, "m", "unread")}, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Upsert(folder, []Entry{e}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("encrypted", func(t *testing.T) {
		for _, marked := range []bool{false, true} {
			s, e := newTestStore(t), entry(1, "m", "unread", secret)
			e.PGPEncrypted = true
			if marked {
				e.MarkLarge()
			}
			add(t, s, "INBOX", e)
			stored(t, s)
		}
	})
	t.Run("sent", func(t *testing.T) {
		for _, marked := range []bool{false, true} {
			s, e := newTestStore(t), entry(1, "m", "unread", secret)
			if marked {
				e.MarkLarge()
			}
			add(t, s, "Sent", e)
			stored(t, s)
		}
	})
	t.Run("texts turned off", func(t *testing.T) {
		s := newTestStore(t)
		add(t, s, "INBOX", entry(1, "m", "unread", secret))
		if entries, _ := mustSnapshot(t, s, "INBOX", 1); entries[0].Preview == "" {
			t.Fatal("the ordinary case has no preview, so this test shows nothing")
		}
		if err := s.OmitBodies(); err != nil {
			t.Fatal(err)
		}
		stored(t, s)
		if err := s.Upsert("INBOX", []Entry{entry(1, "m", "unread", secret)}); err != nil {
			t.Fatal(err)
		}
		stored(t, s)
	})
	t.Run("pickup link", func(t *testing.T) {
		s := newTestStore(t)
		link := "https://mail.example.org/pickup/abc#k=" + strings.Repeat("Q", 43)
		if redactPickupLinkFragments(link) == link {
			t.Skip("not the form of a pickup link")
		}
		e := entry(1, "m", "unread", link+" "+strings.Repeat("x", MaxText))
		e.MarkLarge()
		add(t, s, "INBOX", e)
		if b, _ := os.ReadFile(s.path()); bytes.Contains(b, []byte(strings.Repeat("Q", 43))) {
			t.Fatal("the preview keeps the key of a pickup link")
		}
	})
}

// With every text limited, a document that is still too large loses whole folders, limit
// windows first, then the least recently used, and stays readable.
func TestDocumentNeverOutgrowsItsReader(t *testing.T) {
	s := newTestStore(t)
	long := strings.Repeat("someone@example.org, ", 4000) // 84 KB
	list := func(n int) (out []Overview) {
		for uid := 1; uid <= n; uid++ {
			o := ov(uid, "m", "unread")
			o.SentTo = long
			out = append(out, o)
		}
		return out
	}
	for _, key := range []string{"Old", "INBOX", WindowKey("INBOX", 60)} {
		if _, err := s.Sync(key, 60, list(60), 0); err != nil {
			t.Fatal(err)
		}
	}
	if got := storedDocument(t, s).Mailboxes; len(got) != 3 {
		t.Fatalf("%d windows of 5 MB each, want all three", len(got))
	}
	if _, err := s.Sync("New", 60, list(60), 0); err != nil {
		t.Fatal(err)
	}
	got := storedDocument(t, s).Mailboxes
	if len(got) != 3 || got["New"] == nil || got["INBOX"] == nil || got["Old"] == nil {
		t.Fatalf("kept %d windows, want the three folders without the limit window", len(got))
	}
	if _, err := s.Sync("Newer", 60, list(60), 0); err != nil {
		t.Fatal(err)
	}
	if got = storedDocument(t, s).Mailboxes; len(got) != 3 || got["Old"] != nil || got["Newer"] == nil {
		t.Fatalf("kept %d windows, want the least recently used folder gone", len(got))
	}

	// One folder that is too large alone isn't kept, and its list is still answered in full.
	alone := newTestStore(t)
	result, err := alone.Sync("INBOX", 250, list(250), 0)
	if err != nil || len(result.New) != 250 {
		t.Fatalf("%d messages, %v", len(result.New), err)
	}
	if got := storedDocument(t, alone).Mailboxes; len(got) != 0 {
		t.Fatalf("%d windows in the document", len(got))
	}
}

// oversized is a document as a server before the limits could write it.
func oversized(t *testing.T, mib int) []byte {
	t.Helper()
	win := &mailboxWindow{Limit: 10, Seq: 10}
	for uid := 1; uid <= 10; uid++ {
		win.Entries = append(win.Entries, entry(uid, "m", "unread", strings.Repeat("x", mib<<20/10)))
	}
	b, err := json.Marshal(mailCacheFile{Mailboxes: map[string]*mailboxWindow{"INBOX": win}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An existing document of 70 MiB is never loaded, by a list, a count or a write, and the
// next list replaces it.
func TestExistingLargeDocumentIsNotLoaded(t *testing.T) {
	run := func(t *testing.T, dir string, mib int) {
		if err := vol.OpenDocument(filepath.Join(dir, "mailcache.json")).Replace(oversized(t, mib)); err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if entries, warm := mustSnapshot(t, s, "INBOX", 10); warm || len(entries) != 0 {
			t.Fatalf("%d messages from it, warm %v", len(entries), warm)
		}
		if _, err := s.ByUID("INBOX"); err != nil {
			t.Fatal(err)
		}
		var live []Overview
		for uid := 1; uid <= 10; uid++ {
			live = append(live, ov(uid, "m", "unread"))
		}
		result, err := s.Sync("INBOX", 10, live, 0)
		if err != nil || len(result.New) != 10 {
			t.Fatalf("the list after it: %d messages, %v", len(result.New), err)
		}
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
			t.Errorf("%d MiB allocated around a document that must not be loaded", got>>20)
		}
		if got := storedDocument(t, s).Mailboxes["INBOX"]; got == nil || len(got.Entries) != 10 {
			t.Fatal("the next list didn't replace the document")
		}
		// Another process that knew the large one reads the new one.
		other, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if entries, _ := mustSnapshot(t, other, "INBOX", 10); len(entries) != 10 {
			t.Fatalf("%d messages for a second reader", len(entries))
		}
	}
	t.Run("file", func(t *testing.T) { run(t, t.TempDir(), 70) })
	t.Run("table", func(t *testing.T) { run(t, tableDir(t), 53) }) // 70 MiB as stored
}

// Who turned the texts off keeps them off when a document that isn't loaded is replaced. A
// sealed document can't say, so its replacement holds none either.
func TestReplacedDocumentKeepsTextsOff(t *testing.T) {
	const secret = "the text itself"
	run := func(t *testing.T, dir string, cf mailCacheFile, want bool) {
		t.Helper()
		if err := json.Unmarshal(oversized(t, 20), &struct {
			Mailboxes *map[string]*mailboxWindow `json:"mailboxes"`
		}{&cf.Mailboxes}); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(cf)
		if err != nil {
			t.Fatal(err)
		}
		if err := vol.OpenDocument(filepath.Join(dir, "mailcache.json")).Replace(b); err != nil {
			t.Fatal(err)
		}
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Sync("INBOX", 1, []Overview{ov(1, "m", "unread")}, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Upsert("INBOX", []Entry{entry(1, "m", "unread", secret)}); err != nil {
			t.Fatal(err)
		}
		got := storedDocument(t, s)
		if kept := got.Mailboxes["INBOX"].Entries[0].Body == secret; kept != want || got.OmitBodies == want {
			t.Fatalf("text kept %v, texts off %v", kept, got.OmitBodies)
		}
	}
	t.Run("file, texts off", func(t *testing.T) {
		run(t, t.TempDir(), mailCacheFile{ReferencePrefix: "p", SourceIdentity: "s", OmitBodies: true}, false)
	})
	t.Run("file, texts on", func(t *testing.T) {
		run(t, t.TempDir(), mailCacheFile{ReferencePrefix: "p", SourceIdentity: "s"}, true)
	})
	t.Run("sealed", func(t *testing.T) { run(t, tableDir(t), mailCacheFile{}, false) })
	for head, want := range map[string]bool{
		"": true, "{": true, "[]": true, `{"omitBodies":null`: true, `{"other":{"mailboxes":1}`: true,
		`{"referencePrefix":"mailboxes`: true, `{"referencePrefix":"mailboxes","omitBodies":true`: true,
		`{"omitBodies":false,`: false, `{"sourceIdentity":"omitBodies","mailboxes":{`: false,
	} {
		if got := omitsBodies([]byte(head)); got != want {
			t.Errorf("%s: %v", head, got)
		}
	}
}

func tableDir(t *testing.T) string {
	t.Helper()
	dbbackend.RequirePostgres(t)
	root := t.TempDir()
	db, err := volumes.Open(root, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`INSERT INTO accounts(id,username,record) VALUES('cache-owner','cache-owner',?)`, []byte(`{"id":"cache-owner"}`)); err != nil {
		t.Fatal(err)
	}
	table, err := vol.NewTable(db, "state", vol.TableOptions{MasterKey: bytes.Repeat([]byte{3}, 32), Org: func(context.Context, string) (string, error) { return "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	release, err := vol.Mount(root, table)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return filepath.Join(root, "users", "cache-owner")
}

// What the poller writes is not classified: its large texts are marked and still read once.
func TestMarkedPollerEntryIsClassifiedOnce(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Sync("INBOX", 1, []Overview{ov(1, "m", "unread")}, 0); err != nil {
		t.Fatal(err)
	}
	polled := entry(1, "m", "unread", strings.Repeat("x", MaxText+1))
	polled.PGPClassified = false
	if err := s.Upsert("INBOX", []Entry{polled}); err != nil {
		t.Fatal(err)
	}
	entries, warm := mustSnapshot(t, s, "INBOX", 1)
	if warm || !entries[0].BodyLarge {
		t.Fatalf("warm %v, mark %v: nobody has classified this message", warm, entries[0].BodyLarge)
	}
	entries[0].PGPClassified = true
	if err := s.Upsert("INBOX", entries); err != nil {
		t.Fatal(err)
	}
	if _, warm = mustSnapshot(t, s, "INBOX", 1); !warm {
		t.Fatal("still cold after its classification")
	}
}

func TestDropBeforeOrder(t *testing.T) {
	keys := []string{"INBOX", "Archive", WindowKey("INBOX", 50), WindowKey("INBOX", 100)}
	used := map[string]int64{keys[0]: 1, keys[1]: 2, keys[2]: 9, keys[3]: 8}
	slices.SortFunc(keys, func(a, b string) int {
		return dropBefore(a, &mailboxWindow{LastUsed: used[a]}, b, &mailboxWindow{LastUsed: used[b]})
	})
	if got, want := fmt.Sprint(keys), fmt.Sprint([]string{WindowKey("INBOX", 100), WindowKey("INBOX", 50), "INBOX", "Archive"}); got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
}
