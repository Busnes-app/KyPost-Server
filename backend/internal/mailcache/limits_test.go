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

// With texts and fields limited, a document that is still too large loses the older rows of
// its folders, then the least recently used folder, and never the one that was just listed.
func TestDocumentNeverOutgrowsItsReader(t *testing.T) {
	s := newTestStore(t)
	most := strings.Repeat("a", maxField)
	list := func(n int) (out []Overview) {
		for uid := 1; uid <= n; uid++ {
			o := ov(uid, most, "unread")
			o.Sender, o.SentTo, o.CC, o.BCC = most, most, most, most
			out = append(out, o)
		}
		return out
	}
	sync := func(key string) {
		t.Helper()
		if result, err := s.Sync(key, keptRows, list(keptRows), 0); err != nil || len(result.New) != keptRows {
			t.Fatalf("%d messages, %v", len(result.New), err)
		}
	}
	folders := func(want ...string) {
		t.Helper()
		got := storedDocument(t, s).Mailboxes
		for _, key := range want {
			if got[key] == nil || len(got[key].Entries) != keptRows {
				t.Fatalf("%q isn't kept whole", key)
			}
		}
		if len(got) != len(want) {
			t.Fatalf("kept %d folders, want %d", len(got), len(want))
		}
	}
	limited := WindowKey("INBOX", keptRows-1)
	sync("Old")
	sync("INBOX")
	folders("Old", "INBOX")
	if err := s.Upsert("INBOX", textEntries(list(keptRows), MaxTexts/keptRows)); err != nil {
		t.Fatal(err)
	}
	folders("Old", "INBOX")
	sync(limited)
	folders("INBOX", limited)
	sync("New")
	folders(limited, "New")

	// The poller keeps more rows than any list has; those go before a folder does.
	s = newTestStore(t)
	sync("Old")
	if err := s.Upsert("INBOX", textEntries(list(3*keptRows), 0)); err != nil {
		t.Fatal(err)
	}
	folders("Old", "INBOX")
	if got := storedDocument(t, s).Mailboxes["INBOX"].Entries[0].UID; got != 2*keptRows+1 {
		t.Fatalf("the oldest row kept is %d", got)
	}
}

func textEntries(list []Overview, size int) (out []Entry) {
	for _, o := range list {
		e := entryFromOverview(o)
		e.Body, e.PGPClassified = strings.Repeat("x", size), true
		out = append(out, e)
	}
	return out
}

// A folder of messages to very many people is kept with what was read of it, and every list
// has the whole addresses.
func TestLongFieldsAreKeptAsMarks(t *testing.T) {
	const n = 250
	long := strings.Repeat("someone@example.org, ", 4000) // 84 KB
	list := func(status string) (out []Overview) {
		for uid := 1; uid <= n; uid++ {
			o := ov(uid, "m", status)
			o.Subject, o.Sender = fmt.Sprint(uid, " ", long), fmt.Sprint("from ", uid, long)
			o.Keywords = []string{"kept", fmt.Sprint("k", uid, long)}
			o.SentTo, o.CC, o.BCC = fmt.Sprint("to ", uid, long), fmt.Sprint("cc ", uid, long), fmt.Sprint("bcc ", uid, long)
			out = append(out, o)
		}
		return out
	}
	whole := func(got []Entry, live []Overview) {
		t.Helper()
		if len(got) != n {
			t.Fatalf("%d rows, want %d", len(got), n)
		}
		for i, e := range got {
			l := live[i]
			if e.Subject != l.Subject || e.Sender != l.Sender || e.SentTo != l.SentTo || e.CC != l.CC || e.BCC != l.BCC || !slices.Equal(e.Keywords, l.Keywords) {
				t.Fatalf("message %d of the list isn't whole", e.UID)
			}
		}
	}
	s, live := newTestStore(t), list("unread")
	first, err := s.Sync("INBOX", n, live, 0)
	if err != nil {
		t.Fatal(err)
	}
	whole(first.New, live)
	if err := s.Upsert("INBOX", textEntries(live, 10)); err != nil {
		t.Fatal(err)
	}
	win := storedDocument(t, s).Mailboxes["INBOX"]
	if win == nil || len(win.Entries) != n || !win.Entries[0].Shortened() {
		t.Fatal("the folder isn't kept, or not with marks")
	}
	again, err := s.Sync("INBOX", n, live, 0)
	if err != nil {
		t.Fatal(err)
	}
	whole(again.New, live)
	if again.Cursor != first.Cursor || again.New[0].Body == "" {
		t.Fatalf("an unchanged list moved the cursor by %d, text %q", again.Cursor-first.Cursor, again.New[0].Body)
	}
	if entries, warm := mustSnapshot(t, s, "INBOX", n); warm || len(entries) != n {
		t.Fatal("a snapshot with marks was given out as complete")
	}
	limited, err := s.Sync(WindowKey("INBOX", n), n, live, 0)
	if err != nil {
		t.Fatal(err)
	}
	whole(limited.New, live)
	if limited.New[0].Body == "" {
		t.Fatal("the other window doesn't find the texts")
	}
	live = list("read")
	read, err := s.Sync("INBOX", n, live, first.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	whole(read.Updated, live)
	if read.Updated[0].Body == "" {
		t.Fatal("a changed flag took the text away")
	}
	live[0].SentTo += "x"
	other, err := s.Sync("INBOX", n, live, read.Cursor)
	if err != nil || len(other.Updated) != 1 || other.Updated[0].SentTo != live[0].SentTo {
		t.Fatalf("a changed address list: %d updates, %v", len(other.Updated), err)
	}
	live[0].Keywords = []string{"kept", live[0].Keywords[1] + "x"}
	if other, err = s.Sync("INBOX", n, live, other.Cursor); err != nil || len(other.Updated) != 1 || other.Updated[0].Keywords[1] != live[0].Keywords[1] || other.Updated[0].Body == "" {
		t.Fatalf("a changed keyword: %d updates, %v", len(other.Updated), err)
	}
	live[0].Sender += "x"
	if other, err = s.Sync("INBOX", n, live, other.Cursor); err != nil || len(other.Updated) != 1 || other.Updated[0].Body != "" {
		t.Fatalf("another sender under the same number keeps the text, %v", err)
	}
	if err := s.PinSealed(2, long); err != nil {
		t.Fatal(err)
	}
	if other, err = s.Sync("INBOX", n, live, 0); err != nil || other.New[1].Subject != long {
		t.Fatalf("the sealed subject isn't whole, %v", err)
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

// Folders whose keywords alone are larger than the document may be are kept, and so are their
// texts.
func TestLongKeywordsKeepTheirFolder(t *testing.T) {
	const n = keptRows
	live := make([]Overview, 0, n)
	for uid := 1; uid <= n; uid++ {
		o := ov(uid, "m", "unread")
		o.Keywords = []string{strings.Repeat("k", 70<<10)}
		live = append(live, o)
	}
	s := newTestStore(t)
	if _, err := s.Sync("INBOX", n, live, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert("INBOX", textEntries(live, 10)); err != nil {
		t.Fatal(err)
	}
	again, err := s.Sync("INBOX", n, live, 0)
	if err != nil || len(again.New) != n || again.New[0].Body == "" || !slices.Equal(again.New[0].Keywords, live[0].Keywords) {
		t.Fatalf("%d rows, %v", len(again.New), err)
	}
}

// An encrypted message leaves neither the text nor the mark and preview that were stored under
// its number, and forgotten content is read again.
func TestEncryptedMessageTakesTheTextAway(t *testing.T) {
	for _, size := range []int{10, MaxText + 1} {
		s, live := newTestStore(t), []Overview{ov(1, "a", "unread"), ov(2, "b", "unread")}
		if _, err := s.Sync("INBOX", 2, live, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Upsert("INBOX", textEntries(live, size)); err != nil {
			t.Fatal(err)
		}
		encrypted := entryFromOverview(live[0])
		encrypted.PGPEncrypted, encrypted.PGPClassified = true, true
		if err := s.Upsert("INBOX", []Entry{encrypted}); err != nil {
			t.Fatal(err)
		}
		if err := s.ForgetContent("INBOX", []int{2}); err != nil {
			t.Fatal(err)
		}
		got := storedDocument(t, s).Mailboxes["INBOX"].Entries
		if e := got[0]; e.Body != "" || e.BodyLarge || e.Preview != "" || !e.Warm() {
			t.Errorf("%d bytes, encrypted now: %+v", size, e)
		}
		if e := got[1]; e.Body != "" || e.BodyLarge || e.Preview != "" || e.Warm() {
			t.Errorf("%d bytes, forgotten: %+v", size, e)
		}
	}
}

// That a message can't be parsed is no text, so the mark stays where no text may be and across
// a change of its flags. It goes when the number holds something else.
func TestUnparsedMarkIsKept(t *testing.T) {
	first := []Overview{ov(1, "a", "unread")}
	for _, c := range []struct {
		mailbox string
		omit    bool
	}{{"INBOX", false}, {"Sent", false}, {"INBOX", true}} {
		marked := func() *Store {
			s := newTestStore(t)
			if c.omit {
				if err := s.OmitBodies(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Sync(c.mailbox, 1, first, 0); err != nil {
				t.Fatal(err)
			}
			e := entryFromOverview(first[0])
			e.Unparsed = true
			if err := s.Upsert(c.mailbox, []Entry{e}); err != nil {
				t.Fatal(err)
			}
			return s
		}
		list := func(s *Store, key, subject, status string) Entry {
			t.Helper()
			got, err := s.Sync(key, 1, []Overview{ov(1, subject, status)}, 0)
			if err != nil || len(got.New) != 1 {
				t.Fatalf("%d rows, %v", len(got.New), err)
			}
			return got.New[0]
		}
		s := marked()
		for _, status := range []string{"unread", "read", "read"} {
			for _, key := range []string{c.mailbox, WindowKey(c.mailbox, 1)} {
				if e := list(s, key, "a", status); !e.Unparsed || !e.Warm() || e.BodyLarge || e.Status != status {
					t.Errorf("%+v, %s, %s: %+v", c, key, status, e)
				}
			}
		}
		if _, warm, err := s.Snapshot(c.mailbox, 1); err != nil || !warm {
			t.Errorf("%+v: warm %v, %v", c, warm, err)
		}

		text, encrypted := entryFromOverview(first[0]), entryFromOverview(first[0])
		text.Body, text.PGPClassified = "text", true
		encrypted.PGPEncrypted, encrypted.PGPClassified = true, true
		for name, change := range map[string]func(*Store) error{
			"a text":    func(s *Store) error { return s.Upsert(c.mailbox, []Entry{text}) },
			"encrypted": func(s *Store) error { return s.Upsert(c.mailbox, []Entry{encrypted}) },
			"forgotten": func(s *Store) error { return s.ForgetContent(c.mailbox, []int{1}) },
			"sealed":    func(s *Store) error { return s.PinSealed(1, "...") },
			"another message": func(s *Store) error {
				o := ov(1, "a", "unread")
				o.Sender = "someone-else@example.com"
				_, err := s.Sync(c.mailbox, 1, []Overview{o}, 0)
				return err
			},
		} {
			s := marked()
			if err := change(s); err != nil {
				t.Fatal(err)
			}
			if e := storedDocument(t, s).Mailboxes[c.mailbox].Entries[0]; e.Unparsed {
				t.Errorf("%+v, %s: still marked", c, name)
			}
		}
	}
}
