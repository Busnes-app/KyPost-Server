package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// folderMail is a stateful IMAP mailbox: actions move mail between folders
// under fresh UIDs, as an IMAP MOVE does.
type folderMail struct {
	fakeMailClient
	mu     sync.Mutex
	boxes  map[string]map[int]imapadapter.Overview
	next   int
	onList func() // runs once, after a listing was read
}

func newFolderMail(inbox int) *folderMail {
	f := &folderMail{boxes: map[string]map[int]imapadapter.Overview{"INBOX": {}}}
	for range inbox {
		f.add("INBOX", imapadapter.Overview{Status: "unread"})
	}
	return f
}

func (f *folderMail) add(box string, ov imapadapter.Overview) {
	if f.boxes[box] == nil {
		f.boxes[box] = map[int]imapadapter.Overview{}
	}
	f.next++
	ov.UID, ov.MessageID = f.next, strconv.Itoa(f.next)
	ov.Sender, ov.Subject = "a@example.com", "m"+ov.MessageID
	ov.AtUTC = "2026-11-01T00:00:" + strconv.Itoa(10+f.next%50) + "Z"
	f.boxes[box][ov.UID] = ov
}

func folderName(box string) string {
	if box == "" {
		return "INBOX"
	}
	return box
}

func (f *folderMail) newestFirst(box string, below, limit int) ([]imapadapter.Overview, bool) {
	var out []imapadapter.Overview
	for uid, ov := range f.boxes[folderName(box)] {
		if below <= 0 || uid < below {
			out = append(out, ov)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID > out[j].UID })
	if len(out) > limit {
		return out[:limit], true
	}
	return out, false
}

func (f *folderMail) ListOverviews(_ context.Context, box string, limit int) ([]imapadapter.Overview, error) {
	f.mu.Lock()
	out, _ := f.newestFirst(box, 0, limit)
	hook := f.onList
	f.onList = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return out, nil
}

func (f *folderMail) ListOverviewsBefore(_ context.Context, box string, before, limit int) ([]imapadapter.Overview, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out, more := f.newestFirst(box, before, limit)
	return out, more, nil
}

func (f *folderMail) PresentUIDs(_ context.Context, box string, uids []int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []int{}
	for _, uid := range uids {
		if _, ok := f.boxes[folderName(box)][uid]; ok {
			out = append(out, uid)
		}
	}
	return out, nil
}

func (f *folderMail) ApplyInboxAction(_ context.Context, id, action, box, target string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	uid, _ := strconv.Atoi(id)
	ov, ok := f.boxes[folderName(box)][uid]
	if !ok {
		return imapadapter.ErrUnsafeMailbox
	}
	switch action {
	case "read", "unread":
		ov.Status = action
		f.boxes[folderName(box)][uid] = ov
		return nil
	case "delete":
		target = "Trash"
	case "archive":
		target = "Archive"
	}
	delete(f.boxes[folderName(box)], uid)
	f.add(target, ov)
	return nil
}

type syncReply struct {
	Delta   bool                    `json:"delta"`
	Cursor  int64                   `json:"cursor"`
	ByTab   map[string][]inboxEmail `json:"byTab"`
	Removed []string                `json:"removed"`
	AgedOut []string                `json:"agedOut"`
	Present *[]string               `json:"present"`
}

func (r syncReply) ids(change string) []string {
	var out []string
	for _, rows := range r.ByTab {
		for _, e := range rows {
			if change == "" || e.ChangeType == change {
				out = append(out, e.MessageID)
			}
		}
	}
	slices.Sort(out)
	return out
}

func inboxGet(t *testing.T, srv *Server, userID, query string) syncReply {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/inbox?"+query, nil)
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", query, rec.Code, rec.Body.String())
	}
	var out syncReply
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out.Removed)
	return out
}

// inboxAct is the web UI's own call (static/js inbox actions).
func inboxAct(t *testing.T, srv *Server, userID, action, box, target string, ids ...string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"action": action, "mailbox": box, "targetMailbox": target, "messageIds": ids})
	req := httptest.NewRequest(http.MethodPost, "/api/inbox/actions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"processed":`+strconv.Itoa(len(ids))) {
		t.Fatalf("%s %v: %d %s", action, ids, rec.Code, rec.Body.String())
	}
}

const deviceQuery = "mailbox=INBOX&limit=50&bodies=0&preview=1&since="

// IMAP mode: the device's own 50-message window reports every web change made
// inside it — archive, delete, move and read state — to a device that was
// offline across them, in both directions. Mail below that window is never in
// a delta, by design; present= is how the device learns it is gone.
func TestInboxRemovalSyncIMAP(t *testing.T) {
	srv, userID := mailBodyServer(t, &fakeMailClient{})
	fake := newFolderMail(60) // UIDs 1..60; the device window is 11..60
	srv.userMu.Lock()
	srv.userMail[userID] = &serverMailEntry{client: fake, updatedAt: "test"}
	srv.userMu.Unlock()

	device := inboxGet(t, srv, userID, deviceQuery+"0")
	if device.Delta || len(device.ids("")) != 50 || device.Cursor <= 0 {
		t.Fatalf("first device sync: delta=%v rows=%d cursor=%d", device.Delta, len(device.ids("")), device.Cursor)
	}
	web := inboxGet(t, srv, userID, "mailbox=INBOX&bodies=0&since=0")
	if len(web.ids("")) != 60 {
		t.Fatalf("web window rows = %d", len(web.ids("")))
	}

	inboxAct(t, srv, userID, "archive", "INBOX", "", "55")
	inboxAct(t, srv, userID, "delete", "INBOX", "", "56")
	inboxAct(t, srv, userID, "move", "INBOX", "Projects", "58")
	inboxAct(t, srv, userID, "read", "INBOX", "", "57")
	inboxAct(t, srv, userID, "delete", "INBOX", "", "5") // below the device window

	// The device was offline across all of it, and polls twice from the same
	// cursor (a crash before it committed the first answer).
	for range 2 {
		delta := inboxGet(t, srv, userID, deviceQuery+strconv.FormatInt(device.Cursor, 10))
		if !delta.Delta || !slices.Equal(delta.Removed, []string{"55", "56", "58"}) {
			t.Fatalf("delta removed = %v (delta=%v), want 55 56 58", delta.Removed, delta.Delta)
		}
		if got := delta.ids("updated"); !slices.Equal(got, []string{"57"}) {
			t.Fatalf("updated = %v, want the read 57", got)
		}
		for _, e := range delta.ByTab[inboxUncategorizedTab] {
			if e.MessageID == "57" && e.Status != "read" {
				t.Fatalf("57 status = %q", e.Status)
			}
		}
		if len(delta.AgedOut) != 0 {
			t.Fatalf("agedOut = %v, want none: the window refilled from below", delta.AgedOut)
		}
	}
	// A snapshot (the daily self-heal) lists none of them either.
	if snap := inboxGet(t, srv, userID, deviceQuery+"0"); snap.Delta || slices.ContainsFunc(snap.ids(""), func(id string) bool {
		return id == "55" || id == "56" || id == "58"
	}) {
		t.Fatalf("snapshot still lists moved mail: %v", snap.ids(""))
	}

	// Below the window: present= answers what no delta can.
	held := inboxGet(t, srv, userID, "mailbox=INBOX&present=4,5,6,56,999,abc")
	if held.Present == nil || !slices.Equal(*held.Present, []string{"4", "6"}) {
		t.Fatalf("present = %v, want [4 6]", held.Present)
	}
	// The moved mail is listed where it went.
	if got := inboxGet(t, srv, userID, "mailbox=Projects&limit=50&bodies=0&since=0"); len(got.ids("")) != 1 {
		t.Fatalf("Projects rows = %v", got.ids(""))
	}

	// Mobile to web: the web's own cursor sees the device's archive.
	inboxAct(t, srv, userID, "archive", "INBOX", "", "59")
	webDelta := inboxGet(t, srv, userID, "mailbox=INBOX&bodies=0&since="+strconv.FormatInt(web.Cursor, 10))
	if !slices.Equal(webDelta.Removed, []string{"5", "55", "56", "58", "59"}) {
		t.Fatalf("web removed = %v", webDelta.Removed)
	}

	// A change that lands while the device's poll is in flight (after the
	// listing, before the answer) reaches the next poll.
	before := inboxGet(t, srv, userID, deviceQuery+"0")
	fake.mu.Lock()
	fake.onList = func() { inboxAct(t, srv, userID, "delete", "INBOX", "", "60") }
	fake.mu.Unlock()
	racing := inboxGet(t, srv, userID, deviceQuery+strconv.FormatInt(before.Cursor, 10))
	after := inboxGet(t, srv, userID, deviceQuery+strconv.FormatInt(racing.Cursor, 10))
	if !slices.Contains(after.Removed, "60") {
		t.Fatalf("racing delete lost: racing removed %v, next removed %v", racing.Removed, after.Removed)
	}
}

// present= refuses an oversized ask before touching the mailbox.
func TestInboxPresentBounded(t *testing.T) {
	srv, userID := mailBodyServer(t, &fakeMailClient{})
	ids := make([]string, maxInboxLimit+1)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/inbox?present="+strings.Join(ids, ","), nil)
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

// Native mode answers every poll with a full snapshot, so a web delete or
// archive is simply absent from the next one; present= covers paged-in mail
// through the per-UID fallback.
func TestInboxRemovalSyncNative(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("CONFIG_DIR", t.TempDir())
	ctx := context.Background()
	srv, owner := mailBodyServer(t, &fakeMailClient{})
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: owner, Mailbox: owner}, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "me@example.com")
	if err != nil {
		t.Fatal(err)
	}
	nativeState, err := state.NewNative(filepath.Join(t.TempDir(), "native-state"), client.MailSourceIdentity())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nativeState.Close() })
	srv.userMu.Lock()
	srv.userStores[owner] = nativeState
	srv.userMail[owner] = &serverMailEntry{client: client, updatedAt: "test"}
	srv.userMu.Unlock()

	var refs []string
	for i := range 5 {
		raw := "From: friend@outside.test\r\nTo: me@example.com\r\nSubject: n" + strconv.Itoa(i) + "\r\nDate: Mon, 02 Nov 2026 0" + strconv.Itoa(i) + ":00:00 +0000\r\n\r\nbody\r\n"
		id, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: strconv.Itoa(i), Sender: "friend@outside.test", Recipients: []mailbox.Recipient{{Address: "me@example.com", Generation: 1}}}, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, "n1:"+store.MessageReferenceGeneration()+":"+strconv.FormatInt(id, 10))
	}
	window := "mailbox=INBOX&limit=3&bodies=0&since="
	first := inboxGet(t, srv, owner, window+"0")
	if got := first.ids(""); !slices.Equal(got, slices.Sorted(slices.Values(refs[2:]))) {
		t.Fatalf("first window %v", got)
	}

	inboxAct(t, srv, owner, "archive", "INBOX", "", refs[4])
	inboxAct(t, srv, owner, "delete", "INBOX", "", refs[3])
	inboxAct(t, srv, owner, "delete", "INBOX", "", refs[0]) // below the window

	next := inboxGet(t, srv, owner, window+strconv.FormatInt(first.Cursor, 10))
	if next.Delta || slices.Contains(next.ids(""), refs[4]) || slices.Contains(next.ids(""), refs[3]) {
		t.Fatalf("native next poll: delta=%v rows=%v", next.Delta, next.ids(""))
	}
	held := inboxGet(t, srv, owner, "mailbox=INBOX&present="+strings.Join([]string{refs[0], refs[1], "n1:stale:1"}, ","))
	if held.Present == nil || !slices.Equal(*held.Present, []string{refs[1]}) {
		t.Fatalf("present = %v, want only %s", held.Present, refs[1])
	}
}
