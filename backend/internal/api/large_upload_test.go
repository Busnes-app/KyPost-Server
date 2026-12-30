package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func mailUploadServer(t *testing.T) *Server {
	t.Helper()
	return &Server{stateDir: t.TempDir(), instanceID: "one"}
}

// uploadFiles counts what has a name in the folder of the uploads.
func uploadFiles(t *testing.T, s *Server) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.stateDir, importDir, s.instanceID))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(entries)
}

func TestLargeMailIsReceivedBeforeItIsRead(t *testing.T) {
	const limit = 3 << 20
	s := mailUploadServer(t)
	large := bytes.Repeat([]byte("a line of it\n"), 2<<20/13)
	var got []byte
	var length int64
	route := s.takesMail(limit, func(w http.ResponseWriter, r *http.Request) {
		var err error
		if got, err = io.ReadAll(r.Body); err != nil {
			t.Error(err)
		}
		length = r.ContentLength
		if len(got) > mailbox.SmallMessage && uploadFiles(t, s) != 0 {
			t.Error("the file still has a name")
		}
	})
	serve := func(body io.Reader, declared int64) *httptest.ResponseRecorder {
		got, length = nil, 0
		r := httptest.NewRequest("POST", "/api/mail/send", body)
		r.ContentLength = declared
		w := httptest.NewRecorder()
		route(w, r)
		if s.importPending.Load() != 0 || uploadFiles(t, s) != 0 {
			t.Errorf("left: %d pending, %d files", s.importPending.Load(), uploadFiles(t, s))
		}
		return w
	}
	for name, declared := range map[string]int64{"with a length": int64(len(large)), "without one": -1} {
		if w := serve(bytes.NewReader(large), declared); w.Code != 200 || !bytes.Equal(got, large) || length != int64(len(large)) {
			t.Errorf("%s: %d, %d bytes read, length %d", name, w.Code, len(got), length)
		}
	}
	if serve(io.MultiReader(bytes.NewReader(large), bytes.NewReader(large)), -1); len(got) != limit {
		t.Errorf("without a length, over the limit: %d bytes read", len(got))
	}
	if w := serve(iotest.ErrReader(errors.New("read")), limit+1); w.Code != 400 || !strings.Contains(w.Body.String(), "message too large (max 3 MB") || got != nil {
		t.Errorf("over the limit: %d %s", w.Code, w.Body)
	}
	broken := io.MultiReader(bytes.NewReader(large), iotest.ErrReader(io.ErrUnexpectedEOF))
	if w := serve(broken, limit); w.Code != 400 || !strings.Contains(w.Body.String(), "nothing was sent or saved") || got != nil {
		t.Errorf("an upload that ends early: %d %s", w.Code, w.Body)
	}
	disk(t, s.stateDir, 1<<20)
	if w := serve(bytes.NewReader(large), int64(len(large))); w.Code != http.StatusInsufficientStorage || got != nil {
		t.Errorf("a full disk: %d %s", w.Code, w.Body)
	}
}

func TestLargeMailWaitsForMemoryOnceItIsThere(t *testing.T) {
	restore := mailbox.SendBusyForTest()
	defer func() { restore() }()
	s := mailUploadServer(t)
	served := 0
	route := s.takesMail(maxMailRequestBytes, func(http.ResponseWriter, *http.Request) { served++ })
	serve := func(size int) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		route(w, httptest.NewRequest("POST", "/api/mail/send", bytes.NewReader(make([]byte, size))))
		return w
	}
	if w := serve(mailbox.SmallMessage); w.Code != 200 || served != 1 {
		t.Errorf("a small message: %d", w.Code)
	}
	w := serve(mailbox.SmallMessage + 1)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || strings.TrimSpace(w.Body.String()) != sendBusyText || served != 1 {
		t.Errorf("without memory: %d %s", w.Code, w.Body)
	}
	restore()
	restore = func() {}
	if w := serve(mailbox.SmallMessage + 1); w.Code != 200 || served != 2 {
		t.Errorf("with memory: %d", w.Code)
	}
}

// On the disk is only what nobody can read without the request's own key.
func TestLargeMailIsOnTheDiskAsCiphertext(t *testing.T) {
	s := mailUploadServer(t)
	f, err := os.CreateTemp(t.TempDir(), "upload")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	text := strings.Repeat("the words of a message ", 1000)
	n, stream, err := sealUpload(&uploadSpace{s: s, f: f, every: importReserveEvery, chunked: true}, strings.NewReader(text))
	stored := must1(os.ReadFile(f.Name()))
	if err != nil || n != int64(len(text)) || len(stored) != len(text) || bytes.Contains(stored, []byte("words")) {
		t.Fatalf("%d bytes, %v", n, err)
	}
	if stream.XORKeyStream(stored, stored); string(stored) != text {
		t.Error("not what was uploaded")
	}
}

func TestRefusedForSizeOrMemoryIsSaidClearly(t *testing.T) {
	for _, c := range []struct {
		err        error
		busy, size bool
		text       string
	}{
		{fmt.Errorf("queue: %w", imapadapter.ErrOpenBusy), true, false, sendBusyText},
		{fmt.Errorf("queue: %w", mailmsg.ErrMessageTooLarge), false, true, tooLargeText},
		{fmt.Errorf("queue: %w", &sso.TooLargeError{Recipient: "two@example.test", Fits: 20 << 20}), false, true, "too large for two@example.test. Nothing was sent. Files of up to about 15 MB"},
		{errors.New("other"), false, false, ""},
	} {
		w := httptest.NewRecorder()
		busy := writeSendBusy(w, c.err)
		size := !busy && writeTooLarge(w, c.err)
		if busy != c.busy || size != c.size || !strings.Contains(w.Body.String(), c.text) || size && w.Code != 413 || busy && w.Code != 503 {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
	}
	for want, err := range map[int]error{503: imapadapter.ErrOpenBusy, 413: mailmsg.ErrMessageTooLarge, 502: errors.New("other")} {
		w := httptest.NewRecorder()
		if writeDraftNotSaved(w, err); w.Code != want {
			t.Errorf("draft, %v: %d %s", err, w.Code, w.Body)
		}
	}
}

// Each recipient in Bcc gets a copy of their own, and all of them are in memory at once.
func TestCopiesForManyRecipientsAreCounted(t *testing.T) {
	f := newNativeScheduled(t)
	store := must1(f.s.userContactsStore(f.u.ID))
	var bcc []string
	for i := range 14 {
		address := fmt.Sprintf("r%d@outside.test", i)
		key := must1(pgpmailtest.GenerateIdentity("R", address)).ArmoredPublicKey
		must1(store.Upsert(contacts.Contact{FormattedName: "R", Emails: []contacts.ContactValue{{Value: address}}, PGPKey: key, PGPKeySource: contacts.PGPSourceManual, PGPKeyVerified: true}))
		bcc = append(bcc, address)
	}
	must1(f.s.users.SetSendQuota(f.u.ID, &config.SendQuota{MessagesPerHour: 1, RecipientsPerDay: 100}))
	send := func(size int, to ...string) *httptest.ResponseRecorder {
		body := `{"to":"` + to[0] + `","bcc":"` + strings.Join(to[1:], ",") + `","subject":"s","encrypt":true,"body":"` + strings.Repeat("a", size) + `"}`
		return requestBodyAs(f.s, f.u.ID, http.MethodPost, "/api/mail/send", body)
	}
	if w := send(3<<20, bcc...); w.Code != 413 || strings.TrimSpace(w.Body.String()) != tooLargeText {
		t.Errorf("more than a job may hold: %d %.200s", w.Code, w.Body)
	}
	restore := mailbox.SendBusyForTest()
	w := send(900<<10, bcc...)
	restore()
	if w.Code != 503 || strings.TrimSpace(w.Body.String()) != sendBusyText {
		t.Errorf("without memory: %d %.200s", w.Code, w.Body)
	}
	// Neither was charged: the one message of this hour is left.
	w = send(900<<10, bcc...)
	var queued struct{ OutboxID string }
	if err := json.Unmarshal(w.Body.Bytes(), &queued); err != nil || queued.OutboxID == "" { // the relay doesn't answer
		t.Fatalf("with memory: %d %.200s (%v)", w.Code, w.Body, err)
	}
	if job, _, _, err := f.box.ReadOutbound(t.Context(), f.key, queued.OutboxID); err != nil || len(job.Deliveries) != len(bcc) {
		t.Errorf("queued %d copies (%v)", len(job.Deliveries), err)
	}
}
