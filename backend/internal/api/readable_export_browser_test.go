//go:build linux

package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Optional proof of the readable copy in real browsers: mail this server encrypted comes out as
// it arrived, byte for byte under the signature line; what the key doesn't open stays as stored; and a copy whose session
// ended halfway goes on in the next one with nothing missing or twice.
// KYPOST_EXPORT_MB adds that much mail to one folder, to look at memory and the size of a file.
func TestReadableExportBrowserProof(t *testing.T) {
	if os.Getenv("KYPOST_BROWSER_COMPOSE_PROOF") == "" {
		t.Skip("set KYPOST_BROWSER_COMPOSE_PROOF=1 with built frontend and the browsers")
	}
	extra, _ := strconv.Atoi(os.Getenv("KYPOST_EXPORT_MB"))
	browsers := []string{"chromium", "firefox", "webkit"}
	if only := os.Getenv("KYPOST_PROOF_BROWSER"); only != "" {
		browsers = []string{only}
	}
	for _, browser := range browsers {
		t.Run(browser, func(t *testing.T) { readableExportProof(t, browser, extra) })
	}
}

func readableExportProof(t *testing.T, browser string, extraMB int) {
	ctx := context.Background()
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("FRONTEND_DIR", must1(filepath.Abs(filepath.Join("..", "..", "..", "frontend", "dist"))))
	defer users.SetLoginIterationsForTest(users.DefaultLoginIterations)() // the page refuses the tests' own
	srv := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "export-one", 1, runtimeDirectoryUser(true)))
	me := must1(srv.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one"))
	must1(srv.users.SetPassword(ctx, me.ID, proofPassword, false, nil))
	a := must1(srv.ssoLifecycle.AdmitNativeMailbox(ctx, srv.stateDir, "https://idp.example", me.ID, me.ID, srv.users))
	mine, stranger := must1(pgpmailtest.GenerateIdentity("me", a.Address)), must1(pgpmailtest.GenerateIdentity("other", "other@outside.test"))
	info := must1(pgpmail.InspectPublicKey(mine.ArmoredPublicKey))
	must1(srv.users.SetPGPIdentityClientProtected(me.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, wrapForBrowser(t, must1(mine.ExportArmoredPrivateKey()), proofPassword), "generated", "now", nil))
	store := must1(mailbox.OpenExisting(filepath.Join(a.Dir(srv.stateDir), "mailbox"), a.Owner, a.Limits, a.Source))
	defer store.Close()
	// Mail is encrypted by the store itself, so that it knows what came.
	key := ""
	defer mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if key == "" {
			return raw, nil, func() {}, nil
		}
		sealed, err := pgpmail.EncryptArrivalMIME(raw, key)
		return sealed, nil, func() {}, err
	})()
	put := func(folder string, raw []byte) {
		t.Helper()
		var err error
		if folder == "INBOX" {
			_, err = store.Import(ctx, mailbox.Receipt{Gateway: "export-test", Delivery: fmt.Sprint(time.Now().UnixNano()), Sender: "bounce@outside.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, bytes.NewReader(raw))
		} else {
			if err = store.CreateFolder(ctx, folder); err != nil && !strings.Contains(err.Error(), "UNIQUE") {
				t.Fatal(err)
			}
			_, err = store.Append(ctx, folder, bytes.NewReader(raw), false)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	mail := func(subject, body string) []byte {
		return []byte("Received: from mx.outside.test\r\nFrom: =?utf-8?q?J=C3=BCrgen?= <sender@outside.test>\r\nTo: " + a.Address + "\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMessage-ID: <" + subject + "@outside.test>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nFrom gr\xfc\xdfe " + body + "\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b--\r\n")
	}
	const (
		unsigned = "X-KyPost-Signature: missing; no signature over the whole message was found, so it does not prove the sender\r\n"
		closed   = "X-KyPost-Signature: not checked; this message could not be opened\r\n"
	)
	want := map[string][][]byte{}
	for _, folder := range []string{"INBOX", "Work/Client"} {
		for i := range 3 {
			raw := mail(fmt.Sprintf("%s-%d", strings.ReplaceAll(folder, "/", "."), i), "text")
			note := unsigned
			key = ""
			switch i {
			case 1:
				key = mine.ArmoredPublicKey
			case 2:
				raw, note = must1(pgpmail.EncryptStoredMIME(raw, stranger.ArmoredPublicKey)), closed
			}
			put(folder, raw)
			want[folder] = append(want[folder], append([]byte(note), raw...))
		}
	}
	for i := range extraMB / 8 {
		raw := mail(fmt.Sprintf("big-%d", i), strings.Repeat(strings.Repeat("x", 70)+"\r\n", 8<<20/72))
		key = mine.ArmoredPublicKey
		put("INBOX", raw)
		want["INBOX"] = append(want["INBOX"], append([]byte(unsigned), raw...))
	}

	token, csrf := mintSessionForTest(srv, me.ID)
	srv.sessMu.Lock()
	srv.sessions["next-session"] = Session{UserID: me.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "next-csrf"}
	srv.sessMu.Unlock()
	routes := srv.routes()
	var mu sync.Mutex
	parts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first parts hold one message each, and the session ends before the fourth.
		if strings.HasSuffix(r.URL.Path, "/messages") {
			mu.Lock()
			if parts++; parts < 6 {
				q := r.URL.Query()
				q.Set("limit", "1")
				r.URL.RawQuery = q.Encode()
			}
			if parts == 4 {
				_ = srv.dropSession(ctx, token)
			}
			mu.Unlock()
		}
		routes.ServeHTTP(w, r)
	}))
	defer server.Close()
	srv.serverBaseURL = server.URL
	dir := t.TempDir()
	if keep := os.Getenv("KYPOST_EXPORT_OUT"); keep != "" {
		dir = keep
	}
	input := filepath.Join(dir, "input.json")
	if err := os.WriteFile(input, must1(json.Marshal(map[string]string{"Browser": browser, "URL": server.URL, "Session": token, "CSRF": csrf, "NextSession": "next-session", "NextCSRF": "next-csrf", "Password": proofPassword, "Out": dir, "Shots": os.Getenv("KYPOST_COMPOSE_SHOTS")})), 0o600); err != nil {
		t.Fatal(err)
	}
	limited, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	log, err := exec.CommandContext(limited, "node", filepath.Join("..", "..", "..", "frontend", "browser", "readable-export-proof.mjs"), input).CombinedOutput()
	if err != nil {
		t.Fatalf("browser: %v\n%s", err, log)
	}
	t.Log(string(log))

	files := must1(filepath.Glob(filepath.Join(dir, "*.zip")))
	slices.Sort(files)
	if len(files) < 2 {
		t.Fatalf("saved files: %q", files)
	}
	got, lists, missing := map[string][][]byte{}, 0, 0
	for _, name := range files {
		z := must1(zip.OpenReader(name))
		for _, f := range z.File {
			body := must1(io.ReadAll(must1(f.Open()))) // checks the CRC
			if f.Name == "messages-still-encrypted.txt" {
				lists += strings.Count(string(body), "encrypted for a key that isn't yours")
				continue
			}
			if f.Name == "messages-missing.txt" {
				if !strings.HasSuffix(name, "-to-be-continued.zip") || !strings.Contains(string(body), "Work/Client\t3") {
					t.Errorf("%s:\n%s", name, body)
				}
				missing++
				continue
			}
			folder := strings.TrimSuffix(f.Name, ".mbox")
			folder, _, _ = strings.Cut(folder, " (")
			got[folder] = append(got[folder], readMboxrd(t, body)...)
		}
		z.Close()
	}
	if lists != 2 {
		t.Errorf("%d messages listed as still encrypted, want 2", lists)
	}
	if missing != 1 {
		t.Errorf("%d files name what is missing, want the one the session ended in", missing)
	}
	for folder, messages := range want {
		if !slices.EqualFunc(got[folder], messages, bytes.Equal) {
			t.Errorf("%s: %d messages, want %d byte for byte", folder, len(got[folder]), len(messages))
			for i := range min(len(messages), len(got[folder])) {
				if !bytes.Equal(got[folder][i], messages[i]) {
					t.Errorf("message %d:\n%.900q\nwant\n%.900q", i, got[folder][i], messages[i])
					break
				}
			}
		}
	}
	if len(got) != len(want) {
		t.Errorf("folders %v", slices.Collect(maps.Keys(got)))
	}
}

// readMboxrd undoes mailbox.WriteMboxrd.
func readMboxrd(t *testing.T, box []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for _, line := range bytes.SplitAfter(box, []byte("\n")) {
		switch quoted := bytes.TrimLeft(line, ">"); {
		case bytes.HasPrefix(line, []byte("From ")):
			out = append(out, []byte{})
		case len(out) == 0 && len(line) > 0:
			t.Fatalf("no From line: %.80q", line)
		case len(line) > 0:
			if bytes.HasPrefix(quoted, []byte("From ")) {
				line = line[1:]
			}
			out[len(out)-1] = append(out[len(out)-1], line...)
		}
	}
	for i := range out {
		out[i] = bytes.TrimSuffix(out[i], []byte("\n"))
	}
	return out
}
