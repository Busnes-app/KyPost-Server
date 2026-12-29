package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestSharedMailboxReadsOnlySealedGrants(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	ctx := context.Background()
	box := fx.a.extra
	selectBox := map[string]string{mailboxHeader: box}
	set := func(ids ...string) { check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, box, ids)) }
	setKey := func(m orgMember) *pgpmail.Identity {
		t.Helper()
		key, err := pgpmailtest.GenerateIdentity(m.ID, "member@example.test")
		check(fx, err)
		_, err = s.users.SetPGPIdentityClientProtected(m.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
		check(fx, err)
		return key
	}
	a, _, err := s.nativeMailboxAssignment(ctx, fx.a.ID, box)
	check(fx, err)
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	t.Cleanup(func() { _ = st.Close() })
	importRaw := func(subject string) string {
		t.Helper()
		raw := []byte("From: a@example.test\r\nTo: " + a.Address + "\r\nSubject: " + subject + "\r\n\r\nsecret text\r\n")
		id, err := st.Import(ctx, mailbox.Receipt{Gateway: "shared-read", Delivery: newID(fx), Sender: "a@example.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, bytes.NewReader(raw))
		check(fx, err)
		return "n1:" + st.MessageReferenceGeneration() + ":" + strconv.FormatInt(id, 10)
	}
	old := importRaw("previous plaintext")
	set(fx.other.ID)
	ownerKey := setKey(fx.a)
	t.Cleanup(mailbox.InstallSeal(processor.IncomingSeal(s.users, s.stateDir, s.globalStore, func(ctx context.Context, box string) ([]string, error) {
		return tenancy.MailboxMembers(ctx, s.tenancy, box)
	})))
	beforeKey := importRaw("missed when keyless")
	key := setKey(fx.other)
	shared := importRaw("available to member")
	listed := fx.call(fx.other, http.MethodGet, "/api/mailboxes", "", nil)
	if listed.Code != 200 || !strings.Contains(listed.Body.String(), box) || !strings.Contains(listed.Body.String(), `"kind":"shared"`) {
		t.Fatalf("shared mailbox not listed: %d %s", listed.Code, listed.Body)
	}
	// An export takes only the person's own mailboxes.
	r := httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil)
	exporting := httptest.NewRecorder()
	s.handleMailboxes(exporting, r.WithContext(withAuthContext(r.Context(), AuthContext{UserID: fx.other.ID, OrgID: orgA, ExportOnly: true})))
	if exporting.Code != 200 || strings.Contains(exporting.Body.String(), box) || !strings.Contains(exporting.Body.String(), `"kind":"primary"`) {
		t.Errorf("mailboxes for an export: %d %s", exporting.Code, exporting.Body)
	}
	inbox := fx.call(fx.other, http.MethodGet, "/api/inbox", "", selectBox)
	if inbox.Code != 200 || !strings.Contains(inbox.Body.String(), shared) || strings.Contains(inbox.Body.String(), old+`"`) || strings.Contains(inbox.Body.String(), beforeKey+`"`) || strings.Contains(inbox.Body.String(), "secret text") {
		t.Fatalf("wrong messages in shared inbox: %d %s", inbox.Code, inbox.Body)
	}
	for _, id := range []string{old, beforeKey, "1", "n1:old:1"} {
		for _, path := range []string{"/api/mail/pgp-payload", "/api/mail/body"} {
			w := fx.call(fx.other, http.MethodGet, path+"?messageId="+url.QueryEscape(id), "", selectBox)
			if w.Code != 404 && (id == old || id == beforeKey || w.Code != 400) {
				t.Fatalf("ungranted reference returned %d on %s", w.Code, path)
			}
		}
	}
	path := "/api/mail/pgp-payload?messageId=" + url.QueryEscape(shared)
	w := fx.call(fx.other, http.MethodGet, path, "", selectBox)
	var payload struct{ EncryptedPayload string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("sealed message cannot be opened: %d %s", w.Code, w.Body)
	}
	if _, err := pgpmailtest.DecryptMIME(payload.EncryptedPayload, key, nil); err != nil {
		t.Fatalf("member cannot decrypt the granted message: %v", err)
	}
	// The row says so too, but a client opening by reference has only the body's answer.
	if w := fx.call(fx.other, http.MethodGet, "/api/mail/body?messageId="+url.QueryEscape(shared), "", selectBox); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pgpEncrypted":true`) {
		t.Errorf("the body answer does not say the message is encrypted: %d %s", w.Code, w.Body)
	}
	// On hold since the request was let in: nothing of the message goes out.
	setOrg(t, s.tenancy, orgA, "suspended", true, `{}`)
	for _, pattern := range []string{"GET /api/mail/pgp-payload", "GET /api/mail/body"} {
		r := httptest.NewRequest(http.MethodGet, strings.TrimPrefix(pattern, "GET ")+"?messageId="+url.QueryEscape(shared), nil)
		r.Pattern = pattern
		ac := AuthContext{UserID: fx.other.ID, OrgID: orgA}
		w := httptest.NewRecorder()
		s.serveSharedMailbox(w, r.WithContext(withAuthContext(r.Context(), ac)), a, ac)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "org_not_active") {
			t.Errorf("%s once on hold: %d %s", pattern, w.Code, w.Body)
		}
	}
	setOrg(t, s.tenancy, orgA, "active", true, `{}`)
	// A large message may have waited for its turn: who is no member any more gets nothing.
	large := importRaw(strings.Repeat("large ", 300_000))
	for _, member := range []bool{true, false} {
		if !member {
			set()
		}
		r := httptest.NewRequest(http.MethodGet, "/api/mail/pgp-payload?messageId="+url.QueryEscape(large), nil)
		r.Pattern = "GET /api/mail/pgp-payload"
		ac := AuthContext{UserID: fx.other.ID, OrgID: orgA}
		w := httptest.NewRecorder()
		s.serveSharedMailbox(w, r.WithContext(withAuthContext(r.Context(), ac)), a, ac)
		if want := map[bool]int{true: http.StatusOK, false: http.StatusNotFound}[member]; w.Code != want {
			t.Errorf("a large message, member %v: %d", member, w.Code)
		}
	}
	set(fx.other.ID)
	for _, path := range []string{"/api/inbox/actions", "/api/inbox/folders", "/api/mail/send", "/api/import", "/api/export"} {
		body := `{"mailbox":"` + box + `","format":"mbox"}`
		want := http.StatusNotFound
		if path == "/api/inbox/actions" {
			want = http.StatusForbidden
		}
		if w := fx.call(fx.other, http.MethodPost, path, body, selectBox); w.Code != want {
			t.Errorf("member write %s was not refused at mailbox admission: %d %s", path, w.Code, w.Body)
		}
	}
	// A member reads the shared mail; only its owner takes a copy of the mailbox.
	if w := fx.call(fx.other, http.MethodPost, "/api/export", `{"mailbox":"`+box+`","format":"messages"}`, nil); w.Code != http.StatusNotFound {
		t.Errorf("a member may start a readable copy: %d %s", w.Code, w.Body)
	}
	if w := fx.call(fx.other, http.MethodGet, "/api/export/folders", "", selectBox); w.Code != http.StatusNotFound {
		t.Errorf("a member may list the folders to export: %d %s", w.Code, w.Body)
	}
	if err := s.putExportGrant("member-run", exportGrant{User: fx.other.ID, Session: sessionHash("session-token-" + fx.other.ID), Mailbox: box, Format: "messages", Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if w := fx.call(fx.other, http.MethodGet, "/api/export/member-run/messages", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("a member may take a part: %d %s", w.Code, w.Body)
	}
	set()
	if w := fx.call(fx.other, http.MethodGet, path, "", selectBox); w.Code != http.StatusNotFound {
		t.Fatalf("removed member can fetch ciphertext: %d", w.Code)
	}
	if w := fx.call(fx.other, http.MethodGet, "/api/mailboxes", "", nil); w.Code != 200 || strings.Contains(w.Body.String(), box) {
		t.Fatalf("removed member still lists the box: %d %s", w.Code, w.Body)
	}
	after := importRaw("after removal")
	set(fx.other.ID)
	if w := fx.call(fx.other, http.MethodGet, "/api/mail/pgp-payload?messageId="+url.QueryEscape(after), "", selectBox); w.Code != http.StatusNotFound {
		t.Fatalf("rejoining granted mail sealed during absence: %d", w.Code)
	}
	_, uidText, _ := strings.Cut(strings.TrimPrefix(shared, "n1:"), ":")
	uid, err := strconv.Atoi(uidText)
	check(fx, err)
	for _, folder := range []string{"Projects", "Projects/Client", "Private"} {
		check(fx, st.CreateFolder(ctx, folder))
	}
	folders := func(parent string) []inboxFolder {
		t.Helper()
		w := fx.call(fx.other, http.MethodGet, "/api/inbox/folders?parent="+parent, "", selectBox)
		var result struct{ Folders []inboxFolder }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("folders of %q: %d %s", parent, w.Code, w.Body)
		}
		return result.Folders
	}
	if got := folders(""); len(got) != 0 {
		t.Fatalf("the inbox is listed as a folder: %v", got)
	}
	check(fx, st.CreateFolder(ctx, "INBOX/Team"))
	check(fx, st.Move(ctx, "INBOX", int64(uid), "INBOX/Team"))
	if got := folders(""); len(got) != 1 || got[0].Path != "INBOX/Team" {
		t.Fatalf("the inbox's own folder is not listed at the top: %v", got)
	}
	check(fx, st.Move(ctx, "INBOX/Team", int64(uid), "Projects/Client"))
	for _, tt := range []struct{ parent, want string }{{"", "Projects"}, {"Projects", "Projects/Client"}} {
		if got := folders(tt.parent); len(got) != 1 || got[0].Path != tt.want {
			t.Fatalf("cannot navigate to %q: %v", tt.want, got)
		}
	}
	check(fx, st.Move(ctx, "Projects/Client", int64(uid), "INBOX"))
	before, err := st.Raw(ctx, "INBOX", int64(uid))
	check(fx, err)
	ownerClient, err := mailbox.NewClient(st, a.Address)
	check(fx, err)
	ownerOnly, err := pgpmail.EncryptStoredMIME([]byte("From: a@example.test\r\nSubject: owner only\r\n\r\nprivate replacement\r\n"), ownerKey.ArmoredPublicKey)
	check(fx, err)
	_, err = ownerClient.ReplaceRawMessageCAS(ctx, "INBOX", uid, fmt.Sprintf("%x", sha256.Sum256(before)), ownerOnly)
	check(fx, err)
	if w := fx.call(fx.other, http.MethodGet, path, "", selectBox); w.Code != http.StatusNotFound {
		t.Fatalf("replacing ciphertext retained its old grant: %d", w.Code)
	}
}

func TestCrossOrgMatrixSharedMailbox(t *testing.T) {
	fx, _ := newOrgFixture(t)
	ctx := context.Background()
	// Corrupt membership is not authority to cross an org boundary.
	check(fx, tenancy.SetMailboxMembers(ctx, fx.srv.tenancy, fx.a.extra, []string{fx.b.ID}))
	for _, path := range []string{"/api/inbox", "/api/inbox/folders", "/api/mail/body", "/api/mail/pgp-payload"} {
		foreign := fx.call(fx.b, http.MethodGet, path, "", map[string]string{mailboxHeader: fx.a.extra})
		missing := fx.call(fx.b, http.MethodGet, path, "", map[string]string{mailboxHeader: mailboxHeaderCase.missing})
		if foreign.Code != 404 || foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
			t.Errorf("%s: foreign result differs from missing: %d %s vs %d %s", path, foreign.Code, foreign.Body, missing.Code, missing.Body)
		}
	}
	w := fx.call(fx.b, http.MethodGet, "/api/mailboxes", "", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), fx.a.extra) {
		t.Fatalf("cross-org corrupt membership listed: %d %s", w.Code, w.Body)
	}
}

func TestSharedMailboxRequiresLiveNativeAccounts(t *testing.T) {
	fx, _ := newOrgFixture(t)
	ctx := context.Background()
	s := fx.srv
	legacy, err := s.users.CreateSSOUserIssuer("https://idp.example", "legacy", users.RoleUser, "legacy-sub", "legacy", "legacy@example.test", orgA)
	check(fx, err)
	check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, fx.a.extra, []string{legacy.ID, fx.other.ID}))
	checkSelection := func(user string, expected bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
		if _, ok := s.sharedMailboxAssignment(r, AuthContext{UserID: user, OrgID: orgA}, fx.a.extra); ok != expected {
			t.Errorf("admitted=%v, want %v", ok, expected)
		}
	}
	checkSelection(legacy.ID, false)
	checkSelection(fx.other.ID, true)
	_, err = s.users.Deactivate(fx.other.ID)
	check(fx, err)
	checkSelection(fx.other.ID, false)
	_, err = s.ssoLifecycle.SetNativeMailboxState(ctx, s.stateDir, fx.a.extra, false)
	check(fx, err)
	if w := fx.call(fx.a, http.MethodGet, "/api/inbox", "", map[string]string{mailboxHeader: fx.a.extra}); w.Code != http.StatusNotFound {
		t.Fatalf("disabled mailbox opened: %d", w.Code)
	}
}
