package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func TestSpamReportJSONBoundary(t *testing.T) {
	for _, test := range []struct {
		action state.ReportAction
		body   string
		ok     bool
	}{
		{state.SubmitReport, `{"messageRef":"m","receipt":"r","expected_generation":0,"junkFuture":false}`, true},
		{state.SubmitReport, `{"messageRef":"m","receipt":"r","expected_generation":0,"reportOutside":false}`, false},
		{state.SubmitReport, `{"messageRef":"m","receipt":"r","expected_generation":0,"shareProvenanceForReview":true}`, false},
		{state.SubmitReport, `{"messageRef":"m","receipt":"r","expected_generation":0}{}`, false},
		{state.SubmitReport, `{"messageRef":"m","receipt":"r","expected_generation":0}` + strings.Repeat(" ", 16384), false},
		{state.ReadReport, `{"messageRef":"m","nonce":"AAAAAAAAAAAAAAAA"}` + strings.Repeat(" ", 4096), false},
		{state.CancelReport, `{"messageRef":"m","receipt":"r","junkFuture":false}`, false},
		{state.CancelReport, `{"messageRef":"m","receipt":"r"}`, true},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(test.body))
		if _, _, ok := parseReport(httptest.NewRecorder(), r, test.action); ok != test.ok {
			t.Fatal(test.action, ok)
		}
	}
}

func TestSpamReportReader(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	ctx := t.Context()
	s := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "runtime-create", 1, runtimeDirectoryUser(true)))
	u, err := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	fx := &orgFixture{t: t, srv: s}
	a, _, err := s.nativeMailAssignment(ctx, u.ID)
	check(fx, err)
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	defer store.Close()
	const from = "news@outside.test"
	raw := mailmsg.Message{From: from, To: []string{a.Address}, Subject: "message", Body: "private"}.Build()
	p := receipt.Payload{Binding: receipt.Binding{Cell: "install", OwnerID: u.ID, MailboxID: a.Owner.Mailbox, CopyID: receipt.CopyID("qualified-test", "one", a.Owner.Mailbox)}, Recipient: a.Address, Sender: from, Generation: 1, Digest: sha256.Sum256(raw), Length: uint64(len(raw))}
	headers, err := receipt.Local(filepath.Join(s.stateDir, "receiving", "receipt-signer")).Stamp(ctx, []receipt.Payload{p})
	check(fx, err)
	h := headers[0]
	p, err = receipt.Inspect(h)
	check(fx, err)
	id, err := store.Import(ctx, mailbox.Receipt{Gateway: "qualified-test", Delivery: "one", Sender: from, Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}, CopyID: p.CopyID, CopyDigest: hex.EncodeToString(p.Digest[:])}, bytes.NewReader(receipt.Prepend(raw, h)))
	check(fx, err)
	ref := fmt.Sprintf("n1:%s:%d", store.MessageReferenceGeneration(), id)
	call := func(path, body string, status int, want string) {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		w := fx.call(orgMember{User: u}, method, "/api/mail/"+path, body, nil)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %.300s", path, w.Code, w.Body.String())
		}
	}
	call("body?mailbox=INBOX&messageId="+ref, "", 200, h)
	read := fmt.Sprintf(`{"messageRef":%q,"nonce":%q}`, ref, base64.RawURLEncoding.EncodeToString(p.Nonce[:]))
	call("spam-reports/state", read, 200, `"next_expected_generation":0`)
	base := fmt.Sprintf(`{"messageRef":%q,"receipt":%q`, ref, h)
	for _, extra := range []string{"reportOutside", "shareProvenanceForReview"} {
		call("spam-reports", base+`,"expected_generation":0,"`+extra+`":false}`, 400, "")
	}
	call("spam-reports", base+`,"expected_generation":0,"junkFuture":true}`, 200, `"move_state":"done"`)
	_, err = store.Raw(ctx, "Junk", id)
	check(fx, err)
	call("junk-senders", "", 200, from)
	call("spam-reports/state", read, 200, `"next_expected_generation":null`)
	call("spam-reports/cancel", base+"}", 200, `"intent_status":"canceled"`)
	_, err = store.Raw(ctx, "INBOX", id)
	check(fx, err)
	call("junk-senders", "", 200, `"senders":[]`)
}

func TestSpamReportSharedReader(t *testing.T) {
	if !dbbackend.Postgres() {
		t.Skip("hosted authority spans PostgreSQL stores")
	}
	fx, _ := newOrgFixture(t)
	ctx := t.Context()
	s := fx.srv
	box := fx.a.extra
	hdr := map[string]string{mailboxHeader: box}
	check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, box, []string{fx.other.ID}))
	a, _, err := s.nativeMailboxAssignment(ctx, fx.a.ID, box)
	check(fx, err)
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	defer store.Close()
	const from = "news@outside.test"
	raw := mailmsg.Message{From: from, To: []string{a.Address}, Subject: "shared", Body: "message"}.Build()
	p := receipt.Payload{Binding: receipt.Binding{Cell: "install", OwnerID: fx.a.ID, MailboxID: box, CopyID: receipt.CopyID("qualified-test", "one", box)}, Recipient: a.Address, Sender: from, Generation: 1, Digest: sha256.Sum256(raw), Length: uint64(len(raw))}
	headers, err := receipt.Local(filepath.Join(s.stateDir, "receiving", "receipt-signer")).Stamp(ctx, []receipt.Payload{p})
	check(fx, err)
	h := headers[0]
	p, err = receipt.Inspect(h)
	check(fx, err)
	id, err := store.Import(ctx, mailbox.Receipt{Gateway: "qualified-test", Delivery: "one", Sender: from, Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}, CopyID: p.CopyID, CopyDigest: hex.EncodeToString(p.Digest[:])}, bytes.NewReader(receipt.Prepend(raw, h)))
	check(fx, err)
	ref := fmt.Sprintf("n1:%s:%d", store.MessageReferenceGeneration(), id)
	call := func(path, body string, status int, want string) {
		t.Helper()
		w := fx.call(fx.other, "POST", "/api/mail/spam-reports"+path, body, hdr)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %.300s", path, w.Code, w.Body.String())
		}
	}
	read := fmt.Sprintf(`{"messageRef":%q,"nonce":%q}`, ref, base64.RawURLEncoding.EncodeToString(p.Nonce[:]))
	base := fmt.Sprintf(`{"messageRef":%q,"receipt":%q`, ref, h)
	submit := base + `,"expected_generation":0,"junkFuture":false}`
	call("/state", read, 403, "")
	call("", submit, 403, "")
	call("/cancel", base+"}", 403, "")
	check(fx, tenancy.SetReportGrant(ctx, s.tenancy, box, fx.other.ID, true))
	call("/state", read, 200, `"next_expected_generation":0`)
	call("", base+`,"expected_generation":0,"junkFuture":true}`, 400, "shared_mailbox_junk_future_unsupported")
	call("", submit, 200, `"move_state":"done"`)
	check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, box, nil))
	call("/state", read, 200, `"next_expected_generation":null`)
	call("/cancel", base+"}", 200, `"intent_status":"canceled"`)
	call("/cancel", base+"}", 200, `"intent_generation":3`)
	call("", submit, 403, "")
	_, err = store.Raw(ctx, "Junk", id)
	check(fx, err)
}

func TestSpamReportSharedMoveRevocation(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s, ctx, box, actor := fx.srv, t.Context(), fx.a.extra, fx.other.ID
	a, _, err := s.nativeMailboxAssignment(ctx, fx.a.ID, box)
	check(fx, err)
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	defer st.Close()
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return append(raw, 10), []string{actor}, func() {}, nil
	}))
	raw := mailmsg.Message{From: "sender@example.org", To: []string{a.Address}, Subject: "legacy", Body: "message"}.Build()
	id, err := st.Import(ctx, mailbox.Receipt{Gateway: "shared-read", Delivery: "one", Sender: "sender@example.org", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, bytes.NewReader(raw))
	check(fx, err)
	ref := fmt.Sprintf("n1:%s:%d", st.MessageReferenceGeneration(), id)
	body := fmt.Sprintf(`{"action":"spam","messageIds":[%q]}`, ref)
	const path = "/api/inbox/actions"
	headers := map[string]string{mailboxHeader: box}
	members := func(ids ...string) { check(fx, tenancy.SetMailboxMembers(ctx, s.tenancy, box, ids)) }
	grant := func(v bool) { check(fx, tenancy.SetReportGrant(ctx, s.tenancy, box, actor, v)) }
	denied := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != 403 {
			t.Fatalf("wanted 403, got %d %s", w.Code, w.Body)
		}
		_, err := st.Raw(ctx, "INBOX", id)
		check(fx, err)
		var n int
		check(fx, s.tenancy.QueryRow("SELECT count(*) FROM shared_junk_moves").Scan(&n))
		if n != 0 {
			t.Fatalf("denial left %d moves", n)
		}
	}
	members(actor)
	denied(fx.call(fx.other, "POST", path, body, headers))
	for _, revoke := range []func(){func() { grant(false) }, func() { members() }} {
		members(actor)
		grant(true)
		// Stop inside body decoding after preliminary admission, before the
		// capability transaction. The copy still grants this member read access.
		reader, writer := io.Pipe()
		req := httptest.NewRequest("POST", path, reader)
		authRequestAs(s, req, actor)
		req.Header.Set(mailboxHeader, box)
		req.Header.Set("Origin", "http://example.com")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { defer close(done); defer reader.Close(); s.routes().ServeHTTP(w, req) }()
		_, err = io.WriteString(writer, body[:1])
		check(fx, err)
		revoke()
		_, err = io.WriteString(writer, body[1:])
		check(fx, err)
		check(fx, writer.Close())
		<-done
		denied(w)
		denied(fx.call(fx.other, "POST", path, body, headers))
	}
	members(actor)
	grant(true)
	if w := fx.call(fx.other, "POST", path, body, headers); w.Code != 200 || !strings.Contains(w.Body.String(), `"processed":1`) {
		t.Fatal(w.Code, w.Body)
	}
	_, err = st.Raw(ctx, "Junk", id)
	check(fx, err)

	// Crash after authorization. Revocation now follows the committed
	// operation and can't cancel it. A mismatched CAS cannot consume it.
	revision, err := st.SharedJunkRevision(ctx, actor, "Junk", id)
	check(fx, err)
	k := state.ReportKey{Actor: actor, Owner: fx.a.ID, Mailbox: box}
	work := []state.ReportMove{{ReportKey: state.ReportKey{Message: id}, Generation: revision, Reference: st.MessageReferenceGeneration(), Undo: true}}
	check(fx, tenancy.AuthorizeSharedJunk(ctx, s.tenancy, k, work))
	grant(false)
	stale := work[0]
	stale.Generation++
	check(fx, tenancy.FinishSharedJunk(ctx, s.tenancy, stale, false))
	stale = work[0]
	stale.SharedToken = "other"
	check(fx, tenancy.FinishSharedJunk(ctx, s.tenancy, stale, false))
	_, err = s.tenancy.Exec("UPDATE shared_junk_moves SET next_attempt_at=0")
	check(fx, err)
	pending, err := tenancy.PendingSharedJunk(ctx, s.tenancy)
	check(fx, err)
	if len(pending) != 1 || pending[0] != work[0] {
		t.Fatalf("lost committed work: %d", len(pending))
	}
	_, err = s.applyReportMove(ctx, pending[0])
	check(fx, err)
	_, err = st.Raw(ctx, "INBOX", id)
	check(fx, err)
	pending, err = tenancy.PendingSharedJunk(ctx, s.tenancy)
	check(fx, err)
	if len(pending) != 0 {
		t.Fatal("completed work still queued")
	}
}
