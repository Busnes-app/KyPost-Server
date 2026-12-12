package state

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
)

func reportFixture(t *testing.T) (*Store, func(int) ReportRequest) {
	t.Helper()
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	key := filepath.Join(dir, "signer")
	return s, func(i int) ReportRequest {
		p := receipt.Payload{Binding: receipt.Binding{Cell: "install", OwnerID: "alice", MailboxID: "alice", CopyID: fmt.Sprintf("copy%d", i)}, Sender: "bob@example.org", Recipient: "alice@example.org", Generation: 1, Digest: sha256.Sum256([]byte("a")), Length: 1}
		headers, err := receipt.Local(key).Stamp(t.Context(), []receipt.Payload{p})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := receipt.Inspect(headers[0])
		if err != nil {
			t.Fatal(err)
		}
		return ReportRequest{ReportKey: ReportKey{Cell: "install", Actor: "alice", Mailbox: "alice", Owner: "alice", Message: int64(i), Nonce: base64.RawURLEncoding.EncodeToString(signed.Nonce[:])}, Header: headers[0], CopyID: p.CopyID, LocalDir: key, JunkFuture: true}
	}
}

func TestSpamReportPreIntentCancellationWins(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	r := makeReq(1)
	run := func(action ReportAction, want error) ReportState {
		t.Helper()
		got, err := s.Report(ctx, r, action)
		if !errors.Is(err, want) {
			t.Fatalf("action %d: got %v want %v", action, err, want)
		}
		return got
	}
	if row := run(ReadReport, nil); row.Next == nil || *row.Next != 0 {
		t.Fatal(row)
	}
	r.Actor = "other"
	for _, action := range []ReportAction{ReadReport, SubmitReport, CancelReport} {
		run(action, ReportDenied)
	}
	r.Actor = "alice"
	h := r.Header
	r.Header = h[:len(h)-5] + "abcde"
	run(CancelReport, receipt.ErrInvalid)
	r.Header = h
	first := run(CancelReport, nil)
	if first.Generation != 1 || first.Work == nil || !first.Work.Folder {
		t.Fatal(first)
	}
	r.CopyID = "wrong"
	run(SubmitReport, receipt.ErrInvalid)
	r.CopyID = "copy1"
	if row := run(SubmitReport, nil); row.Status != "canceled" || row.Work != nil {
		t.Fatal(row)
	}
	r.Expected = 1
	run(SubmitReport, CleanupPending)
	moves, err := s.PendingReportMoves(ctx)
	if err != nil || len(moves) != 1 || moves[0] != *first.Work {
		t.Fatal(moves, err)
	}
	second := run(CancelReport, nil)
	if err = s.FinishReportMove(ctx, *first.Work, "done"); err != nil {
		t.Fatal(err)
	}
	r.Expected = 2
	run(SubmitReport, CleanupPending)
	if err = s.FinishReportMove(ctx, *second.Work, "done"); err != nil {
		t.Fatal(err)
	}
	row := run(SubmitReport, nil)
	if row.Generation != 3 || row.Status != "active" || row.Next != nil || row.Work == nil {
		t.Fatal(row)
	}
	if row := run(SubmitReport, nil); row.Work != nil {
		t.Fatal("replayed effect")
	}
	for i := 0; i < 6; i++ {
		row = run(CancelReport, nil)
		if !run(ReadReport, nil).CancellationPending {
			t.Fatal("missing pending withdrawal")
		}
		retry := run(CancelReport, nil)
		if *retry.Work != *row.Work || retry.Generation != row.Generation {
			t.Fatal("pending retry changed reversal")
		}
		r.Expected = row.Generation
		run(SubmitReport, CleanupPending)
		if err = s.FinishReportMove(ctx, *row.Work, "done"); err != nil {
			t.Fatal(err)
		}
		if run(ReadReport, nil).CancellationPending {
			t.Fatal("completed withdrawal still pending")
		}
		if i == 5 {
			run(SubmitReport, ReactivationLimit)
			break
		}
		if row = run(SubmitReport, nil); row.Generation != r.Expected+1 || row.Remaining != 4-i {
			t.Fatal(row)
		}
	}
}

func TestSpamReportSenderRefCountDeletePurge(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	a, b := makeReq(1), makeReq(2)
	for _, r := range []ReportRequest{a, b} {
		if _, err := s.Report(ctx, r, SubmitReport); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Report(ctx, a, CancelReport); err != nil {
		t.Fatal(err)
	}
	list, err := s.JunkSenders(ctx, a.Actor)
	if err != nil || len(list) != 1 || list[0].Sender != "bob@example.org" {
		t.Fatal(list, err)
	}
	if ok, err := s.JunkSenderMatches(ctx, a.Actor, ""); ok || err != nil {
		t.Fatal("unauthenticated sender match", err)
	}
	if err = s.DeleteJunkSender(ctx, a.Actor, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Report(ctx, b, SubmitReport); err != nil || got.Junk != "removed_by_user" || got.Work != nil {
		t.Fatal(got, err)
	}
	if list, err = s.JunkSenders(ctx, a.Actor); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	if _, err = s.Report(ctx, makeReq(3), SubmitReport); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Report(ctx, makeReq(4), CancelReport); err != nil {
		t.Fatal(err)
	}
	ids := []string{a.Actor}
	if err = s.PurgeUsers(ctx, ids); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, ids); n != 0 || err != nil {
		t.Fatal(n, err)
	}
}

func TestSpamReportColdMeter(t *testing.T) {
	s, makeReq := reportFixture(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan ReportState, 100)
	for i := 1; i <= 100; i++ {
		r := makeReq(i)
		wg.Go(func() {
			<-start
			got, err := s.Report(t.Context(), r, SubmitReport)
			if err != nil {
				t.Error(err)
				return
			}
			results <- got
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var active, overflow int
	for got := range results {
		if got.Work == nil {
			t.Fatal(got)
		}
		if got.Status == "active" && got.Work.Intent != "" {
			active++
		} else if got.Status == "none" && got.Work.Intent == "" {
			overflow++
		}
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM spam_report_intents").Scan(&n); err != nil || n != 50 || active != 50 || overflow != 50 {
		t.Fatal(n, active, overflow, err)
	}
}

func TestSpamReportComplaintPrincipal(t *testing.T) {
	s, _ := reportFixture(t)
	ctx := t.Context()
	for i := range 2 {
		d := DirectDelivery{ID: strings.Repeat(fmt.Sprint(i+1), 48), UserID: "sender", OrgID: "org", Mailbox: "box", Job: "job", Recipient: fmt.Sprintf("alias%d@example.org", i)}
		if err := s.RecordDirectAttempt(ctx, d, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		c := Complaint{Delivery: d.ID, Recipient: "other@example.org", Alias: strings.Repeat("a", 32)}
		if err := s.ReceiveComplaint(ctx, "a", c); !errors.Is(err, ErrDirectFeedback) {
			t.Fatal(err)
		}
		c.Recipient = d.Recipient
		for range 2 {
			if err := s.ReceiveComplaint(ctx, "a", c); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now().Unix()
	if err := s.RecordSESMessage(ctx, "other", "sender", "org", 60, now); err != nil {
		t.Fatal(err)
	}
	if key, _, err := s.EvaluateSESPause(ctx, "sender", "org", now); err != nil || key != "" {
		t.Fatal("one reporter paused sender", key, err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM ses_suppressions WHERE reason='complaint'").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	var count, principals, addresses int
	if err := s.db.QueryRow("SELECT count(*),count(DISTINCT complaint_principal),count(DISTINCT address) FROM ses_events").Scan(&count, &principals, &addresses); err != nil || count != 2 || principals != 1 || addresses != 2 {
		t.Fatal(count, principals, addresses, err)
	}
	if _, err := s.RecordSESEvent(ctx, "provider", "sender", "other", SESComplaint, "second@example.org", now); err != nil {
		t.Fatal(err)
	}
	if key, _, err := s.EvaluateSESPause(ctx, "sender", "org", now); err != nil || key != "sender" {
		t.Fatal("independent complainant did not trip breaker", key, err)
	}
}

func complaintFixture(t *testing.T, s *Store) (int64, Complaint) {
	t.Helper()
	dir := filepath.Join(s.baseDir, "complaints")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	keys := fmt.Sprintf(`{"%d":"%s"}`, now/(30*86400), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := os.WriteFile(filepath.Join(dir, "intent_input.key"), []byte(keys), 0600); err != nil {
		t.Fatal(err)
	}
	input := Complaint{Delivery: strings.Repeat("a", 48), Recipient: "private@example.org", Alias: strings.Repeat("b", 32)}
	return now, input
}

func TestSpamReportDispatcher(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	now, input := complaintFixture(t, s)
	for i := range 12 {
		r := makeReq(i + 1)
		got, err := s.Report(ctx, r, SubmitReport)
		if err != nil {
			t.Fatal(err)
		}
		dest := []string{"a", "b"}[i%2]
		c := complaintClaim{Cell: r.Cell, Actor: r.Actor, Nonce: r.Nonce, Intent: got.Work.Intent, Dest: dest, Created: now}
		ciphertext, err := c.seal(s.baseDir, input)
		if err != nil || strings.Contains(ciphertext, input.Recipient) {
			t.Fatal(err)
		}
		c.Ciphertext = ciphertext
		c.Actor = "another"
		if _, outcome := c.open(s.baseDir); outcome != ComplaintPermanent {
			t.Fatal("capsule opened with wrong actor")
		}
		if _, err = s.db.Exec("UPDATE spam_report_intents SET krotri_state='in_flight',krotri_input_ciphertext=?,krotri_created_at=?,krotri_next_attempt_at=0,krotri_dest_cell=? WHERE intent_id=?", ciphertext, now, dest, c.Intent); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Report(ctx, r, CancelReport); err != nil {
			t.Fatal(err)
		}
	}
	claims, err := s.claimComplaints(ctx, true)
	if err != nil || len(claims) != 8 {
		t.Fatal(len(claims), err)
	}
	if next, err := s.claimComplaints(ctx, true); err != nil || len(next) > 0 {
		t.Fatal("dual leader exceeded capacity", err)
	}
	for _, c := range claims {
		if err = s.finishComplaint(ctx, c, ComplaintTransient); err != nil {
			t.Fatal(err)
		}
		if err = s.finishComplaint(ctx, c, ComplaintSuccess); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.db.Exec("UPDATE spam_report_intents SET krotri_next_attempt_at=0"); err != nil {
		t.Fatal(err)
	}
	if err = s.DispatchComplaints(ctx, s.baseDir, func(ctx context.Context, dest string, c Complaint) ComplaintOutcome {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 40*time.Second || c != input {
			t.Error("dispatch input/deadline")
		}
		return ComplaintTransient
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE spam_report_intents SET krotri_next_attempt_at=0"); err != nil {
		t.Fatal(err)
	}
	if next, err := s.claimComplaints(ctx, true); err != nil || len(next) != 0 {
		t.Fatal("open circuit", err)
	}
	if _, err = s.db.Exec("UPDATE krotri_dest_circuits SET open_until=0"); err != nil {
		t.Fatal(err)
	}
	probes, err := s.claimComplaints(ctx, true)
	if err != nil || len(probes) != 2 || probes[0].Dest == probes[1].Dest {
		t.Fatal("half-open", len(probes), err)
	}
	if next, err := s.claimComplaints(ctx, true); err != nil || len(next) != 0 {
		t.Fatal("second probe", err)
	}
	if err = s.finishComplaint(ctx, probes[0], ComplaintSuccess); err != nil {
		t.Fatal(err)
	}
	if err = s.finishComplaint(ctx, probes[1], ComplaintTransient); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE spam_report_intents SET krotri_created_at=0"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.claimComplaints(ctx, true); err != nil {
		t.Fatal(err)
	}
	var n, done int
	if err = s.db.QueryRow("SELECT count(krotri_input_ciphertext),count(CASE WHEN krotri_state='done' THEN 1 END) FROM spam_report_intents").Scan(&n, &done); err != nil || n != 0 || done != 1 {
		t.Fatal(n, done, err)
	}
}

// Re-sign only the test arrival time so the same mailbox, nonce and key
// exercise the global age check independently of the signature check.
func TestSpamReportExpiredFencePruning(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	r := makeReq(1)
	cancel, err := s.Report(ctx, r, CancelReport)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := os.ReadFile(filepath.Join(r.LocalDir, "local.key"))
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "X-KyPost-Receipt: v=1; p="
	encoded, _, _ := strings.Cut(strings.TrimPrefix(r.Header, prefix), ";")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	offset := 0
	for range 5 {
		offset += 2 + int(binary.BigEndian.Uint16(raw[offset:]))
	}
	binary.BigEndian.PutUint64(raw[offset:], uint64(time.Now().Add(-32*24*time.Hour).Unix()))
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(seed), append([]byte("kypost-receipt-v1\x00"), raw...))
	r.Header = prefix + base64.RawURLEncoding.EncodeToString(raw) + "; s=" + base64.RawURLEncoding.EncodeToString(signature)
	if _, err = s.db.Exec("UPDATE spam_report_cancel_fences SET expires_at=1"); err != nil {
		t.Fatal(err)
	}
	if err = s.PruneReportFences(ctx); err != nil {
		t.Fatal(err)
	}
	if row, err := s.Report(ctx, r, SubmitReport); err != nil || row.Status != "canceled" || row.Work != nil {
		t.Fatal("lost pending fence", row, err)
	}
	if _, err := s.Report(ctx, r, CancelReport); !errors.Is(err, ReceiptExpired) {
		t.Fatal(err)
	}
	if err = s.FinishReportMove(ctx, *cancel.Work, "done"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.PruneReportFences(ctx) }()
	row, err := s.Report(ctx, r, SubmitReport)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if !errors.Is(err, ReceiptExpired) && (err != nil || row.Status != "canceled" || row.Work != nil) {
		t.Fatal(row, err)
	}
	if _, err = s.Report(ctx, r, SubmitReport); !errors.Is(err, ReceiptExpired) {
		t.Fatal(err)
	}
}

func TestSpamReportSenderLimitRollsBack(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	r := makeReq(1)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for i := range 500 {
		if _, err = tx.ExecContext(ctx, "INSERT INTO junk_senders VALUES(?,?,?)", r.Actor, fmt.Sprintf("test-%d@example.org", i), randomReportID()); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Report(ctx, r, SubmitReport); !errors.Is(err, JunkLimit) {
		t.Fatal(err)
	}
	var n int
	if err = s.db.QueryRow("SELECT (SELECT count(*) FROM actor_daily_report_meters)+(SELECT count(*) FROM spam_report_intents)").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	list, err := s.JunkSenders(ctx, r.Actor)
	if err != nil || len(list) != 500 {
		t.Fatal(len(list), err)
	}
	if err = s.DeleteJunkSender(ctx, r.Actor, list[0].ID); err != nil {
		t.Fatal(err)
	}
	for _, req := range []ReportRequest{r, makeReq(2)} {
		if _, err = s.Report(ctx, req, SubmitReport); err != nil {
			t.Fatal(err)
		}
	}
	if list, err = s.JunkSenders(ctx, r.Actor); err != nil || len(list) != 500 {
		t.Fatal(len(list), err)
	}
}

func TestSpamReportPermanentComplaints(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	now, input := complaintFixture(t, s)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(old)
	var calls atomic.Int32
	dispatch := func(result ComplaintOutcome) {
		t.Helper()
		if err := s.DispatchComplaints(ctx, s.baseDir, func(_ context.Context, dest string, c Complaint) ComplaintOutcome {
			if dest != "a" || c != input {
				t.Error("wrong complaint")
			}
			calls.Add(1)
			return result
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 11 {
		r := makeReq(i + 1)
		row, err := s.Report(ctx, r, SubmitReport)
		if err != nil {
			t.Fatal(err)
		}
		c := complaintClaim{Cell: r.Cell, Actor: r.Actor, Nonce: r.Nonce, Intent: row.Work.Intent, Dest: "a", Created: now}
		enc, err := c.seal(s.baseDir, input)
		if err != nil {
			t.Fatal(err)
		}
		switch i {
		case 0, 1, 2:
			enc = "corrupt-" + input.Recipient
		case 3:
			enc, err = c.seal(s.baseDir, Complaint{})
		case 4:
			c.Dest = "b"
			enc, err = c.seal(s.baseDir, input)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec(`UPDATE spam_report_intents SET krotri_state='in_flight',krotri_input_ciphertext=?,krotri_created_at=?,krotri_next_attempt_at=0,krotri_dest_cell='a' WHERE intent_id=?`, enc, now, c.Intent); err != nil {
			t.Fatal(err)
		}
		want := "expired_undelivered"
		if i == 10 {
			dispatch(ComplaintSuccess)
			want = "done"
		} else {
			dispatch(ComplaintPermanent)
		}
		var terminal bool
		if err = s.db.QueryRow(`SELECT krotri_state=? AND krotri_input_ciphertext IS NULL AND krotri_claim_token IS NULL AND krotri_lease_until IS NULL AND krotri_attempts=0 AND NOT EXISTS(SELECT 1 FROM krotri_inflight_leases) AND EXISTS(SELECT 1 FROM krotri_dest_circuits WHERE dest_cell='a' AND consecutive_failures=0 AND open_until=0) FROM spam_report_intents WHERE intent_id=?`, want, c.Intent).Scan(&terminal); err != nil || !terminal {
			t.Fatal(i, terminal, err)
		}
	}
	dispatch(ComplaintSuccess)
	if calls.Load() != 6 {
		t.Fatal("corrupt input sent or terminal row retried", calls.Load())
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 10 {
		t.Fatal("expected ten alerts", len(lines))
	}
	for _, line := range lines {
		var log map[string]any
		if json.Unmarshal([]byte(line), &log) != nil || log["level"] != "ERROR" || log["msg"] != "cell complaint permanently undeliverable" || len(log) != 3 {
			t.Fatal("expected fixed, metadata-free error")
		}
	}
}

func TestSpamReportComplaintProbeFencing(t *testing.T) {
	ctx := t.Context()
	s, makeReq := reportFixture(t)
	now, input := complaintFixture(t, s)
	r := makeReq(1)
	row, err := s.Report(ctx, r, SubmitReport)
	if err != nil {
		t.Fatal(err)
	}
	claim := complaintClaim{Cell: r.Cell, Actor: r.Actor, Nonce: r.Nonce, Intent: row.Work.Intent, Dest: "a", Created: now}
	enc, err := claim.seal(s.baseDir, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE spam_report_intents SET krotri_state='in_flight',krotri_input_ciphertext=?,krotri_created_at=?,krotri_next_attempt_at=0,krotri_dest_cell='a'`, enc, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO krotri_dest_circuits(dest_cell,consecutive_failures) VALUES('a',5)`); err != nil {
		t.Fatal(err)
	}
	if err = s.DispatchComplaints(ctx, t.TempDir(), func(context.Context, string, Complaint) ComplaintOutcome {
		t.Error("missing epoch key sent to peer")
		return ComplaintSuccess
	}); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = s.db.QueryRow(`SELECT consecutive_failures=5 AND open_until=0 AND half_open_probe_token IS NULL AND half_open_probe_until IS NULL FROM krotri_dest_circuits`).Scan(&ready); err != nil || !ready {
		t.Fatal("local outage changed circuit", err)
	}
	if _, err = s.db.Exec("UPDATE spam_report_intents SET krotri_next_attempt_at=0"); err != nil {
		t.Fatal(err)
	}
	claims, err := s.claimComplaints(ctx, true)
	if err != nil || len(claims) != 1 {
		t.Fatal("probe not released", err)
	}
	stale := claims[0]
	stale.Token = "stale"
	if err = s.finishComplaint(ctx, stale, ComplaintPermanent); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT krotri_claim_token=? AND krotri_input_ciphertext=? AND krotri_attempts=1 FROM spam_report_intents`, claims[0].Token, enc).Scan(&ready); err != nil || !ready {
		t.Fatal("stale claim consumed input", err)
	}
	if err = s.finishComplaint(ctx, claims[0], ComplaintPermanent); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT consecutive_failures=5 AND open_until=0 AND half_open_probe_token IS NULL AND half_open_probe_until IS NULL FROM krotri_dest_circuits`).Scan(&ready); err != nil || !ready {
		t.Fatal("permanent rejection changed circuit", err)
	}
}

func TestSpamReportMovesYieldToHealthyMailbox(t *testing.T) {
	ctx := t.Context()
	s, _ := reportFixture(t)
	for i := range 108 {
		key := fmt.Sprintf("%03d", i)
		box := "broken"
		if i >= 105 {
			box = "healthy"
		}
		var err error
		switch i % 3 {
		case 0, 1:
			status, move, undo := "active", "pending", "none"
			if i%3 == 1 {
				status, move, undo = "canceled", "canceled", "pending"
			}
			_, err = s.db.Exec(`INSERT INTO spam_report_intents(cell_id,actor_account_id,nonce,mailbox_id,message_id,receipt_owner_account_id,intent_id,intent_generation,last_active_generation,intent_status,move_state,undo_move_state,junk_state) VALUES('a','actor',?,?,1,'owner',?,2,1,?,?,?,'skipped')`, key, box, key, status, move, undo)
		default:
			_, err = s.db.Exec(`INSERT INTO spam_report_cancel_fences(cell_id,actor_account_id,nonce,mailbox_id,message_id,receipt_owner_account_id,fenced_generation,canceled_at,expires_at,undo_move_state) VALUES('a','actor',?,?,1,'owner',1,0,1,'pending')`, key, box)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{100, 8, 0} {
		moves, err := s.PendingReportMoves(ctx)
		if err != nil || len(moves) != want {
			t.Fatalf("got %d, want %d: %v", len(moves), want, err)
		}
		for _, m := range moves {
			if m.Mailbox == "broken" {
				err = s.DeferReportMove(ctx, m)
			} else {
				if want != 8 {
					t.Fatal("healthy rows should be behind first batch")
				}
				err = s.FinishReportMove(ctx, m, "done")
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var completed int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM spam_report_intents WHERE move_state='done' OR undo_move_state='done')+(SELECT count(*) FROM spam_report_cancel_fences WHERE undo_move_state='done')`).Scan(&completed); err != nil || completed != 3 {
		t.Fatal(completed, err)
	}
}

func TestSpamReportDispatcherDoesNotStarveOtherCells(t *testing.T) {
	ctx := t.Context()
	s, _ := reportFixture(t)
	now, input := complaintFixture(t, s)
	insert := func(i int, dest string, due int64) {
		key := fmt.Sprintf("starve-%s-%02d", dest, i)
		c := complaintClaim{Cell: "a", Actor: "actor", Nonce: key, Intent: key, Dest: dest, Created: now}
		ct, err := c.seal(s.baseDir, input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec(`INSERT INTO spam_report_intents(cell_id,actor_account_id,nonce,mailbox_id,message_id,receipt_owner_account_id,intent_id,intent_generation,last_active_generation,intent_status,move_state,undo_move_state,junk_state,krotri_state,krotri_dest_cell,krotri_input_ciphertext,krotri_created_at,krotri_next_attempt_at) VALUES('a','actor',?,'box',1,'owner',?,1,1,'active','done','none','skipped','in_flight',?,?,?,?)`, key, key, dest, ct, now, due); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 25 {
		insert(i, "cell-a", 1)
	}
	for i := range 4 {
		insert(i, "cell-b", 2)
	}
	claims, err := s.claimComplaints(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, c := range claims {
		counts[c.Dest]++
	}
	if len(claims) != 8 || counts["cell-a"] != 4 || counts["cell-b"] != 4 {
		t.Fatalf("healthy backlog got %v (total %d), want 4 cell-a and 4 cell-b", counts, len(claims))
	}
	if _, err = s.db.Exec(`DELETE FROM krotri_inflight_leases`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE spam_report_intents SET krotri_claim_token=NULL,krotri_lease_until=NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE krotri_dest_circuits SET consecutive_failures=5,open_until=0,half_open_probe_token=NULL,half_open_probe_until=NULL WHERE dest_cell='cell-a'`); err != nil {
		t.Fatal(err)
	}
	probes, err := s.claimComplaints(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	counts = map[string]int{}
	for _, c := range probes {
		counts[c.Dest]++
	}
	if len(probes) != 5 || counts["cell-a"] != 1 || counts["cell-b"] != 4 {
		t.Fatalf("half-open backlog got %v (total %d), want 1 cell-a probe and 4 cell-b", counts, len(probes))
	}
}
