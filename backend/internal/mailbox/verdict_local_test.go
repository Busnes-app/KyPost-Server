package mailbox

import (
	"bytes"
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestSortLocalPanicRecoversAndFallsBack(t *testing.T) {
	t.Cleanup(InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		panic("boom")
	}))
	v, ok := SortLocal(t.Context(), Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}, []byte("From: a@b.test\r\n\r\nhi\r\n"))
	if ok || v.Label != "" || len(v.Labels) != 0 {
		t.Fatalf("panicking local sorter returned verdict=%+v ok=%v; want zero, false", v, ok)
	}
}

// 50 recipients under a single whole-send budget: once the shared budget is
// spent, remaining recipients skip sorting immediately and fall back unlabelled
// instead of paying LocalSortTimeout per recipient.
func TestSortLocalWholeSendBudget50RecipientsSlowRules(t *testing.T) {
	orig := LocalSortTimeout
	LocalSortTimeout = 60 * time.Millisecond
	t.Cleanup(func() { LocalSortTimeout = orig })

	var calls atomic.Int32
	t.Cleanup(InstallLocalSorter(func(ctx context.Context, _ Owner, _ []byte) (Verdict, bool) {
		calls.Add(1)
		timer := time.NewTimer(20 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return Verdict{Label: "Primary", Labels: []string{"Primary"}}, true
		case <-ctx.Done():
			return Verdict{}, false
		}
	}))

	sendCtx := WithLocalSortBudget(t.Context())
	raw := []byte("From: a@b.test\r\n\r\nhi\r\n")
	start := time.Now()
	sorted, unlabelled := 0, 0
	for i := range 50 {
		owner := Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}
		if v, ok := SortLocal(sendCtx, owner, raw); ok {
			if v.Label != "Primary" {
				t.Fatalf("recipient %d: got label %q, want Primary", i, v.Label)
			}
			sorted++
		} else {
			unlabelled++
		}
	}
	elapsed := time.Since(start)
	if sorted < 1 || unlabelled < 35 {
		t.Fatalf("50 slow recipients: sorted=%d unlabelled=%d (calls=%d); want early recipients sorted and remainder unlabelled", sorted, unlabelled, calls.Load())
	}
	if calls.Load() > 20 {
		t.Fatalf("sorter invoked %d times for 50 recipients after shared budget spent; want early cutoff", calls.Load())
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("50 recipients took %s; want bounded by single whole-send budget %s", elapsed, LocalSortTimeout)
	}
}

// A sorter that ignores ctx.Done() must not leave an abandoned goroutine holding
// a connection, lock, or tenant scope after SortLocal returns; its late verdict
// is discarded and subsequent recipients in the same send skip sorting.
func TestSortLocalIgnoringCancellationNoLeakedGoroutine(t *testing.T) {
	orig := LocalSortTimeout
	LocalSortTimeout = 25 * time.Millisecond
	t.Cleanup(func() { LocalSortTimeout = orig })

	var inFlight atomic.Int32
	var calls atomic.Int32
	t.Cleanup(InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		calls.Add(1)
		inFlight.Add(1)
		defer inFlight.Add(-1)
		time.Sleep(60 * time.Millisecond) // deliberately ignores ctx.Done()
		return Verdict{Label: "Primary", Labels: []string{"Primary"}}, true
	}))

	sendCtx := WithLocalSortBudget(t.Context())
	owner := Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}
	raw := []byte("From: a@b.test\r\n\r\nhi\r\n")

	v, ok := SortLocal(sendCtx, owner, raw)
	if ok || v.Label != "" {
		t.Fatalf("sorter ignoring cancellation returned verdict=%+v ok=%v; want zero, false", v, ok)
	}
	if got := inFlight.Load(); got != 0 {
		t.Fatalf("abandoned sorter still running after SortLocal returned: inFlight=%d", got)
	}
	// Remaining 49 recipients in the same send must immediately see the spent
	// budget without invoking the misbehaving sorter again.
	for range 49 {
		if v2, ok2 := SortLocal(sendCtx, owner, raw); ok2 || v2.Label != "" {
			t.Fatalf("post-budget recipient returned verdict=%+v ok=%v; want zero, false", v2, ok2)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("sorter called %d times after budget expired; want 1", calls.Load())
	}
}

// If writing the optional label or import verdict fails during a same-cell local
// delivery, delivery must NOT fail: the savepoint rolls back only the partial
// verdict writes and stores the message cleanly unlabelled in INBOX for the poller.
func TestLocalImportFailingVerdictWriteStillStoresUnlabelled(t *testing.T) {
	ctx := t.Context()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	client, err := NewClient(s, "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}

	prev := applyVerdictTestHook
	applyVerdictTestHook = func(_ context.Context, exec func(string) error) error {
		// Execute a real failing SQL statement inside applyVerdictTx AFTER
		// ensureLabelTx and UPDATE messages have already run, verifying both
		// SQLite and PostgreSQL subtransaction rollback cleanly recover.
		return exec("INSERT INTO nonexistent_verdict_fail_table VALUES (1)")
	}
	t.Cleanup(func() { applyVerdictTestHook = prev })

	verdict := Verdict{
		Folder: "Archive",
		Seen:   true,
		Label:  "Primary",
		Labels: []string{"Primary"},
		Detail: "sorted at import",
	}
	id, err := s.Import(
		WithVerdicts(ctx, map[Owner]Verdict{testOwner: verdict}),
		Receipt{
			Gateway:    LocalDeliveryGateway,
			Delivery:   "fail-verdict:0",
			Sender:     "sender@example.test",
			Recipients: []Recipient{{Address: "alice@example.test", Generation: 1}},
		},
		bytes.NewReader(testRaw),
	)
	if err != nil {
		t.Fatalf("local delivery failed when verdict write failed: %v", err)
	}

	inbox, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 || inbox[0].ID != id {
		t.Fatalf("INBOX after failed verdict write = %+v, err=%v; want message %d in INBOX", inbox, err, id)
	}
	if inbox[0].Seen || len(inbox[0].Labels) != 0 {
		t.Fatalf("partial verdict leaked onto stored message: seen=%v labels=%v", inbox[0].Seen, inbox[0].Labels)
	}
	if _, hasVerdict, err := client.ImportVerdict(ctx, id); err != nil || hasVerdict {
		t.Fatalf("unexpected import verdict after rollback: has=%v err=%v", hasVerdict, err)
	}
	if hasReceipt, err := s.HasReceipt(ctx, LocalDeliveryGateway, "fail-verdict:0"); err != nil || !hasReceipt {
		t.Fatalf("local receipt missing: has=%v err=%v", hasReceipt, err)
	}
}

func TestSortLocalPrefersLocalAndFallsBackToGeneralSorter(t *testing.T) {
	owner := Owner{Issuer: "https://id.example.test", Subject: "s", Mailbox: "m"}
	raw := []byte("From: a@b.test\r\n\r\nhi\r\n")

	removeGeneral := InstallSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		return Verdict{Label: "General", Labels: []string{"General"}}, true
	})
	defer removeGeneral()

	v, ok := SortLocal(t.Context(), owner, raw)
	if !ok || v.Label != "General" {
		t.Fatalf("fallback to general sorter: verdict=%+v ok=%v; want General", v, ok)
	}

	removeLocal := InstallLocalSorter(func(context.Context, Owner, []byte) (Verdict, bool) {
		return Verdict{Label: "Local", Labels: []string{"Local"}}, true
	})
	defer removeLocal()

	v, ok = SortLocal(t.Context(), owner, raw)
	if !ok || v.Label != "Local" {
		t.Fatalf("local sorter precedence: verdict=%+v ok=%v; want Local", v, ok)
	}
}

// FiledImportVerdicts reads the persisted plaintext/encrypted flag from
// import_verdicts without touching or re-parsing m.raw, fails closed on
// encrypted/legacy/spoofed rows, and never leaks the internal tag in Detail.
func TestFiledImportVerdictsReadsFlagWithoutParsingRaw(t *testing.T) {
	ctx := t.Context()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	client, err := NewClient(s, "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}

	importFiled := func(delivery, subject string, v Verdict) int64 {
		raw := []byte("From: sender@example.test\r\nTo: alice@example.test\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nhello\r\n")
		id, err := s.Import(
			WithVerdicts(ctx, map[Owner]Verdict{testOwner: v}),
			Receipt{
				Gateway:    LocalDeliveryGateway,
				Delivery:   delivery,
				Sender:     "sender@example.test",
				Recipients: []Recipient{{Address: "alice@example.test", Generation: 1}},
			},
			bytes.NewReader(raw),
		)
		if err != nil {
			t.Fatalf("Import(%s): %v", delivery, err)
		}
		return id
	}

	plainID := importFiled("filed-plain:0", "Plain Subject", Verdict{
		Folder:    "Archive",
		Label:     "Primary",
		Labels:    []string{"Primary"},
		Detail:    "sorted at import",
		Plaintext: true,
	})
	encID := importFiled("filed-enc:0", "Encrypted Subject", Verdict{
		Folder:    "Archive",
		Label:     "Primary",
		Labels:    []string{"Primary"},
		Detail:    "message is encrypted; sorted at import",
		Plaintext: false,
	})
	spoofID := importFiled("filed-spoof:0", "Spoofed Subject", Verdict{
		Folder:    "Archive",
		Label:     "Primary",
		Labels:    []string{"Primary"},
		Detail:    plainVerdictTag + "spoofed detail",
		Plaintext: false,
	})

	// Overwrite m.raw with bytes ParseRawContent would reject as malformed MIME:
	// FiledImportVerdicts must NOT read or parse m.raw.
	if _, err := s.db.ExecContext(ctx, "UPDATE messages SET raw=? WHERE id IN (?,?,?)", []byte("not-valid-mime-no-headers"), plainID, encID, spoofID); err != nil {
		t.Fatalf("corrupt raw: %v", err)
	}

	filed, err := client.FiledImportVerdicts(ctx)
	if err != nil {
		t.Fatalf("FiledImportVerdicts: %v", err)
	}
	byID := map[int64]ImportVerdict{}
	for _, v := range filed {
		byID[v.ID] = v
	}
	if len(byID) != 3 {
		t.Fatalf("filed verdicts = %+v; want 3", filed)
	}

	pv := byID[plainID]
	if pv.PGPEncrypted || pv.Subject != "Plain Subject" || pv.SentTo != "alice@example.test" || pv.Detail != "sorted at import" {
		t.Fatalf("plain filed verdict = %+v; want PGPEncrypted=false, Subject=Plain Subject, SentTo=alice@example.test, clean Detail", pv)
	}
	ev := byID[encID]
	if !ev.PGPEncrypted || ev.Subject != "" || ev.SentTo != "" || ev.Detail != "message is encrypted; sorted at import" {
		t.Fatalf("encrypted filed verdict = %+v; want PGPEncrypted=true, empty metadata", ev)
	}
	sv := byID[spoofID]
	if !sv.PGPEncrypted || sv.Subject != "" || sv.SentTo != "" || sv.Detail != "spoofed detail" {
		t.Fatalf("spoofed filed verdict = %+v; want fail-closed PGPEncrypted=true, stripped tag", sv)
	}
}
