package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
)

// The checks here run on the SQLite layout below and on the shared PostgreSQL
// layout from shared_outbox_test.go; age makes a job look days older.

func ownCopyJob() OutboundJob {
	job := outboxTestJob()
	job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Secret plans\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nThe plan is on.\r\n")
	return job
}

func acceptedOwnCopy(t *testing.T, s *Store, job OutboundJob) {
	t.Helper()
	ctx := context.Background()
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	t.Cleanup(func() { ownCopyRetries.Delete(s.namespace + "/" + outboxTestID) })
}

// CheckNoticeWaitsForRoom: the copy cannot be sealed for a week and the org's pool
// is full. The content goes, the obligation to tell the account stays, with growing
// pauses; once there is room exactly one notice arrives.
func CheckNoticeWaitsForRoom(t *testing.T, s *Store, age func(days int)) {
	t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if IsOwnCopy(ctx) {
			return nil, nil, nil, ErrOwnCopyUnsealable
		}
		return raw, nil, func() {}, nil
	}))
	ctx := context.Background()
	job := ownCopyJob()
	acceptedOwnCopy(t, s, job)
	full := true
	SetPoolCheck(func(context.Context, Owner, int64) error {
		if full {
			return ErrPoolFull
		}
		return nil
	})
	t.Cleanup(func() { SetPoolCheck(nil) })
	age(8)
	pause := ownCopyRetry{}
	for attempt := range 4 {
		if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrCapacity) || errors.Is(err, ErrOwnCopyNotKept) {
			t.Fatalf("attempt %d with a full pool: %v", attempt, err)
		}
		r, ok := ownCopyRetries.Load(s.namespace + "/" + outboxTestID)
		if !ok || r.(ownCopyRetry).wait <= pause.wait {
			t.Fatalf("attempt %d: the pause did not grow: %+v after %+v", attempt, r, pause)
		}
		pause = r.(ownCopyRetry)
		if ownCopyDue(s.namespace, outboxTestID) {
			t.Fatal("no pause")
		}
		kept, _, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
		must(t, err)
		if len(kept.Sent) != 0 || slices.ContainsFunc(kept.Deliveries, func(d OutboundDelivery) bool { return len(d.Raw) != 0 }) || !kept.NoticeOwed() {
			t.Fatalf("after a week: %d bytes of the copy, notice owed %v", len(kept.Sent), kept.NoticeOwed())
		}
		if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
			t.Fatalf("the notice is no longer pending: %v %v", pending, err)
		}
		ownCopyRetries.Store(s.namespace+"/"+outboxTestID, ownCopyRetry{wait: pause.wait}) // the pause passes
	}
	// The original job is still recognised, a different one still refused.
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	other := ownCopyJob()
	other.Sent = append(other.Sent, "changed"...)
	if err := s.QueueOutbound(ctx, outboxMaster, outboxTestID, other); !errors.Is(err, ErrConflict) {
		t.Fatalf("another job under the same ID: %v", err)
	}
	if inbox, err := s.List(ctx, "INBOX", 0, 10); err != nil || len(inbox) != 0 {
		t.Fatalf("a notice without room: %v %v", inbox, err)
	}

	full = false
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrOwnCopyNotKept) {
		t.Fatalf("with room: %v", err)
	}
	for range 2 { // nothing is left to tell
		if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); err == nil {
			t.Fatal("filed a copy that is gone")
		}
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("still pending once told: %v %v", pending, err)
	}
	inbox, err := s.List(ctx, "INBOX", 0, 10)
	must(t, err)
	if len(inbox) != 1 || inbox[0].Seen || !slices.Equal(inbox[0].Labels, []string{"$KyPostNotice"}) {
		t.Fatalf("Inbox = %+v, want exactly one unread notice with the server's mark", inbox)
	}
	if notice := noticeText(t, s, inbox[0].ID); !bytes.Contains([]byte(notice), []byte("visible@outside.test on Tue, 22 Dec 2026")) || bytes.Contains([]byte(notice), []byte("Secret plans")) {
		t.Fatalf("notice: %s", notice)
	}
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
}

// CheckFilingMarksPoolDirty: the pool had room for the plain copy only when the job
// was queued. Filing asks it for the rest, and before the message commits a storage
// report counts the org and forgets what it had handed out. Filing must then mark
// the org dirty, so that the next report sees the larger copy before anybody else
// is given the same room.
func CheckFilingMarksPoolDirty(t *testing.T, s *Store, stored func() int64) {
	ctx := context.Background()
	pool := struct{ size, reported, granted int64 }{}
	dirty := false
	report := func() { pool.reported, pool.granted, dirty = stored(), 0, false }
	SetPoolCheck(func(_ context.Context, _ Owner, add int64) error {
		if dirty {
			report()
		}
		if pool.reported+pool.granted+add > pool.size {
			return ErrPoolFull
		}
		pool.granted += add
		return nil
	})
	SetPoolCommit(func(context.Context, Owner) { dirty = true })
	t.Cleanup(func() { SetPoolCheck(nil); SetPoolCommit(nil) })
	reported := false
	t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if !IsOwnCopy(ctx) {
			return raw, nil, func() {}, nil
		}
		report() // between copyRoom and the commit
		reported = true
		return append(bytes.Clone(raw), bytes.Repeat([]byte("sealed\r\n"), 4096)...), nil, func() {}, nil
	}))
	report()
	job := ownCopyJob()
	_, sealed, err := s.sealOutbound(outboxMaster, outboxTestID, job)
	must(t, err)
	pool.size = pool.reported + int64(len(sealed)+len(job.Sent)) // the plain copy, not its sealed bound
	acceptedOwnCopy(t, s, job)
	pool.size += 80 << 10 // room appears before filing
	report()
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); err != nil {
		t.Fatal(err)
	}
	if !reported || stored() <= int64(len(job.Sent)) {
		t.Fatal("test setup: the copy should have grown past a report")
	}
	free := pool.size - stored()
	if err := s.checkPool(ctx, free+1, false); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("another writer was given room the filed copy already uses: %v", err)
	}
	must(t, s.checkPool(ctx, free, false))
}

// CheckOwnCopiesGrantMembersNothing: members' keys are in the seal of a shared
// mailbox, but the owner's drafts and Sent copies, saved, filed or imported, stay out
// of what members list and read.
func CheckOwnCopiesGrantMembersNothing(t *testing.T, s *Store) {
	t.Cleanup(InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		return append(bytes.Clone(raw), "sealed\r\n"...), []string{"member-1"}, func() {}, nil
	}))
	ctx := context.Background()
	acceptedOwnCopy(t, s, ownCopyJob())
	_, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
	must(t, err)
	for _, folder := range []string{"Sent", "Drafts"} {
		_, err := s.Append(ctx, folder, bytes.NewReader(ownCopyJob().Sent), folder == "Drafts")
		must(t, err)
		_, err = s.append(ctx, folder, bytes.NewReader(testRaw), "", "", "", false, &ImportMeta{})
		must(t, err)
	}
	stored := 0
	for _, folder := range []string{"Sent", "Drafts"} {
		copies, err := s.List(ctx, folder, 0, 10)
		must(t, err)
		stored += len(copies)
		if shared, err := s.ListShared(ctx, "member-1", folder, 0, 10); err != nil || len(shared) != 0 {
			t.Fatalf("a member lists %d of the owner's copies in %s (%v)", len(shared), folder, err)
		}
		for _, m := range copies {
			if _, err := s.RawShared(ctx, "member-1", folder, m.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a member reads the owner's copy %d in %s: %v", m.ID, folder, err)
			}
		}
	}
	if stored != 5 {
		t.Fatalf("test setup: %d copies stored, want 5", stored)
	}
	if folders, err := s.SharedFolders(ctx, "member-1"); err != nil || len(folders) != 0 {
		t.Fatalf("a member sees %v (%v)", folders, err)
	}
	_, err = s.Import(ctx, testReceipt("received"), bytes.NewReader(testRaw))
	must(t, err)
	if folders, err := s.SharedFolders(ctx, "member-1"); err != nil || !slices.Equal(folders, []string{"INBOX"}) {
		t.Fatalf("test setup: a member should see received mail, sees %v (%v)", folders, err)
	}
}

// CheckKeyHeldUntilCommitted: an account without a key keeps its own copies as they
// are, so no key may be set up between that decision and the commit: the hold ends
// only once the copy is stored, small or too large to seal whole, saved or filed.
// stored counts a folder's messages as another connection sees them.
func CheckKeyHeldUntilCommitted(t *testing.T, s *Store, stored func(folder string) int) {
	holds := 0
	var early []string
	want := map[string]int{}
	folder := "Drafts"
	t.Cleanup(InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		holds++
		return raw, nil, func() {
			holds--
			if n := stored(folder); n != want[folder] {
				early = append(early, fmt.Sprintf("%s: %d stored, want %d", folder, n, want[folder]))
			}
		}, nil
	}))
	ctx := context.Background()
	large := padTo(t, int(s.limits.MessageBytes)-4096)
	if len(large) <= largeSealBytes || OwnCopyFits(len(large), s.limits.MessageBytes) {
		t.Fatal("test setup: the copy should be too large to seal whole")
	}
	for name, raw := range map[string][]byte{"small": ownCopyJob().Sent, "large": large} {
		folder = "Drafts"
		want[folder]++
		_, err := s.Append(ctx, folder, bytes.NewReader(raw), true)
		must(t, err)
		folder = "Sent"
		want[folder]++
		job := ownCopyJob()
		job.Sent = raw
		id := map[string]string{"small": outboxTestID, "large": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}[name]
		must(t, s.QueueOutbound(ctx, outboxMaster, id, job))
		_, claim, err := s.ClaimOutbound(ctx, outboxMaster, id, 0, outboxGeneration)
		must(t, err)
		must(t, s.CompleteOutbound(ctx, outboxMaster, id, 0, claim, nil))
		_, err = s.FileOutboundSent(ctx, outboxMaster, id)
		must(t, err)
		if len(early) != 0 || holds != 0 {
			t.Fatalf("%s: the key hold ended before the commit (%q), %d holds left", name, early, holds)
		}
	}
}

func TestOwnCopyLayouts(t *testing.T) {
	open := func(t *testing.T) *Store {
		return openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	}
	t.Run("notice waits for room", func(t *testing.T) {
		s := open(t)
		CheckNoticeWaitsForRoom(t, s, func(days int) {
			_, err := s.db.Exec("UPDATE outbox SET created_at=created_at-?", days*86400)
			must(t, err)
		})
	})
	t.Run("filing marks the pool dirty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "mailbox")
		s := openTest(t, dir, testOwner, testLimits)
		reporter := openTest(t, dir, testOwner, testLimits) // reads while s holds its transaction
		CheckFilingMarksPoolDirty(t, s, func() int64 { return outboxUsage(t, reporter) })
	})
	t.Run("key held until committed", func(t *testing.T) {
		dir, large := filepath.Join(t.TempDir(), "mailbox"), Limits{MessageBytes: 12 << 20, PayloadBytes: 128 << 20, Records: 20000}
		reader := openTest(t, dir, testOwner, large)
		CheckKeyHeldUntilCommitted(t, openTest(t, dir, testOwner, large), func(folder string) int {
			messages, err := reader.List(context.Background(), folder, 0, 10)
			must(t, err)
			return len(messages)
		})
	})
	t.Run("members get no grant", func(t *testing.T) { CheckOwnCopiesGrantMembersNothing(t, open(t)) })
}
