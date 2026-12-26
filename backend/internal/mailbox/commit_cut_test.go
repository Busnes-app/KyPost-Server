package mailbox_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// The database carries a commit out and the connection breaks before it says so. What is stored
// is reported as stored, once, with its body: nothing is deleted, repeated or called failed.
func TestCommitWithoutAnAnswer(t *testing.T) {
	const bodyOrg = "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"
	for _, layout := range []string{"per account", "shared"} {
		t.Run(layout, func(t *testing.T) {
			dbbackend.RequirePostgres(t)
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			arm, cut := dbbackend.CutCommitForTest(t)
			cell := objecttest.Cell()
			objects, _ := objecttest.NewFake(t, true, cell)
			mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
				return objects, mailbox.BodyScope{Cell: cell, Org: bodyOrg}, nil
			})
			t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
			s := cutStore(t, layout)
			cuts := int32(0)
			lost := func(what string, write func() error) {
				t.Helper()
				arm(1)
				err := write()
				if cuts++; cut() != cuts {
					t.Fatalf("%s (%v): %d commits lost their answer, want %d", what, err, cut(), cuts)
				}
				if err != nil {
					t.Errorf("%s is stored and was reported as failed: %v", what, err)
				}
			}
			small, large := msg("small", "body"), msg("large", strings.Repeat("a line of a large body\r\n", mailbox.ObjectThreshold/20))
			for name, raw := range map[string][]byte{"small": small, "large": large} {
				lost(name+" draft", func() error { _, err := s.Append(t.Context(), "Drafts", bytes.NewReader(raw), true); return err })
				lost(name+" delivery", func() error { _, err := s.Import(t.Context(), receipt(name), bytes.NewReader(raw)); return err })
			}
			for folder, want := range map[string]int{"Drafts": 2, "INBOX": 2} {
				list, err := s.List(t.Context(), folder, 0, 10)
				if err != nil || len(list) != want {
					t.Fatalf("%s: %d messages (%v), want %d", folder, len(list), err, want)
				}
				for _, m := range list {
					if raw, err := s.Raw(t.Context(), folder, m.ID); err != nil || !bytes.Equal(raw, small) && !bytes.Equal(raw, large) {
						t.Errorf("%s %d: %d bytes, %v", folder, m.ID, len(raw), err)
					}
				}
			}

			master, id := mailbox.OutboxMaster, mailbox.OutboxTestID
			lost("an outgoing message", func() error { return s.QueueOutbound(t.Context(), master, id, mailbox.OutboxTestJob()) })
			if stored, _, _, err := s.ReadOutbound(t.Context(), master, id); err != nil || len(stored.Deliveries) != 1 {
				t.Fatalf("queued: %+v %v", stored, err)
			}
			var claim string
			lost("a claim to send", func() (err error) {
				_, claim, err = s.ClaimOutbound(t.Context(), master, id, 0, mailbox.OutboxGeneration)
				return err
			})
			if _, _, err := s.ClaimOutbound(t.Context(), master, id, 0, mailbox.OutboxGeneration); !errors.Is(err, mailbox.ErrOutbound) {
				t.Errorf("claimed twice: %v", err)
			}
			if err := s.CompleteOutbound(t.Context(), master, id, 0, claim, nil); err != nil {
				t.Errorf("the claim is no use: %v", err)
			}
		})
	}
}

func cutStore(t *testing.T, layout string) *mailbox.Store {
	t.Helper()
	if layout == "shared" {
		return sharedStore(t, "mbxA")
	}
	s, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner("mbxA"), mailbox.Limits{MessageBytes: 4 << 20, PayloadBytes: 64 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// The commit never happened, and before the writer can ask, another write takes its place: the
// same message under the ID the counter gives out again, or another job under the same ID. What
// is stored then is not this write, which has failed.
func TestLostCommitIsNotAnothersWrite(t *testing.T) {
	for _, layout := range []string{"per account", "shared"} {
		t.Run(layout, func(t *testing.T) {
			dbbackend.RequirePostgres(t)
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
			s := cutStore(t, layout)
			raw := msg("same", "bytes")
			var lostID, otherID int64
			appendTo := func(id *int64, folder string) func() error {
				return func() (err error) { *id, err = s.Append(t.Context(), folder, bytes.NewReader(raw), true); return err }
			}
			deliver := func(id *int64, name string) func() error {
				return func() (err error) { *id, err = s.Import(t.Context(), receipt(name), bytes.NewReader(raw)); return err }
			}
			queue := func(subject string) func() error {
				job := mailbox.OutboxTestJob()
				job.Deliveries[0].Raw = bytes.Replace(job.Deliveries[0].Raw, []byte("\r\n\r\n"), []byte("\r\nX-Test: "+subject+"\r\n\r\n"), 1)
				return func() error {
					return s.QueueOutbound(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID, job)
				}
			}
			for _, c := range []struct {
				what         string
				write, other func() error
			}{
				{"a draft, the same bytes in another folder", appendTo(&lostID, "Drafts"), appendTo(&otherID, "Sent")},
				{"a delivery, the same bytes for another receipt", deliver(&lostID, "one"), deliver(&otherID, "two")},
				{"an outgoing message, another under its ID", queue("one"), queue("two")},
			} {
				interrupt(false, func() {
					if err := c.other(); err != nil {
						t.Errorf("%s: the other write: %v", c.what, err)
					}
				})
				if err, ran := c.write(), interrupted(); err == nil || !ran {
					t.Errorf("%s: reported as stored (%v), message %d, the other's is %d", c.what, ran, lostID, otherID)
				}
			}
			for folder, want := range map[string]int{"Drafts": 0, "Sent": 1, "INBOX": 1} {
				if list, err := s.List(t.Context(), folder, 0, 10); err != nil || len(list) != want {
					t.Errorf("%s: %d messages (%v), want %d", folder, len(list), err, want)
				}
			}
		})
	}
}

// A worker can claim, send and compact a job between its commit and the question what became of
// it. The job is the person's own, however far it got.
func TestQueuedJobAWorkerFinished(t *testing.T) {
	for _, layout := range []string{"per account", "shared"} {
		t.Run(layout, func(t *testing.T) {
			dbbackend.RequirePostgres(t)
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
			s := cutStore(t, layout)
			master, job := mailbox.OutboxMaster, mailbox.OutboxTestJob()
			job.Sent = nil
			for i, finish := range []bool{false, true} { // claimed only; sent and compacted
				id := fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa%d", i)
				interrupt(true, func() {
					_, claim, err := s.ClaimOutbound(t.Context(), master, id, 0, mailbox.OutboxGeneration)
					if err == nil && finish {
						err = s.CompleteOutbound(t.Context(), master, id, 0, claim, nil)
					}
					if err != nil {
						t.Error(err)
					}
				})
				if err, ran := s.QueueOutbound(t.Context(), master, id, job), interrupted(); err != nil || !ran {
					t.Errorf("sent %v: queued, and reported as %v (%v)", finish, err, ran)
				}
				_, statuses, _, err := s.ReadOutbound(t.Context(), master, id)
				if want := map[bool]string{false: "submitting", true: "accepted"}[finish]; err != nil || len(statuses) != 1 || statuses[0].State != want {
					t.Errorf("sent %v: %+v %v", finish, statuses, err)
				}
			}
		})
	}
}

// The person's other window can move a message between its commit and the question what became of
// it: its row is no longer where it was written, and it is stored all the same.
func TestStoredMessageMovedMeanwhile(t *testing.T) {
	for _, layout := range []string{"per account", "shared"} {
		t.Run(layout, func(t *testing.T) {
			dbbackend.RequirePostgres(t)
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
			s := cutStore(t, layout)
			for _, folder := range []string{"Drafts", "Sent"} {
				interrupt(true, func() {
					list, err := s.List(t.Context(), folder, 0, 10)
					if err != nil || len(list) != 1 {
						t.Errorf("%s: %d messages (%v)", folder, len(list), err)
						return
					}
					if err := s.Move(t.Context(), folder, list[0].ID, "Archive"); err != nil {
						t.Error(err)
					}
				})
				_, err := s.Append(t.Context(), folder, bytes.NewReader(msg(folder, "body")), true)
				if ran := interrupted(); err != nil || !ran {
					t.Errorf("%s: stored, moved, and reported as %v (%v)", folder, err, ran)
				}
			}
			if list, err := s.List(t.Context(), "Archive", 0, 10); err != nil || len(list) != 2 {
				t.Errorf("%d messages (%v), want 2", len(list), err)
			}
		})
	}
}

// The same for a write that ran for longer than its first mark may be old.
func TestLongWriteWithoutAnAnswer(t *testing.T) {
	for _, layout := range []string{"per account", "shared"} {
		t.Run(layout, func(t *testing.T) {
			dbbackend.RequirePostgres(t)
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			arm, cut := dbbackend.CutCommitForTest(t)
			s := cutStore(t, layout)
			defer pgdialect.MarkFreshForTest(0)()
			arm(1)
			if _, err := s.Append(t.Context(), "Drafts", bytes.NewReader(msg("long", "body")), true); err != nil || cut() != 1 {
				t.Errorf("stored, and reported as %v (%d)", err, cut())
			}
		})
	}
}

// An attempt after which nothing was sent doesn't count: however often the sender check fails,
// the delivery keeps its six tries at the relay, and what it had before.
func TestReleasedAttemptsDoNotCount(t *testing.T) {
	layouts := []string{"per account"}
	if dbbackend.Postgres() {
		layouts = append(layouts, "shared")
	}
	for _, layout := range layouts {
		t.Run(layout, func(t *testing.T) {
			if layout == "shared" {
				sharedv2test.Setup(t)
			}
			s := cutStore(t, layout)
			master, id, job := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxTestJob()
			job.Sent = nil
			if err := s.QueueOutbound(t.Context(), master, id, job); err != nil {
				t.Fatal(err)
			}
			check := func(state string, attempts int) {
				t.Helper()
				_, statuses, _, err := s.ReadOutbound(t.Context(), master, id)
				if err != nil || statuses[0].State != state || statuses[0].Attempts != attempts {
					t.Fatalf("%+v %v, want %s after %d", statuses, err, state, attempts)
				}
			}
			claim := func() string {
				t.Helper()
				mailbox.DueNowForTest(t, s, id)
				_, claim, err := s.ClaimOutbound(t.Context(), master, id, 0, mailbox.OutboxGeneration)
				if err != nil {
					t.Fatal(err)
				}
				return claim
			}
			for range 7 {
				held := claim()
				if err := s.ReleaseOutbound(t.Context(), id, 0, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"); err != nil {
					t.Fatal(err)
				}
				check("submitting", 1) // another claim's release changes nothing
				for range 2 {
					if err := s.ReleaseOutbound(t.Context(), id, 0, held); err != nil {
						t.Fatal(err)
					}
					check("queued", 0)
				}
			}
			if err := s.CompleteOutbound(t.Context(), master, id, 0, claim(), &textproto.Error{Code: 451}); err != nil {
				t.Fatal(err)
			}
			check("retryable", 1)
			if err := s.ReleaseOutbound(t.Context(), id, 0, claim()); err != nil {
				t.Fatal(err)
			}
			check("retryable", 1)
			if err := s.CompleteOutbound(t.Context(), master, id, 0, claim(), nil); err != nil {
				t.Fatal(err)
			}
			check("accepted", 2)
		})
	}
}

// A delivery held by an attempt can't be returned to its sender; one that was given back can,
// and giving it back again later doesn't bring it back.
func TestReleasedDeliveryCanBeReturned(t *testing.T) {
	layouts := []string{"per account"}
	if dbbackend.Postgres() {
		layouts = append(layouts, "shared")
	}
	for _, layout := range layouts {
		for _, tried := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, tried before %v", layout, tried), func(t *testing.T) {
				if layout == "shared" {
					sharedv2test.Setup(t)
				}
				s := cutStore(t, layout)
				master, id, job := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxTestJob()
				job.Sent = nil
				if err := s.QueueOutbound(t.Context(), master, id, job); err != nil {
					t.Fatal(err)
				}
				claim := func() string {
					t.Helper()
					mailbox.DueNowForTest(t, s, id)
					_, claim, err := s.ClaimOutbound(t.Context(), master, id, 0, mailbox.OutboxGeneration)
					if err != nil {
						t.Fatal(err)
					}
					return claim
				}
				if tried {
					if err := s.CompleteOutbound(t.Context(), master, id, 0, claim(), &textproto.Error{Code: 451}); err != nil {
						t.Fatal(err)
					}
				}
				told := 0
				held := claim()
				for _, want := range []string{"submitting", "failed", "failed"} {
					err := s.ReturnOutbound(t.Context(), master, id, []int{0}, time.Now(), func(mailbox.OutboundJob, mailbox.Returned) []byte {
						told++
						return []byte("From: alice@example.test\r\nTo: alice@example.test\r\nSubject: returned\r\nDate: Tue, 22 Dec 2026 11:00:00 +0000\r\n\r\nx\r\n")
					})
					if err != nil {
						t.Fatal(err)
					}
					_, statuses, _, err := s.ReadOutbound(t.Context(), master, id)
					if err != nil || statuses[0].State != want {
						t.Fatalf("%+v %v, want %s", statuses, err, want)
					}
					if err := s.ReleaseOutbound(t.Context(), id, 0, held); err != nil {
						t.Fatal(err)
					}
				}
				if told != 1 {
					t.Errorf("told %d times", told)
				}
			})
		}
	}
}
