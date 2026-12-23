package mailbox_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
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
			lose, lost := dbbackend.LoseCommitForTest(t)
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
				lose(func() {
					if err := c.other(); err != nil {
						t.Errorf("%s: the other write: %v", c.what, err)
					}
				})
				if err, ran := c.write(), lost(); err == nil || !ran {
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

// Only what is stored is called stored: a commit that failed stays failed.
func TestSettleCommitThatFailed(t *testing.T) {
	dbbackend.RequirePostgres(t)
	failed := errors.New("failed")
	asked := 0
	for _, landed := range []bool{false, true} {
		err := dbbackend.SettleCommit(t.Context(), failed, "1", func(ctx context.Context) (bool, error) {
			if asked++; asked == 1 {
				return false, errors.New("no database yet") // asked again
			}
			return landed, nil
		})
		if landed != (err == nil) || !landed && !errors.Is(err, failed) {
			t.Errorf("landed %v: %v", landed, err)
		}
	}
	if err := dbbackend.SettleCommit(t.Context(), failed, "", func(context.Context) (bool, error) { asked++; return true, nil }); !errors.Is(err, failed) {
		t.Errorf("a transaction that wrote nothing: %v", err)
	}
	if asked != 3 {
		t.Errorf("asked %d times, want 3", asked)
	}
}
