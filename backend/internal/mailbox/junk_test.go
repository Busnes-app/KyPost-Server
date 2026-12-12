package mailbox

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
)

func TestReportJunkOverflowAndTombstone(t *testing.T) {
	ctx := t.Context()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	for _, prior := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			for _, other := range []bool{false, true} {
				if other && !shared {
					continue
				}
				for _, undoFirst := range []bool{false, true} {
					t.Run(fmt.Sprintf("prior=%v/shared=%v/other=%v/undoFirst=%v", prior, shared, other, undoFirst), func(t *testing.T) {
						id, err := s.Append(ctx, "INBOX", bytes.NewReader(testRaw), false)
						must(t, err)
						actor := "alice"
						if shared {
							actor = "member"
						}
						move := func(m JunkChange) string {
							m.Message = id
							result, err := s.ApplyJunk(ctx, m)
							must(t, err)
							return result
						}
						old := JunkChange{Actor: actor, Nonce: "n", Intent: "report", Generation: 1}
						undo := JunkChange{Actor: actor, Nonce: "n", Generation: 1, Undo: true, MoveFolder: true}
						if prior {
							move(old)
							undo.Intent, undo.LastActive, undo.Generation = "report", 1, 2
							move(undo)
							undo.Generation++
						}
						if other {
							move(JunkChange{Actor: "owner", Nonce: "n", Intent: "other", Generation: 1})
						}
						overflow := JunkChange{Actor: actor, Nonce: "n", Generation: undo.Generation - 1}
						if undoFirst {
							move(undo)
							if move(overflow) != "canceled" {
								t.Fatal("late overflow")
							}
						} else {
							move(overflow)
							move(undo)
						}
						if prior && move(old) != "canceled" {
							t.Fatal("old move")
						}
						folder := "INBOX"
						if other {
							folder = "Junk"
						}
						_, err = s.Raw(ctx, folder, id)
						must(t, err)
						old.Generation = undo.Generation + 1
						move(old)
						_, err = s.Raw(ctx, "Junk", id)
						must(t, err)
						undo.LastActive, undo.Generation, undo.Intent, undo.MoveFolder = old.Generation, old.Generation+1, old.Intent, false
						move(undo)
						_, err = s.Raw(ctx, "Junk", id)
						must(t, err)
					})
				}
			}
		}
	}
}

func TestReportJunkDelegatedMove(t *testing.T) {
	ctx := t.Context()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	id, err := s.Append(ctx, "INBOX", bytes.NewReader(testRaw), false)
	must(t, err)
	if err = s.MoveSharedJunk(ctx, "actor", s.MessageReferenceGeneration(), id, 0, false); err == nil {
		t.Fatal("move without read grant")
	}
	_, err = s.db.Exec("INSERT INTO shared_reads VALUES(?,?)", "actor", id)
	must(t, err)
	move := func(folder string) func() error {
		rev, err := s.SharedJunkRevision(ctx, "actor", folder, id)
		must(t, err)
		return func() error {
			return s.MoveSharedJunk(ctx, "actor", s.MessageReferenceGeneration(), id, rev, folder == "Junk")
		}
	}
	stale := move("INBOX")
	must(t, stale())
	must(t, move("Junk")())
	if stale() == nil {
		t.Fatal("replayed old move after a later Inbox move")
	}
	if _, err = s.Raw(ctx, "INBOX", id); err != nil {
		t.Fatal(err)
	}
	_, err = s.ApplyJunk(ctx, JunkChange{Message: id, Intent: "other", Generation: 1})
	must(t, err)
	if err = move("Junk")(); err == nil {
		t.Fatal("moved despite active report")
	}
}
