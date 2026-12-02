package imap

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func twentyUIDs() ([]string, string) {
	ids := make([]string, 20)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
	}
	return ids, strings.Join(ids, ",")
}

// n1202: deleting 20 messages sent a SELECT and a UID MOVE per message. Each
// action on a batch is now one command per UID set, after one SELECT.
func TestApplyInboxActionsOneCommandPerSet(t *testing.T) {
	quietRetries(t, 0)
	ids, set := twentyUIDs()
	year := strconv.Itoa(time.Now().Year())
	cases := []struct {
		action, mailbox string
		want            []string // every UID command, in order
	}{
		{"delete", "INBOX", []string{`UID MOVE ` + set + ` "Trash"`}},
		{"spam", "INBOX", []string{`UID MOVE ` + set + ` "Junk"`}},
		{"read", "INBOX", []string{`UID STORE ` + set + ` +FLAGS (\Seen)`}},
		{"unflag", "INBOX", []string{`UID STORE ` + set + ` -FLAGS (\Flagged)`}},
		{"archive", "INBOX", []string{`UID FETCH ` + set + ` ALL`, `UID MOVE ` + set + ` "Archive/` + year + `"`}},
		{"delete", "Trash", []string{`UID STORE ` + set + ` +FLAGS (\Deleted)`, `UID EXPUNGE ` + set}},
	}
	for _, tc := range cases {
		t.Run(tc.action+"-"+tc.mailbox, func(t *testing.T) {
			server := newFakeIMAPServer(t, "/", true, []fakeFolder{
				{name: "INBOX"}, {name: "Trash", attrs: `\Trash`}, {name: "Junk", attrs: `\Junk`}, {name: "Archive", attrs: `\Archive`},
			})
			// Start read-only and let the server reject writes until the client
			// sends SELECT. Exec's buildResponse flag cannot change selection.
			var readOnly atomic.Bool
			server.commandHook = func(tag, command string) (string, bool) {
				switch firstWord(command) {
				case "EXAMINE":
					readOnly.Store(true)
					return strings.Replace(server.respond(tag, command), "[READ-WRITE]", "[READ-ONLY]", 1), true
				case "SELECT":
					readOnly.Store(false)
				case "UID":
					if readOnly.Load() && !strings.HasPrefix(command, "UID FETCH ") {
						return tag + " NO [READ-ONLY] Select the mailbox read-write first\r\n", true
					}
				}
				return "", false
			}
			client := server.client("INBOX")
			d, err := client.ensureConnectedLocked()
			if err != nil {
				t.Fatal(err)
			}
			if err := d.ExamineFolder(tc.mailbox); err != nil {
				t.Fatal(err)
			}
			before := len(server.commandsMatching("SELECT"))
			for i, err := range client.ApplyInboxActions(context.Background(), ids, tc.action, tc.mailbox, "") {
				if err != nil {
					t.Fatalf("id %s: %v", ids[i], err)
				}
			}
			if got := server.commandsMatching("UID"); strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("UID commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			if selects := len(server.commandsMatching("SELECT")) - before; selects < 1 || selects > 2 {
				t.Fatalf("%d SELECTs for one batch", selects)
			}
		})
	}
}

// A refused set command fails every message in it; a bad id fails only itself.
func TestApplyInboxActionsReportsPerID(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}, {name: "Trash", attrs: `\Trash`}})
	server.commandHook = func(tag, command string) (string, bool) {
		if strings.HasPrefix(command, "UID MOVE") {
			return tag + " NO [OVERQUOTA] Trash is full\r\n", true
		}
		return "", false
	}
	errs := server.client("INBOX").ApplyInboxActions(context.Background(), []string{"4", "x", "5"}, "delete", "INBOX", "")
	if errs[0] == nil || errs[2] == nil || errs[1] == nil || !strings.Contains(errs[1].Error(), "invalid message id") {
		t.Fatalf("errors = %v", errs)
	}
	if moves := server.uidMoves(); len(moves) != 1 || moves[0] != `UID MOVE 4,5 "Trash"` {
		t.Fatalf("moves = %v", moves)
	}
}
