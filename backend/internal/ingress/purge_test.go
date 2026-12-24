package ingress

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A purge reads a month of tombstones in pages: nothing is open while it decides, so the
// database's time limits don't end it and arrivals go on, and what one try changed stays.
func TestPurgeReadsTombstonesInPages(t *testing.T) {
	if dbbackend.OnPostgresTest() {
		dbbackend.SetURLForTest(t, dbbackend.FreshDatabaseForTest(t)+"&idle_in_transaction_session_timeout=300ms&statement_timeout=5s")
	}
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const pages = 3
	// Every 250th belongs to the purged org, once among other recipients; no page is without.
	row := func(i int) (id, recipients string) {
		id, recipients = fmt.Sprintf("%05d", i), fmt.Sprintf("kept-%d@example.test", i)
		if i%250 == 0 {
			recipients += "\ngone-a@example.test\ngone-b@example.test"
		}
		return id, recipients
	}
	var values []string
	for i := range pages * archivedPage {
		id, recipients := row(i)
		values = append(values, fmt.Sprintf("('gw','%s','','','%s',%d,'imported')", id, recipients, time.Now().Unix()))
	}
	insert := func(values ...string) {
		t.Helper()
		if _, err := s.db.Exec("INSERT INTO archived(gateway,id,sender,digest,recipients,archived_at,disposition) VALUES " + strings.Join(values, ",")); err != nil {
			t.Fatal(err)
		}
	}
	insert(values...)
	left := func(ctx context.Context) int {
		t.Helper()
		slow := false
		n, err := s.PurgeLeft(ctx, []string{"nobody"}, func(a string) bool {
			if !slow { // longer than a transaction may idle, with an arrival meanwhile
				slow = true
				time.Sleep(time.Second)
				insert(fmt.Sprintf("('arrival','%d','','','new@example.test',0,'imported')", time.Now().UnixNano()))
			}
			return strings.HasPrefix(a, "gone-")
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	all := pages * archivedPage / 250 * 2
	if n := left(t.Context()); n != all {
		t.Fatalf("before: %d recipients left, want %d", n, all)
	}
	// The first try ends in the last page.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stop, _ := row((pages - 1) * archivedPage)
	slow := false
	scrub := func(a string) bool {
		if !slow {
			slow = true
			time.Sleep(time.Second)
			insert(fmt.Sprintf("('arrival','%d','','','new@example.test',0,'imported')", time.Now().UnixNano()))
		}
		if strings.HasPrefix(a, "kept-"+strings.TrimLeft(stop, "0")+"@") {
			cancel()
		}
		return strings.HasPrefix(a, "gone-")
	}
	if err := s.ScrubArchived(ctx, scrub); err == nil {
		t.Fatal("a cancelled try reported success")
	}
	if n := left(t.Context()); n != all/pages {
		t.Fatalf("after a try that ended in the last page: %d recipients left, want %d", n, all/pages)
	}
	if err := s.ScrubArchived(t.Context(), scrub); err != nil {
		t.Fatal(err)
	}
	if n := left(t.Context()); n != 0 {
		t.Fatalf("after the second try: %d recipients left", n)
	}
	for i := range pages * archivedPage {
		id, _ := row(i)
		var got string
		if err := s.db.QueryRow("SELECT recipients FROM archived WHERE gateway='gw' AND id=?", id).Scan(&got); err != nil || got != fmt.Sprintf("kept-%d@example.test", i) {
			t.Fatalf("tombstone %s: %q %v", id, got, err)
		}
	}
}

// A purge of many mailboxes takes them a part at a time, but a delivery bound to several of
// them is judged by all.
func TestPurgeMailboxesInParts(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mailboxes []string
	for i := range 2*purgeMailboxesAtOnce + 1 {
		name := fmt.Sprintf("m%03d", i)
		if err := s.SetRoute(ctx, proofRoute(name+"@example.test", name, 1)); err != nil {
			t.Fatal(err)
		}
		mailboxes = append(mailboxes, name)
	}
	first, last, kept := mailboxes[0], mailboxes[len(mailboxes)-2], mailboxes[len(mailboxes)-1]
	for id, to := range map[string][]string{"purged": {first, last}, "shared": {first, last, kept}} {
		for _, m := range to {
			if err := s.Bind(ctx, "gw", id, "", m+"@example.test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.PurgeMailboxes(ctx, mailboxes[:len(mailboxes)-1]); err != nil {
		t.Fatal(err)
	}
	if d, err := s.Get(ctx, "gw", "purged"); err != nil || d.Disposition != "discarded" {
		t.Errorf("bound only to purged mailboxes: %q %v", d.Disposition, err)
	}
	if d, err := s.Get(ctx, "gw", "shared"); err != nil || d.Disposition != "" || len(d.Bindings) != 1 || d.Bindings[0].Mailbox != kept {
		t.Errorf("shared with a mailbox that stays: %q %v %v", d.Disposition, d.Bindings, err)
	}
	if n, err := s.PurgeLeft(ctx, mailboxes[:len(mailboxes)-1], func(string) bool { return false }); err != nil || n != 0 {
		t.Errorf("%d rows left, %v", n, err)
	}
}
