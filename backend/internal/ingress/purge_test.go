package ingress

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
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
		n, err := s.PurgeLeft(ctx, []string{"nobody"}, nil, func(a string) bool {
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
	if err := s.ScrubArchived(ctx, nil, scrub); err == nil {
		t.Fatal("a cancelled try reported success")
	}
	if n := left(t.Context()); n != all/pages {
		t.Fatalf("after a try that ended in the last page: %d recipients left, want %d", n, all/pages)
	}
	if err := s.ScrubArchived(t.Context(), nil, scrub); err != nil {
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

// Named addresses are looked up: PostgreSQL reads only the tombstones that name one, in any
// case, however many addresses there are and however many tombstones one of them has.
func TestPurgeLooksUpTombstonesByRecipient(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var values, only []string
	add := func(id, recipients string) {
		values = append(values, fmt.Sprintf("('gw','%s','','','%s',0,'imported')", id, recipients))
	}
	for i := range 2 * purgeAddressesAtOnce {
		only = append(only, fmt.Sprintf("gone-%d@example.test", i))
	}
	for i := range purgeFoundAtOnce + 1 {
		add(fmt.Sprintf("many-%d", i), "beside@example.test\n"+only[0])
	}
	for i := range archivedPage + 1 {
		add(fmt.Sprintf("kept-%d", i), "kept@example.test")
	}
	add("last", "Gone-99@example.test\nbeside@example.test")
	add("longer", "not-gone-1@example.test\ngone-1@example.test.test")
	if _, err := s.db.Exec("INSERT INTO archived(gateway,id,sender,digest,recipients,archived_at,disposition) VALUES " + strings.Join(values, ",")); err != nil {
		t.Fatal(err)
	}
	gone := func(a string) bool {
		if s.postgres && a != "beside@example.test" && !strings.HasPrefix(strings.ToLower(a), "gone-") {
			t.Fatalf("read a tombstone for %s", a)
		}
		return slices.Contains(only, strings.ToLower(a))
	}
	if n, err := s.PurgeLeft(t.Context(), nil, only, gone); err != nil || n != purgeFoundAtOnce+2 {
		t.Fatalf("before: %d recipients left, %v, want %d", n, err, purgeFoundAtOnce+2)
	}
	if err := s.ScrubArchived(t.Context(), only, gone); err != nil {
		t.Fatal(err)
	}
	// Every tombstone read once more, not looked up.
	got := map[string]int{}
	if _, err := s.PurgeLeft(t.Context(), nil, nil, func(a string) bool { got[a]++; return false }); err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"beside@example.test": purgeFoundAtOnce + 2, "kept@example.test": archivedPage + 1, "not-gone-1@example.test": 1, "gone-1@example.test.test": 1}; !maps.Equal(got, want) {
		t.Fatalf("recipients after: %v, want %v", got, want)
	}
	if !s.postgres {
		return
	}
	// The lookup and the index name the same expression.
	conn, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), "SET enable_seqscan=off"); err != nil {
		t.Fatal(err)
	}
	var plan string
	if err := conn.QueryRowContext(t.Context(), "EXPLAIN (FORMAT JSON) "+foundArchived+"SELECT gateway FROM archived ORDER BY gateway,id LIMIT 1000", only[0]).Scan(&plan); err != nil || !strings.Contains(plan, `"archived_recipients"`) {
		t.Fatalf("the lookup has no index: %v %s", err, plan)
	}
}

// Every tombstone of a full page changes in one statement, and one that another purge changed
// after the page was read keeps that change.
func TestPurgeChangesAFullPage(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	values := make([]string, archivedPage)
	for i := range values {
		values[i] = fmt.Sprintf("('gw','%05d','','','kept-%d@example.test\ngone@example.test\nother@example.test',0,'imported')", i, i)
	}
	if _, err := s.db.Exec("INSERT INTO archived(gateway,id,sender,digest,recipients,archived_at,disposition) VALUES " + strings.Join(values, ",")); err != nil {
		t.Fatal(err)
	}
	const raced = archivedPage / 2
	meanwhile := false
	if err := s.ScrubArchived(t.Context(), nil, func(a string) bool {
		if !meanwhile { // the page is read, the writer lock not taken yet
			meanwhile = true
			if _, err := s.db.Exec("UPDATE archived SET recipients=? WHERE gateway='gw' AND id=?", fmt.Sprintf("kept-%d@example.test\ngone@example.test", raced), fmt.Sprintf("%05d", raced)); err != nil {
				t.Fatal(err)
			}
		}
		return a == "gone@example.test"
	}); err != nil {
		t.Fatal(err)
	}
	for i := range archivedPage {
		want := fmt.Sprintf("kept-%d@example.test\nother@example.test", i)
		if i == raced {
			want = fmt.Sprintf("kept-%d@example.test", i)
		}
		var got string
		if err := s.db.QueryRow("SELECT recipients FROM archived WHERE gateway='gw' AND id=?", fmt.Sprintf("%05d", i)).Scan(&got); err != nil || got != want {
			t.Fatalf("tombstone %d: %q %v, want %q", i, got, err, want)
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
	// Archived whole by the first part, not by a later one after it had lost a binding.
	var recipients string
	if err := s.db.QueryRow("SELECT recipients FROM archived WHERE gateway='gw' AND id='purged'").Scan(&recipients); err != nil || !strings.Contains(recipients, first+"@") || !strings.Contains(recipients, last+"@") {
		t.Errorf("archived recipients %q %v, want %s and %s", recipients, err, first, last)
	}
	if d, err := s.Get(ctx, "gw", "shared"); err != nil || d.Disposition != "" || len(d.Bindings) != 1 || d.Bindings[0].Mailbox != kept {
		t.Errorf("shared with a mailbox that stays: %q %v %v", d.Disposition, d.Bindings, err)
	}
	if n, err := s.PurgeLeft(ctx, mailboxes[:len(mailboxes)-1], nil, func(string) bool { return false }); err != nil || n != 0 {
		t.Errorf("%d rows left, %v", n, err)
	}
}

// The clean-up changes tombstones only. A delivery still open while its pages go by, already
// received or between its recipients and its data, keeps every recipient and every byte,
// even one that also names an address of the purge.
func TestScrubLeavesOpenDeliveriesWhole(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, m := range []string{"gone", "kept"} {
		if err := s.SetRoute(ctx, proofRoute(m+"@example.test", m, 1)); err != nil {
			t.Fatal(err)
		}
	}
	bind := func(id string) {
		t.Helper()
		for _, m := range []string{"gone", "kept"} {
			if err := s.Bind(ctx, "gw", id, "sender@outside.test", m+"@example.test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	accept := func(id string) {
		t.Helper()
		if err := s.Accept(ctx, "gw", id, "sender@outside.test", strings.NewReader("Subject: "+id+"\r\n\r\nbody\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("INSERT INTO archived(gateway,id,sender,digest,recipients,archived_at,disposition) VALUES('gw','finished','','','gone@example.test\nkept@example.test',0,'imported')"); err != nil {
		t.Fatal(err)
	}
	bind("received")
	accept("received")
	before, err := s.Get(ctx, "gw", "received")
	if err != nil {
		t.Fatal(err)
	}
	meanwhile := false
	if err := s.ScrubArchived(ctx, nil, func(a string) bool {
		if !meanwhile {
			meanwhile = true
			bind("receiving")
		}
		return a == "gone@example.test"
	}); err != nil || !meanwhile {
		t.Fatal(meanwhile, err)
	}
	accept("receiving")
	if after, err := s.Get(ctx, "gw", "received"); err != nil || !reflect.DeepEqual(after, before) || len(after.Bindings) != 2 {
		t.Fatalf("received before the clean-up: %+v, want %+v, %v", after, before, err)
	}
	if d, err := s.Get(ctx, "gw", "receiving"); err != nil || len(d.Bindings) != 2 || !strings.Contains(string(d.Raw), "body") {
		t.Fatalf("received during the clean-up: %+v %v", d, err)
	}
	var left string
	if err := s.db.QueryRow("SELECT recipients FROM archived WHERE gateway='gw' AND id='finished'").Scan(&left); err != nil || left != "kept@example.test" {
		t.Fatalf("the finished delivery's tombstone: %q %v", left, err)
	}
}
