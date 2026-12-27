package api

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// The scheduled pass reaches every native mailbox's SweepBodies (MH11): an unnamed object is
// first recorded, then deleted once a sighting is older than the retention.
func TestBodySweepVisitsEveryMailbox(t *testing.T) {
	px := newPurgeFixture(t)
	cell := objecttest.Cell()
	objects, _ := objecttest.New(t, cell)
	px.srv.UseObjects(objects)
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return objects, mailbox.BodyScope{Cell: cell, Org: orgA}, nil
	})
	defer mailbox.SetObjectBodies(nil)
	ctx := context.Background()
	orphans := map[string]string{}
	for _, mb := range []string{px.a.ID, px.a.extra} {
		id, err := vol.NewObjectID()
		if err != nil {
			t.Fatal(err)
		}
		orphans[mb] = vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, mb) + id
		if _, err := objects.Write(ctx, orphans[mb], []byte("never named"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if n, _, _ := px.srv.sweepBodies(ctx); n != 0 {
		t.Fatalf("first pass deleted %d, want 0 (sightings only)", n)
	}
	for mb := range orphans {
		a, ok, err := px.srv.ssoLifecycle.NativeMailboxAssignment(mb)
		if err != nil || !ok {
			t.Fatal(mb, ok, err)
		}
		path := filepath.Join(a.Dir(px.srv.stateDir), "mailbox", "mailbox.db")
		db := openMailboxDB(t, path)
		res, err := db.Exec("UPDATE body_orphans SET seen_at=seen_at-?", int64((mailbox.BodyRetention + time.Hour).Seconds()))
		_ = db.Close()
		if n, _ := res.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("mailbox %s: %d sightings, %v", mb, n, err)
		}
	}
	// Nothing is deleted while a restore hold stands.
	hold := filepath.Join(px.srv.stateDir, sso.NativeRestoreHoldFile)
	if err := os.WriteFile(hold, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _, complete := px.srv.sweepBodies(ctx); n != 0 || !complete {
		t.Fatalf("the pass under a hold deleted %d (complete %t)", n, complete)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := px.srv.sweepBodies(ctx); n != len(orphans) {
		t.Fatalf("second pass deleted %d, want %d", n, len(orphans))
	}
	// A body the poller found lost is counted until it reads again.
	a, ok, err := px.srv.ssoLifecycle.NativeMailboxAssignment(px.a.ID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(a.Dir(px.srv.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Append(ctx, "INBOX", strings.NewReader("From: a@outside.test\r\n\r\n"+strings.Repeat("text\r\n", 30000)), false); err != nil {
		t.Fatal(err)
	}
	_ = box.Close()
	keys, err := objects.List(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, px.a.ID))
	if err != nil || len(keys) != 1 {
		t.Fatal(keys, err)
	}
	if err := objects.Remove(ctx, keys[0], 1); err != nil {
		t.Fatal(err)
	}
	db := openMailboxDB(t, filepath.Join(a.Dir(px.srv.stateDir), "mailbox", "mailbox.db"))
	if _, err := db.Exec("UPDATE bodies SET missing_since=1,missing_tries=7"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, lost, complete := px.srv.sweepBodies(ctx)
	if lost != 1 || !complete {
		t.Fatalf("sweep found %d lost bodies (complete %t), want 1", lost, complete)
	}
	px.srv.reportLostBodies(lost, complete)
	// A pass that was cut short found none, which says nothing: the number stays.
	cut, cancel := context.WithCancel(ctx)
	cancel()
	_, lost, complete = px.srv.sweepBodies(cut)
	if lost != 0 || complete {
		t.Fatalf("a cancelled sweep found %d lost bodies (complete %t)", lost, complete)
	}
	px.srv.reportLostBodies(lost, complete)
	if n, err := px.srv.globalStore.LostBodies(); err != nil || n != 1 {
		t.Fatalf("an incomplete sweep left the number at %d: %v", n, err)
	}
	px.srv.reportLostBodies(0, true)
	if n, err := px.srv.globalStore.LostBodies(); err != nil || n != 0 {
		t.Fatalf("a complete sweep left the number at %d: %v", n, err)
	}
	for mb, key := range orphans {
		if mb == px.a.ID {
			continue
		}
		if keys, err := objects.List(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, mb)); err != nil || len(keys) != 0 {
			t.Fatalf("mailbox %s keeps %v (%s): %v", mb, keys, key, err)
		}
	}
}

func openMailboxDB(t *testing.T, path string) (db *sql.DB) {
	t.Helper()
	var err error
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(path, dbbackend.Options{Kind: mailbox.Kind})
	} else {
		db, err = sql.Open("sqlite", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// Purged mailboxes keep tombstone rows in the native authority ledger so IDs and
// generations are never reused, while their mailbox storage and object prefixes are
// gone. sweepBodies must skip them without logging per-mailbox errors while still
// reporting genuine errors on unpurged mailboxes.
func TestBodySweepSkipsPurgedMailboxes(t *testing.T) {
	px := newPurgeFixture(t)
	ctx := context.Background()

	// Purge orgA completely; its mailboxes stay as disabled tombstones in the ledger
	// and are recorded in purged_mailboxes, while their storage is removed.
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	if err := px.srv.runPurges(ctx, time.Now()); err != nil {
		t.Fatalf("runPurges: %v", err)
	}
	purged, err := tenancy.PurgedMailboxes(ctx, px.db)
	if err != nil {
		t.Fatalf("PurgedMailboxes: %v", err)
	}
	for _, id := range []string{px.a.ID, px.a.extra} {
		if !purged[id] {
			t.Fatalf("expected %s in purged_mailboxes, got %v", id, purged)
		}
	}
	if purged[px.b.ID] {
		t.Fatalf("live mailbox %s must not be in purged_mailboxes", px.b.ID)
	}

	var logBuf bytes.Buffer
	captureLogger, err := logging.NewWithOutput(&logBuf)
	if err != nil {
		t.Fatal(err)
	}
	px.srv.logger = captureLogger

	// Purged orgA mailboxes must not trigger OpenExisting errors; live orgB still
	// opens cleanly.
	if n, _, _ := px.srv.sweepBodies(ctx); n != 0 {
		t.Fatalf("sweepBodies deleted %d without object store, want 0", n)
	}
	if strings.Contains(logBuf.String(), "message body sweep failed for a mailbox") {
		t.Fatalf("unexpected sweep error logs for purged mailboxes:\n%s", logBuf.String())
	}

	// Verify the error log still fires for a genuine failure on a non-purged mailbox
	// (e.g. missing manifest on live orgB).
	bAssign, ok, err := px.srv.ssoLifecycle.NativeMailboxAssignment(px.b.ID)
	if err != nil || !ok {
		t.Fatalf("orgB assignment: ok=%v err=%v", ok, err)
	}
	if err := os.RemoveAll(filepath.Join(bAssign.Dir(px.srv.stateDir), "mailbox")); err != nil {
		t.Fatalf("remove live orgB mailbox dir: %v", err)
	}
	_, _, _ = px.srv.sweepBodies(ctx)
	if !strings.Contains(logBuf.String(), "message body sweep failed for a mailbox") || !strings.Contains(logBuf.String(), px.b.ID) {
		t.Fatalf("expected sweep error log for broken live mailbox %s, got:\n%s", px.b.ID, logBuf.String())
	}
}
