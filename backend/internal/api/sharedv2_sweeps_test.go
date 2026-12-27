package api

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The shared storage report sums each org's stored mail from one call plus
// its members' photos, and fails only the org whose members cannot be read.
func TestOrgUsagesSharedSumsEachOrg(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	limits := mailbox.NativeLimits(1 << 30)
	for _, b := range []struct{ org, id string }{{"orgA", "u1"}, {"orgA", "u2"}, {"orgB", "u3"}} {
		o := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-" + b.id, Mailbox: b.id}
		if _, err := mailbox.PrepareShared(ctx, b.org, o, limits, true); err != nil {
			t.Fatal(err)
		}
		s, err := mailbox.OpenShared(ctx, b.org, o, limits)
		if err != nil {
			t.Fatal(err)
		}
		r := mailbox.Receipt{Gateway: "gw", Delivery: "d-" + b.id, Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}}
		if _, err := s.Import(ctx, r, bytes.NewReader([]byte("Subject: s\r\n\r\nbody of "+b.id+"\r\n"))); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
	mailOf := func(org string) int64 {
		return e.Int(t, `SELECT sum(payload_bytes) FROM kypost_mail.mailboxes WHERE org_id = $1`, org)
	}
	srv := &Server{}
	photos := map[string]int64{"u1": 10, "u2": 20, "u3": 5, "bad": 0}
	mailboxesOf := func(id string) ([]sso.NativeMailbox, error) {
		if id == "bad" {
			return nil, errors.New("unreadable")
		}
		return []sso.NativeMailbox{{ID: id}}, nil
	}
	chunk := []tenancy.StorageReportOrg{{ID: "orgA", UserIDs: []string{"u1", "u2"}}, {ID: "orgB", UserIDs: []string{"u3"}}, {ID: "orgC", UserIDs: []string{"bad"}}}
	sums, failed, err := srv.orgUsagesShared(ctx, nil, chunk, photos, mailboxesOf)
	if err != nil {
		t.Fatal(err)
	}
	if sums["orgA"] != mailOf("orgA")+30 || sums["orgB"] != mailOf("orgB")+5 || mailOf("orgA") == 0 {
		t.Errorf("sums %v, want orgA %d and orgB %d", sums, mailOf("orgA")+30, mailOf("orgB")+5)
	}
	if _, ok := sums["orgC"]; ok || len(failed) != 1 || failed[0].ID != "orgC" {
		t.Errorf("unreadable org: sums %v, failed %v", sums, failed)
	}

	// With no body tombstone, failed read or token backfill due, no pass opens a
	// mailbox (srv has no lifecycle to open one with).
	var after mailbox.MailboxRef
	if n := srv.sweepBodiesShared(ctx, time.Now(), &after); n != 0 {
		t.Errorf("body sweep with nothing due deleted %d", n)
	}
	if n, complete := srv.lostBodiesShared(ctx, &after); n != 0 || !complete {
		t.Errorf("%d lost bodies with no failed read, complete %t", n, complete)
	}
	// A pass that started after the first mailbox never lowers the published number.
	after = mailbox.MailboxRef{Org: "orgA", Mailbox: "u1"}
	if _, complete := srv.lostBodiesShared(ctx, &after); complete || after != (mailbox.MailboxRef{}) {
		t.Errorf("a pass from a cursor: complete %t, cursor %+v", complete, after)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.mailboxes SET thread_ver_done = active_thread_key_ver`); err != nil {
		t.Fatal(err)
	}
	if n := srv.backfillThreadsShared(ctx, &after); n != 0 || after != (mailbox.MailboxRef{}) {
		t.Errorf("token backfill with nothing due rewrote %d, cursor %+v", n, after)
	}
}

// Mailboxes whose body sweep keeps failing (their tombstones stay due) never
// hide later ones, in another org: discovery pages on (org, mailbox), a pass
// stopped by its page budget carries its cursor to the next, and the cursor
// wraps after the last page. A tombstone inside retention is never listed.
func TestBodySweepPassSharedPagesPastFailingMailboxes(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES
		('orgA', 'f1', 'o1', 1), ('orgA', 'f1', 'o2', 2), ('orgA', 'f2', 'o3', 1), ('orgA', 'f3', 'o4', 1),
		('orgA', 'fresh', 'o5', $1), ('orgB', 'b1', 'o6', 1)`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	page, pages := bodySweepPage, bodySweepPages
	t.Cleanup(func() { bodySweepPage, bodySweepPages = page, pages })
	var after mailbox.MailboxRef
	pass := func() []string {
		t.Helper()
		var swept []string
		if err := bodySweepPassShared(ctx, time.Now(), &after, func(m mailbox.MailboxRef) {
			swept = append(swept, m.Org+"/"+m.Mailbox) // fails: its tombstones stay due
		}); err != nil {
			t.Fatal(err)
		}
		return swept
	}

	bodySweepPage, bodySweepPages = 2, 1
	for i, want := range [][]string{{"orgA/f1", "orgA/f2"}, {"orgA/f3", "orgB/b1"}, nil, {"orgA/f1", "orgA/f2"}} {
		if got := pass(); !slices.Equal(got, want) {
			t.Fatalf("pass %d swept %v, want %v", i+1, got, want)
		}
	}
	// While a restore hold stands no mailbox is opened (this server has no lifecycle to open
	// one with).
	srv := &Server{stateDir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := srv.sweepBodiesShared(ctx, time.Now(), new(mailbox.MailboxRef)); n != 0 {
		t.Fatalf("the sweep deleted %d under a restore hold", n)
	}
	after, bodySweepPages = mailbox.MailboxRef{}, 3
	if got := pass(); !slices.Equal(got, []string{"orgA/f1", "orgA/f2", "orgA/f3", "orgB/b1"}) || after != (mailbox.MailboxRef{}) {
		t.Fatalf("one pass swept %v, cursor %+v; want every due mailbox", got, after)
	}
}

// Until the signed purge order exists a purge ends the access and then stops: it must not
// delete the objects of mail whose rows it cannot erase.
func TestPurgeLeavesSharedStorageAlone(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	const org = "1a2b3c4d-0000-4000-8000-000000000001"
	db, err := tenancy.Open(os.Getenv("STATE_DIR"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, scope := &Server{tenancy: db}, tenancy.PurgeScope{Org: org}
	if _, err := tenancy.StartPurge(t.Context(), db, scope, tenancy.PurgeSnapshot{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.purgeStorage(t.Context(), scope, tenancy.PurgeSnapshot{}); !errors.Is(err, errPurgeShared) {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handlePurgeStatus(w, httptest.NewRequest("GET", "/api/admin/tenancy/purge-status?org="+org, nil))
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, `"waiting_for":"erasure_order"`) || strings.Contains(body, "done_at") {
		t.Errorf("the status: %d %s", w.Code, body)
	}
}
