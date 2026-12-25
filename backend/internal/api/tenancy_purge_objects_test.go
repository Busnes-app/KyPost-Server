package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// TestOrgPurgeDeletesObjectBodies: the purge deletes every message body of the org's
// mailboxes and its org prefix in every served cell, leaves another org's, and its final
// check refuses an object left behind (MH11).
func TestOrgPurgeDeletesObjectBodies(t *testing.T) {
	px := newPurgeFixture(t)
	cells := []string{objecttest.Cell(), objecttest.Cell()}
	objects, client := objecttest.New(t, cells...)
	px.srv.objects, px.srv.cells = objects, cells
	ctx := context.Background()
	put := func(cell, org string, mailbox ...string) string {
		t.Helper()
		id, err := vol.NewObjectID()
		if err != nil {
			t.Fatal(err)
		}
		key := vol.BodyPrefix(vol.DefaultAppPrefix, cell, org, mailbox...) + id
		if len(mailbox) == 0 {
			key = vol.BodyPrefix(vol.DefaultAppPrefix, cell, org, "gone-mailbox") + id
		}
		if _, err := px.srv.objects.Write(ctx, key, []byte("sealed body"), 0); err != nil {
			t.Fatal(err)
		}
		return key
	}
	var marked []string
	for _, cell := range cells {
		marked = append(marked, put(cell, orgA, px.a.ID), put(cell, orgA, px.a.extra), put(cell, orgA)) // includes a mailbox the snapshot does not name
	}
	keepB := put(cells[0], orgB, px.b.ID)

	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	purgeStepHook = func(step int) error {
		if step == -3 { // a body written after step 3's delete
			marked = append(marked, put(cells[1], orgA, px.a.ID))
		}
		return nil
	}
	defer func() { purgeStepHook = nil }()
	if err := px.srv.runPurges(ctx, time.Now()); !errors.Is(err, errPurgeLeft) || !strings.Contains(err.Error(), "objects: ") {
		t.Fatal("final check passed with an object left:", err)
	}
	var pending sql.NullInt64
	if err := px.db.QueryRow(`SELECT storage_erasure_due_at FROM org_purges WHERE org_id=? AND subject=''`, orgA).Scan(&pending); err != nil || pending.Valid {
		t.Fatalf("failed purge recorded an erasure deadline: %v (%v)", pending, err)
	}
	purgeStepHook = nil
	if err := px.srv.runPurges(ctx, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	px.assertPurged(t)
	for _, cell := range cells {
		if keys, err := px.srv.objects.List(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA)); err != nil || len(keys) != 0 {
			t.Fatalf("cell %s keeps org A's objects: %v %v", cell, keys, err)
		}
	}
	if keys, err := px.srv.objects.List(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cells[0], orgB, px.b.ID)); err != nil || len(keys) != 1 || keys[0] != keepB {
		t.Fatal("org B's object was touched:", keys, err)
	}
	for _, key := range marked {
		assertPurgeBodyMarked(t, client, key)
	}
	px.assertErasureWindow(t, "", 35)
}

func assertPurgeBodyMarked(t *testing.T, c *s3.Client, key string) {
	t.Helper()
	page, err := c.ListObjectVersions(context.Background(), key, s3.VersionCursor{})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("want one marker and one retained body version, got %+v (%v)", page.Objects, err)
	}
	for _, v := range page.Objects {
		if v.IsLatest != v.DeleteMarker || v.Key != key {
			t.Fatalf("unexpected body version: %+v", v)
		}
	}
}

const purgeStatusPath = "/api/admin/tenancy/purge-status"

func (px *purgeFixture) assertErasureWindow(t *testing.T, subject string, days int) {
	t.Helper()
	query := url.Values{"org": {orgA}, "subject": {subject}}
	w := httptest.NewRecorder()
	px.srv.handlePurgeStatus(w, httptest.NewRequest(http.MethodGet, purgeStatusPath+"?"+query.Encode(), nil))
	var status tenancy.PurgeStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); w.Code != http.StatusOK || err != nil {
		t.Fatalf("purge status: %d %s (%v)", w.Code, w.Body, err)
	}
	if status.DoneAt == nil || status.StorageErasureDueAt == nil || time.Since(*status.DoneAt) > time.Minute {
		t.Fatalf("want a finished purge with a date, got %s", w.Body)
	}
	// The bucket's rule acts at the first midnight UTC after its days.
	due, days24 := status.StorageErasureDueAt.UTC(), time.Duration(days)*24*time.Hour
	if over := due.Sub(*status.DoneAt) - days24; over < 0 || over >= 24*time.Hour || due != due.Truncate(24*time.Hour) {
		t.Fatalf("want the midnight UTC after %d days from the purge's end, got %s", days, w.Body)
	}
}

func TestHostedPurgeStatusStaffOnly(t *testing.T) {
	fx, _, staff := staffFixture(t)
	path := purgeStatusPath + "?org=" + orgA
	if w := fx.staffCall(staff, http.MethodGet, path, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown purge: %d %s", w.Code, w.Body)
	}
	_, err := tenancy.StartPurge(context.Background(), fx.srv.tenancy, tenancy.PurgeScope{Org: orgA}, tenancy.PurgeSnapshot{}, time.Now())
	check(fx, err)
	w := fx.staffCall(staff, http.MethodGet, path, "", "")
	var status tenancy.PurgeStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); w.Code != http.StatusOK || err != nil || status.StartedAt.IsZero() || status.DoneAt != nil || status.StorageErasureDueAt != nil {
		t.Fatalf("live purge must not advertise a completion or deadline: %d %s (%v)", w.Code, w.Body, err)
	}
	w = httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated purge status: %d %s", w.Code, w.Body)
	}
}
