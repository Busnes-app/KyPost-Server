package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

const orgOne = "1a2b3c4d-0000-4000-8000-00000000000a"

func openCache(t *testing.T) *Gate {
	t.Helper()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &Gate{DB: db, StaffOrg: staffA}
}

func apply(t *testing.T, g *Gate, status string, rev int64, enabled bool, quotas string, at time.Time) error {
	t.Helper()
	return ApplyOrg(context.Background(), g.DB, suitedir.Org{ID: orgOne, Status: status, Revision: rev, Enabled: enabled, Quotas: json.RawMessage(quotas)}, at)
}

func lookup1(t *testing.T, g *Gate) Org {
	t.Helper()
	o, err := LookupOrg(context.Background(), g.DB, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// Who is let in, by the last known state: nobody but an active org's members; only an
// export-only session while its deletion is scheduled, or while it is suspended and
// KyIdentity allows the export.
func TestOrgServeAndExport(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name          string
		o             Org
		serve, export error
	}{
		{"unknown", Org{Export: true}, ErrNotServed, ErrNotServed},
		{"active", Org{Known: true, Status: "active", Enabled: true, Export: true}, nil, ErrNotServed},
		{"app off", Org{Known: true, Status: "active", Export: true}, ErrOnHold, ErrNotServed},
		{"suspended", Org{Known: true, Status: "suspended", Enabled: true}, ErrOnHold, ErrNotServed},
		{"suspended, export", Org{Known: true, Status: "suspended", Enabled: true, Export: true}, ErrOnHold, nil},
		{"suspended, export, app off", Org{Known: true, Status: "suspended", Export: true}, ErrOnHold, ErrNotServed},
		{"scheduled", Org{Known: true, Status: "deletion_scheduled", Enabled: true}, ErrOnHold, nil},
		{"scheduled, app off", Org{Known: true, Status: "deletion_scheduled", Export: true}, ErrOnHold, ErrNotServed},
		{"scheduled, export", Org{Known: true, Status: "deletion_scheduled", Enabled: true, Export: true}, ErrOnHold, nil},
		{"deleted", Org{Known: true, Status: "deleted", Enabled: true, Export: true}, ErrNotServed, ErrNotServed},
	} {
		for _, stale := range []bool{false, true} {
			o, serve, export := tc.o, tc.serve, tc.export
			o.PolledAt = now
			if stale { // what is known against it still holds
				o.PolledAt = now.Add(-StaleAfter - time.Minute)
				if serve == nil {
					serve = ErrStale
				}
				if export == nil {
					export = ErrStale
				}
			}
			if got := o.ServeErr(now); got != serve {
				t.Errorf("%s, stale %v: serve %v, want %v", tc.name, stale, got, serve)
			}
			if got := o.ExportErr(now); got != export {
				t.Errorf("%s, stale %v: export %v, want %v", tc.name, stale, got, export)
			}
		}
	}
	if !errors.Is(ErrOnHold, ErrNotServed) || errors.Is(ErrOnHold, ErrStale) {
		t.Error("ErrOnHold must be ErrNotServed and not ErrStale")
	}
}

// The export permission belongs to the revision that brought it: taken back by the next
// answer, and by a write of a replica that does not know it.
func TestExportPermissionFollowsTheRevision(t *testing.T) {
	ctx, g := context.Background(), openCache(t)
	set := func(rev int64, export bool) {
		t.Helper()
		if err := ApplyOrg(ctx, g.DB, suitedir.Org{ID: orgOne, Status: "suspended", Revision: rev, Enabled: true, Export: suitedir.OptIn(export)}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := lookup1(t, g).Export; got != export {
			t.Fatalf("revision %d: export %v, want %v", rev, got, export)
		}
	}
	set(0, true) // the lowest revision a row can have
	set(1, false)
	set(2, true)
	set(2, false) // the same revision listed again
	set(3, true)
	if cursor, err := OrgCursor(ctx, g.DB); err != nil || cursor != 2 {
		t.Fatalf("cursor %d (%v), want no full replay", cursor, err)
	}
	if _, err := g.DB.ExecContext(ctx, `UPDATE orgs SET revision = 4 WHERE id = ?`, orgOne); err != nil {
		t.Fatal(err)
	}
	if lookup1(t, g).Export {
		t.Fatal("an older replica's write kept the permission")
	}
}

// The revision fence, deleted as terminal, the stale bound at its edges, the staff
// exemption and the nil gate.
func TestOrgCache(t *testing.T) {
	ctx := context.Background()
	g := openCache(t)
	now := time.Now()
	if c, err := OrgCursor(ctx, g.DB); err != nil || c != 0 {
		t.Fatalf("empty cursor %d %v", c, err)
	}
	if err := g.Serve(ctx, orgOne); !errors.Is(err, ErrNotServed) {
		t.Fatalf("unknown org: %v", err)
	}
	if err := apply(t, g, "active", 5, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ctx, orgOne); err != nil {
		t.Fatal(err)
	}
	if c, _ := OrgCursor(ctx, g.DB); c != 4 {
		t.Fatalf("cursor %d, want 4", c)
	}
	// A lower revision changes nothing; an equal one applies the same state.
	if err := apply(t, g, "suspended", 4, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.Status != "active" || o.Revision != 5 {
		t.Fatalf("stale revision applied: %+v", o)
	}
	if err := apply(t, g, "suspended", 6, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ctx, orgOne); !errors.Is(err, ErrNotServed) {
		t.Fatalf("suspended: %v", err)
	}
	if err := apply(t, g, "deleted", 7, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, g, "active", 8, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.Status != "deleted" || o.Receiving() != ReceiveUnknown {
		t.Fatalf("deleted is not terminal: %+v", o)
	}

	for _, tc := range []struct {
		age   time.Duration
		fresh bool
	}{{0, true}, {StaleAfter, true}, {StaleAfter + time.Second, false}, {-time.Minute, false}} {
		o := Org{Known: true, Status: "active", Enabled: true, PolledAt: now.Add(-tc.age)}
		if o.Fresh(now) != tc.fresh || o.Served(now) != tc.fresh || o.Receiving() != ReceiveAccept {
			t.Errorf("age %v: fresh %v served %v receiving %v", tc.age, o.Fresh(now), o.Served(now), o.Receiving())
		}
	}

	// Only staleness on a served org is ErrStale; it is still ErrNotServed.
	if _, err := g.DB.Exec(`DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, g, "active", 1, true, `{}`, now.Add(-StaleAfter-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ctx, orgOne); !errors.Is(err, ErrStale) || !errors.Is(err, ErrNotServed) {
		t.Fatalf("stale active org: %v", err)
	}
	if err := apply(t, g, "suspended", 2, true, `{}`, now.Add(-StaleAfter-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ctx, orgOne); errors.Is(err, ErrStale) || !errors.Is(err, ErrNotServed) {
		t.Fatalf("stale suspended org: %v", err)
	}

	// MarkPolled stamps every row; staff are never gated; a nil gate serves nobody.
	if err := MarkPolled(ctx, g.DB, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.PolledAt.Unix() != now.Add(time.Hour).Unix() {
		t.Fatalf("poll stamp %v", o.PolledAt)
	}
	if err := g.Serve(ctx, staffA); err != nil {
		t.Fatalf("staff org gated: %v", err)
	}
	var none *Gate
	for _, gate := range []*Gate{none, {}, {DB: g.DB}} {
		if gate.Serve(ctx, staffA) == nil || gate.Serve(ctx, "") == nil {
			t.Fatalf("gate %+v served without the staff org or an org", gate)
		}
	}
}

// Malformed entries are refused before they are written.
func TestApplyOrgRefusesMalformedEntries(t *testing.T) {
	g := openCache(t)
	for name, o := range map[string]suitedir.Org{
		"empty id":        {Status: "active", Revision: 1, Quotas: json.RawMessage(`{}`)},
		"upper-case id":   {ID: "1A2B3C4D-0000-4000-8000-00000000000A", Status: "active", Revision: 1},
		"unknown status":  {ID: orgOne, Status: "paused", Revision: 1},
		"null quotas":     {ID: orgOne, Status: "active", Revision: 1, Quotas: json.RawMessage(`null`)},
		"array quotas":    {ID: orgOne, Status: "active", Revision: 1, Quotas: json.RawMessage(`[]`)},
		"negative rev":    {ID: orgOne, Status: "active", Revision: -1},
		"oversize quotas": {ID: orgOne, Status: "active", Revision: 1, Quotas: json.RawMessage(`{"x":"` + string(make([]byte, 5000)) + `"}`)},
	} {
		if err := ApplyOrg(context.Background(), g.DB, o, time.Now()); err == nil {
			t.Errorf("%s: applied", name)
		}
	}
	var n int
	if err := g.DB.QueryRow(`SELECT COUNT(*) FROM orgs`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows %d %v", n, err)
	}
}

// A missing quota keeps today's default (nil); a bad or negative one reads as 0.
func TestParseQuotas(t *testing.T) {
	n := func(q *int64) any {
		if q == nil {
			return nil
		}
		return *q
	}
	for raw, want := range map[string][8]any{
		`{}`: {nil, nil, nil, nil, nil, nil, nil, nil},
		`{"sendPerHour":10,"recipientsPerDay":100,"mailboxBytes":5,"storageBytes":9,"mailboxes":2,"maskedPerOrg":1}`: {int64(10), int64(100), int64(5), int64(9), int64(2), nil, nil, int64(1)},
		`{"sendPerHour":-1,"mailboxes":"3","storageBytes":1.5,"maskedPerUser":7,"maskedPerDay":-2}`:                  {int64(0), nil, nil, int64(0), int64(0), int64(7), int64(0), nil},
		`not json`: {int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0)},
	} {
		q := parseQuotas(raw)
		got := [8]any{n(q.SendPerHour), n(q.RecipientsPerDay), n(q.MailboxBytes), n(q.StorageBytes), n(q.Mailboxes), n(q.MaskedPerUser), n(q.MaskedPerDay), n(q.MaskedPerOrg)}
		if got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestMemberSendCeiling(t *testing.T) {
	for values, want := range map[[2]int]config.SendQuota{
		{0, 0}:       {MessagesPerHour: 20, RecipientsPerDay: 100},
		{20, 100}:    {MessagesPerHour: 20, RecipientsPerDay: 100},
		{60, 1000}:   {MessagesPerHour: 60, RecipientsPerDay: 1000},
		{100, 10000}: {MessagesPerHour: 60, RecipientsPerDay: 1000},
		{60, 0}:      {MessagesPerHour: 60, RecipientsPerDay: 100},
		{-1, -1}:     {},
	} {
		o := Org{MemberSendPerHour: values[0], MemberRecipientsPerDay: values[1]}
		if got := o.MemberSendCeiling(); got != want {
			t.Errorf("%v: got %+v, want %+v", values, got, want)
		}
	}
}

func TestMemberSendCacheUpgrade(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	dir := t.TempDir()
	path := filepath.Join(dir, File)
	var old *sql.DB
	var err error
	if dbbackend.Postgres() {
		old, err = dbbackend.Open(path, dbbackend.Options{Kind: Kind, DDL: pgSchema + pgStorageErasureMigration, Create: true})
	} else {
		old, err = sql.Open("sqlite", path)
		if err == nil {
			_, err = old.ExecContext(ctx, sqliteSchema)
		}
	}
	if old != nil {
		t.Cleanup(func() { _ = old.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.ExecContext(ctx, `INSERT INTO orgs(id,status,revision,enabled,quotas_json,polled_at) VALUES
	 (?, 'active', 5, 1, '{"memberSendPerHour":60,"memberRecipientsPerDay":1000}', 1), (?, 'deleted', 10, 0, '{}', 1)`, orgOne, staffA); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if cursor, err := OrgCursor(ctx, db); err != nil || cursor != 0 {
		t.Fatalf("first poll cursor = %d, %v; want full replay", cursor, err)
	}
	g := &Gate{DB: db}
	if got := lookup1(t, g).MemberSendCeiling(); got != (config.SendQuota{MessagesPerHour: 20, RecipientsPerDay: 100}) {
		t.Fatalf("old cache JSON granted send capacity: %+v", got)
	}
	if lookup1(t, g).Export {
		t.Fatal("a row from before the column allows the export")
	}
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: orgOne, Status: suitedir.OrgActive, Revision: 5, Enabled: true,
		MemberSendPerHour: 60, MemberRecipientsPerDay: 1000, Export: true}, now); err != nil {
		t.Fatal(err)
	}
	if err := MarkPolled(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	if got := lookup1(t, g).MemberSendCeiling(); got != (config.SendQuota{MessagesPerHour: 60, RecipientsPerDay: 1000}) {
		t.Fatalf("snapshot did not populate existing org: %+v", got)
	}
	if !lookup1(t, g).Export {
		t.Fatal("the replay did not store the export permission")
	}
	if cursor, err := OrgCursor(ctx, db); err != nil || cursor != 9 {
		t.Fatalf("later poll cursor = %d, %v; want incremental replay", cursor, err)
	}
}

// MH9: an org of another cell is held as ID, cell and revision only. Every lookup misses
// it, as it misses an org never listed; it still moves the poll cursor; a newer answer
// placing it in this deployment's cells caches it again; a restore forgets it.
func TestForeignOrg(t *testing.T) {
	ctx := context.Background()
	g := openCache(t)
	foreign := suitedir.Org{ID: orgOne, Status: suitedir.OrgActive, Revision: 9, Enabled: true, HomeRegion: "eu-central-1"}
	if err := apply(t, g, "active", 5, true, `{}`, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ApplyForeignOrg(ctx, g.DB, foreign); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o != (Org{}) {
		t.Fatalf("a foreign org is cached: %+v", o)
	}
	if err := g.Serve(ctx, orgOne); !errors.Is(err, ErrNotServed) || errors.Is(err, ErrStale) {
		t.Fatalf("foreign org served: %v", err)
	}
	if known, err := KnownOrg(ctx, g.DB, orgOne); err != nil || known {
		t.Fatalf("staff can select a foreign org: %v %v", known, err)
	}
	if ids, err := StorageReportOrgs(ctx, g.DB, ""); err != nil || len(ids) != 0 {
		t.Fatalf("a foreign org is reported for: %v %v", ids, err)
	}
	if is, err := Foreign(ctx, g.DB, orgOne); err != nil || !is {
		t.Fatalf("Foreign = %v %v", is, err)
	}
	if c, _ := OrgCursor(ctx, g.DB); c != 8 {
		t.Fatalf("cursor %d, want 8", c)
	}
	// A stale own-cell answer changes nothing; a newer one caches it again.
	if err := apply(t, g, "active", 8, true, `{}`, time.Now()); err != nil {
		t.Fatal(err)
	}
	if lookup1(t, g).Known {
		t.Fatal("a stale answer cached a foreign org")
	}
	own := foreign
	own.Revision, own.HomeRegion = 10, "us-east-1"
	if err := ApplyOrg(ctx, g.DB, own, time.Now()); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); !o.Known || o.HomeRegion != "us-east-1" {
		t.Fatalf("own org: %+v", o)
	}
	if is, _ := Foreign(ctx, g.DB, orgOne); is {
		t.Fatal("still foreign")
	}
	// A deleted tombstone is never dropped.
	own.Revision, own.Status = 11, suitedir.OrgDeleted
	if err := ApplyOrg(ctx, g.DB, own, time.Now()); err != nil {
		t.Fatal(err)
	}
	foreign.Revision = 12
	if err := ApplyForeignOrg(ctx, g.DB, foreign); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.Status != suitedir.OrgDeleted {
		t.Fatalf("tombstone dropped: %+v", o)
	}
	if err := ForgetRestored(ctx, g.DB); err != nil {
		t.Fatal(err)
	}
	if is, _ := Foreign(ctx, g.DB, orgOne); is {
		t.Fatal("a restore kept a foreign org")
	}
	if err := ApplyForeignOrg(ctx, g.DB, suitedir.Org{ID: "not-an-org", Status: suitedir.OrgActive, HomeRegion: "x-1"}); err == nil {
		t.Fatal("malformed foreign org recorded")
	}
}
