package tenancy

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
)

// A good poll writes one watermark row, and every cached org reads fresh through it.
// Each row's own stamp still moves at most every legacyStampEvery, so a replica that
// reads only the row never sees an org go stale. A restored watermark is as stale as
// the rows it came with, and an org the cache dropped stays unknown.
func TestPollWatermark(t *testing.T) {
	ctx := context.Background()
	g := openCache(t)
	t0 := time.Now().Add(-time.Hour)
	if err := apply(t, g, "active", 1, true, `{}`, t0); err != nil {
		t.Fatal(err)
	}
	rowStamp := func() time.Time {
		t.Helper()
		var at int64
		if err := g.DB.QueryRowContext(ctx, `SELECT polled_at FROM orgs WHERE id = ?`, orgOne).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return time.Unix(at, 0)
	}
	// Before any watermark the row's own stamp decides: an hour old is stale.
	if o := lookup1(t, g); o.Fresh(time.Now()) || !o.PolledAt.Equal(time.Unix(t0.Unix(), 0)) {
		t.Fatalf("no watermark: %+v", o)
	}

	// Polls a minute apart for 20 minutes: the watermark follows every one; the row is
	// stamped at the first poll after its stamp is legacyStampEvery old, so an old
	// replica reading it sees at most that plus one poll interval.
	start := time.Now().Add(-20 * time.Minute)
	stamps := 0
	last := rowStamp()
	for i := 0; i <= 20; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		if err := MarkPolled(ctx, g.DB, at); err != nil {
			t.Fatal(err)
		}
		if o := lookup1(t, g); !o.PolledAt.Equal(time.Unix(at.Unix(), 0)) || !o.Fresh(at) {
			t.Fatalf("poll %d: watermark %v, want %v", i, o.PolledAt, at)
		}
		if row := rowStamp(); !row.Equal(last) {
			stamps, last = stamps+1, row
		}
		if age := at.Sub(last); age > legacyStampEvery+time.Minute {
			t.Fatalf("poll %d: the row's own stamp is %v old", i, age)
		}
	}
	if stamps < 4 || stamps > 5 {
		t.Fatalf("the row was stamped %d times in 21 polls, want every %v", stamps, legacyStampEvery)
	}

	// The watermark never moves back.
	if err := MarkPolled(ctx, g.DB, start); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); !o.PolledAt.Equal(time.Unix(start.Add(20*time.Minute).Unix(), 0)) {
		t.Fatalf("watermark moved back: %v", o.PolledAt)
	}

	// A restored backup: an old watermark and old rows serve nobody until a poll.
	old := time.Now().Add(-2 * time.Hour).Unix()
	if _, err := g.DB.ExecContext(ctx, `UPDATE org_poll SET polled_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := g.DB.ExecContext(ctx, `UPDATE orgs SET polled_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.Fresh(time.Now()) {
		t.Fatalf("restored cache fresh: %+v", o)
	}
	now := time.Now()
	if err := MarkPolled(ctx, g.DB, now); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); !o.Served(now) {
		t.Fatalf("not served after a poll: %+v", o)
	}

	// An org that moved to another cell leaves the cache; the watermark does not
	// bring it back.
	if err := ApplyForeignOrg(ctx, g.DB, suitedir.Org{ID: orgOne, Status: "active", Revision: 2, Enabled: true, HomeRegion: "eu-west-1"}); err != nil {
		t.Fatal(err)
	}
	if err := MarkPolled(ctx, g.DB, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if o := lookup1(t, g); o.Known || o.Served(now) {
		t.Fatalf("dropped org served: %+v", o)
	}
}
