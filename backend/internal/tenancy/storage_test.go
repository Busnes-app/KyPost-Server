package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

const orgTwo = "1a2b3c4d-0000-4000-8000-00000000000b"

// Sequence numbers come from the shared database, and only the answer to the latest
// report is recorded. Reservations and expiry are exercised against the real row below.
func TestStorageGrant(t *testing.T) {
	ctx := context.Background()
	db := openCache(t).DB
	now := time.Now()

	if got, err := StorageGrant(ctx, db, orgOne); err != nil || got != (Grant{}) {
		t.Fatalf("an org never reported has a grant: %+v %v", got, err)
	}
	s1, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil || s2 != s1+1 {
		t.Fatalf("seq %d then %d %v", s1, s2, err)
	}
	if s, _, err := NextStorageSeq(ctx, db, orgTwo); err != nil || s < now.UnixMilli() {
		t.Fatalf("another org's first seq %d %v", s, err)
	}
	want := Grant{Used: 10, Reported: 10, Revision: 1, Ceiling: 50, Expires: time.Unix(now.Add(time.Minute).Unix(), 0)}
	// The answer to the older report arrives late: it changes nothing.
	if err := SetGrant(ctx, db, orgOne, s1, Grant{Used: 99, Ceiling: 1 << 40, Expires: want.Expires}); err != nil {
		t.Fatal(err)
	}
	if got, _ := StorageGrant(ctx, db, orgOne); got.Ceiling != 0 {
		t.Fatalf("a stale answer was recorded: %+v", got)
	}
	if err := SetGrant(ctx, db, orgOne, s2, want); err != nil {
		t.Fatal(err)
	}
	if got, _ := StorageGrant(ctx, db, orgOne); got != want {
		t.Fatalf("grant %+v, want %+v", got, want)
	}
	if got, _ := StorageGrant(ctx, db, orgTwo); got.Ceiling != 0 {
		t.Fatalf("org two holds org one's grant: %+v", got)
	}
	if _, last, err := NextStorageSeq(ctx, db, orgOne); err != nil || last != want {
		t.Fatalf("the next report does not see the last grant: %+v %v", last, err)
	}
}

// A restore to before an org's first report loses its row, while KyIdentity keeps the last
// number it saw: the row made afterwards must start above it, drawn alone or in a batch.
func TestStorageSeqAfterALostRowStaysAbove(t *testing.T) {
	ctx := context.Background()
	db := openCache(t).DB
	draw := map[string]func() (int64, error){
		"alone": func() (int64, error) {
			n, _, err := NextStorageSeq(ctx, db, orgOne)
			return n, err
		},
		"batch": func() (int64, error) {
			n, _, err := NextStorageSeqs(ctx, db, []string{orgOne})
			if err != nil {
				return 0, err
			}
			return n[0], nil
		},
	}
	for name, next := range draw {
		var seen int64
		for range 3 {
			n, err := next()
			if err != nil {
				t.Fatal(err)
			}
			seen = n
		}
		// A report runs about once a minute per org, so the clock is always ahead of the count.
		time.Sleep(5 * time.Millisecond)
		if _, err := db.ExecContext(ctx, `DELETE FROM org_storage WHERE org_id = ?`, orgOne); err != nil {
			t.Fatal(err)
		}
		if n, err := next(); err != nil || n <= seen {
			t.Fatalf("%s: seq %d after the row was lost, KyIdentity holds %d: %v", name, n, seen, err)
		}
	}
}

type storageIdP struct {
	*httptest.Server
	answer func(reports []StorageReport) (int, any)
	got    []StorageReport
	hits   int
}

func newStorageIdP(t *testing.T) *storageIdP {
	idp := &storageIdP{}
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.hits++
		id, secret, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != "/api/suite/storage" || !ok || id != "kypost" || secret != "suite-secret" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			Reports []StorageReport `json:"reports"`
		}
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		idp.got = body.Reports
		status, out := idp.answer(body.Reports)
		w.WriteHeader(status)
		if s, ok := out.(string); ok {
			_, _ = io.WriteString(w, s)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(idp.Close)
	return idp
}

func grants(reports []StorageReport) []StorageResult {
	var out []StorageResult
	for _, r := range reports {
		out = append(out, StorageResult{OrgID: r.OrgID, Result: "ok", Seq: r.Seq, CeilingBytes: r.UsedBytes + r.WantBytes, TTLSeconds: 900})
	}
	return out
}

// ReportStorage sends the reports with the client's credentials and accepts only an
// answer that gives each report exactly one well-formed result; anything else is refused
// whole. It refuses an insecure issuer, wrong credentials, a redirect and an oversize body.
func TestReportStorage(t *testing.T) {
	ctx := context.Background()
	idp := newStorageIdP(t)
	dir := suitedir.Client{Issuer: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}
	reports := []StorageReport{{OrgID: orgOne, UsedBytes: 5, Seq: 3, WantBytes: 10}, {OrgID: orgTwo, UsedBytes: 0, Seq: 1, WantBytes: 10}}

	idp.answer = func(r []StorageReport) (int, any) {
		// Out of order: matched by org, not position.
		g := grants(r)
		g[0], g[1] = g[1], g[0]
		return 200, map[string]any{"results": g}
	}
	got, err := ReportStorage(ctx, dir, reports)
	if err != nil || len(got) != 2 || got[0].OrgID != orgOne || got[0].CeilingBytes != 15 || got[1].OrgID != orgTwo {
		t.Fatalf("results %+v %v", got, err)
	}
	if len(idp.got) != 2 || idp.got[0] != reports[0] {
		t.Fatalf("KyIdentity got %+v", idp.got)
	}

	malformed := map[string]func(r []StorageReport) []StorageResult{
		"missing org": func(r []StorageReport) []StorageResult { return grants(r)[:1] },
		"another org": func(r []StorageReport) []StorageResult {
			g := grants(r)
			g[1].OrgID = "1a2b3c4d-0000-4000-8000-00000000000c"
			return g
		},
		"repeated org": func(r []StorageReport) []StorageResult {
			g := grants(r)
			g[1] = g[0]
			return g
		},
		"unknown result": func(r []StorageReport) []StorageResult {
			g := grants(r)
			g[0].Result = "granted"
			return g
		},
	}
	for name, results := range malformed {
		idp.answer = func(r []StorageReport) (int, any) { return 200, map[string]any{"results": results(r)} }
		if _, err := ReportStorage(ctx, dir, reports); !errors.Is(err, ErrStorageAnswer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A grant's wrong number is no answer for its org alone, so the others still come through.
	zero := int64(0)
	for name, spoil := range map[string]func(*StorageResult){
		"another seq":      func(r *StorageResult) { r.Seq++ },
		"negative seq":     func(r *StorageResult) { r.Seq = -1 },
		"negative ceiling": func(r *StorageResult) { r.CeilingBytes = -1 },
		"oversize ceiling": func(r *StorageResult) { r.CeilingBytes = 1<<53 + 1 },
		"negative pool":    func(r *StorageResult) { r.PoolBytes = -1 },
		"oversize pool":    func(r *StorageResult) { r.PoolBytes = 1<<53 + 1 },
		"negative usage":   func(r *StorageResult) { r.OrgUsedBytes = -1 },
		"oversize usage":   func(r *StorageResult) { r.OrgUsedBytes = 1<<53 + 1 },
		"zero over_since":  func(r *StorageResult) { r.OverSince = &zero },
		"zero ttl":         func(r *StorageResult) { r.TTLSeconds = 0 },
		"oversize ttl":     func(r *StorageResult) { r.TTLSeconds = 901 },
	} {
		idp.answer = func(r []StorageReport) (int, any) {
			g := grants(r)
			spoil(&g[0])
			return 200, map[string]any{"results": g}
		}
		if got, err := ReportStorage(ctx, dir, reports); err != nil || got[0].ValidGrant(reports[0].Seq) || !got[1].ValidGrant(reports[1].Seq) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// A stale report and an unknown org are answers, not errors.
	idp.answer = func(r []StorageReport) (int, any) {
		g := grants(r)
		g[0].Result, g[0].Seq, g[1].Result, g[1].Seq = "stale", 9, "unknown_org", 0
		return 200, map[string]any{"results": g}
	}
	if got, err := ReportStorage(ctx, dir, reports); err != nil || got[0].Result != "stale" || got[1].Result != "unknown_org" {
		t.Fatalf("stale and unknown: %+v %v", got, err)
	}

	for name, answer := range map[string]func(r []StorageReport) (int, any){
		"not JSON": func([]StorageReport) (int, any) { return 200, "{" },
		"oversize": func([]StorageReport) (int, any) {
			return 200, `{"results":[],"pad":"` + strings.Repeat("x", 1<<20) + `"}`
		},
		"server error": func([]StorageReport) (int, any) { return 500, "down" },
		"refused":      func([]StorageReport) (int, any) { return 400, `{"error":"invalid_request"}` },
	} {
		idp.answer = answer
		if _, err := ReportStorage(ctx, dir, reports); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	idp.answer = func(r []StorageReport) (int, any) { return 200, map[string]any{"results": grants(r)} }
	wrong := dir
	wrong.ClientSecret = "other-secret"
	if _, err := ReportStorage(ctx, wrong, reports); !errors.Is(err, suitedir.ErrUnauthorized) {
		t.Fatalf("wrong credentials: %v", err)
	}
	if _, err := ReportStorage(ctx, suitedir.Client{Issuer: "http://identity.example.test", ClientID: "kypost", ClientSecret: "suite-secret"}, reports); !errors.Is(err, suitedir.ErrInsecureIssuer) {
		t.Fatalf("plain HTTP off loopback: %v", err)
	}
	redirect := httptest.NewServer(http.RedirectHandler(idp.URL+"/api/suite/storage", http.StatusTemporaryRedirect))
	defer redirect.Close()
	hits := idp.hits
	if _, err := ReportStorage(ctx, suitedir.Client{Issuer: redirect.URL, ClientID: "kypost", ClientSecret: "suite-secret"}, reports); err == nil || idp.hits != hits {
		t.Fatalf("followed a redirect: %v", err)
	}
	for _, n := range []int{0, MaxStorageReports + 1} {
		if _, err := ReportStorage(ctx, dir, make([]StorageReport, n)); err == nil {
			t.Errorf("%d reports sent", n)
		}
	}
}

// Incoming mail over the pool (owner decision of 2026-11-23): within the grant it is
// accepted; past it, 7 days' grace and up to max(10 %, 2 GB) over the pool, whichever ends
// first; then 452 for 3 days from the end of grace; then 552. The overrun starts at the
// earlier of KyIdentity's date and KyPost's own first sighting. No pool means 452 at once.
func TestPoolMail(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const gb = 1_000_000_000
	day := 24 * time.Hour
	over := Grant{Used: 18 * gb, Reported: 18 * gb, Ceiling: 18 * gb, Expires: now.Add(time.Minute), PoolBytes: 20 * gb, OrgUsed: 21 * gb}
	at := func(g Grant, f func(*Grant)) Grant { f(&g); return g }
	for _, c := range []struct {
		name            string
		g               Grant
		used, add       int64
		at              time.Time
		want            PoolMail
		first, graceEnd bool
	}{
		{name: "fits the grant", g: at(over, func(g *Grant) { g.Ceiling = 19 * gb }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept},
		{name: "no pool", g: Grant{}, used: 0, add: 1, at: now, want: PoolMailTemporary},
		{name: "first sighting starts grace", g: over, used: 18 * gb, add: gb, at: now, want: PoolMailAccept, first: true},
		{name: "KyIdentity's date, day 6", g: at(over, func(g *Grant) { g.OverSince = now.Add(-6 * day) }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept},
		// The overage is 2 GB: 3 GB over the pool already plus 1 byte passes it.
		{name: "unreported reservations cannot end grace", g: at(over, func(g *Grant) { g.OverSince = now.Add(-day) }), used: 19 * gb, add: 1, at: now, want: PoolMailTemporary},
		{name: "overage spent", g: at(over, func(g *Grant) { g.OrgUsed = 23 * gb; g.OverSince = now.Add(-day) }), used: 18 * gb, add: 1, at: now, want: PoolMailTemporary, graceEnd: true},
		// 1 GB of overage left: a 3 GB delivery (three copies, say) is refused for now, but
		// grace goes on, and a smaller one is accepted.
		{name: "too large for the overage left", g: at(over, func(g *Grant) { g.OverSince = now.Add(-day) }), used: 18 * gb, add: 3 * gb, at: now, want: PoolMailTemporary},
		{name: "smaller, after it", g: at(over, func(g *Grant) { g.OverSince = now.Add(-day) }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept},
		{name: "exactly at the overage", g: at(over, func(g *Grant) { g.OrgUsed = 21 * gb; g.OverSince = now.Add(-day) }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept},
		{name: "day 8: grace over", g: at(over, func(g *Grant) { g.OverSince = now.Add(-8 * day) }), used: 18 * gb, add: 1, at: now, want: PoolMailTemporary},
		{name: "day 10: refused", g: at(over, func(g *Grant) { g.OverSince = now.Add(-10 * day) }), used: 18 * gb, add: 1, at: now, want: PoolMailRefuse},
		{name: "3 days after the overage ran out", g: at(over, func(g *Grant) { g.OverSince = now.Add(-4 * day); g.GraceEnd = now.Add(-3 * day) }), used: 18 * gb, add: 1, at: now, want: PoolMailRefuse},
		{name: "KyIdentity's earlier date wins", g: at(over, func(g *Grant) { g.OverSince = now.Add(-10 * day); g.FirstOver = now.Add(-day) }), used: 18 * gb, add: 1, at: now, want: PoolMailRefuse},
		{name: "the earlier date wins", g: at(over, func(g *Grant) { g.OverSince = now.Add(-day); g.FirstOver = now.Add(-10 * day) }), used: 18 * gb, add: 1, at: now, want: PoolMailRefuse},
		{name: "an expired grant falls to the rule", g: at(over, func(g *Grant) { g.Ceiling = 1 << 40; g.Expires = now.Add(-grantOutage) }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept, first: true},
		{name: "a future date is now", g: at(over, func(g *Grant) { g.OverSince = now.Add(day) }), used: 18 * gb, add: gb, at: now, want: PoolMailAccept, first: true},
	} {
		got, first, end := c.g.Mail(c.used, c.add, c.at)
		if got != c.want || first.IsZero() == c.first || end.IsZero() == c.graceEnd {
			t.Errorf("%s: %v first %v end %v, want %v first %v end %v", c.name, got, first, end, c.want, c.first, c.graceEnd)
		}
	}
	if PoolOverage(20*gb) != 2*gb || PoolOverage(3000*gb) != 300*gb || PoolOverage(gb) != 2*gb {
		t.Fatal("overage is not max(10 %, 2 GB)")
	}
}

// The overrun dates are written once, and an answer within the pool clears them.
func TestOverrunMarks(t *testing.T) {
	ctx := context.Background()
	db := openCache(t).DB
	seq, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	first, later := time.Unix(1_800_000_000, 0), time.Unix(1_800_000_600, 0)
	if err := MarkOverrun(ctx, db, orgOne, 0, first, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := MarkOverrun(ctx, db, orgOne, 0, later, later); err != nil {
		t.Fatal(err)
	}
	g, err := StorageGrant(ctx, db, orgOne)
	if err != nil || !g.FirstOver.Equal(first) || !g.GraceEnd.Equal(later) {
		t.Fatalf("marks %+v %v", g, err)
	}
	// Still over: the marks stay.
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: 10, OrgUsed: 11}); err != nil {
		t.Fatal(err)
	}
	if g, _ := StorageGrant(ctx, db, orgOne); g.FirstOver.IsZero() || g.PoolBytes != 10 || g.OrgUsed != 11 {
		t.Fatalf("an answer over the pool cleared the overrun: %+v", g)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: 10, OrgUsed: 9, OverSince: first}); err != nil {
		t.Fatal(err)
	}
	if g, _ := StorageGrant(ctx, db, orgOne); g.FirstOver.IsZero() || !g.OverSince.Equal(first) {
		t.Fatalf("KyIdentity still says over, but the overrun was cleared: %+v", g)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: 10, OrgUsed: 10}); err != nil {
		t.Fatal(err)
	}
	if g, _ := StorageGrant(ctx, db, orgOne); !g.FirstOver.IsZero() || !g.GraceEnd.IsZero() || !g.OverSince.IsZero() {
		t.Fatalf("back within the pool, the overrun stays: %+v", g)
	}
}

func TestStorageReportSnapshotRefreshesMembershipAndPreservesReservations(t *testing.T) {
	g := openCache(t)
	ctx, db := t.Context(), g.DB
	now := time.Now()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for id, status := range map[string]string{orgOne: "active", orgTwo: "suspended", staffA: "active", "1a2b3c4d-0000-4000-8000-00000000000c": "deleted"} {
		check(ApplyOrg(ctx, db, suitedir.Org{ID: id, Status: status, Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`)}, now))
	}
	check(BindUser(ctx, db, "removed", orgOne))
	seq, _, err := NextStorageSeq(ctx, db, orgOne)
	check(err)
	grant := Grant{Ceiling: 100, Expires: now.Add(time.Minute)}
	check(SetGrant(ctx, db, orgOne, seq, grant))
	reserve := func(bytes int64) {
		t.Helper()
		if ok, err := ReserveStorage(ctx, db, orgOne, bytes, now); !ok || err != nil {
			t.Fatalf("reserve %d: %v %v", bytes, ok, err)
		}
	}
	reserve(10)
	read := func(user string, watermark int64) {
		t.Helper()
		snapshot, err := StorageReportOrgs(ctx, db, staffA)
		check(err)
		if len(snapshot) != 2 || snapshot[0].ID != orgOne || len(snapshot[0].UserIDs) != 1 || snapshot[0].UserIDs[0] != user || snapshot[0].Admitted != watermark || snapshot[1].ID != orgTwo || len(snapshot[1].UserIDs) != 0 {
			t.Fatalf("snapshot = %+v, want member %q and watermark %d, plus the empty org", snapshot, user, watermark)
		}
	}
	read("removed", 10)
	check(RemoveUserOrgs(ctx, db, []string{"removed"}))
	check(BindUser(ctx, db, "added", orgOne))
	reserve(20)
	grant.Admitted = 10 // The first snapshot did not include the new member or its reservation.
	check(SetGrant(ctx, db, orgOne, seq, grant))
	got, err := StorageGrant(ctx, db, orgOne)
	if err != nil || got.Used != 20 {
		t.Fatalf("report erased a new member's reservation: %+v %v", got, err)
	}
	read("added", 30)
}

// While KyIdentity cannot be reached, the last grant is spent for a day after its report:
// writes and incoming mail fit up to its ceiling, not past it, and no overrun starts.
func TestStorageGrantOutlastsAnOutage(t *testing.T) {
	ctx, db := context.Background(), openCache(t).DB
	reported := time.Now().Truncate(time.Second)
	seq, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{Ceiling: 20, PoolBytes: 1000, Expires: reported.Add(GrantTTL)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after time.Duration
		add   int64
		want  bool
	}{{23 * time.Hour, 10, true}, {23 * time.Hour, 11, false}, {StaleAfter, 10, false}} {
		at := reported.Add(c.after)
		if ok, err := ReserveStorage(ctx, db, orgOne, c.add, at); err != nil || ok != c.want {
			t.Errorf("a write of %d bytes %v after the report: %v %v, want %v", c.add, c.after, ok, err, c.want)
		}
	}
	g, err := StorageGrant(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	if answer, over, _ := g.Mail(g.Used, 10, reported.Add(23*time.Hour)); answer != PoolMailAccept || !over.IsZero() {
		t.Errorf("mail 23 hours after the report: %v, overrun from %v", answer, over)
	}
	if _, over, _ := g.Mail(g.Used, 10, reported.Add(StaleAfter)); over.IsZero() {
		t.Error("a day after the report the grant still answers for mail")
	}
}

// Reservations serialize per org, and a report answer never erases growth admitted
// while it measured usage or waited for KyIdentity. Failed writes stay conservative.
func TestStorageReservationsSurviveReport(t *testing.T) {
	ctx, db := context.Background(), openCache(t).DB
	seq, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	if err := SetGrant(ctx, db, orgOne, seq, Grant{Ceiling: 100, Expires: expiry}); err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			ok, err := ReserveStorage(ctx, db, orgOne, 10, time.Now())
			if err != nil {
				t.Error(err)
			}
			if ok {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 10 {
		t.Fatalf("accepted %d writes into 100 bytes", accepted.Load())
	}
	snapshot, err := StorageGrant(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	seq, _, err = NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	// A deletion is seen by the scan; more writes can spend a renewed old grant
	// while its HTTP answer is pending.
	if _, err := db.ExecContext(ctx, `UPDATE org_storage SET ceiling_bytes = 200 WHERE org_id = ?`, orgOne); err != nil {
		t.Fatal(err)
	}
	if ok, err := ReserveStorage(ctx, db, orgOne, 30, time.Now()); err != nil || !ok {
		t.Fatalf("reserve while reporting: %v %v", ok, err)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{Used: 40, Admitted: snapshot.Admitted, Ceiling: 80, Expires: expiry}); err != nil {
		t.Fatal(err)
	}
	g, err := StorageGrant(ctx, db, orgOne)
	if err != nil || g.Used != 70 || g.Admitted != 130 {
		t.Fatalf("report erased reservations: %+v %v", g, err)
	}
	if ok, err := ReserveStorage(ctx, db, orgOne, 11, time.Now()); err != nil || ok {
		t.Fatalf("spent more than remaining headroom: %v %v", ok, err)
	}
	if ok, err := ReserveStorage(ctx, db, orgTwo, 1, time.Now()); err != nil || ok {
		t.Fatalf("missing org borrowed a grant: %v %v", ok, err)
	}
	if ok, err := ReserveStorage(ctx, db, orgOne, 1, expiry.Add(grantOutage)); err != nil || ok {
		t.Fatalf("expired grant: %v %v", ok, err)
	}
}

// DATA and mailbox/photo writers spend one shared counter. Multi-org delivery is
// all-or-none, and every reservation preserves the other apps' reported contribution.
func TestStorageMailReservations(t *testing.T) {
	ctx, db := context.Background(), openCache(t).DB
	now := time.Now()
	for _, org := range []string{orgOne, orgTwo} {
		seq, _, err := NextStorageSeq(ctx, db, org)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetGrant(ctx, db, org, seq, Grant{Ceiling: 10, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan bool, 2)
	var wg sync.WaitGroup
	wg.Go(func() {
		ok, err := ReserveStorage(ctx, db, orgOne, 10, now)
		if err != nil {
			t.Error(err)
		}
		results <- ok
	})
	wg.Go(func() {
		answer, err := ReserveMail(ctx, db, []MailReservation{{Org: orgOne, Bytes: 10}}, now)
		if err != nil {
			t.Error(err)
		}
		results <- answer == PoolMailAccept
	})
	wg.Wait()
	accepted := 0
	for range 2 {
		if <-results {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d writers with 10 bytes of headroom", accepted)
	}
	answer, err := ReserveMail(ctx, db, []MailReservation{{Org: orgTwo, Bytes: 5}, {Org: orgOne, Bytes: 1}}, now)
	if err != nil || answer != PoolMailTemporary {
		t.Fatalf("multi-org decision: %v %v", answer, err)
	}
	if g, _ := StorageGrant(ctx, db, orgTwo); g.Used != 0 {
		t.Fatalf("partial reservation for org two: %+v", g)
	}
	// Cached local usage grows while the last reported local usage stays fixed.
	const gb = 1_000_000_000
	seq, last, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{Used: 10 * gb, Admitted: last.Admitted, PoolBytes: 20 * gb, OrgUsed: 21 * gb, OverSince: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []PoolMail{PoolMailAccept, PoolMailAccept, PoolMailTemporary} {
		got, err := ReserveMail(ctx, db, []MailReservation{{Org: orgOne, Bytes: gb / 2}}, now)
		if err != nil || got != want {
			t.Fatalf("grace reservation %d: %v %v, want %v", i, got, err, want)
		}
	}
}

// The production driver, not database/sql's pool size, fences the grant read. Pin two
// independent pools to one physical connection each, observe the second waiting for
// the advisory lock before its first read, then race both for one message of headroom.
func TestStorageMailPostgresSeparateConnections(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	first, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	first.SetMaxOpenConns(1)
	second.SetMaxOpenConns(1)
	// Both handles borrow from one shared pool, so the second read can be handed the
	// first read's released backend. Hold the first connection while reading the second.
	var pidA, pidB int
	connA, err := first.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	if err := connA.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pidA); err != nil {
		t.Fatal(err)
	}
	if err := second.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pidB); err != nil {
		t.Fatal(err)
	}
	if pidA == pidB {
		t.Fatal("test did not open separate PostgreSQL connections")
	}
	if err := connA.Close(); err != nil {
		t.Fatal(err)
	}
	grant := func() {
		t.Helper()
		seq, last, err := NextStorageSeq(ctx, first, orgOne)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetGrant(ctx, first, orgOne, seq, Grant{Admitted: last.Admitted, Ceiling: 10, Expires: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	grant()
	held, err := first.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback() }()
	type result struct {
		answer PoolMail
		err    error
	}
	done := make(chan result, 2)
	go func() {
		a, err := ReserveMail(ctx, second, []MailReservation{{Org: orgOne, Bytes: 10}}, time.Now())
		done <- result{a, err}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := held.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory' AND datname = current_database() AND pid <> pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("admission passed the held writer fence: %+v", r)
		case <-ctx.Done():
			t.Fatal("second connection never waited for the writer advisory lock")
		case <-ticker.C:
		}
	}
	if err := held.Rollback(); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.answer != PoolMailAccept {
		t.Fatalf("admission after fence release: %+v", r)
	}
	grant()
	start := make(chan struct{})
	for _, db := range []*sql.DB{first, second} {
		go func(db *sql.DB) {
			<-start
			a, err := ReserveMail(ctx, db, []MailReservation{{Org: orgOne, Bytes: 10}}, time.Now())
			done <- result{a, err}
		}(db)
	}
	close(start)
	accepted := 0
	for range 2 {
		r := <-done
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.answer == PoolMailAccept {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("%d separate connections spent one message of headroom", accepted)
	}
	if g, err := StorageGrant(ctx, first, orgOne); err != nil || g.Used != 10 {
		t.Fatalf("org overshot its grant: %+v %v", g, err)
	}
}

// Deterministically interleave a pending report's answer between an RCPT probe's
// grant read and date write. The sequence was drawn BEFORE the probe, so checking
// only that sequence would not protect against the answer clearing the overrun.
func TestStaleOverrunProbeCannotUndoRecovery(t *testing.T) {
	ctx, db := context.Background(), openCache(t).DB
	now := time.Unix(1_800_000_000, 0)
	const pool = 20_000_000_000
	seq, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: pool, OrgUsed: pool + PoolOverage(pool), OverSince: now.Add(-24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// Recovery HTTP request is already in flight when the RCPT probe reads the cache.
	seq, _, err = NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := StorageGrant(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	answer, first, end := snapshot.Mail(snapshot.Used, 1, now)
	if answer != PoolMailTemporary || end.IsZero() {
		t.Fatalf("old probe did not exhaust grace: %v %v", answer, end)
	}
	// Its response confirms recovery and clears the dates, using the very same seq.
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: pool, OrgUsed: pool - 1, Ceiling: 100, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := MarkOverrun(ctx, db, orgOne, snapshot.Revision, first, end); err != nil {
		t.Fatal(err)
	}
	recovered, err := StorageGrant(ctx, db, orgOne)
	if err != nil || !recovered.FirstOver.IsZero() || !recovered.GraceEnd.IsZero() {
		t.Fatalf("stale probe restored cleared overrun: %+v %v", recovered, err)
	}
	// A genuine later overrun must get a fresh seven days, not the old grace_end.
	seq, _, err = NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOne, seq, Grant{PoolBytes: pool, OrgUsed: pool + 1}); err != nil {
		t.Fatal(err)
	}
	current, err := StorageGrant(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(5 * 24 * time.Hour)
	answer, first, end = current.Mail(current.Used, 1, later)
	if answer != PoolMailAccept || !first.Equal(later) || !end.IsZero() {
		t.Fatalf("new overrun lost fresh grace: %v first %v end %v", answer, first, end)
	}
	if err := MarkOverrun(ctx, db, orgOne, current.Revision, first, end); err != nil {
		t.Fatal(err)
	}
	current, err = StorageGrant(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		want PoolMail
	}{
		{later.Add(GracePeriod - time.Second), PoolMailAccept},
		{later.Add(GracePeriod), PoolMailTemporary},
		{later.Add(GracePeriod + TemporaryAfter), PoolMailRefuse},
	} {
		if got, _, _ := current.Mail(current.Used, 1, c.at); got != c.want {
			t.Fatalf("at %v: got %v want %v", c.at, got, c.want)
		}
	}
}

// The batch draw and write give each org what NextStorageSeq and SetGrant give it alone.
func TestStorageBatchMatchesSingleOrg(t *testing.T) {
	ctx := context.Background()
	db := openCache(t).DB
	started := time.Now().UnixMilli()
	s1, _, err := NextStorageSeq(ctx, db, orgOne) // orgOne already has a row; orgTwo does not
	if err != nil {
		t.Fatal(err)
	}
	seqs, lasts, err := NextStorageSeqs(ctx, db, []string{orgTwo, orgOne})
	if err != nil || len(seqs) != 2 || seqs[0] < started || seqs[1] != s1+1 || len(lasts) != 2 {
		t.Fatalf("seqs %v %v", seqs, err)
	}
	again, _, err := NextStorageSeqs(ctx, db, []string{orgOne})
	if err != nil || again[0] != s1+2 {
		t.Fatalf("a second draw reused a sequence: %v %v", again, err)
	}
	exp := time.Now().Add(time.Hour)
	err = SetGrants(ctx, db, []GrantWrite{
		{Org: orgTwo, Seq: seqs[0], Grant: Grant{Used: 5, Ceiling: 100, Expires: exp, PoolBytes: 1000}},
		{Org: orgOne, Seq: seqs[1], Grant: Grant{Used: 7, Ceiling: 200, Expires: exp, PoolBytes: 1000}}, // stale: seq s1+2 was drawn since
	})
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := StorageGrant(ctx, db, orgTwo); g.Ceiling != 100 || g.Used != 5 {
		t.Fatalf("org two: %+v", g)
	}
	if g, _ := StorageGrant(ctx, db, orgOne); g.Ceiling == 200 {
		t.Fatalf("a stale answer overwrote the newer draw: %+v", g)
	}
	// Multi-org batch preserves concurrent reservations and clears/retains overrun marks.
	sA, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	sB, _, err := NextStorageSeq(ctx, db, orgTwo)
	if err != nil {
		t.Fatal(err)
	}
	overAt := time.Unix(1_800_000_000, 0)
	if err := SetGrants(ctx, db, []GrantWrite{
		{Org: orgOne, Seq: sA, Grant: Grant{Used: 10, Ceiling: 100, Expires: exp, PoolBytes: 50, OrgUsed: 60, OverSince: overAt}},
		{Org: orgTwo, Seq: sB, Grant: Grant{Used: 20, Ceiling: 100, Expires: exp, PoolBytes: 50, OrgUsed: 20}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := MarkOverrun(ctx, db, orgOne, 1, overAt, overAt); err != nil {
		t.Fatal(err)
	}
	if ok, err := ReserveStorage(ctx, db, orgTwo, 7, time.Now()); !ok || err != nil {
		t.Fatalf("reserve org two: %v %v", ok, err)
	}
	snapA, _ := StorageGrant(ctx, db, orgOne)
	snapB, _ := StorageGrant(ctx, db, orgTwo)
	sA2, _, err := NextStorageSeq(ctx, db, orgOne)
	if err != nil {
		t.Fatal(err)
	}
	sB2, _, err := NextStorageSeq(ctx, db, orgTwo)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrants(ctx, db, []GrantWrite{
		{Org: orgOne, Seq: sA2, Grant: Grant{Used: 10, Admitted: snapA.Admitted, Ceiling: 100, Expires: exp, PoolBytes: 50, OrgUsed: 40}}, // back within pool: clears overrun
		{Org: orgTwo, Seq: sB2, Grant: Grant{Used: 25, Admitted: snapB.Admitted - 7, Ceiling: 100, Expires: exp, PoolBytes: 50, OrgUsed: 25}},
	}); err != nil {
		t.Fatal(err)
	}
	if g, _ := StorageGrant(ctx, db, orgOne); !g.FirstOver.IsZero() || !g.GraceEnd.IsZero() || !g.OverSince.IsZero() {
		t.Fatalf("batch did not clear recovered overrun: %+v", g)
	}
	if g, _ := StorageGrant(ctx, db, orgTwo); g.Used != 32 || g.Reported != 25 {
		t.Fatalf("batch did not preserve concurrent reservation: %+v", g)
	}
}

// StorageDueReportOrgs returns only orgs needing a report: missing grant, grant expiring at
// or before renewBefore, un-reconciled reservations, headroom below minHeadroom, or active
// overrun. Idle orgs with fresh grants and headroom are skipped; deleted and staff orgs
// are always excluded.
func TestStorageDueReportOrgs(t *testing.T) {
	g := openCache(t)
	ctx, db := t.Context(), g.DB
	now := time.Unix(1_800_000_000, 0)
	const minHeadroom = 128 << 20
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	orgQuiet := orgOne
	orgExpiring := orgTwo
	orgDirty := "1a2b3c4d-0000-4000-8000-00000000000c"
	orgLowRoom := "1a2b3c4d-0000-4000-8000-00000000000d"
	orgOver := "1a2b3c4d-0000-4000-8000-00000000000e"
	orgNew := "1a2b3c4d-0000-4000-8000-00000000000f"
	orgDeleted := "1a2b3c4d-0000-4000-8000-000000000010"

	for id, status := range map[string]string{
		orgQuiet: "active", orgExpiring: "active", orgDirty: "active",
		orgLowRoom: "active", orgOver: "active", orgNew: "active",
		orgDeleted: "deleted", staffA: "active",
	} {
		check(ApplyOrg(ctx, db, suitedir.Org{ID: id, Status: status, Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`)}, now))
	}
	set := func(org string, grant Grant) {
		t.Helper()
		seq, _, err := NextStorageSeq(ctx, db, org)
		check(err)
		check(SetGrant(ctx, db, org, seq, grant))
	}
	fresh := now.Add(GrantTTL)
	set(orgQuiet, Grant{Used: 100, Ceiling: 100 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 100})
	set(orgExpiring, Grant{Used: 100, Ceiling: 100 + 256<<20, Expires: now.Add(GrantTTL / 2), PoolBytes: 1 << 40, OrgUsed: 100})
	set(orgDirty, Grant{Used: 100, Ceiling: 100 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 100})
	if ok, err := ReserveStorage(ctx, db, orgDirty, 50, now); !ok || err != nil {
		t.Fatalf("reserve orgDirty: %v %v", ok, err)
	}
	set(orgLowRoom, Grant{Used: 100, Ceiling: 100 + minHeadroom - 1, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 100})
	set(orgOver, Grant{Used: 100, Ceiling: 100 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 100, OverSince: now.Add(-time.Minute)})

	due, err := StorageReportOrgs(ctx, db, staffA, StorageReportDue{RenewBefore: now.Add(GrantTTL / 2), MinHeadroom: minHeadroom})
	check(err)
	got := map[string]bool{}
	for _, o := range due {
		got[o.ID] = true
	}
	for _, want := range []string{orgExpiring, orgDirty, orgLowRoom, orgOver, orgNew} {
		if !got[want] {
			t.Errorf("expected due org %s missing from %+v", want, got)
		}
	}
	for _, skip := range []string{orgQuiet, orgDeleted, staffA} {
		if got[skip] {
			t.Errorf("unexpected org %s included in due set %+v", skip, got)
		}
	}
}

// A reservation bumps a durable dirty generation that stays due across a raced report
// reconciling used_bytes == reported_bytes, and clears only after a later stable scan
// observes unchanged bytes at the same dirty generation (both SetGrant and batched SetGrants).
func TestStorageDirtyGenerationClearsOnlyOnStableScan(t *testing.T) {
	g := openCache(t)
	ctx, db := t.Context(), g.DB
	now := time.Unix(1_800_000_000, 0)
	fresh := now.Add(GrantTTL)
	const minHeadroom = 128 << 20
	dueArg := StorageReportDue{RenewBefore: now.Add(GrantTTL / 2), MinHeadroom: minHeadroom}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{orgOne, orgTwo} {
		check(ApplyOrg(ctx, db, suitedir.Org{ID: id, Status: "active", Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`)}, now))
		seq, _, err := NextStorageSeq(ctx, db, id)
		check(err)
		check(SetGrant(ctx, db, id, seq, Grant{Used: 100, Ceiling: 100 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 100}))
	}
	dueSet := func() map[string]StorageReportOrg {
		t.Helper()
		orgs, err := StorageReportOrgs(ctx, db, staffA, dueArg)
		check(err)
		m := make(map[string]StorageReportOrg, len(orgs))
		for _, o := range orgs {
			m[o.ID] = o
		}
		return m
	}
	if m := dueSet(); len(m) != 0 {
		t.Fatalf("fresh quiet orgs reported due: %+v", m)
	}

	// Reserve on orgOne (ReserveStorage) and orgTwo (ReserveMail), then simulate a raced
	// report that measured pre-commit bytes (100) and reconciled used_bytes == reported_bytes.
	if ok, err := ReserveStorage(ctx, db, orgOne, 50, now); !ok || err != nil {
		t.Fatalf("reserve orgOne: %v %v", ok, err)
	}
	if ans, err := ReserveMail(ctx, db, []MailReservation{{Org: orgTwo, Bytes: 60}}, now); ans != PoolMailAccept || err != nil {
		t.Fatalf("reserve mail orgTwo: %v %v", ans, err)
	}
	due := dueSet()
	if len(due) != 2 || due[orgOne].DirtyGen == 0 || due[orgTwo].DirtyGen == 0 {
		t.Fatalf("both reserved orgs must be due with non-zero dirty_gen: %+v", due)
	}

	applyBatch := func(usedOne, usedTwo int64, snap map[string]StorageReportOrg) {
		t.Helper()
		seqs, _, err := NextStorageSeqs(ctx, db, []string{orgOne, orgTwo})
		check(err)
		check(SetGrants(ctx, db, []GrantWrite{
			{Org: orgOne, Seq: seqs[0], Grant: Grant{Used: usedOne, Admitted: snap[orgOne].Admitted, DirtyGen: snap[orgOne].DirtyGen, Ceiling: usedOne + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: usedOne}},
			{Org: orgTwo, Seq: seqs[1], Grant: Grant{Used: usedTwo, Admitted: snap[orgTwo].Admitted, DirtyGen: snap[orgTwo].DirtyGen, Ceiling: usedTwo + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: usedTwo}},
		}))
	}

	// Scan 1 (raced): measures 100 (pre-commit). Reconciles used == reported == 100, but
	// must NOT clear dirty_gen yet.
	applyBatch(100, 100, due)
	for _, id := range []string{orgOne, orgTwo} {
		gr, err := StorageGrant(ctx, db, id)
		check(err)
		if gr.Used != 100 || gr.Reported != 100 {
			t.Fatalf("%s after raced scan 1: %+v", id, gr)
		}
	}
	due = dueSet()
	if len(due) != 2 {
		t.Fatalf("after raced scan 1, orgs must remain due until a later stable scan: %+v", due)
	}

	// Scan 2: writers committed -> measures 150 / 160 (reported_bytes changed, still not stable).
	applyBatch(150, 160, due)
	due = dueSet()
	if len(due) != 2 {
		t.Fatalf("after scan 2 observed changed bytes, orgs must remain due for stable confirmation: %+v", due)
	}

	// Concurrent reservation during scan 3 on orgOne prevents clearing orgOne, while orgTwo
	// stabilizes and clears.
	if ok, err := ReserveStorage(ctx, db, orgOne, 25, now); !ok || err != nil {
		t.Fatalf("concurrent reserve orgOne: %v %v", ok, err)
	}
	applyBatch(150, 160, due)
	due = dueSet()
	if _, ok := due[orgTwo]; ok {
		t.Fatalf("orgTwo did not clear after stable scan 3: %+v", due)
	}
	if _, ok := due[orgOne]; !ok {
		t.Fatalf("orgOne cleared despite concurrent reservation during scan 3: %+v", due)
	}

	// ReleaseMail also bumps dirty_gen on a quiet org.
	check(ReleaseMail(ctx, db, orgTwo, 10))
	due = dueSet()
	if _, ok := due[orgTwo]; !ok {
		t.Fatalf("ReleaseMail did not mark quiet orgTwo dirty: %+v", due)
	}

	// Stabilize orgOne via single SetGrant and orgTwo via batched SetGrants, then prove
	// MarkStorageDirty durably re-marks both due (e.g. when a paused writer commits after
	// two or more unchanged scans already stabilized clean_gen).
	for range 2 {
		due = dueSet()
		seqOne, _, err := NextStorageSeq(ctx, db, orgOne)
		check(err)
		check(SetGrant(ctx, db, orgOne, seqOne, Grant{Used: 150, Admitted: due[orgOne].Admitted, DirtyGen: due[orgOne].DirtyGen, Ceiling: 150 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 150}))
		seqTwo, _, err := NextStorageSeq(ctx, db, orgTwo)
		check(err)
		check(SetGrants(ctx, db, []GrantWrite{
			{Org: orgTwo, Seq: seqTwo, Grant: Grant{Used: 160, Admitted: due[orgTwo].Admitted, DirtyGen: due[orgTwo].DirtyGen, Ceiling: 160 + 256<<20, Expires: fresh, PoolBytes: 1 << 40, OrgUsed: 160}},
		}))
	}
	if m := dueSet(); len(m) != 0 {
		t.Fatalf("both orgs should be quiet after two stable scans: %+v", m)
	}
	check(MarkStorageDirty(ctx, db, orgOne, orgTwo))
	due = dueSet()
	if len(due) != 2 {
		t.Fatalf("MarkStorageDirty did not re-mark stabilized orgs due: %+v", due)
	}
}
