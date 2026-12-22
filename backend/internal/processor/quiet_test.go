//go:build linux

package processor

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// An unchanged native mailbox is passed over after a pass that left nothing
// pending; new mail, quietRecheck and poll-now each bring it back.
func TestQuietMailboxSkippedUntilItChanges(t *testing.T) {
	p, _, u, m := nativeMailboxFixture(t)
	polled, appendTo := quietHarness(t, p, u)

	appendTo("")
	p.tick()
	p.quietMu.Lock()
	_, quiet := p.quiet[quietKey(u.ID, "")]
	p.quietMu.Unlock()
	if quiet { // it may have stopped before a body it could not read
		t.Fatal("a pass that found mail left its mailbox quiet")
	}
	for range 3 { // process, then passes until labelling's own writes settle
		p.tick()
	}
	if n := polled(p.tick); n != 0 {
		t.Fatalf("unchanged mailboxes: %d polled, want both passed over", n)
	}
	appendTo(m.ID)
	if n := polled(p.tick); n != 1 {
		t.Fatalf("after mail to the extra mailbox: %d polled, want 1", n)
	}
	if n := polled(p.TriggerNow); n != 2 {
		t.Fatalf("poll now: %d polled, want every mailbox", n)
	}
	p.quietMu.Lock()
	for k, q := range p.quiet {
		q.at = time.Now().Add(-quietRecheck)
		p.quiet[k] = q
	}
	p.quietMu.Unlock()
	if n := polled(p.tick); n != 2 {
		t.Fatalf("after quietRecheck: %d polled, want every mailbox", n)
	}
}

// An idle mailbox writes nothing to its state on a full pass, and the poll cycle in
// the daemon's health vouches for it. One failed pass, and it does not.
func TestIdleTickWritesNothingAndPublishesThePollCycle(t *testing.T) {
	p, _, u, _ := nativeMailboxFixture(t)
	polled, _ := quietHarness(t, p, u)
	for range 3 {
		p.tick()
	}
	primary := tickStore(t, p, u)
	before, ok, _, err := primary.LastPollTick()
	if err != nil || !ok {
		t.Fatalf("no first tick: %v %v", ok, err)
	}
	// Two seconds, so a rewritten record would show.
	time.Sleep(2 * time.Second)
	stamp, stamped := stampMailbox(filepath.Join(p.userStateDir(u.ID), "state.db"))
	p.forgetQuiet()
	if n := polled(p.tick); n != 2 {
		t.Fatalf("%d polled, want a full pass", n)
	}
	if after, _, _, err := primary.LastPollTick(); err != nil || after != before {
		t.Fatalf("an idle pass rewrote its record: %+v -> %+v (%v)", before, after, err)
	}
	if !dbbackend.Postgres() {
		if now, ok := stampMailbox(filepath.Join(p.userStateDir(u.ID), "state.db")); !ok || !stamped || now != stamp {
			t.Fatalf("an idle pass wrote state.db: %v -> %v", stamp, now)
		}
	}
	st := p.health.GetStatus()
	cycle, err := time.Parse(time.RFC3339, st.PollCycleUTC)
	if err != nil || time.Since(cycle) > 5*time.Second || slices.Contains(st.PollMissed, u.ID) {
		t.Fatalf("poll cycle %q missed %v", st.PollCycleUTC, st.PollMissed)
	}

	p.forgetQuiet()
	p.nativeMail = false // both mailboxes fail
	p.tick()
	if st := p.health.GetStatus(); !slices.Contains(st.PollMissed, u.ID) || st.PollMissedMore {
		t.Fatalf("missed %v more %v after one failed pass, want the user", st.PollMissed, st.PollMissedMore)
	}
	p.nativeMail = true
	p.tick()
	if st := p.health.GetStatus(); slices.Contains(st.PollMissed, u.ID) {
		t.Fatalf("missed %v after a good pass", st.PollMissed)
	}
}

// A mailbox whose IMAP settings are gone is not vouched for from the next tick on.
func TestPollCycleMissesAMailboxWithoutSettings(t *testing.T) {
	p, u := newTickTestPoller(t, &scriptedMailbox{})
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	if err := os.WriteFile(p.userIMAPConfigPath(u.ID), []byte("test client"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.tick()
	if st := p.health.GetStatus(); st.PollCycleUTC == "" || slices.Contains(st.PollMissed, u.ID) {
		t.Fatalf("cycle %q missed %v after a good poll", st.PollCycleUTC, st.PollMissed)
	}
	if err := os.Remove(p.userIMAPConfigPath(u.ID)); err != nil {
		t.Fatal(err)
	}
	p.tick()
	if st := p.health.GetStatus(); !slices.Contains(st.PollMissed, u.ID) {
		t.Fatalf("missed %v without settings, want the user", st.PollMissed)
	}
}

func TestCutMissed(t *testing.T) {
	missed := map[string]bool{}
	for i := range health.MaxPollMissed {
		missed[strconv.Itoa(i)] = true
	}
	if ids, more := cutMissed(missed); len(ids) != health.MaxPollMissed || more {
		t.Fatalf("%d listed, more %v", len(ids), more)
	}
	missed["one more"] = true
	if ids, more := cutMissed(missed); len(ids) != health.MaxPollMissed || !more {
		t.Fatalf("%d listed, more %v, want the list cut", len(ids), more)
	}
}

// Deferred mail keeps its mailbox in every pass.
func TestDeferringMailboxIsNeverQuiet(t *testing.T) {
	p, _, u, _ := nativeMailboxFixture(t)
	settings := config.DefaultUserSettings()
	settings.Labels.AutoApplyEnabled = true
	if err := config.SaveUserSettings(p.userSettingsPath(u.ID), settings); err != nil {
		t.Fatal(err)
	}
	p.cfg.RateLimits.PerMinute, p.cfg.RateLimits.PerHour = 0, 0 // the classifier's budget defers it
	polled, appendTo := quietHarness(t, p, u)
	appendTo("")
	for range 3 {
		p.tick()
	}
	if n := polled(p.tick); n != 1 {
		t.Fatalf("%d polled, want the primary with deferred mail polled and the empty extra passed over", n)
	}
}

// On PostgreSQL, idle mailboxes must be skipped between quietRecheck intervals
// using a single bulk stamp snapshot per tick, while new mail delivery and
// mailbox mutations wake only the changed mailbox on the very next tick.
func TestQuietMailboxPostgresIdleTransactionsAndWake(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fresh := dbbackend.FreshDatabaseForTest(t)

	ctx := context.Background()
	p, _ := newTickTestPoller(t, nil)
	p.EnableNativeMail()
	const issuer = "https://identity.example.test"
	if err := sso.NewStore(p.configDir).Save(sso.SSOSettings{Enabled: true, IssuerURL: issuer, ClientID: "kypost"}); err != nil {
		t.Fatal(err)
	}
	life := sso.NewLifecycleStore(p.configDir)
	domains := sso.NewNativeDomainStore(p.configDir)
	if _, err := domains.Configure(ctx, "example.test", issuer); err != nil {
		t.Fatal(err)
	}
	domains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := domains.Read()
		return []string{d.RecordValue()}, err
	})

	const numUsers = 20
	created := make([]users.User, 0, numUsers)
	for i := range numUsers {
		sub := fmt.Sprintf("idle-%02d", i)
		raw := []byte(fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":true,"emails":[{"value":"%s@example.test","primary":true}],"meta":{"version":"W/\"1\""}}`, sub, sub, sub, sub))
		var resource sso.DirectoryUser
		if err := json.Unmarshal(raw, &resource); err != nil {
			t.Fatal(err)
		}
		ev := syncauth.Event{ID: "create-" + sub, Type: "user.created", At: time.Now()}
		if _, err := life.ApplyDirectoryUser(issuer, ev, resource, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil }); err != nil {
			t.Fatal(err)
		}
		u, err := life.AllocateNativeAccount(ctx, p.stateDir, issuer, sub, domains, p.users, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}, "")
		if err != nil {
			t.Fatal(err)
		}
		settings := config.DefaultUserSettings()
		settings.Labels.AutoApplyEnabled = false
		if err := config.SaveUserSettings(p.userSettingsPath(u.ID), settings); err != nil {
			t.Fatal(err)
		}
		created = append(created, u)
	}

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	p.log = logger
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	polled := func(tick func()) int {
		t.Helper()
		logs.Reset()
		tick()
		return strings.Count(logs.String(), "user poll tick summary")
	}

	// Initial passes settle every mailbox.
	for range 3 {
		p.tick()
	}

	stats, err := sql.Open("pgx", fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer stats.Close()
	xacts := func() (n int64) {
		t.Helper()
		time.Sleep(1500 * time.Millisecond) // wait for pg_stat_database flush
		if err := stats.QueryRow(`SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	const idleTicks = 5
	before := xacts()
	idlePolled := 0
	for range idleTicks {
		idlePolled += polled(p.tick)
	}
	idleXacts := xacts() - before
	t.Logf("POSTGRES_IDLE_MEASURE mailboxes=%d ticks=%d polled=%d xacts=%d", numUsers, idleTicks, idlePolled, idleXacts)
	if idlePolled != 0 {
		t.Fatalf("idle ticks polled %d mailboxes across %d ticks (%d DB xacts), want 0", idlePolled, idleTicks, idleXacts)
	}
	// Before quiet-skip, 5 ticks x 20 mailboxes spent ~22,700 DB xacts.
	// With quiet-skip, per-tick work is O(1) (users/authority list + one bulk stamp query).
	if idleXacts > 2000 {
		t.Fatalf("idle ticks spent %d DB transactions across %d ticks of %d quiet mailboxes, want <= 2000", idleXacts, idleTicks, numUsers)
	}

	// A full pass over idle mailboxes (every quietRecheck) writes no row either. Read from
	// the rows themselves: the statistics views get a pooled connection's counts late.
	written := func() map[string]string {
		t.Helper()
		var union string
		if err := stats.QueryRow(`SELECT string_agg(format('SELECT %L AS name, count(*) || '' rows, newest '' || COALESCE(max(xmin::text::bigint), 0) AS state FROM %I.%I', schemaname || '.' || tablename, schemaname, tablename), ' UNION ALL ')
 FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`).Scan(&union); err != nil {
			t.Fatal(err)
		}
		rs, err := stats.Query(union)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		out := map[string]string{}
		for rs.Next() {
			var name, state string
			if err := rs.Scan(&name, &state); err != nil {
				t.Fatal(err)
			}
			out[name] = state
		}
		if err := rs.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rowsBefore := written()
	p.forgetQuiet()
	if n := polled(p.tick); n != numUsers {
		t.Fatalf("full pass: %d polled, want %d", n, numUsers)
	}
	for name, state := range written() {
		if state != rowsBefore[name] {
			t.Errorf("a full pass over idle mailboxes wrote %s: %s -> %s", name, rowsBefore[name], state)
		}
	}

	// Missing or nil stamp snapshot fails open (never skips a quiet mailbox).
	if p.skipQuiet(quietKey(created[0].ID, ""), nil) {
		t.Fatal("skipQuiet must not skip when pgStamps is nil")
	}
	if p.skipQuiet(quietKey(created[0].ID, ""), map[string]int64{}) {
		t.Fatal("skipQuiet must not skip when mailbox schema is absent from pgStamps")
	}

	openStore := func(u users.User) (*mailbox.Store, sso.NativeAssignment) {
		t.Helper()
		a, _, err := p.nativeMailboxAssignment(ctx, u.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		st, err := mailbox.OpenExisting(filepath.Join(a.Dir(p.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		return st, a
	}

	// New mail delivery wakes only the recipient mailbox on the very next tick.
	target := created[0]
	store0, a0 := openStore(target)
	msgRaw := "From: sender@outside.test\r\nTo: " + a0.Address + "\r\nSubject: wakeup-delivery\r\n\r\nhello"
	deliveredID, err := store0.Import(ctx, mailbox.Receipt{
		Gateway:    "maddy",
		Delivery:   "deliv-wake-1",
		Sender:     "sender@outside.test",
		Recipients: []mailbox.Recipient{{Address: a0.Address, Generation: 1}},
	}, strings.NewReader(msgRaw))
	_ = store0.Close()
	if err != nil {
		t.Fatal(err)
	}
	wakeStart := time.Now()
	if n := polled(p.tick); n != 1 {
		t.Fatalf("after delivery to 1 of %d mailboxes: %d polled, want 1", numUsers, n)
	}
	pickupLatency := time.Since(wakeStart)
	t.Logf("POSTGRES_DELIVERY_WAKE pickup_latency=%s message_id=%d", pickupLatency, deliveredID)
	d := mustDecisions(t, tickStore(t, p, target), 10)
	if len(d) != 1 || d[0].MessageID != strconv.FormatInt(deliveredID, 10) {
		t.Fatalf("expected immediate decision for delivered message %d, got %+v", deliveredID, d)
	}

	// Settle again after processing.
	for range 2 {
		p.tick()
	}
	if n := polled(p.tick); n != 0 {
		t.Fatalf("after settling post-delivery: %d polled, want 0", n)
	}

	// An in-place mailbox mutation (flag/label update) wakes only that mailbox.
	store0, _ = openStore(target)
	if err := store0.Update(ctx, "INBOX", deliveredID, true, true, []string{"Important"}); err != nil {
		_ = store0.Close()
		t.Fatal(err)
	}
	_ = store0.Close()
	if n := polled(p.tick); n != 1 {
		t.Fatalf("after mutation to 1 of %d mailboxes: %d polled, want 1", numUsers, n)
	}

	// TriggerUnreadSweep clears quiet state and polls every mailbox.
	if n := polled(p.TriggerUnreadSweep); n != numUsers {
		t.Fatalf("unread sweep: %d polled, want %d", n, numUsers)
	}
}

func TestQuietRecheckStaggeredWithinBound(t *testing.T) {
	half := quietRecheck / 2
	buckets := map[int]bool{}
	for i := range 200 {
		key := quietKey(fmt.Sprintf("user-%03d", i), "")
		d := quietRecheckFor(key)
		if d < half || d > quietRecheck {
			t.Fatalf("quietRecheckFor(%q) = %v, want in [%v, %v]", key, d, half, quietRecheck)
		}
		if d2 := quietRecheckFor(key); d2 != d {
			t.Fatalf("quietRecheckFor(%q) not deterministic: %v vs %v", key, d, d2)
		}
		buckets[int((d-half)/(time.Minute/2))] = true
	}
	if len(buckets) < 6 {
		t.Fatalf("expected staggered recheck windows across [5m, 10m], got only %d buckets", len(buckets))
	}
}

func quietHarness(t *testing.T, p *Poller, u users.User) (polled func(func()) int, appendTo func(string)) {
	t.Helper()
	ctx := context.Background()
	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	p.log = logger
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	polled = func(tick func()) int {
		t.Helper()
		logs.Reset()
		tick()
		return strings.Count(logs.String(), "user poll tick summary")
	}
	appendTo = func(mailboxID string) {
		t.Helper()
		a, _, err := p.nativeMailboxAssignment(ctx, u.ID, mailboxID)
		if err != nil {
			t.Fatal(err)
		}
		store, err := mailbox.OpenExisting(filepath.Join(a.Dir(p.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if _, err := store.Append(ctx, "INBOX", bytes.NewBufferString("From: sender@outside.test\r\nTo: "+a.Address+"\r\nSubject: hi\r\n\r\nbody"), false); err != nil {
			t.Fatal(err)
		}
	}

	return polled, appendTo
}
