package mailbox_test

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// The spec §7.2 B1 and B3 harnesses for the shared_v2 store. They run only
// with KYPOST_BENCH_SHARED=1 (plus KYPOST_TEST_DATABASE_URL), at the scale the
// environment sets; the defaults are a smoke run. Full scale, per the spec:
//
//	B3: KYPOST_BENCH_MAILBOXES=25000 KYPOST_BENCH_ROWS=2000, once with
//	    KYPOST_BENCH_PARTITIONS=16 and once with 32, on the CCX33 cell host.
//	B1: KYPOST_BENCH_MAILBOXES=10000 KYPOST_BENCH_REQUESTS=100000, with
//	    KYPOST_BENCH_RUNTIME_URL pointing at PgBouncer (16 and 104 conns).
//
// Both read the database host's /proc through pg_read_file, so the database
// must run on Linux. Results go to the test log.

func benchEnv(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		t.Fatalf("%s=%q is not a positive integer", name, v)
	}
	return n
}

type benchCell struct {
	e      *sharedv2test.Env
	owners []mailbox.Owner
	orgs   []string
	rows   int
}

func benchMailbox(i int) (string, mailbox.Owner) {
	mbx := fmt.Sprintf("bench%06d", i)
	return fmt.Sprintf("org%05d", i/10), mailbox.Owner{Issuer: "https://id.example", Subject: "sub-" + mbx, Mailbox: mbx}
}

// seedCell prepares n mailboxes through the store, then bulk-loads rows
// messages each (one in ten in Archive) with inline bodies of bodyBytes. The
// bulk load runs as the superuser with triggers off and sets the counters
// afterwards, as a migration would.
func seedCell(t *testing.T, n, rows, bodyBytes, partitions int) *benchCell {
	t.Helper()
	ctx := context.Background()
	e := sharedv2test.Setup(t)
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	if partitions != 16 {
		repartition(t, e, partitions)
	}
	c := &benchCell{e: e, rows: rows}
	start := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := make(chan error, 8)
	next := 0
	for range 8 {
		wg.Go(func() {
			for {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= n {
					return
				}
				org, o := benchMailbox(i)
				if _, err := mailbox.PrepareShared(ctx, org, o, limits, true); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for i := range n {
		org, o := benchMailbox(i)
		c.owners, c.orgs = append(c.owners, o), append(c.orgs, org)
	}
	t.Logf("prepared %d mailboxes in %v (%.2f ms each, 8 workers)", n, time.Since(start), float64(time.Since(start).Microseconds())/1000/float64(n)*8)

	start = time.Now()
	if _, err := e.Super.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	const batch = 200
	for lo := 0; lo < n; lo += batch {
		ids := make([]string, 0, batch)
		for i := lo; i < min(lo+batch, n); i++ {
			ids = append(ids, c.owners[i].Mailbox)
		}
		for _, q := range []string{
			`INSERT INTO kypost_mail.messages (org_id, mailbox_id, id, folder, body_state, size_bytes, digest, sender, subject,
 sent_to, cc, bcc, at_utc, seen, labels)
 SELECT m.org_id, m.mailbox_id, i, CASE WHEN i % 10 = 0 THEN 'Archive' ELSE 'INBOX' END, 1, $2, md5(m.mailbox_id || i),
  'a@example.org', 'subject ' || i, 'b@example.org', '', '', '2026-06-01T10:00:00Z', i % 3 = 0, '[]'
 FROM kypost_mail.mailboxes AS m, generate_series(1, $3::bigint) AS i WHERE m.mailbox_id = ANY ($1)`,
			`INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw)
 SELECT m.org_id, m.mailbox_id, i, convert_to(left(repeat(md5(m.mailbox_id || i), ($2 / 32) + 1), $2), 'UTF8')
 FROM kypost_mail.mailboxes AS m, generate_series(1, $3::bigint) AS i WHERE m.mailbox_id = ANY ($1)`,
			`UPDATE kypost_mail.mailboxes SET next_message_id = $3 + 1, records = $3, payload_bytes = $3 * $2
 WHERE mailbox_id = ANY ($1)`,
		} {
			if _, err := e.Super.Exec(ctx, q, ids, bodyBytes, rows); err != nil {
				t.Fatalf("seeding: %v", err)
			}
		}
	}
	if _, err := e.Super.Exec(ctx, `SET session_replication_role = origin; ANALYZE`); err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded %d messages in %v", n*rows, time.Since(start))
	return c
}

// repartition rebuilds the three hash-partitioned tables, still empty, with
// n partitions so B3 can compare 16 with 32.
func repartition(t *testing.T, e *sharedv2test.Env, n int) {
	t.Helper()
	_, err := e.Super.Exec(context.Background(), fmt.Sprintf(`DO $$
DECLARE t TEXT; i INT;
BEGIN
  FOREACH t IN ARRAY ARRAY['message_bodies', 'changes', 'messages'] LOOP
    FOR i IN 0..15 LOOP
      EXECUTE format('ALTER TABLE kypost_mail.%%I DETACH PARTITION kypost_mail.%%I', t, t || '_p' || lpad(i::text, 2, '0'));
      EXECUTE format('DROP TABLE kypost_mail.%%I', t || '_p' || lpad(i::text, 2, '0'));
    END LOOP;
  END LOOP;
  FOREACH t IN ARRAY ARRAY['messages', 'message_bodies', 'changes'] LOOP
    FOR i IN 0..%[1]d - 1 LOOP
      EXECUTE format('CREATE TABLE kypost_mail.%%I PARTITION OF kypost_mail.%%I FOR VALUES WITH (MODULUS %[1]d, REMAINDER %%s)%%s',
        t || '_p' || lpad(i::text, 2, '0'), t, i, CASE WHEN t = 'messages' THEN ' WITH (fillfactor = 85)' ELSE '' END);
    END LOOP;
  END LOOP;
END $$`, n))
	if err != nil {
		t.Fatalf("repartitioning to %d: %v", n, err)
	}
}

func percentiles(d []time.Duration) string {
	slices.Sort(d)
	at := func(p float64) time.Duration { return d[min(len(d)-1, int(float64(len(d))*p))] }
	return fmt.Sprintf("p50 %v  p95 %v  p99 %v  (n=%d)", at(.5), at(.95), at(.99), len(d))
}

func (c *benchCell) open(t *testing.T, i int) *mailbox.Store {
	t.Helper()
	s, err := mailbox.OpenShared(context.Background(), c.orgs[i], c.owners[i], limits)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// statsFlushed waits for idle backends to publish their statistics (they do
// so at most every 10 s when idle).
func statsFlushed() { time.Sleep(11 * time.Second) }

// B3: growth and partition count. Logs table/index size, B-tree heights,
// p95/p99 of List/SetFlags/Append/Changes, HOT ratio and a VACUUM cycle.
func TestBenchSharedB3Growth(t *testing.T) {
	if os.Getenv("KYPOST_BENCH_SHARED") == "" {
		t.Skip("set KYPOST_BENCH_SHARED=1 to run the B3 harness")
	}
	n, rows := benchEnv(t, "KYPOST_BENCH_MAILBOXES", 200), benchEnv(t, "KYPOST_BENCH_ROWS", 200)
	parts, ops := benchEnv(t, "KYPOST_BENCH_PARTITIONS", 16), benchEnv(t, "KYPOST_BENCH_OPS", 300)
	c := seedCell(t, n, rows, benchEnv(t, "KYPOST_BENCH_BODY", 512), parts)
	ctx := context.Background()
	if _, err := c.e.Super.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pgstattuple`); err != nil {
		t.Fatal(err)
	}
	var heap, idx, bodies int64
	err := c.e.Super.QueryRow(ctx, `SELECT sum(pg_table_size(r.oid)), sum(pg_indexes_size(r.oid)),
 (SELECT sum(pg_total_relation_size(b.oid)) FROM pg_class AS b JOIN pg_namespace AS bn ON bn.oid = b.relnamespace
  WHERE bn.nspname = 'kypost_mail' AND b.relname LIKE 'message\_bodies\_p%')
 FROM pg_class AS r JOIN pg_namespace AS n ON n.oid = r.relnamespace
 WHERE n.nspname = 'kypost_mail' AND r.relname LIKE 'messages\_p%' AND r.relkind = 'r'`).Scan(&heap, &idx, &bodies)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("B3 %d partitions, %d mailboxes x %d rows: messages heap %.2f GB, indexes %.2f GB, bodies %.2f GB",
		parts, n, rows, float64(heap)/1e9, float64(idx)/1e9, float64(bodies)/1e9)
	heights, err := c.e.Super.Query(ctx, `SELECT regexp_replace(i.relname, '^messages_p\d+_', ''), max((pgstatindex(i.oid::regclass)).tree_level) + 1
 FROM pg_class AS i JOIN pg_namespace AS n ON n.oid = i.relnamespace
 WHERE n.nspname = 'kypost_mail' AND i.relkind = 'i' AND i.relname LIKE 'messages\_p%' GROUP BY 1 ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for heights.Next() {
		var name string
		var h int
		if err := heights.Scan(&name, &h); err != nil {
			t.Fatal(err)
		}
		t.Logf("B3 B-tree height (max over partitions) %s: %d", name, h)
	}
	if err := heights.Err(); err != nil {
		t.Fatal(err)
	}

	var upd0, hot0 int64
	_ = c.e.Super.QueryRow(ctx, `SELECT COALESCE(sum(n_tup_upd), 0), COALESCE(sum(n_tup_hot_upd), 0) FROM pg_stat_user_tables
 WHERE schemaname = 'kypost_mail' AND relname LIKE 'messages\_p%'`).Scan(&upd0, &hot0)
	var list, flags, appends, changes []time.Duration
	r := rand.New(rand.NewPCG(1, 2))
	for range ops {
		i := r.IntN(n)
		s := c.open(t, i)
		id := int64(1 + r.IntN(rows))
		folder := "INBOX"
		if id%10 == 0 {
			folder = "Archive"
		}
		for _, op := range []struct {
			to *[]time.Duration
			do func() error
		}{
			{&list, func() error { _, err := s.List(ctx, "INBOX", 0, 50); return err }},
			{&flags, func() error { return s.SetSeenForTest(ctx, folder, id, r.IntN(2) == 0) }},
			{&appends, func() error {
				_, err := s.Append(ctx, "Drafts", bytes.NewReader(msg("bench", "draft")), true)
				return err
			}},
			{&changes, func() error { _, _, err := s.Changes(ctx, 0, 100); return err }},
		} {
			start := time.Now()
			if err := op.do(); err != nil {
				t.Fatal(err)
			}
			*op.to = append(*op.to, time.Since(start))
		}
		_ = s.Close()
	}
	t.Logf("B3 List     %s", percentiles(list))
	t.Logf("B3 SetFlags %s", percentiles(flags))
	t.Logf("B3 Append   %s", percentiles(appends))
	t.Logf("B3 Changes  %s", percentiles(changes))
	statsFlushed()
	var upd, hot int64
	_, _ = c.e.Super.Exec(ctx, `SELECT pg_stat_clear_snapshot()`)
	_ = c.e.Super.QueryRow(ctx, `SELECT COALESCE(sum(n_tup_upd), 0), COALESCE(sum(n_tup_hot_upd), 0) FROM pg_stat_user_tables
 WHERE schemaname = 'kypost_mail' AND relname LIKE 'messages\_p%'`).Scan(&upd, &hot)
	if upd > upd0 {
		t.Logf("B3 messages HOT ratio %.3f (%d of %d updates)", float64(hot-hot0)/float64(upd-upd0), hot-hot0, upd-upd0)
	}
	start := time.Now()
	if _, err := c.e.Super.Exec(ctx, `VACUUM (ANALYZE) kypost_mail.messages`); err != nil {
		t.Fatal(err)
	}
	t.Logf("B3 VACUUM (ANALYZE) of messages (autovacuum cycle proxy): %v", time.Since(start))
}

var rssAnon = regexp.MustCompile(`RssAnon:\s+(\d+) kB`)

// B1: backend RSS under a mixed load across every tenant, backend churn, and
// the RLS verifier's call ratio and cost from track_functions.
func TestBenchSharedB1RSSAndVerifier(t *testing.T) {
	if os.Getenv("KYPOST_BENCH_SHARED") == "" {
		t.Skip("set KYPOST_BENCH_SHARED=1 to run the B1 harness")
	}
	n, requests := benchEnv(t, "KYPOST_BENCH_MAILBOXES", 200), benchEnv(t, "KYPOST_BENCH_REQUESTS", 2000)
	c := seedCell(t, n, benchEnv(t, "KYPOST_BENCH_ROWS", 100), 512, 16)
	ctx := context.Background()
	var db string
	if err := c.e.Super.QueryRow(ctx, `SELECT current_database()`).Scan(&db); err != nil {
		t.Fatal(err)
	}
	if _, err := c.e.Super.Exec(ctx, `ALTER DATABASE `+pgx.Identifier{db}.Sanitize()+` SET track_functions = 'all'`); err != nil {
		t.Fatal(err)
	}
	// A new pool (pools are per URL), so every connection has track_functions.
	runtime := os.Getenv("KYPOST_BENCH_RUNTIME_URL")
	if runtime == "" {
		u, _ := url.Parse(c.e.RoleURL("kypost"))
		q := u.Query()
		q.Set("application_name", "kypost-b1")
		u.RawQuery = q.Encode()
		runtime = u.String()
	}
	dbbackend.SetURLForTest(t, runtime)

	// Verifier calls per statement, one statement class at a time.
	calls := func() (n int64, self float64) {
		_, _ = c.e.Super.Exec(ctx, `SELECT pg_stat_clear_snapshot()`)
		_ = c.e.Super.QueryRow(ctx, `SELECT COALESCE(sum(calls), 0), COALESCE(sum(self_time), 0) FROM pg_stat_user_functions
 WHERE schemaname = 'kypost_rls' AND funcname = 'verified_mailbox_cap'`).Scan(&n, &self)
		return n, self
	}
	const per = 100 // statements per class, one message each
	if c.rows < per {
		t.Fatalf("B1 needs KYPOST_BENCH_ROWS >= %d", per)
	}
	org, mbx := c.orgs[0], c.owners[0].Mailbox
	scope := dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: mbx}
	for _, class := range []struct {
		name, sql string
		max       float64
	}{
		{"SELECT", `SELECT count(*) FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND folder = 'INBOX' AND id > $3`, 1},
		{"INSERT", `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, $2, 'm', $3)`, 1},
		{"UPDATE", `UPDATE kypost_mail.messages SET seen = NOT seen WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, 2},
		{"DELETE", `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`, 1},
	} {
		statsFlushed()
		before, selfBefore := calls()
		for i := range per {
			err := dbbackend.ScopedTx(ctx, scope, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, class.sql, org, mbx, int64(1+i))
				return err
			})
			if err != nil {
				t.Fatalf("%s: %v", class.name, err)
			}
		}
		statsFlushed()
		after, selfAfter := calls()
		ratio := float64(after-before) / per
		t.Logf("B1 verifier calls per %s: %.2f, mean self time %.1f µs", class.name, ratio, (selfAfter-selfBefore)*1000/float64(max(after-before, 1)))
		if ratio > class.max {
			t.Errorf("B1 verifier ratio per %s = %.2f, spec bound %.1f", class.name, ratio, class.max)
		}
	}

	// Mixed load over every tenant.
	start := time.Now()
	r := rand.New(rand.NewPCG(3, 4))
	var wg sync.WaitGroup
	work := make(chan int)
	for range 16 {
		wg.Go(func() {
			for k := range work {
				i := k % n
				s := c.open(t, i)
				id := int64(1 + k%c.rows)
				switch k % 4 {
				case 0:
					_, _ = s.List(ctx, "INBOX", 0, 50)
				case 1:
					_, _ = s.Raw(ctx, "INBOX", id)
				case 2:
					_ = s.Update(ctx, "INBOX", id, k%2 == 0, false, nil)
				default:
					_, _, _ = s.Changes(ctx, 0, 100)
				}
				_ = s.Close()
			}
		})
	}
	for range requests {
		work <- r.IntN(n * 4)
	}
	close(work)
	wg.Wait()
	elapsed := time.Since(start)
	rows, err := c.e.Super.Query(ctx, `SELECT pid, backend_start, pg_read_file('/proc/' || pid || '/status')
 FROM pg_stat_activity WHERE usename = 'kypost' AND datname = current_database()`)
	if err != nil {
		t.Fatal(err)
	}
	var worst, total int64
	var backends, forked int
	for rows.Next() {
		var pid int
		var born time.Time
		var status string
		if err := rows.Scan(&pid, &born, &status); err != nil {
			t.Fatal(err)
		}
		m := rssAnon.FindStringSubmatch(status)
		if m == nil {
			t.Fatalf("no RssAnon for backend %d", pid)
		}
		kb, _ := strconv.ParseInt(m[1], 10, 64)
		worst, total, backends = max(worst, kb), total+kb, backends+1
		if born.After(start) {
			forked++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("B1 %d requests over %d mailboxes in %v: %d kypost backends, RssAnon max %.1f MiB, total %.1f MiB, %d forked during the load (%.3f/s)",
		requests, n, elapsed, backends, float64(worst)/1024, float64(total)/1024, forked, float64(forked)/elapsed.Seconds())
	if worst > 18*1024 {
		t.Errorf("B1 backend RssAnon %.1f MiB exceeds the 18 MiB cap", float64(worst)/1024)
	}
}
