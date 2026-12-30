package sharedv2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

// partCounts is how many parts messages, message_bodies, changes and processed have.
func partCounts(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	var s string
	if err := conn.QueryRow(context.Background(), `SELECT string_agg((SELECT count(*) FROM pg_inherits WHERE inhparent = p::regclass)::text, ' ' ORDER BY o)
		FROM unnest(ARRAY['kypost_mail.messages', 'kypost_mail.message_bodies', 'kypost_mail.changes', 'kypost_user_state.processed'])
		WITH ORDINALITY AS u (p, o)`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// partSeed fills 40 mailboxes, enough to reach many parts, and the mailbox the reads below use.
const partSeed = `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
	SELECT 'orgA', m, 'iss', 'sub ' || m, 'active', 1, 1, 1, 'ns', 'rg', 1 FROM (SELECT 'mbx' || g AS m FROM generate_series(1, 40) AS g UNION ALL SELECT 'mbxA') AS x;
	INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) SELECT org_id, mailbox_id, 'INBOX' FROM kypost_mail.mailboxes;
	INSERT INTO kypost_mail.messages (org_id, mailbox_id, id, folder, body_state, digest, sender, subject, sent_to, cc, bcc, at_utc)
	SELECT org_id, mailbox_id, g, 'INBOX', 1, 'd', 's', 'subject ' || g, 't', '', '', 'now' FROM kypost_mail.mailboxes, generate_series(1, 3) AS g;
	INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw) SELECT org_id, mailbox_id, id, convert_to('raw ' || mailbox_id, 'UTF8') FROM kypost_mail.messages;
	INSERT INTO kypost_mail.changes (org_id, mailbox_id, revision, message_id, folder) SELECT org_id, mailbox_id, id, id, 'INBOX' FROM kypost_mail.messages;`

// partSums sums up every row of the three tables with the part it lies in.
func partSums(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	var s string
	if err := conn.QueryRow(context.Background(), `SELECT concat_ws(' ',
		(SELECT count(*) || ':' || md5(string_agg(tableoid::regclass || m::text, ',' ORDER BY mailbox_id, id)) FROM kypost_mail.messages AS m),
		(SELECT count(*) || ':' || md5(string_agg(tableoid::regclass || b::text, ',' ORDER BY mailbox_id, message_id)) FROM kypost_mail.message_bodies AS b),
		(SELECT count(*) || ':' || md5(string_agg(tableoid::regclass || c::text, ',' ORDER BY mailbox_id, revision, message_id)) FROM kypost_mail.changes AS c))`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// A new database has 32 parts of each mail table. One that was set up with 16 takes this release
// and keeps its parts and its rows where they are.
func TestMailTableParts(t *testing.T) {
	e := setup(t)
	if got := partCounts(t, e.super); got != "32 32 32 16" {
		t.Fatalf("a new database has %s parts, want 32 32 32 16", got)
	}

	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	ctx := context.Background()
	conn := superConn(t, dbbackend.FreshDatabaseForTest(t))
	keys, err := dbbackend.ParseScopeKeys([]byte("1 " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sharedv2test.Provision(ctx, conn, keys, sharedv2test.PurgeKeys()); err != nil {
		t.Fatal(err)
	}
	sharedv2test.Repartition(t, conn, 16)
	if _, err := conn.Exec(ctx, `UPDATE kypost_catalog.releases SET n = n - 1, definitions = 'before', rights = ARRAY(SELECT r FROM kypost_catalog.current_rights() AS r WHERE r NOT LIKE '% is part of %');`+partSeed); err != nil {
		t.Fatal(err)
	}
	before := partSums(t, conn)
	unlock, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for range 2 {
		if err := sharedv2.LaterRelease(ctx, conn, conn.Config().Database, conn.Config(), keys, sharedv2test.PurgeKeys()); err != nil {
			t.Fatal(err)
		}
		if got := partCounts(t, conn); got != "16 16 16 16" {
			t.Fatalf("a database with 16 parts has %s after this release", got)
		}
		if after := partSums(t, conn); after != before || !strings.HasPrefix(after, "123:") {
			t.Fatalf("rows changed or moved:\n%s\n%s", before, after)
		}
	}
}

// Every part holds the mail of some mailboxes. So provisioning refuses a database in use whose
// parts are not one complete set, and changes nothing; a server doesn't start on one either.
func TestIncompletePartsAreRefused(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	unlock, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	serve(t)
	start := func() error {
		dbbackend.SetURLsForTest(t, e.roleURL("kypost_system"), e.roleURL("kypost"))
		return dbbackend.Check(ctx)
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.super.Exec(ctx, `SET session_replication_role = replica; TRUNCATE kypost_mail.messages, kypost_mail.message_bodies, kypost_mail.changes CASCADE; SET session_replication_role = origin`); err != nil {
		t.Fatal(err)
	}
	refused := func(what, counts, startSays string) {
		t.Helper()
		before := partCounts(t, e.super)
		err := sharedv2.Provision(ctx, e.super, e.scopeKeys(t), sharedv2test.PurgeKeys())
		if err == nil || !strings.Contains(err.Error(), "not one complete set of 16 or 32 (found: "+counts+")") {
			t.Errorf("%s: provisioning said %v, want %s", what, err, counts)
		}
		if after := partCounts(t, e.super); after != before {
			t.Errorf("%s: parts %s became %s", what, before, after)
		}
		if err := start(); err == nil || !strings.Contains(err.Error(), startSays) {
			t.Errorf("%s: a start said %v, want %q", what, err, startSays)
		}
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := e.super.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const attach = `ALTER TABLE kypost_mail.changes ATTACH PARTITION kypost_mail.changes_p07 FOR VALUES WITH (MODULUS 32, REMAINDER 7)`
	exec(`ALTER TABLE kypost_mail.changes DETACH PARTITION kypost_mail.changes_p07`)
	refused("one detached", "messages 32, message_bodies 32, changes 31", "missing: table kypost_mail.changes_p07 is part of table kypost_mail.changes")
	exec(attach)
	if err := start(); err != nil {
		t.Fatalf("whole again: %v", err)
	}
	exec(`ALTER TABLE kypost_mail.changes_p07 RENAME TO changes_other`)
	refused("another name", "messages 32, message_bodies 32, changes 32", "missing: table kypost_mail.changes_p07")
	exec(`ALTER TABLE kypost_mail.changes_other RENAME TO changes_p07`)
	sharedv2test.Repartition(t, e.super, 16, "changes")
	refused("16 beside 32", "messages 32, message_bodies 32, changes 16", "is part of table kypost_mail.changes, FOR VALUES WITH (modulus 16, ")
	sharedv2test.Repartition(t, e.super, 0)
	refused("none left", "messages 0, message_bodies 0, changes 0", "missing: table kypost_mail.messages_p")
	// A restore that stopped halfway: only the mail came back, or the release table without its rows.
	exec(`ALTER TABLE kypost_catalog.releases RENAME TO releases_away`)
	refused("no release table", "messages 0, message_bodies 0, changes 0", "")
	exec(`ALTER TABLE kypost_catalog.releases_away RENAME TO releases`)
	exec(`SET session_replication_role = replica; DELETE FROM kypost_catalog.releases; TRUNCATE kypost_mail.mailboxes CASCADE; SET session_replication_role = origin`)
	refused("no release and no mailbox", "messages 0, message_bodies 0, changes 0", "")
}

// B2: under both custom and generic plans, the RLS-wrapped hot reads touch only one part of each
// table, whether it has 32 or 16, and an index serves them.
func TestSharedTablePreparedPlanPruningAndIndexUse(t *testing.T) {
	for _, parts := range []int{32, 16} {
		t.Run(fmt.Sprint(parts), func(t *testing.T) {
			e := setup(t)
			ctx := context.Background()
			if parts != 32 {
				if _, err := e.super.Exec(ctx, `SET session_replication_role = replica; TRUNCATE kypost_mail.messages, kypost_mail.message_bodies, kypost_mail.changes CASCADE; SET session_replication_role = origin`); err != nil {
					t.Fatal(err)
				}
				sharedv2test.Repartition(t, e.super, parts)
			}
			for table, q := range map[string]string{
				"messages": `SELECT id FROM kypost_mail.messages
					WHERE org_id = $1 AND mailbox_id = $2 AND folder = 'INBOX' AND body_state > 0 ORDER BY id DESC LIMIT 50`,
				"message_bodies": `SELECT raw FROM kypost_mail.message_bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = 1`,
				"changes":        `SELECT message_id FROM kypost_mail.changes WHERE org_id = $1 AND mailbox_id = $2 AND revision > 0 ORDER BY revision LIMIT 50`,
			} {
				hotReadPrunes(t, e, table, q, parts)
			}
		})
	}
}

func hotReadPrunes(t *testing.T, e *env, table, q string, parts int) {
	t.Helper()
	ctx := context.Background()
	tx := e.capTx(t, e.connect(t, "kypost"), "mailbox", "orgA", "mbxA", soon(), "")
	if _, err := tx.Exec(ctx, `PREPARE hot(TEXT, TEXT) AS `+strings.ReplaceAll(q, "\n", " ")); err != nil {
		t.Fatal(err)
	}
	plan := func(mode string) string {
		t.Helper()
		if _, err := tx.Exec(ctx, `SET LOCAL plan_cache_mode = `+mode); err != nil {
			t.Fatal(err)
		}
		var js []map[string]any
		if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, FORMAT JSON) EXECUTE hot('orgA', 'mbxA')`).Scan(&js); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(js)
		return string(b)
	}
	one, removed := `"Relation Name":"`+table+`_p`, fmt.Sprintf(`"Subplans Removed":%d`, parts-1)
	if p := plan("force_custom_plan"); strings.Count(p, one) != 1 {
		t.Errorf("%s: the custom plan scans %d of %d parts, want 1:\n%s", table, strings.Count(p, one), parts, p)
	}
	if p := plan("force_generic_plan"); !strings.Contains(p, removed) || strings.Count(p, one) != 1 {
		t.Errorf("%s: the generic plan does not leave out %d of %d parts at run time:\n%s", table, parts-1, parts, p)
	}
	for range 10 { // auto mode switches to the generic plan after 5 runs
		if _, err := tx.Exec(ctx, `EXECUTE hot('orgA', 'mbxA')`); err != nil {
			t.Fatal(err)
		}
	}
	if p := plan("auto"); strings.Count(p, one) != 1 {
		t.Errorf("%s: the auto plan after 10 runs is unpruned:\n%s", table, p)
	}
	// Tiny test tables favour seq scans; with them off, the RLS predicate
	// must still leave an index usable.
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	if p := plan("force_generic_plan"); !strings.Contains(p, `"Index Name":"`+table+`_p`) {
		t.Errorf("%s: no index serves the hot read:\n%s", table, p)
	}
}
