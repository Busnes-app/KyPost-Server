package sharedv2

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// PerStoreRoleSettings takes back what 01_roles.sql sets on the role that both layouts share.
// The settings belong to the whole cluster and are too short for servers of the per-store layout.
const PerStoreRoleSettings = `ALTER ROLE kypost RESET statement_timeout;
ALTER ROLE kypost RESET transaction_timeout;
ALTER ROLE kypost SET idle_in_transaction_session_timeout = '30s';`

// FirstSetup is Provision for a cell that has no mail on this layout yet: in the same
// transaction it also refuses a database that is in use or not KyPost's, refuses while a KyPost
// process is connected anywhere in the cluster (the roles' settings are cluster-wide), and gives
// kypost_system and kypost_purge the passwords the servers will use. Stopped at any point it has changed
// nothing, and it may run again until a server has stored something. conn must lead to database,
// in the cluster to which the servers' own URL leads. logins are the servers' URLs by role.
func FirstSetup(ctx context.Context, conn *pgx.Conn, database string, logins map[string]*pgx.ConnConfig, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	if err := needSuperuser(ctx, conn); err != nil {
		return err
	}
	verifiers := map[string]string{}
	for _, role := range dbbackend.LoginRoles {
		if role == "kypost" {
			continue // signs in already
		}
		v, err := scramVerifier(logins[role].Password, salt())
		if err != nil {
			return fmt.Errorf("the password for %s: %w", role, err)
		}
		verifiers[role] = v
	}
	own, held, err := sameCluster(ctx, conn, database, logins["kypost"])
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	defer held.Close(context.Background())
	err = provisionWith(ctx, conn, scope, purge, &hooks{
		begin: func(tx pgx.Tx) error { return alone(ctx, tx, true, sessionWait, own) },
		ours:  func(tx pgx.Tx) error { return refuseUsed(ctx, tx) },
		end: func(tx pgx.Tx) error {
			if err := setPasswords(ctx, tx, verifiers); err != nil {
				return err
			}
			return alone(ctx, tx, true, 0, own)
		},
	})
	if err != nil {
		return err
	}
	for _, role := range dbbackend.LoginRoles {
		if err := signIn(ctx, conn, role, logins[role].Password); err != nil {
			return fmt.Errorf("the database is provisioned, but %s cannot sign in with the password of its URL; put that right and run this again: %w", role, err)
		}
	}
	return nil
}

// LaterRelease is Provision for a cell whose database is already in use: for a release that changes
// tables, and for new keys. It has FirstSetup's care about the place and about other processes: database must
// be the one to which the servers' own URL leads, it must have been set up before, and no KyPost
// process may be connected anywhere in the cluster. It changes everything or nothing, no password,
// and may run again at any time.
func LaterRelease(ctx context.Context, conn *pgx.Conn, database string, runtime *pgx.ConnConfig, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	if err := needSuperuser(ctx, conn); err != nil {
		return err
	}
	own, held, err := sameCluster(ctx, conn, database, runtime)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	defer held.Close(context.Background())
	var serves string
	if err := held.QueryRow(ctx, `SELECT current_database()`).Scan(&serves); err != nil {
		return err
	}
	if serves != database {
		return fmt.Errorf("nothing was changed: %s leads to database %q, not to %q", dbbackend.EnvURL, serves, database)
	}
	return provisionWith(ctx, conn, scope, purge, &hooks{
		begin: func(tx pgx.Tx) error { return alone(ctx, tx, false, sessionWait, own) },
		ours: func(tx pgx.Tx) error {
			// What every finished provisioning leaves; the tables alone prove none.
			for _, q := range []string{
				`SELECT to_regclass('kypost_catalog.releases') IS NOT NULL AND to_regclass('kypost_state.meta') IS NOT NULL`,
				`SELECT EXISTS (SELECT 1 FROM kypost_catalog.releases) AND EXISTS (SELECT 1 FROM kypost_state.meta WHERE key = 'storage_layout' AND value = 'shared_v2')`,
			} {
				var known bool
				if err := tx.QueryRow(ctx, q).Scan(&known); err != nil {
					return err
				}
				if !known {
					return fmt.Errorf("nothing was changed: database %s was never set up for KyPost; a new cell needs --first-setup", database)
				}
			}
			return nil
		},
		end: func(tx pgx.Tx) error { return alone(ctx, tx, false, 0, own) },
	})
}

// sameCluster refuses a superuser connection that leads somewhere else than was meant: to another
// database than the one named, or to another cluster than the servers' own URL. That one has to
// sign in as kypost: a refusal would not tell which cluster it came from, and a wrong password is
// found before anything is changed. The connection stays open for the whole run, so that no one
// gets its place in a pooler, and is not counted as a server's: own is its process.
func sameCluster(ctx context.Context, conn *pgx.Conn, database string, runtime *pgx.ConnConfig) (own uint32, held *pgx.Conn, err error) {
	const started = `SELECT pg_backend_pid(), extract(epoch FROM pg_postmaster_start_time())::text`
	var name, here, there string
	if err := conn.QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		return 0, nil, err
	}
	if name != database {
		return 0, nil, fmt.Errorf("the superuser URL leads to database %q, not to %q", name, database)
	}
	if err := conn.QueryRow(ctx, started).Scan(&own, &here); err != nil {
		return 0, nil, err
	}
	held, err = pgx.ConnectConfig(ctx, runtime)
	if err != nil {
		return 0, nil, fmt.Errorf("%s does not sign in, so it can't be told whether it leads to this cluster; role kypost and its password must exist before: %w", dbbackend.EnvURL, err)
	}
	if err = held.QueryRow(ctx, started).Scan(&own, &there); err == nil && there != here {
		err = fmt.Errorf("the superuser URL and %s lead to different PostgreSQL clusters", dbbackend.EnvURL)
	}
	if err != nil {
		_ = held.Close(ctx)
		return 0, nil, err
	}
	return own, held, nil
}

// RoleSettings gives the roles this layout's cluster-wide settings, or takes them back for the
// per-store layout, and changes nothing else. No KyPost process may be connected.
func RoleSettings(ctx context.Context, conn *pgx.Conn, perStore bool) error {
	if err := needSuperuser(ctx, conn); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error { return roleSettings(ctx, tx, perStore) })
}

func roleSettings(ctx context.Context, tx pgx.Tx, perStore bool) error {
	statements := PerStoreRoleSettings
	if !perStore {
		b, err := sqlFiles.ReadFile("sql/01_roles.sql")
		if err != nil {
			return err
		}
		var found bool
		// Behind the block that creates the roles there are only their settings.
		if _, statements, found = strings.Cut(string(b), "$roles$;"); !found {
			return errors.New("sql/01_roles.sql has no role block")
		}
	}
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout TO '3s'; SET LOCAL search_path TO pg_catalog`); err != nil {
		return err
	}
	if err := alone(ctx, tx, false, sessionWait, 0); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, statements); err != nil {
		return err
	}
	return alone(ctx, tx, false, 0, 0)
}

// DescribeRoleSettings lists the settings KyPost's roles have in the whole cluster, and those they
// have in one database only.
func DescribeRoleSettings(ctx context.Context, conn *pgx.Conn) (string, error) {
	var s string
	err := conn.QueryRow(ctx, `SELECT COALESCE(string_agg('  ' || rolname || COALESCE(' in database ' || datname, '') || ': ' || COALESCE(array_to_string(setconfig, ', '), 'none'),
			E'\n' ORDER BY rolname, datname NULLS FIRST), '  none of the roles exists')
		FROM pg_catalog.pg_roles r LEFT JOIN pg_catalog.pg_db_role_setting s ON s.setrole = r.oid LEFT JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase
		WHERE rolname = ANY ($1)`, dbbackend.LoginRoles).Scan(&s)
	return s, err
}

// sessionWait is how long the sessions that stopped processes left in a pooler get to go: a
// hosted cell's PgBouncer closes an idle one after a minute.
var sessionWait = 90 * time.Second

// sessionsSQL counts the other sessions of KyPost's roles in the whole cluster, and with $1 of
// anybody in this database. $2 is this run's own second one; background workers have no user.
// It finds what was forgotten. It can't hold off a process started after it, as little as
// the end of this command can: whoever runs it keeps KyPost stopped.
var sessionsSQL = `SELECT count(*), COALESCE(string_agg(DISTINCT format('%s in %s for %s', usename, datname, date_trunc('second', clock_timestamp() - backend_start)), '; '), '')
	FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND pid <> $2 AND usesysid IS NOT NULL
	AND ($1 AND datname = current_database() OR starts_with(usename, 'kypost'))`

func alone(ctx context.Context, tx pgx.Tx, database bool, wait time.Duration, own uint32) error {
	for deadline := time.Now().Add(wait); ; {
		// A transaction keeps the first list it saw.
		if _, err := tx.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
			return err
		}
		var n int
		var which string
		if err := tx.QueryRow(ctx, sessionsSQL, database, int32(own)).Scan(&n, &which); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("nothing was changed: %d other sessions (%s); stop every KyPost process and close them first", n, which)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// refuseUsed refuses a database that is not a new one for KyPost: with another encoding or
// locale, with somebody else's schemas, tables or functions (extensions may bring functions and
// views, and a pooler its password look-up), or with anything a server has stored. Provisioning itself
// writes only to kypost_rls, kypost_catalog and kypost_state.meta. It runs behind refuseStrangers.
func refuseUsed(ctx context.Context, tx pgx.Tx) error {
	var name, encoding, locale string
	if err := tx.QueryRow(ctx, `SELECT datname, pg_encoding_to_char(encoding), datcollate FROM pg_database WHERE datname = current_database()`).Scan(&name, &encoding, &locale); err != nil {
		return err
	}
	if name == "postgres" || name == "template1" {
		return fmt.Errorf("nothing was changed: %s is PostgreSQL's own database; create a new, empty one for KyPost", name)
	}
	if encoding != "UTF8" || locale != "C" {
		return fmt.Errorf("nothing was changed: database %s has encoding %s and locale %s, KyPost needs UTF8 and C", name, encoding, locale)
	}
	rows, err := tx.Query(ctx, `SELECT format('%I.%I', n.nspname, c.relname), n.nspname = ANY ($1)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND (n.nspname <> ALL ($1)
			AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e' AND c.relkind NOT IN ('r', 'p'))
			OR n.nspname = ANY ($1) AND n.nspname NOT IN ('kypost_rls', 'kypost_catalog') AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND (n.nspname, c.relname) <> ('kypost_state', 'meta'))
		UNION ALL SELECT format('function %I.%I', n.nspname, p.proname), false FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND n.nspname <> ALL ($1) AND p.proname <> 'pgbouncer_lookup'
			AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
		UNION ALL SELECT format('schema %I', n.nspname), false FROM pg_namespace n
		WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', 'public') AND n.nspname <> ALL ($1)
			AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_namespace'::regclass AND d.objid = n.oid AND d.deptype = 'e') ORDER BY 1`, schemas)
	if err != nil {
		return err
	}
	type table struct {
		Name string
		Ours bool
	}
	tables, err := pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		return err
	}
	for _, t := range tables {
		if !t.Ours {
			return fmt.Errorf("nothing was changed: database %s holds %s, which is not KyPost's; create a new, empty one", name, t.Name)
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+t.Name+`)`).Scan(&used); err != nil {
			return err
		}
		if used {
			return fmt.Errorf("nothing was changed: KyPost already uses database %s (%s is not empty); this command is only for the first set-up", name, t.Name)
		}
	}
	return nil
}

// setPasswords gives kypost_system and kypost_purge their passwords; kypost has its own already.
// PostgreSQL gets salted verifiers, never a password, and even those are kept out of its logs
// and statistics.
func setPasswords(ctx context.Context, tx pgx.Tx, verifiers map[string]string) error {
	if _, err := tx.Exec(ctx, quietSQL); err != nil {
		return err
	}
	for role, verifier := range verifiers {
		// Only base64, "$", ":" and "-" besides letters and digits: nothing to quote.
		if _, err := tx.Exec(ctx, `ALTER ROLE `+role+` PASSWORD '`+verifier+`'`); err != nil {
			return fmt.Errorf("setting the password of %s failed: %w", role, err)
		}
	}
	return nil
}

// quietSQL keeps this transaction's statements out of the server's log, pg_stat_activity,
// pg_stat_statements and pgaudit. The last two may not be loaded; PostgreSQL accepts the names.
const quietSQL = `SET LOCAL log_statement = 'none'; SET LOCAL log_min_duration_statement = -1; SET LOCAL log_min_duration_sample = -1;
SET LOCAL log_transaction_sample_rate = 0; SET LOCAL log_min_error_statement = 'panic'; SET LOCAL track_activities = off;
SET LOCAL pg_stat_statements.track = 'none'; SET LOCAL pgaudit.log = 'none'`

// scramVerifier is what PostgreSQL stores for a password (scram-sha-256, RFC 5803).
func scramVerifier(password string, salt []byte) (string, error) {
	if password == "" {
		return "", errors.New("the URL has none")
	}
	if strings.ContainsFunc(password, func(r rune) bool { return r < ' ' || r > '~' }) {
		return "", errors.New("only printable ASCII characters")
	}
	const rounds = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt, rounds, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(text string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(text))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", rounds, b64(salt), b64(stored[:]), b64(mac("Server Key"))), nil
}

func salt() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

// signIn connects to conn's database as role, on the very server conn is on: where the name means
// every node of the cluster, a standby may not have the new password yet.
func signIn(ctx context.Context, conn *pgx.Conn, role, password string) error {
	cfg := conn.Config()
	cfg.User, cfg.Password = role, password
	server := conn.PgConn().Conn().RemoteAddr()
	cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, server.Network(), server.String())
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	return c.Close(ctx)
}
