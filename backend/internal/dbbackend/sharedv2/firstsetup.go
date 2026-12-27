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
// the login roles the passwords the servers will use. Stopped at any point it has changed
// nothing, and it may run again until a server has stored something.
func FirstSetup(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey, passwords map[string]string) error {
	verifiers := map[string]string{}
	for _, role := range dbbackend.LoginRoles {
		v, err := scramVerifier(passwords[role], salt())
		if err != nil {
			return fmt.Errorf("the password for %s: %w", role, err)
		}
		verifiers[role] = v
	}
	err := provisionWith(ctx, conn, scope, purge, &hooks{
		begin: func(tx pgx.Tx) error { return alone(ctx, tx, true, sessionWait) },
		ours:  func(tx pgx.Tx) error { return refuseUsed(ctx, tx) },
		end: func(tx pgx.Tx) error {
			if err := setPasswords(ctx, tx, verifiers); err != nil {
				return err
			}
			return alone(ctx, tx, true, 0)
		},
	})
	if err != nil {
		return err
	}
	for _, role := range dbbackend.LoginRoles {
		if err := signIn(ctx, conn, role, passwords[role]); err != nil {
			return fmt.Errorf("the database is provisioned, but %s cannot sign in with the password of its URL; put that right and run this again: %w", role, err)
		}
	}
	return nil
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
	if err := alone(ctx, tx, false, sessionWait); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, statements); err != nil {
		return err
	}
	return alone(ctx, tx, false, 0)
}

// DescribeRoleSettings lists the settings KyPost's roles have in the whole cluster.
func DescribeRoleSettings(ctx context.Context, conn *pgx.Conn) (string, error) {
	var s string
	err := conn.QueryRow(ctx, `SELECT COALESCE(string_agg('  ' || rolname || ': ' || COALESCE(array_to_string(rolconfig, ', '), 'none'), E'\n' ORDER BY rolname), '')
		FROM pg_catalog.pg_roles WHERE rolname = ANY ($1)`, dbbackend.LoginRoles).Scan(&s)
	return s, err
}

// sessionWait is how long the sessions that stopped processes left in a pooler get to go: a
// hosted cell's PgBouncer closes an idle one after a minute.
var sessionWait = 90 * time.Second

// sessionsSQL counts the other sessions of KyPost's roles in the whole cluster, and with $1 of
// anybody in this database. Background workers have no user.
var sessionsSQL = `SELECT count(*), COALESCE(string_agg(DISTINCT format('%s in %s for %s', usename, datname, date_trunc('second', clock_timestamp() - backend_start)), '; '), '')
	FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND usesysid IS NOT NULL
	AND ($1 AND datname = current_database() OR starts_with(usename, 'kypost'))`

func alone(ctx context.Context, tx pgx.Tx, database bool, wait time.Duration) error {
	for deadline := time.Now().Add(wait); ; {
		// A transaction keeps the first list it saw.
		if _, err := tx.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
			return err
		}
		var n int
		var which string
		if err := tx.QueryRow(ctx, sessionsSQL, database).Scan(&n, &which); err != nil {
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
// locale, with somebody else's tables, or with anything a server has stored. Provisioning itself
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
			AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
			OR n.nspname = ANY ($1) AND n.nspname NOT IN ('kypost_rls', 'kypost_catalog') AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND (n.nspname, c.relname) <> ('kypost_state', 'meta')) ORDER BY 1`, schemas)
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

// setPasswords gives kypost_system and kypost_purge their passwords, and kypost one if it has
// none: on a cluster that already serves KyPost it keeps the one it has. PostgreSQL gets salted
// verifiers, never a password, and even those are kept out of its logs and statistics.
func setPasswords(ctx context.Context, tx pgx.Tx, verifiers map[string]string) error {
	if _, err := tx.Exec(ctx, quietSQL); err != nil {
		return err
	}
	for _, role := range dbbackend.LoginRoles {
		if role == "kypost" {
			var has bool
			if err := tx.QueryRow(ctx, `SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = $1`, role).Scan(&has); err != nil {
				return err
			}
			if has {
				continue
			}
		}
		// Only base64, "$", ":" and "-" besides letters and digits: nothing to quote.
		if _, err := tx.Exec(ctx, `ALTER ROLE `+role+` PASSWORD '`+verifiers[role]+`'`); err != nil {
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

// signIn connects to conn's database as role.
func signIn(ctx context.Context, conn *pgx.Conn, role, password string) error {
	cfg := conn.Config()
	cfg.User, cfg.Password = role, password
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	return c.Close(ctx)
}
