package dbbackend

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// EnvPurgeURL is the same database as kypost_purge, the one role that may run the erasure
// functions of the shared_v2 layout. Only the daemon gets it.
const (
	EnvPurgeURL     = "KYPOST_PURGE_DATABASE_URL"
	EnvPurgeURLFile = "KYPOST_PURGE_DATABASE_URL_FILE"
)

// ErrNoPurgeURL is a process that may not erase.
var ErrNoPurgeURL = errors.New("erasing mail on the shared_v2 layout needs KYPOST_PURGE_DATABASE_URL_FILE, as the role kypost_purge, in the daemon")

// HasPurgeURL reports whether this process was given the erasing role.
func HasPurgeURL() bool {
	raw, err := readURL(EnvPurgeURL, EnvPurgeURLFile)
	return raw != "" || err != nil
}

// PurgeConn opens one connection as kypost_purge, on the database that the stores use. The
// caller closes it. ponytail: no pool; erasures are rare and run one at a time.
func PurgeConn(ctx context.Context) (*pgx.Conn, error) {
	raw, err := readURL(EnvPurgeURL, EnvPurgeURLFile)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, ErrNoPurgeURL
	}
	cat, err := root(ctx)
	if err != nil {
		return nil, err
	}
	const where = `SELECT current_database() || ' ' || pg_postmaster_start_time()`
	var ours, its, role string
	if err := cat.QueryRowContext(ctx, where).Scan(&ours); err != nil {
		return nil, err
	}
	cfg, err := pgdialect.Config(raw)
	if err != nil {
		return nil, pgdialect.ErrBadURL
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connecting to Postgres at %s: %w", pgdialect.Describe(raw), scrub(err, raw))
	}
	err = conn.QueryRow(ctx, where+`, session_user::text`).Scan(&its, &role)
	if err == nil && (role != "kypost_purge" || its != ours) {
		err = errors.New("KYPOST_PURGE_DATABASE_URL is not the role kypost_purge on the stores' database")
	}
	if err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, scrub(err, raw)
	}
	return conn, nil
}

// ReplaceDatabaseID gives a restored database of the shared_v2 layout a name of its own: an
// erasure order signed for the database it was copied from works in it no more.
// fence-restored-database only (RunAsOperator).
func ReplaceDatabaseID(ctx context.Context) error {
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	_, err = cat.ExecContext(ctx, `UPDATE kypost_rls.database_id SET id = replace(gen_random_uuid()::text, '-', '')`)
	return err
}

// LoginRoles are the roles whose URLs a hosted cell's processes have.
var LoginRoles = []string{"kypost", "kypost_system", "kypost_purge"}

// LoginPasswords reads the three URLs and returns the password of each role, for the first
// set-up of a cell. Its errors name the setting, never a value.
func LoginPasswords() (map[string]string, error) {
	passwords := map[string]string{}
	for i, env := range [][2]string{{EnvURL, EnvURLFile}, {EnvSystemURL, EnvSystemURLFile}, {EnvPurgeURL, EnvPurgeURLFile}} {
		raw, err := readURL(env[0], env[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", env[0], err)
		}
		cfg, err := pgdialect.Config(raw)
		if raw == "" || err != nil || cfg.User != LoginRoles[i] || cfg.Password == "" {
			return nil, fmt.Errorf("%s must be a URL with a password for the role %s", env[0], LoginRoles[i])
		}
		passwords[LoginRoles[i]] = cfg.Password
	}
	return passwords, nil
}
