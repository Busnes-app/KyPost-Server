package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
)

// serveSharedLayout opens the shared_v2 layout to a multi-tenant server. A single-tenant one
// has no organizations to keep apart and still refuses such a database.
func serveSharedLayout() error {
	if mode, _, _ := config.Tenancy(); mode != config.TenancyMulti {
		return nil // an unusable setting is reported by whoever needs it
	}
	release, err := sharedv2.Release()
	if err != nil {
		return err
	}
	dbbackend.ServeSharedLayout(release)
	return nil
}

const sharedV2Usage = "usage: kypost-server shared-v2 provision|role-settings|check"

// runSharedV2 is `kypost-server shared-v2 provision|role-settings|check`, the only way to make a
// database of the shared_v2 layout (KyPost database redesign PR 1). provision runs as a
// PostgreSQL superuser named by --database-url-file and refuses a database that
// still holds legacy per-user stores; with --first-setup it does a new cell's whole set-up, with --later-release it
// takes the same care with a cell's database in use.
// role-settings takes back, or gives again, the settings that provisioning makes for the
// whole cluster; check probes the runtime role's containment.
func runSharedV2(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(sharedV2Usage)
	}
	switch args[0] {
	case "provision":
		fs := flag.NewFlagSet("shared-v2 provision", flag.ContinueOnError)
		urlFile := fs.String("database-url-file", "", "file holding a superuser PostgreSQL URL for the target database")
		scopeFile := fs.String("scope-keys", filepath.Join(config.SecretDir(), dbbackend.ScopeKeyFile), "capability signing keys")
		purgeFile := fs.String("purge-verify-keys", "", "KyIdentity's public keys for erasures: \"<key id> <cell> <hex Ed25519> <hex SLH-DSA-SHA2-192s>\" lines")
		first := fs.String("first-setup", "", "a cell's first set-up, in the database of this `name`: refuse one in use, set the login roles' passwords from the servers' own URLs")
		later := fs.String("later-release", "", "for a cell already in use, whose servers' database has this `name`: refuse a new or another one, and while a KyPost process is connected")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		// An empty name, from a variable that isn't set, must not become the plain run without their checks.
		if *urlFile == "" || *purgeFile == "" || fs.NArg() != 0 || given["first-setup"] && given["later-release"] ||
			given["first-setup"] && *first == "" || given["later-release"] && *later == "" {
			return errors.New("usage: kypost-server shared-v2 provision --database-url-file FILE --purge-verify-keys FILE [--scope-keys FILE] [--first-setup DATABASE | --later-release DATABASE]")
		}
		b, err := os.ReadFile(*scopeFile)
		if err != nil {
			return fmt.Errorf("reading --scope-keys: %w", err)
		}
		scope, err := dbbackend.ParseScopeKeys(b)
		if err != nil {
			return err
		}
		if b, err = os.ReadFile(*purgeFile); err != nil {
			return fmt.Errorf("reading --purge-verify-keys: %w", err)
		}
		purge, err := sharedv2.ParsePurgeKeys(b)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		var logins map[string]*pgx.ConnConfig
		if *first != "" || *later != "" {
			if logins, err = dbbackend.LoginURLs(); err != nil {
				return err
			}
		}
		conn, where, err := superuserConn(ctx, *urlFile)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		if *first == "" {
			if *later != "" {
				err = sharedv2.LaterRelease(ctx, conn, *later, logins["kypost"], scope, purge)
			} else {
				err = sharedv2.Provision(ctx, conn, scope, purge)
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "shared_v2 foundation provisioned on %s\n", where)
			return err
		}
		if err := tellRoleSettings(ctx, conn, out, "had until now"); err != nil {
			return err
		}
		if err := sharedv2.FirstSetup(ctx, conn, *first, logins, scope, purge); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "first set-up of the shared_v2 layout done on %s; every login role can sign in\n", where); err != nil {
			return err
		}
		if err := tellRoleSettings(ctx, conn, out, "now have"); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, `Servers of the per-store layout must not run with these. To go back to that layout, first run
"kypost-server shared-v2 role-settings --database-url-file FILE per-store".`)
		return err
	case "role-settings":
		fs := flag.NewFlagSet("shared-v2 role-settings", flag.ContinueOnError)
		urlFile := fs.String("database-url-file", "", "file holding a superuser PostgreSQL URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *urlFile == "" || fs.NArg() != 1 || fs.Arg(0) != "per-store" && fs.Arg(0) != "shared" {
			return errors.New("usage: kypost-server shared-v2 role-settings --database-url-file FILE per-store|shared")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		conn, _, err := superuserConn(ctx, *urlFile)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		if err := tellRoleSettings(ctx, conn, out, "had until now"); err != nil {
			return err
		}
		if err := sharedv2.RoleSettings(ctx, conn, fs.Arg(0) == "per-store"); err != nil {
			return err
		}
		if err := tellRoleSettings(ctx, conn, out, "now have"); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "They fit servers of the %s layout only.\n", fs.Arg(0))
		return err
	case "check":
		if len(args) != 1 {
			return errors.New("usage: kypost-server shared-v2 check")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return sharedv2.Check(ctx, out)
	}
	return fmt.Errorf("unknown shared-v2 command %q", args[0])
}

// superuserConn connects with the URL in file. The URL itself is never logged.
func superuserConn(ctx context.Context, file string) (*pgx.Conn, string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, "", fmt.Errorf("reading --database-url-file: %w", err)
	}
	url := strings.TrimSpace(string(raw))
	cfg, err := pgdialect.Config(url)
	if err != nil {
		return nil, "", err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, "", fmt.Errorf("connecting to %s: %w", pgdialect.Describe(url), err)
	}
	return conn, pgdialect.Describe(url), nil
}

// tellRoleSettings prints the settings before and after a change: what somebody set by hand is
// theirs to set again.
func tellRoleSettings(ctx context.Context, conn *pgx.Conn, out io.Writer, when string) error {
	settings, err := sharedv2.DescribeRoleSettings(ctx, conn)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "WHOLE CLUSTER: KyPost's roles %s these settings in every database of this PostgreSQL cluster:\n%s\n", when, settings)
	return err
}
