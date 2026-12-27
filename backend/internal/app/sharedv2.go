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

// runSharedV2 is `kypost-server shared-v2 provision|check`, the only way to make a
// database of the shared_v2 layout (KyPost database redesign PR 1). provision runs as a
// PostgreSQL superuser named by --database-url-file and refuses a database that
// still holds legacy per-user stores; check probes the runtime role's containment.
func runSharedV2(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: kypost-server shared-v2 provision|check")
	}
	switch args[0] {
	case "provision":
		fs := flag.NewFlagSet("shared-v2 provision", flag.ContinueOnError)
		urlFile := fs.String("database-url-file", "", "file holding a superuser PostgreSQL URL for the target database")
		scopeFile := fs.String("scope-keys", filepath.Join(config.SecretDir(), dbbackend.ScopeKeyFile), "capability signing keys")
		purgeFile := fs.String("purge-verify-keys", "", "KyIdentity's public keys for erasures: \"<key id> <cell> <hex Ed25519> <hex SLH-DSA-SHA2-192s>\" lines")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *urlFile == "" || *purgeFile == "" || fs.NArg() != 0 {
			return errors.New("usage: kypost-server shared-v2 provision --database-url-file FILE --purge-verify-keys FILE [--scope-keys FILE]")
		}
		raw, err := os.ReadFile(*urlFile)
		if err != nil {
			return fmt.Errorf("reading --database-url-file: %w", err)
		}
		url := strings.TrimSpace(string(raw))
		cfg, err := pgdialect.Config(url)
		if err != nil {
			return err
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
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return fmt.Errorf("connecting to %s: %w", pgdialect.Describe(url), err)
		}
		defer conn.Close(context.Background())
		if err := sharedv2.Provision(ctx, conn, scope, purge); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "shared_v2 foundation provisioned on %s\n", pgdialect.Describe(url))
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
