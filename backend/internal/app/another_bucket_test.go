//go:build linux

package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/replica"
)

// The API and the daemon end at the settings check when the bucket, endpoint or prefix is not
// the recorded one, before they do any work: they get only what the check needs here, and
// anything after it would panic on the rest. So neither reads a message from, or counts one
// as lost in, a place it was not stored in.
func TestNoProcessWorksOnAnotherBucket(t *testing.T) {
	dbbackend.RequirePostgres(t)
	d := newGracefulShutdownTestDeps(t)
	setObjectStorageEnv(t)
	t.Setenv("KYPOST_S3_PREFIX", "")
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	totp := config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")
	if _, err := cryptutil.LoadOrCreateKey(totp); err != nil {
		t.Fatal(err)
	}
	if err := replica.CheckConfig(t.Context(), d.store, totp, nil); err != nil {
		t.Fatal(err)
	}
	only := runDeps{store: d.store, configDir: d.configDir, stateDir: d.stateDir}
	for name, value := range map[string]string{
		"KYPOST_S3_BUCKET": "partial-copy", "KYPOST_S3_ENDPOINT": "https://other.example.test", "KYPOST_S3_PREFIX": "other",
	} {
		for role, run := range map[string]func(context.Context, runDeps) error{"api": runServer, "daemon": runDaemon} {
			t.Run(role+" "+name, func(t *testing.T) {
				t.Setenv(name, value)
				if err := run(t.Context(), only); !errors.Is(err, replica.ErrConfigMismatch) || !strings.Contains(err.Error(), name) {
					t.Fatalf("started with another %s: %v", name, err)
				}
				if live, err := d.store.LiveInstances(t.Context()); err != nil || len(live) != 0 {
					t.Fatalf("still registered: %v: %v", live, err)
				}
			})
		}
	}
}
