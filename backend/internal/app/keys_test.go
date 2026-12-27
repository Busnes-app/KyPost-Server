package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/replica"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// provisionTableKeys writes every key table mode requires that is not there yet, as an
// operator would.
func provisionTableKeys(t *testing.T, secretDir string) {
	t.Helper()
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, path := range provisionedKeys(secretDir) {
		if _, err := os.Lstat(path); err == nil {
			continue
		}
		body := []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(name[:1]), 32)))
		if strings.HasSuffix(name, ".pem") {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			body = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Table mode starts only with every key provisioned, names a missing one, and creates no
// key while it runs; a single install still creates keys lazily.
func TestTableModeRequiresProvisionedKeysAndCreatesNone(t *testing.T) {
	dbbackend.RequirePostgres(t)
	root := t.TempDir()
	configDir, stateDir, secretDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "private")
	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting("volume_stores", "postgres"); err != nil {
		t.Fatal(err)
	}
	db, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	provisionTableKeys(t, secretDir)
	releaseAccounts, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := users.OpenExisting(context.Background(), configDir)
	if err == nil {
		_, err = accounts.CreateSSOUser("retained-admin", users.RoleAdmin, "", "", "")
	}
	releaseAccounts()
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range provisionedKeys(secretDir) {
		held, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		release, err := startDocuments(context.Background(), configDir, stateDir, secretDir, config.TenancySingle)
		if err == nil {
			release()
			t.Fatal("table mode started without", name)
		}
		if !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), string(held)) {
			t.Fatal("refusal does not name the key alone", name, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || users.TableMode(configDir) {
			t.Fatal("refused start created a key or left a mount", name, err)
		}
		if err := os.WriteFile(path, held, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	release, err := startDocuments(context.Background(), configDir, stateDir, secretDir, config.TenancySingle)
	if err != nil {
		t.Fatal(err)
	}
	lazy := filepath.Join(secretDir, "scheduled-send.key")
	if err := os.Remove(lazy); err != nil {
		t.Fatal(err)
	}
	if _, err := cryptutil.LoadOrCreateKey(lazy); !errors.Is(err, cryptutil.ErrKeyNotProvisioned) {
		t.Fatal("table mode created a key at runtime", err)
	}
	if _, err := cryptutil.LoadOrCreateKey(provisionedKeys(secretDir)["pow.key"]); err != nil {
		t.Fatal("a provisioned key did not load", err)
	}
	release()
	if _, err := cryptutil.LoadOrCreateKey(lazy); err != nil {
		t.Fatal("after release a key is created lazily again", err)
	}
}

// calendar-hash.key is optional, but where it is, it is the same: servers with different ones would
// not know each other's hashes.
func TestReplicaFingerprintTakesTheCalendarKeyOncePresent(t *testing.T) {
	secretDir := t.TempDir()
	if _, ok := replicaSignerFiles(secretDir, false)[kycalendar.TagsKeyFile]; ok {
		t.Fatal("a missing key is required")
	}
	totp := filepath.Join(secretDir, "totp-secret.key")
	if _, err := cryptutil.LoadOrCreateKey(totp); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), "elsewhere")
	fingerprint := func(path, body string) map[string]string {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		file := replicaSignerFiles(secretDir, false)[kycalendar.TagsKeyFile]
		if file != path {
			t.Fatalf("reads %q, want %q", file, path)
		}
		fp, err := replica.Fingerprint(totp, func(string) string { return "" }, map[string]string{kycalendar.TagsKeyFile: file})
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	a := fingerprint(filepath.Join(secretDir, kycalendar.TagsKeyFile), "a")
	t.Setenv("KYPOST_CALENDAR_HASH_KEY_FILE", moved)
	if diff := replica.Diff(a, fingerprint(moved, "b")); len(diff) != 1 || diff[0] != kycalendar.TagsKeyFile {
		t.Fatalf("another key differs as %v", diff)
	}
	if diff := replica.Diff(a, fingerprint(moved, "a")); len(diff) != 0 {
		t.Fatalf("the same key elsewhere differs as %v", diff)
	}
}

// rls-scope.key joins the replica fingerprint once provisioned, so replicas
// signing capabilities with different keys are refused by name; on the
// shared layout a replica without it is refused too.
func TestReplicaFingerprintTakesTheScopeKeyOncePresent(t *testing.T) {
	secretDir := t.TempDir()
	if _, ok := replicaSignerFiles(secretDir, false)[dbbackend.ScopeKeyFile]; ok {
		t.Fatal("rls-scope.key fingerprinted before it was provisioned")
	}
	path := filepath.Join(secretDir, dbbackend.ScopeKeyFile)
	totp := filepath.Join(secretDir, "totp-secret.key")
	if _, err := cryptutil.LoadOrCreateKey(totp); err != nil {
		t.Fatal(err)
	}
	fingerprint := func(body string) map[string]string {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		keys := replicaSignerFiles(secretDir, false)
		fp, err := replica.Fingerprint(totp, func(string) string { return "" }, map[string]string{dbbackend.ScopeKeyFile: keys[dbbackend.ScopeKeyFile]})
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	a, b := fingerprint("1 "+strings.Repeat("A", 43)+"=\n"), fingerprint("1 "+strings.Repeat("B", 43)+"=\n")
	if diff := replica.Diff(a, b); len(diff) != 1 || diff[0] != dbbackend.ScopeKeyFile {
		t.Fatalf("a different rls-scope.key differs as %v", diff)
	}

	// On the shared layout the key is required: a replica without it fails
	// the check by name instead of matching a record that has it.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := replicaSignerFiles(secretDir, false)[dbbackend.ScopeKeyFile]; ok {
		t.Fatal("today's layout fingerprinted a missing rls-scope.key")
	}
	shared, ok := replicaSignerFiles(secretDir, true)[dbbackend.ScopeKeyFile]
	if !ok {
		t.Fatal("the shared layout skipped a missing rls-scope.key")
	}
	_, err := replica.Fingerprint(totp, func(string) string { return "" }, map[string]string{dbbackend.ScopeKeyFile: shared})
	if err == nil || !strings.Contains(err.Error(), dbbackend.ScopeKeyFile) {
		t.Fatalf("a shared-layout replica without rls-scope.key: %v", err)
	}
}

// Replicas with different keys for customers' DKIM keys would alarm about each other's: the key
// joins the fingerprint with the switch, and a replica without it is refused by name.
func TestReplicaFingerprintTakesTheDomainKey(t *testing.T) {
	secretDir := t.TempDir()
	if _, ok := replicaSignerFiles(secretDir, false)[tenancy.DomainKeyFile]; ok {
		t.Fatal("required with the switch off")
	}
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
	if got := replicaSignerFiles(secretDir, false)[tenancy.DomainKeyFile]; got != filepath.Join(secretDir, tenancy.DomainKeyFile) {
		t.Fatalf("reads %q", got)
	}
}
