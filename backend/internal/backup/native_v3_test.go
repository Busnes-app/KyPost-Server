//go:build linux

package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/ky-primitives/capsule"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

// A v3 snapshot (native-authority.db beside both stubs) is collected as a
// SQLite snapshot, seals, opens, drills, validates and qualifies (fencing,
// qualification and the hold write through the staging store). A
// half-migrated mix refuses collection.
func TestNativeBackupAcceptsV3Snapshot(t *testing.T) {
	s, _ := nativeService(t)
	v2Ledger := []byte(`{"version":2,"accounts":{},"mailboxes":{},"addresses":{}}`)
	// Migration copies are never collected.
	if err := os.WriteFile(ssotest.LedgerPath(s.dirs.Config)+".v2-migrated", v2Ledger, 0600); err != nil {
		t.Fatal(err)
	}
	payload, err := s.Collect()
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, f := range payload.Files {
		paths[f.Path] = true
	}
	if !paths["config/"+sso.NativeAuthorityFile] || !paths["config/native-provisioning.json"] || paths["config/native-provisioning.json.v2-migrated"] || paths["config/"+sso.NativeAuthorityFile+"-wal"] {
		t.Fatal("v3 payload", paths)
	}
	key := pinTestKey(t, s)
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(res.LocalPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	manifest, _, err := capsule.Open(raw, key, dir)
	if err != nil {
		t.Fatal(err)
	}
	integrity := false
	for _, check := range drillChecks(dir, manifest) {
		if !check.Passed {
			t.Error("v3 drill", check.Name)
		}
		integrity = integrity || check.Name == "sqlite:config/"+sso.NativeAuthorityFile
	}
	if !integrity {
		t.Error("drill did not check the v3 database's integrity")
	}
	if native, err := nativeSnapshot(dir); err != nil || !native {
		t.Fatal("restored v3 snapshot", native, err)
	}
	// The restore fences, qualifies and holds a v3 snapshot, leaving every
	// row in the database file (no WAL) for the historical opener.
	before, err := ssotest.AuthorityContent(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	native, err := QuarantineNativeRestore(dir)
	if err != nil || !native {
		t.Fatal("v3 restore not qualified", native, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state", sso.NativeRestoreHoldFile)); err != nil {
		t.Fatal("v3 restore not held", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state", sso.NativeRestoreQualificationFile)); err != nil {
		t.Fatal("v3 restore not qualified", err)
	}
	if after, err := ssotest.AuthorityContent(filepath.Join(dir, "config")); err != nil || bytes.Equal(before, after) {
		t.Fatal("restored tokens not fenced in the database", err)
	}
	if wal, err := os.Stat(filepath.Join(dir, "config", sso.NativeAuthorityFile+"-wal")); err == nil && wal.Size() > 0 {
		t.Fatal("staging left a WAL")
	}
	if native, err := nativeSnapshot(dir); err != nil || !native {
		t.Fatal("fenced v3 snapshot", native, err)
	}
	// Idempotent: a second run (an operator retry) qualifies again.
	if native, err := QuarantineNativeRestore(dir); err != nil || !native {
		t.Fatal("v3 restore retry", native, err)
	}

	// A v2 ledger beside the database is half-migrated.
	if err := os.WriteFile(ssotest.LedgerPath(s.dirs.Config), v2Ledger, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Collect(); err == nil {
		t.Fatal("v2 ledger beside native-authority.db collected")
	}
}

// TestNativeBackupExcludesAndRestoreDiscardsJSONAuthorityCommitMarker verifies
// that .sso-authority-commit.json never crosses backups or restores: Collect
// excludes it from capsules, and QuarantineNativeRestore / nativeSnapshot delete
// any marker present in staging (even a crafted marker with matching pre-image
// hashes) without ever applying it.
func TestNativeBackupExcludesAndRestoreDiscardsJSONAuthorityCommitMarker(t *testing.T) {
	t.Run("backup-excludes-and-v3-restore-discards", func(t *testing.T) {
		s, _ := nativeService(t)
		commitPath := filepath.Join(s.dirs.Config, sso.JSONAuthorityCommitFile)
		if err := os.WriteFile(commitPath, []byte(`{"ledger":"eyJ2ZXJzaW9uIjoyfQ==","life":"e30="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		payload, err := s.Collect()
		if err != nil {
			t.Fatalf("collect with commit marker failed: %v", err)
		}
		for _, f := range payload.Files {
			if f.Path == "config/"+sso.JSONAuthorityCommitFile {
				t.Fatalf("backup payload must exclude %s", f.Path)
			}
		}

		key := pinTestKey(t, s)
		res, err := s.Run(context.Background())
		if err != nil {
			t.Fatalf("backup run failed: %v", err)
		}
		raw, err := os.ReadFile(res.LocalPath)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "restored-v3")
		manifest, _, err := capsule.Open(raw, key, dir)
		if err != nil {
			t.Fatal(err)
		}
		// Inject a crafted marker into the restored staging directory; drill and
		// QuarantineNativeRestore must discard it without touching v3 authority.
		lifeBefore, err := os.ReadFile(ssotest.LifecyclePath(filepath.Join(dir, "config")))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config", sso.JSONAuthorityCommitFile), []byte(`{"ledger":"eyJ2ZXJzaW9uIjoyfQ==","life":"e30="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, check := range drillChecks(dir, manifest) {
			if !check.Passed {
				t.Errorf("drill check %s failed", check.Name)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "config", sso.JSONAuthorityCommitFile), []byte(`{"ledger":"eyJ2ZXJzaW9uIjoyfQ==","life":"e30="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if native, err := QuarantineNativeRestore(dir); err != nil || !native {
			t.Fatalf("restore with crafted commit marker failed: native=%v err=%v", native, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "config", sso.JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crafted commit marker survived restore: %v", err)
		}
		if lifeAfter, err := os.ReadFile(ssotest.LifecyclePath(filepath.Join(dir, "config"))); err != nil || !bytes.Equal(lifeBefore, lifeAfter) {
			t.Fatalf("v3 lifecycle stub modified by restored marker: err=%v", err)
		}
	})

	t.Run("restore-discards-crafted-v1-marker-with-matching-preimages", func(t *testing.T) {
		s, _ := nativeService(t)
		if err := sso.WriteNativeV1ForTest(s.dirs.Config, filepath.Join(s.dirs.Secret, "native-relay.key")); err != nil {
			t.Fatal(err)
		}
		key := pinTestKey(t, s)
		res, err := s.Run(context.Background())
		if err != nil {
			t.Fatalf("backup run failed: %v", err)
		}
		raw, err := os.ReadFile(res.LocalPath)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "restored-v1")
		if _, _, err := capsule.Open(raw, key, dir); err != nil {
			t.Fatal(err)
		}
		// Craft a marker matching the restored files' exact SHA-256 pre-images
		// with an older/downgraded lifecycle payload; restore must discard it
		// and preserve the restored authority bytes intact.
		restoredLedgerPath := ssotest.LedgerPath(filepath.Join(dir, "config"))
		restoredLifePath := ssotest.LifecyclePath(filepath.Join(dir, "config"))
		curLedger, err := os.ReadFile(restoredLedgerPath)
		if err != nil {
			t.Fatal(err)
		}
		curLife, err := os.ReadFile(restoredLifePath)
		if err != nil {
			t.Fatal(err)
		}
		ledgerSum := sha256.Sum256(curLedger)
		lifeSum := sha256.Sum256(curLife)
		downgradedLife := []byte(`{"nativeProvisioningInitialized":false,"logouts":{},"directory":{},"events":{},"signOns":{}}`)
		marker, err := json.Marshal(struct {
			PrevLedgerSHA256 string `json:"prevLedgerSha256"`
			PrevLifeSHA256   string `json:"prevLifeSha256"`
			Ledger           []byte `json:"ledger"`
			Life             []byte `json:"life"`
			MAC              string `json:"mac"`
		}{
			PrevLedgerSHA256: hex.EncodeToString(ledgerSum[:]),
			PrevLifeSHA256:   hex.EncodeToString(lifeSum[:]),
			Ledger:           curLedger,
			Life:             downgradedLife,
			MAC:              "0000000000000000000000000000000000000000000000000000000000000000",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config", sso.JSONAuthorityCommitFile), marker, 0o600); err != nil {
			t.Fatal(err)
		}
		if native, err := QuarantineNativeRestore(dir); err != nil || !native {
			t.Fatalf("restore with crafted v1 commit marker failed: native=%v err=%v", native, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "config", sso.JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crafted commit marker survived restore: %v", err)
		}
		// Ensure the downgraded payload was NOT installed (QuarantineNativeRestore
		// fences tokens on the intact authority rather than resetting it).
		afterLife, err := os.ReadFile(restoredLifePath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(afterLife, downgradedLife) {
			t.Fatal("crafted commit marker replaced restored sso-lifecycle.json")
		}
	})
}
