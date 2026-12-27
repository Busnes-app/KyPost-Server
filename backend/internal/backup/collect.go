package backup

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
	"gopkg.in/yaml.v3"
)

const ErrMailExcluded = "IMAP mail and the rebuildable mail cache are excluded; local mailbox/receiving databases and encrypted pickup messages awaiting collection are included"
const scratchDirName = dbbackend.ScratchDir

var required = []string{"config/config.yaml", "config/users.json", "private/totp-secret.key", "state/state.db"}

func requiredFiles(table, accounts bool) []string {
	names := append([]string(nil), required...)
	if table {
		names[0] = "state/" + volumes.File
	}
	if accounts {
		names = append(names[:1], names[2:]...)
	}
	return names
}

func snapshotDatabase(name string) bool {
	return name == "state.db" || name == "mailbox.db" || name == "ingress.db" || name == cfreceiving.DBFile || name == sso.NativeAuthorityFile || name == tenancy.File || name == volumes.File
}

// ".v1-migrated" and ".v2-migrated" (native storage migration copies) need
// their own rule: they end in "-migrated", which ".migrated" does not match.
func skip(name string) bool {
	// The Cloudflare host record is this host's live marker: a restore must start fenced.
	// A restore qualification or release proves one restore, never a later one.
	// A recovery run holds the names and addresses of everybody and ends with a restore.
	// The DNS credential is never sealed: a new one replaces it after a loss.
	return name == tenancy.DKIMCredentialsFile || strings.HasPrefix(name, "native-recovery-") || name == "supervisor.sock" || name == mailbox.OutboundIdleFile || name == mailbox.OutboundIdleFile+".tmp" || name == "supervisord.pid" || name == "poll-now.trigger" || name == "mailcache.json" || name == scratchDirName || name == bulkManifestName || name == sso.NativeRestoreQualificationFile || name == sso.NativeRestoreReleasedFile || name == sso.JSONAuthorityCommitFile || strings.HasPrefix(name, cfreceiving.HostFile) || name == ingress.EvidenceDamagedFile || name == ingress.ServerSocketFile || strings.HasSuffix(name, ".lock") ||
		strings.HasSuffix(name, ".migrated") || strings.HasSuffix(name, ".v1-migrated") || strings.HasSuffix(name, ".v2-migrated") || strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") || strings.HasSuffix(name, "-journal")
}

func (s *Service) Collect() (recoveryclient.Payload, error) { return s.collect(context.Background()) }

func (s *Service) collect(ctx context.Context) (recoveryclient.Payload, error) {
	var empty recoveryclient.Payload
	tableDocuments := vol.OpenDocument(filepath.Join(s.dirs.Config, "config.yaml")).IsTable()
	tableAccounts := users.TableMode(s.dirs.Config)
	requiredNames := requiredFiles(tableDocuments, tableAccounts)
	// Individual secret overrides must remain at their canonical location. A
	// capsule cannot reproduce an arbitrary host mount on a different machine.
	for env, name := range map[string]string{"IMAP_CONFIG_KEY_FILE": "imap-config.key", "TOTP_SECRET_KEY_FILE": "totp-secret.key", "PGP_PRIVATE_KEY_FILE": "pgp-private-key.key", "PICKUP_STORE_KEY_FILE": "pickup-store.key", "PAIRING_SECRET_FILE": "pairing.key", "POW_SECRET_FILE": "pow.key", "RELAY_IDENTITY_KEY_FILE": "relay-identity.key", "PUSH_RELAY_KEY_FILE": "push_relay_key", "APNS_RELAY_KEY_FILE": "apns_relay_key"} {
		if path := strings.TrimSpace(os.Getenv(env)); path != "" && filepath.Clean(path) != filepath.Join(s.dirs.Secret, name) {
			return empty, fmt.Errorf("backup does not support %s outside its default SECRET_DIR location; restore the standard layout before backing up", env)
		}
	}
	if _, err := cryptutil.LoadKey(filepath.Join(s.dirs.Secret, "totp-secret.key")); err != nil {
		return empty, fmt.Errorf("required TOTP master key: %w", err)
	}
	s.collectedBulk = nil
	scratchRoot := s.scratchRoot()
	if err := os.MkdirAll(scratchRoot, 0700); err != nil {
		return empty, err
	}
	if err := sweepScratch(scratchRoot); err != nil {
		return empty, fmt.Errorf("sweep stale backup scratch: %w", err)
	}
	scratch, err := os.MkdirTemp(scratchRoot, "snapshot-")
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(scratch)
	// The repository key exists before the walk so the capsule seals it.
	var bulk *bulkStage
	var bulkKey []byte
	if s.cfg.BulkRepository != "" {
		need, err := s.liveMailBytes()
		if err == nil {
			err = checkScratchSpace(scratchRoot, need)
		}
		if err != nil {
			return empty, err
		}
		if bulkKey, err = s.bulkKey(ctx); err != nil {
			return empty, fmt.Errorf("bulk backup repository: %w", err)
		}
		bulk = &bulkStage{dir: filepath.Join(scratchRoot, bulkDirName)}
		if err := os.Mkdir(bulk.dir, 0700); err != nil {
			return empty, err
		}
		defer os.RemoveAll(bulk.dir)
	}
	files := []recoveryclient.File{}
	var total int64
	have := map[string]bool{}
	imaps := []string{}
	totalHint := ""
	fileCap := func(rel string) error {
		hint := ""
		if bulkDatabase(path.Base(rel)) {
			hint = bulkHint
		}
		return fmt.Errorf("%s exceeds the 64 MiB per-file backup cap%s", rel, hint)
	}
	add := func(rel string, data []byte) error {
		if int64(len(data)) > recoveryclient.MaxCapsuleFileBytes {
			return fileCap(rel)
		}
		if bulkDatabase(path.Base(rel)) {
			totalHint = bulkHint
		}
		total += int64(len(data))
		if total > recoveryclient.MaxCapsuleTotalBytes {
			return fmt.Errorf("payload exceeds the 256 MiB backup cap%s", totalHint)
		}
		have[rel] = true
		files = append(files, recoveryclient.File{Path: rel, Data: data, Mode: 0600})
		return nil
	}
	// Snapshot receiving before any mailbox: a delivery archived after this
	// snapshot is still pending in it and re-imports idempotently, whereas a
	// tombstone captured before its mailbox commit would lose that mail.
	const ingressRel = ingressBackupPath
	ingressPath := filepath.Join(s.dirs.State, filepath.FromSlash(ingressRel))
	ingressHeld := false
	if dbbackend.Postgres() {
		if ingressHeld, err = dbbackend.Exists(ingressPath); err != nil {
			return empty, err
		}
	}
	if info, err := os.Lstat(ingressPath); ingressHeld || err == nil && !dbbackend.Postgres() {
		if !ingressHeld && !info.Mode().IsRegular() {
			return empty, fmt.Errorf("cannot back up non-regular file state/%s", ingressRel)
		}
		if bulk != nil {
			err = bulk.snapshot(ctx, ingressPath, "state/"+ingressRel)
		} else {
			var raw []byte
			if raw, err = snapshotIngress(ctx, ingressPath, scratch); err == nil {
				err = add("state/"+ingressRel, raw)
			}
		}
		if err != nil {
			return empty, fmt.Errorf("collect state/%s: %w", ingressRel, err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return empty, err
	}
	for _, r := range []struct{ path, prefix string }{{s.dirs.Config, "config"}, {s.dirs.Secret, "private"}, {s.dirs.State, "state"}} {
		root, err := os.OpenRoot(r.path)
		if err != nil {
			return empty, err
		}
		err = func() error {
			defer root.Close()
			return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if rel != "." && skip(d.Name()) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				// Exclude the configured capsule destination, even when nested in a data root.
				full := filepath.Join(r.path, filepath.FromSlash(rel))
				if s.cfg.Dir != "" && full == s.cfg.Dir {
					if d.IsDir() {
						return fs.SkipDir
					}
					return fmt.Errorf("backup directory is not a directory")
				}
				if d.IsDir() || r.prefix == "state" && rel == ingressRel || r.prefix == "private" && rel == forwardProfileName {
					return nil
				}
				if snapshotDatabase(d.Name()) {
					if pg, err := dbbackend.Held(full); err != nil {
						return err
					} else if pg {
						return nil // the SQLite source left after a move to Postgres; its schema is added below
					}
				}
				// A migrated install may retain stale source files. Only the exported
				// document store is authoritative; never seal a second, obsolete copy.
				if tableAccounts && r.prefix == "config" && d.Name() == "users.json" {
					return nil
				}
				// recovery.pub and its pin generation travel together, so a restored host keeps
				// refusing a retired pin.
				if tableDocuments && r.prefix != "private" && !snapshotDatabase(d.Name()) && d.Name() != "users.json" && d.Name() != "recovery.pub" && d.Name() != pinMarkFile {
					return nil
				}
				if !d.Type().IsRegular() {
					return fmt.Errorf("cannot back up non-regular file %s/%s", r.prefix, rel)
				}
				name := r.prefix + "/" + rel
				info, err := d.Info()
				if err != nil {
					return err
				}
				// Automatic-block evidence is heuristic: a bad copy is left out,
				// never a reason to refuse the backup.
				if d.Name() == ingress.EvidenceFile && info.Size() > ingress.MaxEvidenceBytes {
					slog.Warn("backup skipped sender evidence", "actor", "backup", "task_id", "backup", "action", "collect", "target", name, "result", "skipped-oversized")
					return nil
				}
				if bulk != nil && r.prefix == "state" && bulkDatabase(d.Name()) {
					if err := bulk.snapshot(ctx, full, name); err != nil {
						return fmt.Errorf("collect %s: %w", name, err)
					}
					return nil
				}
				if info.Size() > recoveryclient.MaxCapsuleFileBytes {
					return fileCap(name)
				}
				var raw []byte
				if snapshotDatabase(d.Name()) {
					raw, err = state.SnapshotDB(ctx, full, scratch)
				} else {
					f, e := root.Open(rel)
					if e != nil {
						return e
					}
					remaining := min(recoveryclient.MaxCapsuleFileBytes, recoveryclient.MaxCapsuleTotalBytes-total)
					raw, err = io.ReadAll(io.LimitReader(f, remaining+1))
					f.Close()
				}
				if err != nil {
					return fmt.Errorf("collect %s: %w", name, err)
				}
				if d.Name() == ingress.EvidenceFile && ingress.ParseEvidence(raw) != nil {
					slog.Warn("backup skipped sender evidence", "actor", "backup", "task_id", "backup", "action", "collect", "target", name, "result", "skipped-malformed")
					return nil
				}
				if d.Name() == "imap-config.json" {
					imaps = append(imaps, name)
				}
				return add(name, raw)
			})
		}()
		if err != nil {
			return empty, err
		}
	}
	if dbbackend.Postgres() {
		if err := s.collectPostgres(ctx, bulk, scratch, ingressPath, add); err != nil {
			return empty, err
		}
	}
	for _, name := range requiredNames {
		if !have[name] {
			return empty, fmt.Errorf("refusing to seal without %s", name)
		}
	}
	if err := tombstoneKeyCollected(ctx, s.dirs.State, have); err != nil {
		return empty, err
	}
	if err := domainKeyCollected(ctx, files, scratch); err != nil {
		return empty, err
	}
	if len(imaps) > 0 {
		if _, err := cryptutil.LoadKey(filepath.Join(s.dirs.Secret, "imap-config.key")); err != nil {
			return empty, fmt.Errorf("IMAP master key required by stored credentials: %w", err)
		}
	}
	// Validate configured file dependencies against the collected roots. Environment
	// credentials and TLS mounts are restored separately from the operator's .env.
	var cfg config.Config
	for _, f := range files {
		if f.Path == "config/config.yaml" {
			if err := yaml.Unmarshal(f.Data, &cfg); err != nil {
				return empty, err
			}
		}
	}
	tuningPath := strings.TrimSpace(os.Getenv("TUNING_FILE"))
	_, tuningErr := os.Stat(tuningPath)
	for label, path := range map[string]string{"VAPID private key": cfg.Notifications.PrivateKeyPath, "TUNING_FILE": tuningPath} {
		if path == "" {
			continue
		}
		included := false
		for _, root := range []struct{ path, prefix string }{{s.dirs.Config, "config"}, {s.dirs.Secret, "private"}, {s.dirs.State, "state"}} {
			rel, err := filepath.Rel(root.path, path)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				included = included || have[root.prefix+"/"+filepath.ToSlash(rel)]
				// Compose's optional prompt may be absent, but only a path
				// inside collected roots qualifies for that exemption.
				included = included || (label == "TUNING_FILE" && os.IsNotExist(tuningErr))
			}
		}
		if !included {
			return empty, fmt.Errorf("%s is outside the supported backup layout or missing; place it inside CONFIG_DIR or SECRET_DIR", label)
		}
	}
	if err := validateDependencies(files, scratch); err != nil {
		return empty, err
	}
	recipe := map[string]any{"version": 1, "mail": ErrMailExcluded, "required": requiredNames, "sqlite": "all-state-databases", "imap": "all-stored-credentials", "relay": "domain-credentials-and-authority", "outbox": "encrypted-jobs-claims-and-sent"}
	staged := map[string]string{}
	if bulk != nil {
		for _, rel := range bulk.files {
			staged[rel] = bulk.path(rel)
		}
	}
	if err := validateNativePayload(ctx, files, staged, scratch); err != nil {
		return empty, err
	}
	// Restic runs last: a payload refused above leaves no snapshot behind. The
	// snapshot points are the VACUUM INTO copies, so this order changes nothing.
	if len(staged) > 0 {
		if !have["private/"+bulkKeyName] {
			return empty, fmt.Errorf("refusing to seal a bulk snapshot without private/%s", bulkKeyName)
		}
		manifest, err := s.backupBulk(ctx, bulk, bulkKey)
		if err != nil {
			return empty, fmt.Errorf("mail bulk backup: %w", err)
		}
		if err := add(bulkManifestPath, manifest); err != nil {
			return empty, err
		}
		recipe["bulk"] = bulkRecipe
	}
	return recoveryclient.Payload{ServiceName: AppName, AppVersion: s.version, Files: files,
		Dependencies:       map[string]any{"ollama": "model cache downloads again", "layout": "restore config, private and state to CONFIG_DIR, SECRET_DIR and STATE_DIR"},
		VerificationRecipe: recipe}, nil
}

// tombstoneKeyCollected refuses a multi-tenant capsule whose address tombstones it could
// not check after a restore: their HMAC key must be sealed with them (K10).
func tombstoneKeyCollected(ctx context.Context, stateDir string, have map[string]bool) error {
	if !have["state/"+tenancy.File] || have["private/"+tenancy.TombstoneKeyFile] {
		return nil
	}
	db, err := tenancy.Open(stateDir, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if n, err := tenancy.TombstoneCount(ctx, db); err != nil || n > 0 {
		return errors.Join(err, fmt.Errorf("refusing to seal address tombstones without private/%s", tenancy.TombstoneKeyFile))
	}
	return nil
}

// domainKeyCollected refuses a capsule with customers' DKIM keys that its own key file does
// not open. It reads the collected copies: the live rows may have changed since.
func domainKeyCollected(ctx context.Context, files []recoveryclient.File, scratch string) error {
	var stored, keyFile []byte
	for _, f := range files {
		switch f.Path {
		case "state/" + tenancy.File:
			stored = f.Data
		case "private/" + tenancy.DomainKeyFile:
			keyFile = f.Data // stays in memory: beside the database it would open the keys
		}
	}
	if stored == nil {
		return nil
	}
	dir, err := os.MkdirTemp(scratch, "domain-keys-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, tenancy.File), stored, 0600); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: filepath.Join(dir, tenancy.File)}).String()+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var tables int // none in a copy taken before the first start of this version
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mail_domain_keys'`).Scan(&tables); err != nil || tables == 0 {
		return err
	}
	key, keyErr := cryptutil.DecodeKey(keyFile)
	if ok, err := tenancy.DomainKeysOpen(ctx, db, key); err != nil || ok {
		return err
	}
	return errors.Join(fmt.Errorf("refusing to seal customers' DKIM keys that private/%s does not open", tenancy.DomainKeyFile), keyErr)
}

// validateDependencies refuses a capsule whose stored identities cannot be
// opened after restore. Client-wrapped PGP keys stay opaque throughout.
func validateDependencies(files []recoveryclient.File, scratch string) error {
	byPath := map[string][]byte{}
	for _, f := range files {
		byPath[f.Path] = f.Data
	}
	var accounts struct {
		Users []struct {
			TOTP string `json:"totpSecretEnc"`
			PGP  string `json:"pgpPrivateKeyEnc"`
		} `json:"users"`
	}
	rawAccounts := byPath["config/users.json"]
	if rawAccounts == nil {
		dir, err := os.MkdirTemp(scratch, "account-dependencies-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		if err = os.MkdirAll(filepath.Join(dir, "state"), 0700); err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dir, "state", volumes.File), byPath["state/"+volumes.File], 0600); err != nil {
			return err
		}
		rawAccounts, err = snapshotAccountBytes(dir)
		if err != nil {
			return err
		}
	}
	if err := json.Unmarshal(rawAccounts, &accounts); err != nil {
		return fmt.Errorf("invalid users.json: %w", err)
	}
	requireKey := func(name string) error {
		raw, ok := byPath["private/"+name]
		if !ok {
			return fmt.Errorf("stored encrypted data requires private/%s", name)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != 32 {
			return fmt.Errorf("invalid private/%s", name)
		}
		return nil
	}
	if raw, ok := byPath["config/native-relay.json"]; ok {
		if err := requireKey("native-relay.key"); err != nil {
			return err
		}
		key, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(byPath["private/native-relay.key"])))
		if _, _, err := mailmsg.DecodeDomainRelay(raw, key); err != nil {
			return err
		}
	}
	for _, u := range accounts.Users {
		if u.TOTP != "" {
			if err := requireKey("totp-secret.key"); err != nil {
				return err
			}
		}
		if u.PGP != "" {
			if err := requireKey("pgp-private-key.key"); err != nil {
				return err
			}
		}
	}
	for name, raw := range byPath {
		if strings.HasPrefix(name, "state/pickup/") && strings.HasSuffix(name, ".json") {
			var record pgpmail.PickupRecord
			if err := json.Unmarshal(raw, &record); err != nil {
				return fmt.Errorf("invalid pickup record %s: %w", name, err)
			}
			if record.SubjectEnc != nil || record.BodyEnc != (cryptutil.EncryptedPayload{}) {
				if err := requireKey("pickup-store.key"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
