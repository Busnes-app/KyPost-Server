package tenancy

import (
	"database/sql"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	_ "github.com/Busnes-app/kypost-server/backend/internal/ingress"
	_ "github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	_ "github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// Store classes of the tenancy design's Store inventory.
const (
	org      = "O" // carries org_id: the two org roots
	derived  = "D" // inherits the org of the user, mailbox or subject that owns it
	platform = "P" // install-wide, staff only
	absent   = "-" // not present in multi mode (K6)
)

// tableClass is every table of every store kind, and of the PostgreSQL catalog, with its
// class. Per-user and root state.db share one schema, so a table has one class for both.
var tableClass = map[string]map[string]string{
	"state": {
		"peer_complaint_pins": platform, "krotri_dest_circuits": platform,
		"krotri_inflight_leases":    derived,
		"junk_sender_links":         derived,
		"junk_senders":              derived,
		"actor_daily_report_meters": derived,
		"spam_report_cancel_fences": derived,
		"spam_report_intents":       derived,
		"meta":                      platform, "backup_audit": platform,
		"agent_tokens": derived, "scheduled_sends": derived, "send_ledger": derived, "external_cell_send_ledger": platform,
		"ses_messages": derived, "ses_events": derived, "ses_suppressions": derived, "ses_pauses": derived, "direct_deliveries": derived, "ses_message_aliases": derived,
		"ses_pending": platform, // unmapped feedback, no account yet; expires within an hour
		"processed":   derived, "decisions": derived, "notifications": derived, "native_devices": derived,
		"pull_notifications": derived, "deferrals": derived, "sorter_predictions": derived,
		"sorter_corrections": derived, "snoozes": derived, "ooo_messages": derived, "ooo_senders": derived, "calendar_sealed_sends": derived,
		// The replica tables (#677).
		"sessions": derived, "session_revocations": derived, "auth_challenges": derived, "import_jobs": derived,
		"security_windows": platform, "spent_challenges": platform, "replay_ids": platform, "replica_instances": platform,
		"sso_native_flows": platform, "revoked_native_devices": derived,
	},
	"mailbox": {
		"message_junk_fences": derived,
		"message_junk_links":  derived,
		"identity":            derived, "namespace": derived, "reference_generation": derived, "folders": derived,
		"labels": derived, "messages": derived, "incoming_replacements": derived, "imported": derived, "import_verdicts": derived,
		"receipts": derived, "usage": derived, "changes": derived,
		"outbox": derived, "outbox_deliveries": derived, "outbox_independent": derived, "outbox_feedback": derived,
		"shared_reads": derived, "bodies": derived, "body_tombstones": derived, "body_orphans": derived,
	},
	"ingress": {
		"routes": derived, "bindings": derived, "delivery_orgs": derived, "copy_receipts": derived, "copy_junk": derived,
		"mail_blocks": derived, "mail_block_days": derived, "mail_block_rcpts": platform,
		"org_block_requests": derived, "org_block_audit": derived, "org_block_spends": platform,
		"forward_destinations": derived, "forward_settings": derived, "forward_audit": derived,
		"forward_confirmation_admissions": derived, "forward_jobs": derived, "forward_attempts": derived, "forward_arrivals": derived, "forward_receipts": derived, "forward_redirect_arrivals": derived, "forward_redirect_grants": derived,
		"deliveries": platform, "sealed": platform, "archived": platform, "limits": platform,
	},
	"cloudflare": {
		"tables": platform, "revisions": platform, "ledger": platform, "blocks": platform, "status": platform,
	},
	"native-authority": {
		"meta":      platform,
		"directory": derived, "directory_primary_emails": derived, "accounts": derived, "mailboxes": derived,
		"addresses": derived, "address_history": derived, "routes_pending": derived,
		"directory_events": platform, "logouts": platform, "sign_ons": platform, "release_floors": platform,
		"recovery_floors": platform, "recovery_barriers": platform, "lifecycle_records": platform,
	},
	"tenancy": {
		"mailbox_report_grants": derived,
		"shared_junk_moves":     derived,
		"orgs":                  platform, "org_poll": platform, "foreign_orgs": platform, "user_orgs": org, "subject_orgs": org, "receiving_gateways": platform,
		"sender_blocks": platform, "sender_evidence": platform, "send_domains": platform,
		"org_purges": platform, "org_purge_members": platform, "address_tombstones": platform, "restore_reads": platform, "purged_mailboxes": platform,
		"import_leases": derived, "retired_bindings": derived, "mailbox_members": derived,
		// Byte counts per org, like the orgs cache.
		"org_storage": platform,
		// Creation counts per org, like org_storage.
		"masked_creations": platform,
	},
	"volumes": {
		"documents": derived, "doc_keys": org, "accounts": org,
	},
	"catalog": {"stores": platform},
	"receipt": {"receipt_verify_keys": platform, "receipt_target": platform, "receipt_signers": platform},
}

// fileClass is every file store, by the name the code spells it with.
var fileClass = map[string]string{
	// Accounts and the first-run administrator.
	"users.json": org, "admin.env": absent, "first-run-password.txt": absent,
	// Install settings; config.yaml is also the per-user settings file (D), see perUser.
	"config.yaml": platform, "mail-defaults.json": platform, "sso.json": platform,
	"sso-lifecycle.json": platform, "native-provisioning.json": platform, ".sso-authority-commit.json": platform,
	"native-domains.json": platform, "native-relay.json": platform, "wkd-domains.json": platform, "kycalendar-e2ee.json": platform,
	"receiving.conf": platform, "quota-": derived,
	// Single mode only: multi mode keeps them in tenancy.db (receiving tier R7).
	"sender-blocks.json": absent, "sender-evidence.json": absent, "sender-evidence.damaged.json": absent,
	// Per user.
	"imap-config.json": absent, "tuning.md": derived, "carddav-auth.json": derived, "carddav-client.json": derived,
	"contacts.json": derived, "groups.json": derived, "rules.json": derived, "send_as_aliases.json": derived,
	"pgp-discovery.json": derived, "pgp-discovery-suppressions.json": derived,
	"kycalendar-invitations.json": derived, "kycalendar-flags.json": derived, "kycalendar-deferred.json": derived, "incoming-encryption.json": derived, "sealed-backlog-*.json": derived,
	// Per mailbox.
	"mailcache.json": derived, "native-mailbox.json": derived, "outbox-idle": derived,
	// Owner-keyed records in install directories.
	"pickup": derived, "imports": derived, "contact-photos": derived,
	// Whole-install recovery, backups and process coordination.
	"native-restore-hold.json": platform, "native-restore-qualification.json": platform,
	"native-restore-released.json": platform, "mfa-clear-all.done": platform, "mfa-clear-all.progress": platform,
	"backups": platform, "mail-bulk.json": platform, "backup-operation.lock": platform,
	"replica-volume.id": platform, "server-instance.lock": platform,
	"recovery.pub": platform, "recovery-pin.generation": platform,
	// Keys (SECRET_DIR): one per install.
	"intent_input.key": platform, "complaint.pem": platform, "complaint.key": platform, "documents.key": platform, "native-relay.key": platform, "imap-config.key": platform, "totp-secret.key": platform,
	"pgp-private-key.key": platform, "pickup-store.key": platform, "pairing.key": platform, "pow.key": platform,
	"relay-identity.key": platform, "scheduled-send.key": platform, "push_relay_key": platform,
	"apns_relay_key": platform, "notifications-vapid-private.pem": platform, "cloudflare-receiving.json": platform,
	"cloudflare-receiving.host.json": platform, "bulk-backup.key": platform, "bulk-backup.repo": platform,
	"imap-import.key": platform, "receiving-tls.key": platform, "rls-scope.key": platform, TombstoneKeyFile: platform, FeedbackDKIMKeyFile: platform,
	"forwarding.json": absent, // operator-provisioned dedicated-install relay and keys
	"local.key":       absent, "receipt-signer": platform,
	// The databases, classified table by table above.
	"state.db": platform, "mailbox.db": derived, "ingress.db": platform, "cloudflare.db": platform,
	"native-authority.db": platform, File: platform, volumes.File: platform,
}

// notStores are file names in the code that name no store: legacy inputs migrated away,
// read-only assets, scratch names and suffixes.
var notStores = map[string]string{
	"state.json": "legacy, migrated into state.db", "decisions.json": "legacy, migrated into state.db",
	"native-domain.json": "legacy single-domain file, migrated into native-domains.json",
	"tokenizer.json":     "the embedding model, read-only", "TUNING.md": "the bundled prompt, read-only",
	".json": "a suffix", ".key": "the receipt signer uses one file per key ID", ".lock": "a suffix", "x.db": "a probe name", "<path>.lock": "a message",
	"%s.%x.lock": "a lock name pattern", "snap-%d.db": "a snapshot scratch name",
}

// notStoreNames are the other names that the code joins into a path ("*" stands for an ID or
// other part known only at runtime): directories, and files that are no document. A name that is
// only an ID and an ending is listed with its source file.
var notStoreNames = strings.Fields(`
 account backup-scratch bulk cgroup complaints config data dnsbl fs incoming-key keys kypost-backup-scratch mail mailbox
 mailboxes objects private receiving secret state sys users
 .native-prepare-* .listing .quota .well-known index.html installer-setup jwks.json memory.max model.safetensors
 mx-feedback-smtp.sock mx-smtp.sock receiver.sock outbox-idle.lock outbox-idle.tmp quota-* quota-*.lock slot-*
 native-provisioning.json.v2-migrated sso-lifecycle.json.v2-migrated state.json.migrated
 pgpmail/pickup.go:*.json receipt/keys.go:*.key fsutil/lock.go:*.lock sso/ssotest/authority.go:*.lock sso/native_migrate.go:*.v1-migrated
`)

// builtNames are the names, or segments of one, that the sources join into a path or build
// around an ID. A name no literal gives a clue to comes out as "*" and is left out.
func builtNames(t *testing.T, sources map[string]string) (names, metaKeys map[string]bool) {
	t.Helper()
	names, metaKeys = map[string]bool{}, map[string]bool{}
	consts, files := map[string]string{}, map[string]*ast.File{}
	scoped := func(file, name string) string {
		if ast.IsExported(name) {
			return name
		}
		return filepath.Dir(file) + "." + name
	}
	for name, src := range sources {
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok {
				for i, value := range v.Values {
					if l, ok := value.(*ast.BasicLit); ok && l.Kind == token.STRING {
						s, _ := strconv.Unquote(l.Value)
						consts[scoped(name, v.Names[i].Name)] = s
						if filepath.Base(filepath.Dir(name)) == "state" && metaConst.MatchString(v.Names[i].Name) {
							metaKeys[s] = true
						}
					}
				}
			}
			return true
		})
	}
	var file string // the one that text reads
	var text func(ast.Expr) string
	text = func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.BasicLit:
			if s, err := strconv.Unquote(e.Value); err == nil && e.Kind == token.STRING {
				return s
			}
		case *ast.Ident:
			if s, ok := consts[scoped(file, e.Name)]; ok {
				return s
			}
		case *ast.SelectorExpr:
			return text(e.Sel)
		case *ast.BinaryExpr:
			if e.Op == token.ADD {
				return strings.ReplaceAll(text(e.X)+text(e.Y), "**", "*")
			}
		}
		return "*"
	}
	// key is the argument of each function that reads or writes one meta key.
	key := map[string]int{"setMeta": 1, "metaString": 1, "Setting": 0, "SetSetting": 0, "DeleteSetting": 0, "get": 0, "set": 0, "metaGet": 0, "metaSet": 0, "setUpdateNotified": 0, "Set": 0}
	for name, f := range files {
		file = name
		add := func(s string) {
			for part := range strings.SplitSeq(s, "/") {
				if strings.HasPrefix(part, "*.") {
					part = strings.TrimPrefix(filepath.ToSlash(file), "../") + ":" + part
				}
				if part != "" && part != "*" {
					names[part] = true
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				called := types.ExprString(n.Fun)
				called = called[strings.LastIndex(called, ".")+1:]
				if i, ok := key[called]; ok && i < len(n.Args) && metaUsers.MatchString(filepath.ToSlash(file)) && metaKey.MatchString(text(n.Args[i])) &&
					(called != "Set" || filepath.Base(filepath.Dir(file)) == "backup") {
					metaKeys[text(n.Args[i])] = true
				}
				if fun, ok := n.Fun.(*ast.SelectorExpr); ok && fun.Sel.Name == "Join" && slices.Contains([]string{"filepath", "path"}, types.ExprString(fun.X)) {
					for _, arg := range n.Args {
						add(text(arg))
					}
				}
			case *ast.BinaryExpr:
				if s := text(n); fileEnding.MatchString(s) && !strings.ContainsAny(s, " :") {
					add(s)
				}
			}
			return true
		})
	}
	return names, metaKeys
}

// fileName is a quoted file-like literal; extras are store names without an extension.
var (
	fileName = regexp.MustCompile(`"([A-Za-z0-9_.<>*%-]*\.(?:json|yaml|yml|key|env|txt|pem|conf|repo|db|md|lock|id))"`)
	// fileEnding is how a built name ends.
	fileEnding = regexp.MustCompile(`\.(?:json|yaml|yml|key|env|txt|pem|conf|repo|db|md|lock|id)$`)
	extras     = []string{"contact-photos", "quota-", "outbox-idle", "pickup", "imports", "mfa-clear-all.done", "mfa-clear-all.progress", "backups", "push_relay_key", "apns_relay_key", "recovery.pub", "recovery-pin.generation", "receipt-signer"}
	ddlTable   = regexp.MustCompile(`(?i)CREATE TABLE (?:IF NOT EXISTS )?(?:(?:kypost_catalog|kypost_receipt)\.)?([a-z_]+)`)
)

func serverSources() map[string]string {
	sources := map[string]string{}
	_ = filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p)
		sources[p] = string(b)
		return err
	})
	return sources
}

// restoredMeta is every key of state.db's meta table and what fence-restored-database does
// to it in the install's own store: "ended", "renewed" or "kept".
var restoredMeta = map[string]string{
	// Records of the old deployment's live processes and sign-ins.
	"replica_config_fingerprint": "ended", "replica_volume_id": "ended", "sso_epoch": "ended", "session_revocation_seq": "ended",
	// A pairing token names the subscriber; outside sending waits.
	"subscriber_id": "renewed", "external_cell_restore_until": "renewed",
	// What the install is, and settings: later changes to them are lost (RestoreReport.NotCovered).
	"tenancy_mode": "kept", "staff_org_id": "kept", "storage_layout": "kept", "volume_stores": "kept", "json_migrated_at": "kept", "mail_source": "kept",
	"encryption_policy": "kept", "masked_address_domains": "kept", "rate_limit_exempt_networks": "kept", "native_delivery_mode": "kept",
	// The mark itself: the command raises it with its last step.
	"restore_id": "kept", "restore_mark": "kept",
	// Progress and notices. The next pass goes on from them, or finds the same work again.
	"ai_credits_exhausted": "kept", "ai_credits_exhausted_at": "kept", "checkpoint": "kept", "checkpoint_held_since": "kept", "daemon_health": "kept",
	"external_cell_budget_alert": "kept", "external_cell_budget_seeded": "kept", "last_cleanup_at": "kept", "last_poll_tick": "kept", "lost_bodies": "kept",
	"ollama_update_notified_version": "kept", "server_update_notified_version": "kept", "pull_seq": "kept", "sorter_generation": "kept",
	// The browser push keys' scope stays with the push keys; every target is removed.
	"push_auth_scope": "kept", "push_auth_scrub_pending": "kept", "push_auth_swept_at": "kept",
	// KyPost's own backups, which a hosted cell does not have.
	"backup_bulk_last": "kept", "backup_last_attempt": "kept", "kyrecovery_key_id": "kept", "kyrecovery_pin_generation": "kept", "kyrecovery_public_key": "kept",
}

var (
	metaUsers = regexp.MustCompile(`/(?:state|api|app|backup|replica|processor|dbbackend)/`)
	metaKey   = regexp.MustCompile(`^[a-z][a-z_]*$`)
	metaConst = regexp.MustCompile(`^[mM]eta[A-Z]`)
	metaSQL   = regexp.MustCompile(`meta(?: WHERE key ?= ?|\(key, ?value\) (?:VALUES ?\(|SELECT ))'([a-z_]+)'`)
)

// TestEveryMetaKeyIsDecidedForARestore fails on a key that the code reads or writes and
// restoredMeta lacks, and on one that a restore treats otherwise than it says.
func TestEveryMetaKeyIsDecidedForARestore(t *testing.T) {
	sources := serverSources()
	_, keys := builtNames(t, sources)
	for file, src := range sources {
		if metaUsers.MatchString(filepath.ToSlash(file)) {
			for _, m := range metaSQL.FindAllStringSubmatch(src, -1) {
				keys[m[1]] = true
			}
		}
	}
	if have, want := slices.Sorted(maps.Keys(keys)), slices.Sorted(maps.Keys(restoredMeta)); !slices.Equal(have, want) {
		t.Errorf("the code uses the meta keys %q, restoredMeta lists %q", have, want)
	}

	path := filepath.Join(t.TempDir(), "state.db")
	kind, _ := dbbackend.KindOf("state.db")
	if err := kind.CreateSQLite(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := func(key string) string {
		return map[string]string{"tenancy_mode": "multi", "external_cell_restore_until": "1"}[key]
	}
	for key := range restoredMeta {
		if _, err := db.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, before(key)); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.FenceRestored(t.Context(), db, true); err != nil {
		t.Fatal(err)
	}
	for key, want := range restoredMeta {
		did, after := "kept", ""
		if err := db.QueryRow(`SELECT value FROM meta WHERE key=?`, key).Scan(&after); errors.Is(err, sql.ErrNoRows) {
			did = "ended"
		} else if err != nil {
			t.Fatal(err)
		} else if after != before(key) {
			did = "renewed"
		}
		if did != want {
			t.Errorf("%s: a restore leaves it %s, restoredMeta says %s", key, did, want)
		}
	}
}

// TestEveryStoreIsClassified fails on a table of any store kind, or a file name the code
// spells, that has no class, and on a class nothing names any more. A new store kind must
// be registered here and classified.
func TestEveryStoreIsClassified(t *testing.T) {
	sources := serverSources()
	registrations := 0
	for _, src := range sources {
		registrations += strings.Count(src, "dbbackend.Register(")
	}
	kinds := dbbackend.KindsForTest()
	if registrations != len(kinds) {
		t.Fatalf("%d dbbackend.Register calls but %d kinds registered: import the new store's package here", registrations, len(kinds))
	}
	for _, k := range kinds {
		classes, ok := tableClass[k.Name]
		if !ok {
			t.Errorf("store kind %s is not classified", k.Name)
			continue
		}
		dir := filepath.Join(t.TempDir(), k.Name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, k.File)
		if err := k.CreateSQLite(path); err != nil {
			t.Fatalf("%s: %v", k.Name, err)
		}
		tables := sqliteTables(t, path)
		for _, m := range ddlTable.FindAllStringSubmatch(k.DDL, -1) {
			tables[m[1]] = true
		}
		checkTables(t, k.Name, tables, classes)
	}
	// These dedicated SQL schemas are outside dbbackend's store catalog.
	standalone := map[string]string{"catalog": "dbbackend/dbbackend.go", "receipt": "receipt/keys.go"}
	for kind, file := range standalone {
		tables := map[string]bool{}
		for _, m := range ddlTable.FindAllStringSubmatch(sources[filepath.Join("..", file)], -1) {
			tables[m[1]] = true
		}
		checkTables(t, kind, tables, tableClass[kind])
	}
	for name := range tableClass {
		if _, separate := standalone[name]; !separate && !slices.ContainsFunc(kinds, func(k dbbackend.Kind) bool { return k.Name == name }) {
			t.Errorf("classified store kind %s is not registered", name)
		}
	}

	named := map[string]bool{}
	for _, src := range sources {
		for _, m := range fileName.FindAllStringSubmatch(src, -1) {
			named[m[1]] = true
		}
		for _, e := range extras {
			if strings.Contains(src, `"`+e+`"`) {
				named[e] = true
			}
		}
	}
	built, _ := builtNames(t, sources)
	maps.Copy(named, built)
	for _, n := range notStoreNames {
		if !built[n] {
			t.Errorf("notStoreNames lists %s, which nothing joins into a path", n)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(named)) {
		_, store := fileClass[n]
		_, skip := notStores[n]
		skip = skip || slices.Contains(notStoreNames, n)
		switch {
		case store && skip:
			t.Errorf("%s is both a store and not one", n)
		case !store && !skip:
			t.Errorf("file %s has no class: add it to fileClass (and the design's Store inventory) or notStores", n)
		}
	}
	for n := range fileClass {
		if !named[n] {
			t.Errorf("classified file %s is named nowhere", n)
		}
	}
	for n := range notStores {
		if !named[n] {
			t.Errorf("unclassified name %s is named nowhere", n)
		}
	}
	checkTargets(t)
}

// checkTargets keeps the volume-free assertion's list (Targets) in step with fileClass, and
// every per-host pattern tied to a per-host store.
func checkTargets(t *testing.T) {
	t.Helper()
	for n := range fileClass {
		if _, ok := Targets[n]; !ok {
			t.Errorf("file %s has no table-mode target in Targets (hosts.go)", n)
		}
	}
	for n, target := range Targets {
		if _, ok := fileClass[n]; !ok {
			t.Errorf("Targets names %s, which fileClass does not", n)
		}
		if target == TargetHost && !NamesHostFile(n) {
			t.Errorf("per-host store %s has no HostFiles pattern", n)
		}
	}
	for _, p := range HostFiles {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(Targets)), func(n string) bool { return Targets[n] == TargetHost && slices.Contains(strings.Split(p, "/"), n) }) {
			t.Errorf("HostFiles pattern %s names no per-host store", p)
		}
	}
}

func checkTables(t *testing.T, kind string, tables map[string]bool, classes map[string]string) {
	t.Helper()
	for name := range tables {
		if _, ok := classes[name]; !ok {
			t.Errorf("table %s.%s has no class", kind, name)
		}
	}
	for name, class := range classes {
		if !tables[name] {
			t.Errorf("classified table %s.%s does not exist", kind, name)
		}
		if !slices.Contains([]string{org, derived, platform, absent}, class) {
			t.Errorf("%s.%s: unknown class %q", kind, name, class)
		}
	}
}

func sqliteTables(t *testing.T, path string) map[string]bool {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[n] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPurgeCoversEveryOrgStore fails when an org-owned or derived store has no part of the
// purge's final check (PurgeCoverage), or the coverage names a store that is not one.
func TestPurgeCoversEveryOrgStore(t *testing.T) {
	want := map[string]bool{}
	for kind, tables := range tableClass {
		for table, class := range tables {
			if class == org || class == derived {
				want[kind+"."+table] = true
			}
		}
	}
	for name, class := range fileClass {
		if class == org || class == derived {
			want[name] = true
		}
	}
	for name := range want {
		if PurgeCoverage[name] == "" {
			t.Errorf("%s is org-owned or derived but the purge's final check does not cover it (PurgeCoverage)", name)
		}
	}
	for name := range PurgeCoverage {
		if !want[name] {
			t.Errorf("PurgeCoverage names %s, which is not an org-owned or derived store", name)
		}
	}
}
