package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

// The fences of `kypost-server fence-restored-database`: a hosted database brought back by
// PostgreSQL itself (pgBackRest) never passes QuarantineNativeRestore, so everything removed
// or sent after the backup is valid and queued again. The command runs the same fences on
// the live schemas while no other process uses them.

// restoredTables is every table of every store kind, and whether the command changes it.
// A restored database with a table that is not listed is refused: nobody decided what a
// restore means for it. TestRestoredInventoryIsComplete compares the list with new stores.
var restoredTables = map[string]struct{ fenced, kept []string }{
	state.Kind: {
		fenced: []string{"agent_tokens", "auth_challenges", "import_jobs", "meta", "native_devices", "notifications", "replay_ids", "replica_instances",
			"scheduled_sends", "security_windows", "session_revocations", "sessions", "spent_challenges", "sso_native_flows"},
		// Refusals (revoked devices, which also get a note per phone: notePhones), sending pauses and limits, address suppressions and the
		// mail helpers. Changes to them after the backup are lost (RestoreReport.NotCovered).
		kept: []string{"actor_daily_report_meters", "backup_audit", "calendar_invite_counts", "calendar_open_invites", "calendar_sealed_sends", "decisions", "deferrals", "direct_deliveries", "domain_messages", "domain_send_ledger",
			"external_cell_send_ledger", "junk_sender_links", "junk_senders", "krotri_dest_circuits", "krotri_inflight_leases", "ooo_messages", "ooo_senders",
			"peer_complaint_pins", "processed", "pull_notifications", "revoked_native_devices", "send_ledger", "ses_events", "ses_message_aliases", "ses_messages",
			"ses_pauses", "ses_pending", "ses_suppressions", "snoozes", "sorter_corrections", "sorter_predictions", "spam_report_cancel_fences", "spam_report_intents"},
	},
	mailbox.Kind: {
		fenced: []string{"body_orphans", "body_tombstones", "outbox_deliveries", "reference_generation"},
		kept: []string{"bodies", "changes", "folders", "identity", "import_verdicts", "imported", "incoming_replacements",
			"labels", "message_junk_fences", "message_junk_links", "messages", "namespace", "outbox", "outbox_feedback", "outbox_independent", "receipts", "shared_reads", "usage"},
	},
	ingress.Kind: {
		fenced: []string{"calendar_keys", "forward_arrivals", "forward_attempts", "forward_destinations", "forward_jobs", "forward_redirect_arrivals", "forward_redirect_grants", "forward_settings"},
		// Waiting calendar parts go out again under their own ID, which KyCalendar knows.
		kept: []string{"archived", "bindings", "calendar_invitations", "calendar_missed", "calendar_parts", "copy_junk", "copy_receipts", "deliveries", "delivery_orgs", "forward_audit", "forward_confirmation_admissions",
			"forward_receipts", "limits", "mail_block_days", "mail_block_rcpts", "mail_blocks", "org_block_audit", "org_block_requests", "org_block_spends", "routes", "sealed"},
	},
	sso.AuthorityKind: {
		fenced: []string{"directory"},
		// Ended sign-ins and used tokens only refuse.
		kept: []string{"accounts", "address_history", "addresses", "directory_events", "directory_primary_emails", "lifecycle_records", "logouts", "mailboxes",
			"meta", "recovery_barriers", "recovery_floors", "release_floors", "routes_pending", "sign_ons"},
	},
	tenancy.Kind: {
		fenced: []string{"foreign_orgs", "import_leases", "mail_domain_holds", "mail_domain_labels", "mail_domain_poll", "mail_domains", "mailbox_members", "mailbox_report_grants", "org_poll", "org_purges", "org_storage", "orgs",
			"receiving_gateways", "restore_reads", "send_domains"},
		kept: []string{"address_tombstones", "key_lookups", "mail_domain_keys", "masked_creations", "org_purge_members", "purged_mailboxes", "retired_bindings", "sender_blocks", "sender_evidence",
			"shared_junk_moves", "subject_orgs", "user_orgs"},
	},
	volumes.Kind: {fenced: []string{"accounts", "documents"}, kept: []string{"doc_keys"}},
	// Cloudflare receiving is single mode only: a hosted cell has no such store.
	"cloudflare": {kept: []string{"blocks", "ledger", "revisions", "status", "tables"}},
	"catalog":    {fenced: []string{"devices", "devices_unlisted"}, kept: []string{"commit_marks", "releases", "stores"}},
	"receipt":    {kept: []string{"receipt_signers", "receipt_target", "receipt_verify_keys"}},
	// The shared_v2 layout's mail and mailbox state.
	"kypost_mail": {
		fenced: []string{"body_orphans", "body_tombstones", "mailboxes", "outbox_deliveries"},
		kept: []string{"bodies", "changes", "folders", "import_verdicts", "imported", "incoming_replacements", "labels",
			"mailbox_dirty", "message_bodies", "message_junk_fences", "message_junk_links", "messages", "outbox", "outbox_feedback", "outbox_independent", "receipts", "shared_reads"},
	},
	"kypost_user_state": {
		fenced: []string{"native_devices", "notifications", "pending_notifications", "scopes"},
		// An older published address key is replaced by its owner's webmail at the next unlock.
		kept: []string{"address_keys", "decisions", "deferrals", "masked_addresses", "ooo_messages", "ooo_senders", "processed", "pull_notifications", "scope_meta", "snoozes",
			"sorter_corrections", "sorter_predictions"},
	},
	"kypost_rls": {fenced: []string{"database_id"}, kept: []string{"purge_nonces", "purge_verify_keys", "scope_keys"}},
}

// sharedSchemas are the schemas of the shared_v2 layout that are no store.
var sharedSchemas = []string{"kypost_mail", "kypost_user_state", "kypost_rls"}

// restoredDocuments is every document name of a table-mode install, and whether the
// command removes or replaces it; "*" stands for an ID. An unlisted one is refused, as a table is.
var restoredDocuments = map[string]bool{
	sso.NativeRestoreHoldFile: true, sso.NativeRestoreQualificationFile: true, sso.NativeRestoreReleasedFile: true,
	// Passwords for this server's address books and for outside mail and calendar servers.
	"carddav-auth.json": true, "carddav-client.json": true, "imap-config.json": true,
	"config.yaml": false, "contact-photos": false, "contacts.json": false, "groups.json": false, "incoming-encryption.json": false,
	"kycalendar-deferred.json": false, "kycalendar-e2ee.json": false, "kycalendar-flags.json": false, "kycalendar-invitations.json": false,
	"mail-defaults.json": false, "mailcache.json": false, "mfa-clear-all.done": false, "mfa-clear-all.progress": false,
	// An open recovery run ends with the restore, which it names; its numbers count for the next.
	"native-recovery-run.json": false, "native-recovery-progress.json": false, "native-recovery-part-*.json": false,
	"native-domain.json": false, "native-domains.json": false, "native-mailbox.json": false, "native-provisioning.json": false, "native-relay.json": false,
	"pgp-discovery-suppressions.json": false, "pgp-discovery.json": false, "pickup": false, "rules.json": false, "sealed-backlog-*.json": false, "stored-copies-*.json": false, "send_as_aliases.json": false,
	"sso-lifecycle.json": false, "sso.json": false, "tuning.md": false, "wkd-domains.json": false,
}

// documentID is what "*" stands for: the characters of a mailbox ID.
var documentID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// knownDocument reports whether the document's path is listed: by its own name or a directory
// of records. A name with an ID is only the document's own, in one person's directory or, for a
// part of a recovery run, at the top.
func knownDocument(path string) bool {
	parts := strings.Split(path, "/")
	personal := len(parts) == 3 && parts[0] == "users"
	for name := range restoredDocuments {
		before, after, hasID := strings.Cut(name, "*")
		if !hasID {
			if slices.Contains(parts, name) {
				return true
			}
			continue
		}
		id, starts := strings.CutPrefix(parts[len(parts)-1], before)
		id, ends := strings.CutSuffix(id, after)
		if starts && ends && documentID.MatchString(id) && (personal && before != "native-recovery-part-" || len(parts) == 1 && before == "native-recovery-part-") {
			return true
		}
	}
	return false
}

const restoredCredentials = `path LIKE '%/carddav-auth.json' OR path LIKE '%/carddav-client.json' OR path LIKE '%/imap-config.json'`

// RestoreReport is what the command prints before it changes anything. It holds IDs, counts
// and public keys, never an address, a subject or a secret. SharedMailboxes and Gateways are
// the access of the backup: candidates that people confirm before they add one again.
type RestoreReport struct {
	Mailboxes int `json:"mailboxes"`
	// ChangesMissingSince is the last restore mark in the database (state.RaiseRestoreMark):
	// everything up to it was restored, later changes are missing or may be. Nil without a mark.
	ChangesMissingSince *time.Time `json:"changesMissingSince"`
	// RestoreSeen: the bucket's restore mark shows that the database was restored and not
	// fenced since. The command sets it.
	RestoreSeen       bool   `json:"restoreSeen"`
	BeforeAddingAgain string `json:"beforeAddingAgain"`
	tenancy.RestoredLosses
	Sending struct {
		Stopped              int `json:"stopped"`              // queued mail, now or already in quarantine
		Uncertain            int `json:"uncertain"`            // being sent when the backup was taken
		ScheduledReturned    int `json:"scheduledReturned"`    // goes back to Drafts
		ScheduledInterrupted int `json:"scheduledInterrupted"` // being sent when the backup was taken
	} `json:"sending"`
	// MissingBodies counts, per mailbox and altogether, messages whose body the bucket no longer holds.
	MissingBodies      map[string]int `json:"missingBodies"`
	MissingBodiesTotal int            `json:"missingBodiesTotal"`
	// BodiesNotChecked is mailboxes whose organisation a first run has already forgotten.
	BodiesNotChecked int `json:"bodiesNotChecked"`
	// MissingKeys is organisations with documents and no key: mostly a finished purge. A key
	// is never created again.
	MissingKeys []string             `json:"missingKeys"`
	DKIM        []mailmsg.DNSRecord  `json:"dkim"`
	ReceiptKeys []RestoredReceiptKey `json:"receiptKeys"`
	NotCovered  []string             `json:"notCovered"`
	Refusals    []string             `json:"refusals"`
}

// RestoredReceiptKey is one receipt signing key and its restored state.
type RestoredReceiptKey struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

const beforeAddingAgain = "sharedMailboxes and gateways are the access at the time of the backup. Some of it may have been revoked since, so each entry is only a candidate. " +
	"Add one again only after it was confirmed as valid today: a member or reporter by the organisation's administrator, a gateway by the key its host holds now and by the record of revoked keys. " +
	"What nobody confirms stays out."

var restoreNotCovered = []string{
	"A single message that was deleted for good after the backup can appear again.",
	"Changes made after the backup to sending pauses, blocked senders, address suppressions, masked addresses and settings are lost.",
	"Revoke each receipt key again that was revoked after the backup.",
	"If KyIdentity was restored too, its answers are as old as this database: people, organisations and permissions removed since the backup are not detected here.",
}

// RestoredDatabase is a stopped multi install's PostgreSQL database after a restore, with
// its documents and accounts mounted.
type RestoredDatabase struct {
	ConfigDir, StateDir, SecretDir string
	Users                          *users.Store
	Life                           *sso.LifecycleStore         // with Purged set
	Accept                         func(context.Context) error // lets server processes start on this database
	BeforeStep                     func(name string) error     // tests: a crash there
	stores                         []dbbackend.Store
	shared                         bool // mail and mailbox state are in shared_v2's tables, not in stores
}

func openRestored(s dbbackend.Store) (*sql.DB, error) {
	k, _ := dbbackend.KindOf(filepath.Base(s.Path))
	return dbbackend.Open(s.LivePath(), dbbackend.Options{Kind: s.Kind, DDL: k.DDL})
}

// each opens every store of a kind in turn.
func (r *RestoredDatabase) each(kind string, work func(dbbackend.Store, *sql.DB) error) error {
	for _, s := range r.stores {
		if s.Kind != kind {
			continue
		}
		db, err := openRestored(s)
		if err == nil {
			err = errors.Join(work(s, db), db.Close())
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s.Path, err)
		}
	}
	return nil
}

// Inspect reads the database and changes nothing. With any Refusals the database must not
// be fenced by this version.
func (r *RestoredDatabase) Inspect(ctx context.Context) (*RestoreReport, error) {
	report := &RestoreReport{BeforeAddingAgain: beforeAddingAgain, MissingBodies: map[string]int{}, MissingKeys: []string{}, ReceiptKeys: []RestoredReceiptKey{}, NotCovered: restoreNotCovered, Refusals: []string{}}
	all, err := dbbackend.Stores(ctx)
	if err != nil {
		return nil, err
	}
	if r.shared, err = dbbackend.ServesShared(ctx); err != nil {
		return nil, err
	}
	pending := map[string]bool{}
	kinds := map[string]string{"kypost_catalog": "catalog", "kypost_receipt": "receipt"}
	if r.shared {
		for _, schema := range sharedSchemas {
			kinds[schema] = schema
		}
	}
	for _, s := range all {
		if s.Pending() {
			pending[s.Schema] = true // never published, so nothing opens it
			continue
		}
		r.stores = append(r.stores, s)
		kinds[s.Schema] = s.Kind
	}
	tx, err := dbbackend.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE left(n.nspname,7)='kypost_' AND c.relkind IN ('r','p') AND NOT c.relispartition ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	present := map[string]bool{}
	for rows.Next() {
		var schema, table string
		if err := rows.Scan(&schema, &table); err != nil {
			return nil, err
		}
		present[schema] = true
		if known := restoredTables[kinds[schema]]; !pending[schema] && !slices.Contains(known.fenced, table) && !slices.Contains(known.kept, table) {
			// A schema outside the catalog belongs to no store: a leftover preparation, or a layout
			// this version does not know.
			report.Refusals = append(report.Refusals, "unknown table "+schema+"."+table)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Rollback(); err != nil {
		return nil, err
	}
	for _, s := range r.stores {
		if !present[s.Schema] {
			report.Refusals = append(report.Refusals, "the catalog lists "+s.Path+", which has no tables")
		}
	}
	if err := r.inspectDocuments(ctx, report); err != nil || len(report.Refusals) != 0 {
		return report, err
	}
	if err := r.inspectStores(ctx, report); err != nil {
		return nil, err
	}
	if present["kypost_receipt"] {
		if report.ReceiptKeys, err = receiptKeys(ctx); err != nil {
			return nil, err
		}
	}
	relay, _, err := mailmsg.ReadDomainRelayAnyVersion(filepath.Join(r.ConfigDir, "native-relay.json"), filepath.Join(r.SecretDir, "native-relay.key"))
	if err != nil {
		return nil, fmt.Errorf("the mail relay settings do not open with native-relay.key: %w", err)
	}
	report.DKIM = relay.DKIMRecords(time.Now())
	return report, nil
}

// inspectDocuments refuses an unknown document name and a key that documents.key does not
// open: another cell's key would make every sealed document and message unreadable.
func (r *RestoredDatabase) inspectDocuments(ctx context.Context, report *RestoreReport) error {
	return r.each(volumes.Kind, func(_ dbbackend.Store, db *sql.DB) error {
		unknown := map[string]bool{}
		if err := column(ctx, db, `SELECT path FROM documents ORDER BY path`, func(path string) {
			if !knownDocument(path) {
				unknown[filepath.Base(path)] = true
			}
		}); err != nil {
			return err
		}
		for name := range unknown {
			report.Refusals = append(report.Refusals, "unknown document "+name)
		}
		damaged, err := vol.UnopenedOrgKeys(ctx, r.StateDir)
		if err != nil {
			return err
		}
		for _, org := range damaged {
			report.Refusals = append(report.Refusals, "documents.key does not open the key of organisation "+org)
		}
		slices.Sort(report.Refusals)
		return column(ctx, db, `SELECT DISTINCT o.org FROM (SELECT convert_from(a.record,'UTF8')::jsonb->>'orgId' AS org FROM accounts a WHERE EXISTS(SELECT 1 FROM documents d WHERE d.owner=a.id)) o
 WHERE o.org<>'' AND NOT EXISTS(SELECT 1 FROM doc_keys k WHERE k.org_id=o.org) ORDER BY 1`, func(org string) { report.MissingKeys = append(report.MissingKeys, org) })
	})
}

func column(ctx context.Context, db *sql.DB, query string, each func(string)) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		each(v)
	}
	return rows.Err()
}

func (r *RestoredDatabase) inspectStores(ctx context.Context, report *RestoreReport) error {
	// Opening the address ledger compares its schema: a damaged one is refused here, not
	// after the first fences.
	if _, err := r.Life.NativeRestoreMailboxes(r.StateDir); err != nil {
		return fmt.Errorf("nothing was changed: the address ledger cannot be used: %w", err)
	}
	err := r.each(tenancy.Kind, func(_ dbbackend.Store, db *sql.DB) (err error) {
		report.RestoredLosses, err = tenancy.ReadRestoredLosses(ctx, db, time.Now(), func(mailbox string) (string, error) {
			a, ok, err := r.Life.NativeMailboxAssignment(mailbox)
			if err != nil || !ok {
				return "", err
			}
			return tenancy.SubjectOrg(ctx, db, a.Owner.Issuer, a.Owner.Subject)
		})
		return err
	})
	if err != nil {
		return err
	}
	unknown := map[string]bool{}
	if err := r.each(state.Kind, func(_ dbbackend.Store, db *sql.DB) error {
		if err := column(ctx, db, `SELECT key FROM meta`, func(key string) {
			if state.RestoredMeta[key] == "" && !state.BackupSetting(key) {
				unknown[key] = true
			}
		}); err != nil {
			return err
		}
		var returned, interrupted int
		var mark int64 // the install's own store has it, the mailboxes' have none
		err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='scheduled'), count(*) FILTER (WHERE status IN ('sending','uncertain')),
 COALESCE((SELECT value::bigint FROM meta WHERE key=?),0) FROM scheduled_sends`, state.MetaRestoreMark).Scan(&returned, &interrupted, &mark)
		if mark != 0 {
			at := time.Unix(mark, 0).UTC()
			report.ChangesMissingSince = &at
		}
		report.Sending.ScheduledReturned += returned
		report.Sending.ScheduledInterrupted += interrupted
		return err
	}); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(unknown)) {
		report.Refusals = append(report.Refusals, "unknown setting "+key)
	}
	if r.shared {
		m, err := mailbox.ReportRestoredShared(ctx, tenancy.ErrOrgCell)
		report.Mailboxes, report.MissingBodies, report.BodiesNotChecked = m.Mailboxes, m.Missing, m.NotChecked
		report.MissingBodiesTotal = m.MissingTotal
		report.Sending.Stopped, report.Sending.Uncertain = m.Stopped, m.Uncertain
		return err
	}
	return r.each(mailbox.Kind, func(s dbbackend.Store, db *sql.DB) error {
		report.Mailboxes++
		var stopped, uncertain int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state IN ('queued','retryable','quarantined')), count(*) FILTER (WHERE state IN ('submitting','uncertain')) FROM outbox_deliveries`).Scan(&stopped, &uncertain); err != nil {
			return err
		}
		report.Sending.Stopped += stopped
		report.Sending.Uncertain += uncertain
		id, missing, err := mailbox.MissingRestoredBodies(ctx, db)
		switch {
		case errors.Is(err, tenancy.ErrOrgCell):
			report.BodiesNotChecked++
			return nil
		case missing != 0:
			report.MissingBodies[id] = missing
			report.MissingBodiesTotal += missing
		}
		return err
	})
}

func receiptKeys(ctx context.Context) ([]RestoredReceiptKey, error) {
	tx, err := dbbackend.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT kid, state FROM kypost_receipt.receipt_verify_keys ORDER BY published_at, kid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := []RestoredReceiptKey{}
	for rows.Next() {
		var k RestoredReceiptKey
		if err := rows.Scan(&k.ID, &k.State); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// Run is a whole run that may change the database. It holds every worker role and the start
// of every server process, from before the inspection, which can take long, until the end: a
// server that starts meanwhile sends nothing of the restored mail, however short it lives.
// alone, which gives a session time to go, only finds one that is still there. accept gets
// the report before the first change; its error ends the run without one.
func (r *RestoredDatabase) Run(ctx context.Context, locks roleLocks, alone func(context.Context) error, accept func(*RestoreReport) error) error {
	return withRoles(ctx, locks, []string{worker.RoleRestore, worker.RoleDaemon, worker.RoleAPISweepers, worker.RoleMailRuntime}, func(ctx context.Context) error {
		if err := alone(ctx); err != nil {
			return err
		}
		report, err := r.Inspect(ctx)
		if err != nil {
			return err
		}
		if err := accept(report); err != nil {
			return err
		}
		return r.Fence(ctx, alone)
	})
}

// roleLocks is state.Store's WithLock, not the WithRole of an elected server: who comes next
// here, a server waiting for the end of this run, starts at once, so a lost lock must show soon.
type roleLocks interface {
	WithLock(ctx context.Context, name string, work func(context.Context) error) (bool, error)
}

// withRoles runs work as the holder of every role. Losing one cancels work's context.
func withRoles(ctx context.Context, locks roleLocks, roles []string, work func(context.Context) error) error {
	if len(roles) == 0 {
		return work(ctx)
	}
	won, err := locks.WithLock(ctx, "role:"+roles[0], func(ctx context.Context) error { return withRoles(ctx, locks, roles[1:], work) })
	if err == nil && !won {
		err = fmt.Errorf("another process holds the %s role; stop every KyPost process first", roles[0])
	}
	return err
}

// Fence holds the install, runs every fence and then records the qualification marker, in
// the order QuarantineNativeRestore does. Each step commits before the next. After a failure
// the hold stands without a marker, so nothing can be released and the whole run is simply
// repeated. alone must report any other process: it is asked right before the hold, right
// after it, since a process admitted before it could still be sending, and before the marker.
func (r *RestoredDatabase) Fence(ctx context.Context, alone func(context.Context) error) error {
	if err := alone(ctx); err != nil {
		return err
	}
	if err := beginRestoreHold(r.StateDir, r.BeforeStep); err != nil {
		return err
	}
	if err := alone(ctx); err != nil {
		return err
	}
	// Before every step: a daemon that can already erase takes no order signed before the restore.
	if r.shared {
		if err := dbbackend.ReplaceDatabaseID(ctx); err != nil {
			return err
		}
	}
	published, err := r.Life.NativeRestoreMailboxes(r.StateDir)
	if err != nil {
		return err
	}
	sources, byID := map[string]string{}, map[string]string{}
	for id, m := range published {
		sources[filepath.Join(m.Dir, "mailbox", "mailbox.db")], byID[id] = m.Source, m.Source
	}
	var createdAt time.Time
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"forwarding", func() error {
			return r.each(ingress.Kind, func(_ dbbackend.Store, db *sql.DB) error {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				if err := fenceForwarding(ctx, tx, true); err != nil {
					return err
				}
				if err := ingress.ForgetCalendarKeys(ctx, tx); err != nil {
					return err
				}
				return tx.Commit()
			})
		}},
		{"mailboxes", func() error {
			if r.shared {
				return mailbox.FenceRestoredShared(ctx, byID)
			}
			return r.each(mailbox.Kind, func(s dbbackend.Store, db *sql.DB) error {
				return mailbox.FenceRestored(ctx, db, sources[s.LivePath()])
			})
		}},
		// Before the step that removes them: a repeated run finds what is left of either.
		{"phones", func() error { return r.notePhones(ctx) }},
		{"state", func() error {
			if r.shared {
				if err := state.FenceRestoredShared(ctx); err != nil {
					return err
				}
			}
			return r.each(state.Kind, func(s dbbackend.Store, db *sql.DB) error {
				return state.FenceRestored(ctx, db, s.LivePath() == filepath.Join(r.StateDir, "state.db"))
			})
		}},
		{"devices", func() error { return dbbackend.ForgetDevices(ctx) }},
		{"credentials", func() error {
			if err := r.each(volumes.Kind, func(_ dbbackend.Store, db *sql.DB) error {
				_, err := db.ExecContext(ctx, `DELETE FROM documents WHERE `+restoredCredentials)
				return err
			}); err != nil {
				return err
			}
			return r.Users.ClearRestoredCredentials(ctx)
		}},
		{"organisations", func() error {
			return r.each(tenancy.Kind, func(_ dbbackend.Store, db *sql.DB) error { return tenancy.ForgetRestored(ctx, db) })
		}},
		// createdAt precedes the token fence, whose cutoff is then later by construction (P7).
		{"tokens", func() error { createdAt = time.Now(); return r.Life.FenceRestoredTokens() }},
		{"qualification", func() error {
			if err := alone(ctx); err != nil {
				return err
			}
			if left, err := RestoredLeft(ctx, createdAt); err != nil || len(left) != 0 {
				return errors.Join(err, errors.New("restored data is still valid after the fences: "+strings.Join(left, "; ")))
			}
			return recordQualification(r.Life, r.StateDir, createdAt)
		}},
		{"accept", func() error { return r.Accept(ctx) }}, // last: until here every start is refused
	} {
		if r.BeforeStep != nil {
			if err := r.BeforeStep(step.name); err != nil {
				return err
			}
		}
		if err := step.run(); err != nil {
			return fmt.Errorf("fence %s: %w", step.name, err)
		}
	}
	return nil
}

// notePhones keeps a note of every phone the next step removes (state.RestoredPhones). A store
// that belongs to no account has none.
func (r *RestoredDatabase) notePhones(ctx context.Context) error {
	all, err := r.Users.List()
	if err != nil {
		return err
	}
	owners, ids := map[string]string{}, map[string]bool{}
	for _, u := range all {
		ids[u.ID] = true
		owners[filepath.Join(r.StateDir, "users", u.ID, "state.db")] = u.ID
	}
	var notes []state.RevokedNativeDevice
	now := time.Now()
	if err := r.each(state.Kind, func(s dbbackend.Store, db *sql.DB) error {
		id, ok := owners[s.LivePath()]
		if !ok {
			return nil
		}
		phones, err := state.RestoredPhones(ctx, db, id, now)
		notes = append(notes, phones...)
		return err
	}); err != nil {
		return err
	}
	if r.shared {
		if notes, err = state.RestoredPhonesShared(ctx, ids, now); err != nil {
			return err
		}
	}
	return r.each(state.Kind, func(s dbbackend.Store, db *sql.DB) error {
		if s.LivePath() != filepath.Join(r.StateDir, "state.db") {
			return nil
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := state.KeepRestoredPhones(ctx, tx, notes); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// restoredProbes count, per store kind, rows a fence should have removed, by the
// fence's own condition (a row that it leaves would refuse the release for good): ones older
// than the qualification. People may sign in, pair and pin again while the hold stands, so newer
// rows are theirs. A query's parameter is that time as text or in the unit named. Members of
// shared mailboxes have no date and are left out.
//
// The first sharedProbes of state.Kind are state.RestoredLeftShared's on the shared_v2 layout,
// whose state store has no such rows and does not let the servers' role look.
var restoredProbes = map[string][]struct {
	what, unit, query string
}{
	state.Kind: {
		{"paired devices", "text", `SELECT count(*) FROM native_devices WHERE registered_at < ?`},
		{"browser notification targets", "text", `SELECT count(*) FROM notifications WHERE updated_at < ?`},
		{"sessions", "text", `SELECT count(*) FROM sessions WHERE (data::jsonb->>'IssuedAt')::timestamptz < ?::timestamptz`},
		{"AI agent tokens", "s", `SELECT count(*) FROM agent_tokens WHERE created_at < ?`},
		{"scheduled mails", "s", `SELECT count(*) FROM scheduled_sends WHERE status IN ('scheduled','sending') AND created_at < ?`},
		{"outside sending budgets", "s", `SELECT count(*) FROM meta m WHERE m.key='` + state.MetaTenancyMode + `' AND m.value='multi'
 AND NOT EXISTS(SELECT 1 FROM meta f WHERE f.key='` + state.ExternalCellRestoreKey + `' AND f.value::bigint >= ?)`},
	},
	ingress.Kind: {
		{"forwarding targets", "s", `SELECT count(*) FROM forward_settings WHERE enabled<>0 AND changed < ?`},
		{"calendar keys", "s", `SELECT count(*) FROM calendar_keys WHERE key_hash<>'' AND checked < ?`},
	},
	tenancy.Kind: {
		// The fence leaves an expired pin, which admits nobody and is never deleted.
		{"receiving gateways", "s", `SELECT count(*) FROM receiving_gateways g, (SELECT ?::bigint AS at) q
 WHERE revoked_at IS NULL AND retired_at IS NULL AND created_at < q.at AND expires_at > q.at`},
		{"send domain lists", "s", `SELECT count(*) FROM send_domains WHERE polled_at < ?`},
		{"customer mail domains", "s", `SELECT count(*) FROM mail_domain_poll WHERE polled_at < ?`},
		{"customer DKIM labels without a hold", "s", `SELECT count(*) FROM mail_domain_labels WHERE held = '' AND created_at < ?`},
	},
	volumes.Kind: {
		{"stored passwords for other servers", "ms", `SELECT count(*) FROM documents WHERE (` + restoredCredentials + `) AND updated_at < ?`},
		// No date, and none is needed: nobody can set these while the hold stands. An authenticator
		// that is only staged is not one, and everybody may stage one; switching it on needs the
		// password the fence removed.
		{"local passwords", "", `SELECT count(*) FROM (SELECT convert_from(record,'UTF8')::jsonb AS u FROM accounts) a
 WHERE u->>'passwordHash' <> '' OR u->>'totpEnabled' = 'true' OR u->>'recoveryCodesHash' <> ''`},
	},
}

const sharedProbes = 2

// RestoredLeft names what is still valid from before a restore's qualification at
// createdAt, read from the data itself: a marker alone does not prove that the fences ran.
func RestoredLeft(ctx context.Context, createdAt time.Time) ([]string, error) {
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return nil, err
	}
	args := map[string][]any{"": nil, "text": {createdAt.UTC().Format(time.RFC3339)}, "s": {createdAt.Unix()}, "ms": {createdAt.UnixMilli()}}
	left := []string{}
	for _, kind := range slices.Sorted(maps.Keys(restoredProbes)) {
		counts := make([]int, len(restoredProbes[kind]))
		if err := dbbackend.EachStore(ctx, kind, func(_ dbbackend.Store, db *sql.Tx) error {
			for i, p := range restoredProbes[kind] {
				if shared && kind == state.Kind && i < sharedProbes {
					continue
				}
				var n int
				if err := db.QueryRowContext(ctx, p.query, args[p.unit]...).Scan(&n); err != nil {
					return fmt.Errorf("%s: %w", p.what, err)
				}
				counts[i] += n
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if shared && kind == state.Kind {
			if counts[0], counts[1], err = state.RestoredLeftShared(ctx, createdAt); err != nil {
				return nil, err
			}
		}
		for i, n := range counts {
			if n != 0 {
				left = append(left, fmt.Sprintf("%d %s from before the restore", n, restoredProbes[kind][i].what))
			}
		}
	}
	return left, nil
}
