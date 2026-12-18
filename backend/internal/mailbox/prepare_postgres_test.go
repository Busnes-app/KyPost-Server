package mailbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// AC8: on Postgres an account's state and mailbox schemas appear together; a failure
// before the commit leaves no catalog row and no schema, and a retry succeeds.
func TestPreparePostgresPublishesAtomically(t *testing.T) {
	dbbackend.RequirePostgres(t)
	root := t.TempDir()
	injected := errors.New("injected before commit")
	publishSchemasStep = func() error { return injected }
	_, err := PrepareAccount(root, preparationOwner(), "one@example.test", preparationLimits())
	publishSchemasStep = func() error { return nil }
	if !errors.Is(err, ErrPreparation) {
		t.Fatalf("injected failure: %v", err)
	}
	if rows, schemas := dbbackend.CatalogUnderForTest(t, root); rows != 0 || schemas != 0 {
		t.Fatalf("a failed preparation left %d catalog rows and %d schemas", rows, schemas)
	}
	source, err := PrepareAccount(root, preparationOwner(), "one@example.test", preparationLimits())
	if err != nil || source == "" {
		t.Fatalf("retry: %v", err)
	}
	if rows, schemas := dbbackend.CatalogUnderForTest(t, root); rows != 2 || schemas != 2 {
		t.Fatalf("a prepared account has %d catalog rows and %d schemas, want 2 and 2", rows, schemas)
	}
	if _, err := ValidatePreparedAccount(root, preparationOwner(), "one@example.test", preparationLimits()); err != nil {
		t.Fatal(err)
	}
}

// MH7: in table mode, PrepareAccount, ValidatePreparedAccount, ConvergeLimits, and Open
// store native-mailbox.json in the documents table and create nothing on the host's disk.
func TestPrepareTableModeWritesNothingToHostDisk(t *testing.T) {
	dbbackend.RequirePostgres(t)
	stateRoot := t.TempDir()
	db, err := volumes.Open(stateRoot, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	table, err := vol.NewTable(db, "state", vol.TableOptions{
		MasterKey: bytes.Repeat([]byte{7}, 32),
		Org:       func(context.Context, string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	unmount, err := vol.MountFenced(stateRoot, table, func(ctx context.Context, _ string, _ bool) (context.Context, func(), error) {
		return ctx, func() {}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unmount()

	owner := preparationOwner()
	dir := filepath.Join(stateRoot, "users", owner.Mailbox)
	limits := preparationLimits()

	// Phase 1 (before accounts row exists): PrepareAccountStorageContext creates
	// mailbox.db + state.db without writing native-mailbox.json or touching disk.
	stagedSource, err := PrepareAccountStorageContext(context.Background(), stateRoot, owner, "one@example.test", limits)
	if err != nil || stagedSource == "" {
		t.Fatalf("PrepareAccountStorageContext in table mode: source=%q err=%v", stagedSource, err)
	}
	if entries, err := os.ReadDir(stateRoot); err != nil || len(entries) != 0 {
		t.Fatalf("table-mode PrepareAccountStorageContext touched host disk: entries=%v err=%v", entries, err)
	}

	// Simulate PublishPreparedSSOUser committing the accounts row.
	if _, err := db.Exec(`INSERT INTO accounts (id, username, record) VALUES (?, ?, ?)`,
		owner.Mailbox, "one", `{"id":"`+owner.Mailbox+`","orgId":""}`); err != nil {
		t.Fatalf("seed accounts row: %v", err)
	}

	// Phase 2 (after accounts row commits): PrepareAccount writes native-mailbox.json
	// into the documents table (locking accounts FOR KEY SHARE) and returns the same source.
	source, err := PrepareAccount(stateRoot, owner, "one@example.test", limits)
	if err != nil || source != stagedSource {
		t.Fatalf("PrepareAccount in table mode: source=%q want=%q err=%v", source, stagedSource, err)
	}
	if entries, err := os.ReadDir(stateRoot); err != nil || len(entries) != 0 {
		t.Fatalf("table-mode PrepareAccount touched host disk: entries=%v err=%v", entries, err)
	}
	if _, err := vol.OpenDocument(filepath.Join(dir, preparationFile)).Read(); err != nil {
		t.Fatalf("native-mailbox.json missing from documents table: %v", err)
	}

	if got, err := ValidatePreparedAccount(stateRoot, owner, "one@example.test", limits); err != nil || got != source {
		t.Fatalf("ValidatePreparedAccount: got=%q want=%q err=%v", got, source, err)
	}
	if entries, err := os.ReadDir(stateRoot); err != nil || len(entries) != 0 {
		t.Fatalf("table-mode ValidatePreparedAccount touched host disk: entries=%v err=%v", entries, err)
	}

	raised := limits
	raised.PayloadBytes += 1 << 20
	changed, err := ConvergeLimits(context.Background(), dir, owner, raised)
	if err != nil || !changed {
		t.Fatalf("ConvergeLimits: changed=%v err=%v", changed, err)
	}
	if got, err := ValidatePreparedAccount(stateRoot, owner, "one@example.test", raised); err != nil || got != source {
		t.Fatalf("ValidatePreparedAccount after ConvergeLimits: got=%q want=%q err=%v", got, source, err)
	}
	if entries, err := os.ReadDir(stateRoot); err != nil || len(entries) != 0 {
		t.Fatalf("table-mode ConvergeLimits touched host disk: entries=%v err=%v", entries, err)
	}
	store, err := Open(filepath.Join(dir, "mailbox"), owner, raised)
	if err != nil {
		t.Fatalf("Open in table mode: %v", err)
	}
	_ = store.Close()
	if entries, err := os.ReadDir(stateRoot); err != nil || len(entries) != 0 {
		t.Fatalf("table-mode ConvergeLimits/Open touched host disk: entries=%v err=%v", entries, err)
	}
}

// TestPreparedCheckTableModeVerifiesAndDetectsMutation proves that table-mode
// PostgreSQL Prepared.check always verifies required tables via pg_class and
// fails closed on any identity, reference_generation, meta.mail_source, or
// dropped required-table mutation on repeat checks.
func TestPreparedCheckTableModeVerifiesAndDetectsMutation(t *testing.T) {
	dbbackend.RequirePostgres(t)
	stateRoot := t.TempDir()
	db, err := volumes.Open(stateRoot, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	table, err := vol.NewTable(db, "state", vol.TableOptions{
		MasterKey: bytes.Repeat([]byte{8}, 32),
		Org:       func(context.Context, string) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	unmount, err := vol.MountFenced(stateRoot, table, func(ctx context.Context, _ string, _ bool) (context.Context, func(), error) {
		return ctx, func() {}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unmount()

	owner, limits := preparationOwner(), preparationLimits()
	if _, err := PrepareAccountStorageContext(context.Background(), stateRoot, owner, "one@example.test", limits); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO accounts (id, username, record) VALUES (?, ?, ?)`,
		owner.Mailbox, "one", `{"id":"`+owner.Mailbox+`","orgId":""}`); err != nil {
		t.Fatal(err)
	}
	source, err := PrepareAccount(stateRoot, owner, "one@example.test", limits)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(stateRoot, "users", owner.Mailbox)
	p := &Prepared{dir: dir}
	defer p.Close()

	// First and repeat checks verify required tables + content.
	if got, err := p.check(owner, "one@example.test", limits); err != nil || got != source {
		t.Fatalf("first check: got=%q err=%v", got, err)
	}
	if got, err := p.check(owner, "one@example.test", limits); err != nil || got != source {
		t.Fatalf("repeat check: got=%q err=%v", got, err)
	}

	mailRW, err := dbbackend.Open(filepath.Join(dir, "mailbox", "mailbox.db"), dbbackend.Options{Kind: Kind})
	if err != nil {
		t.Fatal(err)
	}
	defer mailRW.Close()
	stateRW, err := dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer stateRW.Close()

	// Mutating identity must be refused.
	if _, err := mailRW.Exec(`UPDATE identity SET subject='subject-other' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); !errors.Is(err, ErrPreparation) {
		t.Fatalf("mutated identity accepted: %v", err)
	}
	if _, err := mailRW.Exec(`UPDATE identity SET subject=? WHERE id=1`, owner.Subject); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); err != nil {
		t.Fatalf("restored identity refused: %v", err)
	}

	// Corrupting reference_generation must be refused on repeat checks.
	var origRef string
	if err := mailRW.QueryRow(`SELECT token FROM reference_generation WHERE id=1`).Scan(&origRef); err != nil {
		t.Fatal(err)
	}
	if _, err := mailRW.Exec(`UPDATE reference_generation SET token='not-a-uuid' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); !errors.Is(err, ErrPreparation) {
		t.Fatalf("corrupt reference_generation accepted: %v", err)
	}
	if _, err := mailRW.Exec(`UPDATE reference_generation SET token=? WHERE id=1`, origRef); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); err != nil {
		t.Fatalf("restored reference_generation refused: %v", err)
	}

	// Mutating state meta.mail_source must be refused on repeat checks.
	if _, err := stateRW.Exec(`UPDATE meta SET value='native:tampered' WHERE key='mail_source'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); !errors.Is(err, ErrPreparation) {
		t.Fatalf("mutated mail_source accepted: %v", err)
	}
	if _, err := stateRW.Exec(`UPDATE meta SET value=? WHERE key='mail_source'`, source); err != nil {
		t.Fatal(err)
	}
	if got, err := p.check(owner, "one@example.test", limits); err != nil || got != source {
		t.Fatalf("restored state refused: got=%q err=%v", got, err)
	}

	// Dropping a required non-meta table in state.db must refuse the next check.
	if _, err := stateRW.Exec(`DROP TABLE processed`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); !errors.Is(err, ErrPreparation) {
		t.Fatalf("dropped state.db required table (processed) accepted: %v", err)
	}
	if _, err := stateRW.Exec(`CREATE TABLE processed (uid TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if got, err := p.check(owner, "one@example.test", limits); err != nil || got != source {
		t.Fatalf("restored state.db processed table refused: got=%q err=%v", got, err)
	}

	// Dropping a required non-identity table in mailbox.db must refuse the next check.
	if _, err := mailRW.Exec(`DROP TABLE messages CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(owner, "one@example.test", limits); !errors.Is(err, ErrPreparation) {
		t.Fatalf("dropped mailbox.db required table (messages) accepted: %v", err)
	}
}

// TestOpenExistingMigratesPrePRIndexesAndStampTrigger verifies that PostgreSQL
// OpenExisting detects a pre-PR mailbox schema missing receipts_message_id /
// changes_message_rev or carrying the broad mailbox_stamp trigger, falls
// through to initialize() to install both valid indexes and the narrowed
// UPDATE OF trigger, and takes the 1-query read-only shortcut on subsequent
// OpenExisting calls without running initialize().
func TestOpenExistingMigratesPrePRIndexesAndStampTrigger(t *testing.T) {
	dbbackend.RequirePostgres(t)
	root := t.TempDir()
	owner := preparationOwner()
	limits := preparationLimits()
	source, err := PrepareAccount(root, owner, "one@example.test", limits)
	if err != nil {
		t.Fatalf("PrepareAccount: %v", err)
	}
	dir := filepath.Join(root, "users", owner.Mailbox, "mailbox")
	mbPath := filepath.Join(dir, "mailbox.db")

	// Append a message so we can observe mailbox_stamp behavior on seen updates.
	s0, err := OpenExisting(dir, owner, limits, source)
	if err != nil {
		t.Fatalf("initial OpenExisting: %v", err)
	}
	msgID, err := s0.Append(t.Context(), "INBOX", strings.NewReader("From: a@example.test\r\nTo: one@example.test\r\nSubject: hi\r\n\r\nbody"), false)
	if err != nil {
		_ = s0.Close()
		t.Fatalf("Append: %v", err)
	}
	if err := s0.Close(); err != nil {
		t.Fatalf("close s0: %v", err)
	}

	// Downgrade the schema to match a pre-PR mailbox while keeping the catalog
	// ddl digest unchanged so dbbackend.Open skips ensureSchema and OpenExisting
	// itself must detect the missing indexes and old broad trigger.
	mailRW, err := dbbackend.Open(mbPath, dbbackend.Options{Kind: Kind})
	if err != nil {
		t.Fatalf("dbbackend.Open: %v", err)
	}
	defer mailRW.Close()
	for _, stmt := range []string{
		`DROP INDEX IF EXISTS receipts_message_id`,
		`DROP INDEX IF EXISTS changes_message_rev`,
		`DROP TRIGGER IF EXISTS mailbox_stamp ON messages`,
		`CREATE TRIGGER mailbox_stamp AFTER INSERT OR UPDATE OR DELETE ON messages FOR EACH STATEMENT EXECUTE FUNCTION kypost_catalog.touch_store()`,
	} {
		if _, err := mailRW.Exec(stmt); err != nil {
			t.Fatalf("downgrade %q: %v", stmt, err)
		}
	}

	// Confirm the old broad trigger bumps kypost_catalog.stores.stamp on a pure seen update.
	_, stampBeforeOld, err := dbbackend.StoreStamp(t.Context(), mbPath, Kind)
	if err != nil {
		t.Fatalf("StoreStamp before old seen update: %v", err)
	}
	if _, err := mailRW.Exec(`UPDATE messages SET seen=1 WHERE id=?`, msgID); err != nil {
		t.Fatalf("old seen update: %v", err)
	}
	_, stampAfterOld, err := dbbackend.StoreStamp(t.Context(), mbPath, Kind)
	if err != nil {
		t.Fatalf("StoreStamp after old seen update: %v", err)
	}
	if stampAfterOld <= stampBeforeOld {
		t.Fatalf("expected broad pre-PR trigger to bump stamp on seen update: before=%d after=%d", stampBeforeOld, stampAfterOld)
	}

	var initCalls atomic.Int64
	prevInitHook := initializeHook
	initializeHook = func() { initCalls.Add(1) }
	t.Cleanup(func() { initializeHook = prevInitHook })

	// First OpenExisting on pre-PR schema must fall through to initialize().
	s1, err := OpenExisting(dir, owner, limits, source)
	if err != nil {
		t.Fatalf("OpenExisting(pre-PR): %v", err)
	}
	defer s1.Close()
	if got := initCalls.Load(); got != 1 {
		t.Fatalf("OpenExisting(pre-PR) ran initialize %d time(s), want 1", got)
	}

	// 1. Both hot-path indexes must exist and be valid (indisvalid = true).
	var validIdx int
	if err := mailRW.QueryRow(`SELECT count(*) FROM pg_index idx
	 JOIN pg_class c ON c.oid=idx.indexrelid
	 JOIN pg_namespace ns ON ns.oid=c.relnamespace
	 WHERE ns.nspname=current_schema()
	   AND c.relname IN ('receipts_message_id','changes_message_rev')
	   AND idx.indisvalid`).Scan(&validIdx); err != nil {
		t.Fatalf("query pg_index: %v", err)
	}
	if validIdx != 2 {
		t.Fatalf("valid hot-path index count = %d, want 2", validIdx)
	}

	// 2. mailbox_stamp must have the narrowed UPDATE OF folder, raw, draft, labels definition,
	// and a pure seen update must no longer bump kypost_catalog.stores.stamp.
	var trigDef string
	if err := mailRW.QueryRow(`SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t
	 JOIN pg_class c ON c.oid=t.tgrelid
	 JOIN pg_namespace ns ON ns.oid=c.relnamespace
	 WHERE ns.nspname=current_schema()
	   AND c.relname='messages'
	   AND t.tgname='mailbox_stamp'
	   AND NOT t.tgisinternal`).Scan(&trigDef); err != nil {
		t.Fatalf("query pg_trigger: %v", err)
	}
	if !mailboxStampNarrowed(trigDef) {
		t.Fatalf("mailbox_stamp trigger definition = %q, want narrowed UPDATE OF folder, raw, draft, labels", trigDef)
	}

	_, stampBeforeNew, err := dbbackend.StoreStamp(t.Context(), mbPath, Kind)
	if err != nil {
		t.Fatalf("StoreStamp before narrowed seen update: %v", err)
	}
	if _, err := mailRW.Exec(`UPDATE messages SET seen=0 WHERE id=?`, msgID); err != nil {
		t.Fatalf("narrowed seen update: %v", err)
	}
	_, stampAfterNew, err := dbbackend.StoreStamp(t.Context(), mbPath, Kind)
	if err != nil {
		t.Fatalf("StoreStamp after narrowed seen update: %v", err)
	}
	if stampAfterNew != stampBeforeNew {
		t.Fatalf("narrowed mailbox_stamp bumped stamp on pure seen update: before=%d after=%d", stampBeforeNew, stampAfterNew)
	}

	// 3. Subsequent OpenExisting must take the 1-query read-only shortcut without initialize().
	initCalls.Store(0)
	s2, err := OpenExisting(dir, owner, limits, source)
	if err != nil {
		t.Fatalf("second OpenExisting: %v", err)
	}
	defer s2.Close()
	if got := initCalls.Load(); got != 0 {
		t.Fatalf("second OpenExisting ran initialize %d time(s), want 0", got)
	}
}
