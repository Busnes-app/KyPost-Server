package mailbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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
