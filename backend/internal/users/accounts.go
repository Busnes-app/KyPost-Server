package users

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
	"github.com/jackc/pgx/v5/pgconn"
)

// Account mounts are installed once during table-mode startup. File-only starts
// install none; every existing constructor continues to resolve its config path.
type accountMount struct {
	db       *sql.DB
	orgTable string
	// schema is volumes.db's, where the accounts table lives (incoming key holds).
	schema string
}

var accountMounts struct {
	sync.RWMutex
	entries map[string]*accountMount
}

// MountAccounts selects an already opened volumes.db for one configuration root.
// The caller owns db and removes the mount only after its stores have stopped.
func MountAccounts(configDir, stateDir string) (func(), error) {
	db, err := volumes.OpenAccounts(stateDir)
	if err != nil {
		return nil, err
	}
	release, err := mountAccounts(configDir, stateDir, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return func() { release(); _ = db.Close() }, nil
}

func mountAccounts(configDir, stateDir string, db *sql.DB) (func(), error) {
	if db == nil {
		return nil, errors.New("accounts need a volumes database")
	}
	root, err := filepath.Abs(configDir)
	if err != nil {
		return nil, err
	}
	accountMounts.Lock()
	defer accountMounts.Unlock()
	if accountMounts.entries == nil {
		accountMounts.entries = make(map[string]*accountMount)
	}
	if accountMounts.entries[root] != nil {
		return nil, errors.New("accounts root is already mounted")
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(stateDir, "tenancy.db"))
	if err != nil {
		return nil, err
	}
	accounts, _, err := dbbackend.SchemaName(filepath.Join(stateDir, volumes.File))
	if err != nil {
		return nil, err
	}
	accountMounts.entries[root] = &accountMount{db: db, orgTable: `"` + schema + `".orgs`, schema: accounts}
	return func() { accountMounts.Lock(); delete(accountMounts.entries, root); accountMounts.Unlock() }, nil
}

func mountedAccounts(path string) *accountMount {
	root, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil
	}
	accountMounts.RLock()
	defer accountMounts.RUnlock()
	return accountMounts.entries[root]
}

type accountReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// DecodeAccountRowGeneration is DecodeAccountRow for a row read with its
// credential_generation column. The column is kept apart from the record so a
// replica that predates it, rewriting the record without the field, cannot
// lower it; the higher of the two counts.
func DecodeAccountRowGeneration(id, name string, issuer, subject sql.NullString, raw []byte, generation int64) (User, error) {
	u, err := DecodeAccountRow(id, name, issuer, subject, raw)
	if err == nil && generation > 0 && uint64(generation) > u.CredentialGeneration {
		u.CredentialGeneration = uint64(generation)
	}
	return u, err
}

// DecodeAccountRow unmarshals an accounts table row and verifies its SQL
// routing columns against the JSON record.
func DecodeAccountRow(id, name string, issuer, subject sql.NullString, raw []byte) (User, error) {
	var u User
	if err := json.Unmarshal(raw, &u); err != nil {
		return User{}, errors.New("invalid account record")
	}
	if id == "" || u.ID != id || NormalizeUsername(u.Username) != name || u.SSOIssuer != issuer.String || u.SSOSub != subject.String || issuer.Valid != subject.Valid || issuer.Valid && (issuer.String == "" || subject.String == "") {
		return User{}, errors.New("account routing columns disagree with the record")
	}
	return u, nil
}

// readAccounts validates the SQL routing columns against the actual record.
// A corrupt binding is an error, never an absent or unbound account.
func readAccounts(ctx context.Context, db accountReader, suffix string, args ...any) (usersFile, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,username,issuer,subject,record,credential_generation,credential_cleanup_owed FROM accounts `+suffix, args...)
	if err != nil {
		return usersFile{}, err
	}
	defer rows.Close()
	f := usersFile{Version: 1, Users: []User{}}
	for rows.Next() {
		var id, name string
		var issuer, subject sql.NullString
		var raw []byte
		var generation, owed int64
		if err := rows.Scan(&id, &name, &issuer, &subject, &raw, &generation, &owed); err != nil {
			return usersFile{}, err
		}
		u, err := DecodeAccountRowGeneration(id, name, issuer, subject, raw, generation)
		if err != nil {
			return usersFile{}, err
		}
		// Like the generation, the column outlives an older replica's rewrite.
		u.CredentialCleanupPending = u.CredentialCleanupPending || owed == 1
		f.Users = append(f.Users, u)
	}
	return f, rows.Err()
}

// CredentialCleanupOwed lists the accounts whose older sessions and agent tokens
// are still to be deleted. With none owed it reads no account record: table mode
// asks a partial index, file mode the cached list.
func (s *Store) CredentialCleanupOwed(ctx context.Context) ([]User, error) {
	if s.accounts != nil {
		f, err := readAccounts(ctx, s.accounts, "WHERE credential_cleanup_owed = 1 ORDER BY id")
		return f.Users, err
	}
	var owed []User
	err := s.withCachedUsers(func(all []User) {
		for _, u := range all {
			if u.CredentialCleanupPending {
				owed = append(owed, u.clone())
			}
		}
	})
	return owed, err
}

func (s *Store) accountSnapshotByIDs(ctx context.Context, ids []string, filter bool, action func([]User) error) error {
	tx, err := s.accounts.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var f usersFile
	switch {
	case !filter:
		f, err = readAccounts(ctx, tx, "ORDER BY id")
	case len(ids) == 0:
		f = usersFile{Version: 1, Users: []User{}}
	case len(ids) == 1:
		f, err = readAccounts(ctx, tx, "WHERE id = ?", ids[0])
	default:
		f, err = readAccounts(ctx, tx, "WHERE id = ANY(?) ORDER BY id", ids)
	}
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if pgdialect.OrgFrom(ctx) != "" {
		// This observation is not a commit fence. Free the tagged slot before
		// the callback opens another transaction for the same org.
		if err := tx.Commit(); err != nil {
			return err
		}
		return action(f.Users)
	}
	if err := action(f.Users); err != nil {
		return err
	}
	return tx.Commit()
}

// HoldPreparedStorage makes the account being published in table mode depend on the storage
// prepared for it: both databases must still be there with that source, and nobody can drop
// or replace them before this transaction ends. Only PublishPreparedSSOUser's prepare
// callback may call it. The other side is mailbox's guard on dropping pending storage, which
// takes the same rows FOR UPDATE and then looks for the account. In file mode it does
// nothing: the directory fence alone covers that. Nor serving shared_v2, where no role a
// server has can delete a mailbox's parent row or change its source.
func (s *Store) HoldPreparedStorage(stateRoot, id, source string) error {
	if s.activeAccounts == nil {
		return nil
	}
	if shared, err := dbbackend.ServesShared(s.accountsContext); err != nil || shared {
		return err
	}
	stateSchema, statePath, err := dbbackend.SchemaName(filepath.Join(stateRoot, "users", id, "state.db"))
	if err != nil {
		return err
	}
	_, mailPath, err := dbbackend.SchemaName(filepath.Join(stateRoot, "users", id, "mailbox", "mailbox.db"))
	if err != nil {
		return err
	}
	for _, path := range slices.Sorted(slices.Values([]string{mailPath, statePath})) { // the order in which a drop locks them
		var held string
		if err := s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT path FROM kypost_catalog.stores WHERE path=? FOR KEY SHARE`, path).Scan(&held); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: the prepared storage is gone", ErrNativeAccountConflict)
		} else if err != nil {
			return err
		}
	}
	var stored string
	if err := s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT value FROM `+dbbackend.QuoteIdent(stateSchema)+`.meta WHERE key='mail_source'`).Scan(&stored); err != nil {
		return err
	}
	if stored != source {
		return fmt.Errorf("%w: the prepared storage was replaced", ErrNativeAccountConflict)
	}
	return nil
}

func serializationFailure(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "40001"
}

// All writers use SERIALIZABLE, including whole-set administrator checks. The
// bounded retry reruns the complete read/check/write, never only its last SQL.
// The store mutex owns activeAccounts for the duration of every attempt.
func (s *Store) accountWrite(ctx context.Context, operation func() error) error {
	return s.accountWriteAfter(ctx, operation, nil)
}

// ErrAccountWriteContention means the account write could not serialize within its retry budget.
var ErrAccountWriteContention = errors.New("users: account write contention")

func (s *Store) accountWriteAfter(ctx context.Context, operation, after func() error) error {
	for attempt := range 5 {
		if attempt > 0 {
			if err := s.waitForAccountWriters(ctx); err != nil {
				return err
			}
		}
		committed, err := func() (bool, error) {
			tx, err := s.accounts.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
			if err != nil {
				return false, err
			}
			defer func() { _ = tx.Rollback() }()
			s.activeAccounts, s.accountsContext = tx, ctx
			defer func() {
				for i := len(s.accountsReleases) - 1; i >= 0; i-- {
					s.accountsReleases[i]()
				}
				s.accountsReleases = nil
				s.activeAccounts = nil
				s.accountsContext = nil
			}()
			if err = operation(); err != nil {
				return false, err
			}
			if err = tx.Commit(); err != nil {
				return false, err
			}
			if after != nil {
				return true, after()
			}
			return true, nil
		}()
		// Never replay an external finalizer after accounts have committed.
		if committed || !serializationFailure(err) {
			return accountError(err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return ErrAccountWriteContention
}

func (s *Store) waitForAccountWriters(ctx context.Context) error {
	tx, err := s.accounts.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// SSI may abort the loser before the winner commits. Wait for outstanding
	// writes without taking the next snapshot or holding a lock during replay.
	if _, err = tx.ExecContext(ctx, `LOCK TABLE accounts IN SHARE MODE`); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "55P03" {
			return ErrAccountWriteContention
		}
		return err
	}
	return tx.Commit()
}

func (s *Store) withWriteLockAndCommit(ctx context.Context, operation, commit func() error) error {
	if s.accounts != nil {
		return s.accountWriteAfter(ctx, operation, commit)
	}
	return s.withWriteLock(ctx, func() error {
		defer func() {
			for i := len(s.accountsReleases) - 1; i >= 0; i-- {
				s.accountsReleases[i]()
			}
			s.accountsReleases = nil
		}()
		if err := operation(); err != nil {
			return err
		}
		return commit()
	})
}

func accountError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		switch pg.ConstraintName {
		case "accounts_username_key":
			return ErrUsernameTaken
		case "accounts_issuer_subject_key":
			return ErrSSOSubTaken
		case "accounts_pkey":
			return ErrNativeAccountConflict
		}
	}
	return err
}

// writeAccounts compares the prior records in the same transaction and updates
// only changed rows. Epoch and org invariants are checked by the common writer.
func (s *Store) writeAccounts(f usersFile) error {
	if s.activeAccounts == nil {
		return errors.New("account write needs its transaction")
	}
	old, err := readAccounts(s.accountsContext, s.activeAccounts, "ORDER BY id")
	if err != nil {
		return err
	}
	before := make(map[string][]byte, len(old.Users))
	for _, u := range old.Users {
		raw, e := json.Marshal(u)
		if e != nil {
			return e
		}
		before[u.ID] = raw
	}
	seen := make(map[string]bool, len(f.Users))
	for _, u := range f.Users {
		if u.ID == "" || seen[u.ID] || (u.SSOIssuer == "") != (u.SSOSub == "") {
			return ErrNativeAccountConflict
		}
		seen[u.ID] = true
		raw, e := json.Marshal(u)
		if e != nil {
			return e
		}
		prior, exists := before[u.ID]
		if exists && bytes.Equal(prior, raw) {
			continue
		}
		var issuer, subject any
		if u.SSOIssuer != "" {
			issuer, subject = u.SSOIssuer, u.SSOSub
		}
		if !exists && u.OrgID != "" && u.OrgID != s.StaffOrg {
			// Status changes and publication share a database row lock, even after
			// the cross-store org fence is lost. A SERIALIZABLE stale read retries.
			var status string
			if err = s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT status FROM `+s.orgTable+` WHERE id=? FOR SHARE`, u.OrgID).Scan(&status); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNativeAccountConflict
				}
				return err
			}
			if status == "deleted" {
				return ErrNativeAccountConflict
			}
			var purges int
			purgeTable := strings.TrimSuffix(s.orgTable, ".orgs") + ".org_purges"
			if err = s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT count(*) FROM `+purgeTable+` WHERE org_id=? AND (subject='' OR subject=?)`, u.OrgID, u.SSOSub).Scan(&purges); err != nil {
				return err
			}
			if purges != 0 {
				return ErrNativeAccountConflict
			}

		}
		owed := 0
		if u.CredentialCleanupPending {
			owed = 1
		}
		if exists {
			var held string
			if err = s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT id FROM accounts WHERE id=? FOR UPDATE`, u.ID).Scan(&held); err != nil {
				return err
			}
			_, err = s.activeAccounts.ExecContext(s.accountsContext, `UPDATE accounts SET username=?,issuer=?,subject=?,record=?,credential_generation=?,credential_cleanup_owed=?,revision=nextval(pg_get_serial_sequence('accounts','revision')) WHERE id=?`, NormalizeUsername(u.Username), issuer, subject, raw, int64(u.CredentialGeneration), owed, u.ID)
		} else {
			_, err = s.activeAccounts.ExecContext(s.accountsContext, `INSERT INTO accounts(id,username,issuer,subject,record,credential_generation,credential_cleanup_owed) VALUES(?,?,?,?,?,?,?)`, u.ID, NormalizeUsername(u.Username), issuer, subject, raw, int64(u.CredentialGeneration), owed)
		}
		if err != nil {
			return accountError(err)
		}
	}
	for id := range before {
		if !seen[id] {
			if _, err = s.activeAccounts.ExecContext(s.accountsContext, `DELETE FROM accounts WHERE id=?`, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) accountLookup(suffix string, args ...any) (User, error) {
	f, err := readAccounts(context.Background(), s.accounts, suffix, args...)
	if err != nil {
		return User{}, err
	}
	if len(f.Users) == 0 {
		return User{}, ErrNotFound
	}
	if len(f.Users) != 1 {
		return User{}, ErrNativeAccountConflict
	}
	return f.Users[0], nil
}

// TableMode is the startup-installed account choice, independent of tenancy mode.
func TableMode(configDir string) bool {
	return mountedAccounts(filepath.Join(configDir, "users.json")) != nil
}

// ReadAccountSnapshot validates and reads private SQLite capsule account rows.
// It does not mount, migrate or write the stopped snapshot.
func ReadAccountSnapshot(ctx context.Context, db *sql.DB) ([]User, error) {
	var version string
	if err := db.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&version); err != nil {
		return nil, errors.New("account snapshots require private SQLite staging")
	}
	f, err := readAccounts(ctx, db, "ORDER BY id")
	return f.Users, err
}

// ListBySSOIssuer lists the accounts linked under issuer, in one read in table mode.
func (s *Store) ListBySSOIssuer(issuer string) ([]User, error) {
	if s.accounts != nil {
		f, err := readAccounts(context.Background(), s.accounts, "WHERE issuer=?", issuer)
		return f.Users, err
	}
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(u User) bool { return u.SSOIssuer != issuer }), nil
}

// LinkedSubjects reports which of subjects an account is linked to under any issuer, or
// none. In table mode it reads the subject column alone, never an account record.
func (s *Store) LinkedSubjects(subjects []string) (map[string]bool, error) {
	linked := map[string]bool{}
	if len(subjects) == 0 {
		return linked, nil
	}
	if s.accounts != nil {
		rows, err := s.accounts.QueryContext(context.Background(), `SELECT DISTINCT subject FROM accounts WHERE subject = ANY(?)`, subjects)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var subject string
			if err := rows.Scan(&subject); err != nil {
				return nil, err
			}
			linked[subject] = true
		}
		return linked, rows.Err()
	}
	err := s.withCachedUsers(func(all []User) {
		for _, u := range all {
			if slices.Contains(subjects, u.SSOSub) {
				linked[u.SSOSub] = true
			}
		}
	})
	return linked, err
}
