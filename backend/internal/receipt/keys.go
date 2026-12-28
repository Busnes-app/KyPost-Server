package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	SignerDatabaseEnv = "KYPOST_RECEIPT_SIGNER_DATABASE_URL"
	HeartbeatInterval = 10 * time.Second
	maxAge            = 30 * 24 * time.Hour
	clockSkew         = 5 * time.Minute
)

var errNoKey = errors.New("receiving receipt signer has no usable active key")

//go:embed schema.sql
var schema string

// Signer is owned by one receiving process. A hosted one makes its own key and keeps the private half in
// memory only: the database has the public half, and a new process, or one whose key ended, makes a new key.
type Signer struct {
	db  *sql.DB
	dir string // Local only

	// turn is held while kid and key are used. One signer's signatures wait for each other in the
	// database anyway, on its lease row; here a waiting one also takes no connection.
	turn chan struct{}
	kid  string
	key  ed25519.PrivateKey
	// secret proves to lease_key that this process owns the key. The servers may share one database login.
	secret [32]byte
}

func checkedDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("receipt signer directory must exist with mode 0700")
	}
	return nil
}

// Local uses a durable, local seed in single-container installations.
func Local(dir string) *Signer { return &Signer{dir: dir} }

// OpenSigner opens the dedicated PostgreSQL credential. The signer DB always
// uses fully qualified names and never borrows an application DB connection.
func OpenSigner(url string) (*Signer, error) {
	if url == "" {
		return nil, errors.New("set " + SignerDatabaseEnv + " for hosted receiving")
	}
	cfg, err := pgdialect.Config(url)
	if err != nil {
		return nil, errors.New("invalid " + SignerDatabaseEnv)
	}
	if cfg.DefaultQueryExecMode == pgx.QueryExecModeSimpleProtocol {
		// It writes the values into the statement, where every session of the same login can read them.
		return nil, errors.New(SignerDatabaseEnv + " must not use the simple protocol")
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(2) // one signs, one maintains; docs/RECEIVING_SETUP.md counts them
	db.SetMaxIdleConns(2)
	return &Signer{db: db, turn: make(chan struct{}, 1)}, nil
}

func (s *Signer) Close() error { return s.db.Close() }

// keyID binds a key's ID to its public half and its lease secret, so that lease_key in schema.sql can check both.
func keyID(secret [32]byte, public ed25519.PublicKey) string {
	h := sha256.Sum256(append(secret[:], public...))
	return hex.EncodeToString(h[:16])
}

// SetupSQL is what the database administrator runs, once per cell and again after an update that changes it.
// No KyPost process has the rights for it. ky-kubernetes runs the same file for a cell.
func SetupSQL(apiRole, signerRole string) (string, error) {
	if !token(apiRole, 1, 63) || !token(signerRole, 1, 63) || apiRole == signerRole {
		return "", errors.New("name the API's database role and the receipt signer's, which must differ")
	}
	return "BEGIN;\nSET LOCAL receipt.api = '" + apiRole + "';\nSET LOCAL receipt.signer = '" + signerRole + "';\n" + schema + "COMMIT;\n", nil
}

// CheckAPI rejects roles that can do more than read the public keys, directly or through a function. Hosted KyPost
// calls it at startup using the same credential as its future intent writes.
func CheckAPI(ctx context.Context, db *sql.DB) error {
	var safe bool
	err := db.QueryRowContext(ctx, `SELECT
	    session_user = current_user
	    AND pg_catalog.has_table_privilege('kypost_receipt.receipt_verify_keys','SELECT')
	    AND pg_catalog.has_schema_privilege('kypost_receipt','USAGE')
	    AND NOT pg_catalog.has_schema_privilege('kypost_receipt','CREATE')
	    AND NOT EXISTS (
	        SELECT 1 FROM pg_catalog.pg_roles r
	        WHERE pg_catalog.pg_has_role(current_user,r.oid,'SET')
	          AND (r.rolsuper OR r.rolcreaterole
	            OR pg_catalog.has_schema_privilege(r.oid,'kypost_receipt','CREATE')
	            OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c
	                WHERE c.relnamespace='kypost_receipt'::pg_catalog.regnamespace AND c.relkind='r'
	                  AND (pg_catalog.has_table_privilege(r.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
	                    OR c.relname<>'receipt_verify_keys' AND pg_catalog.has_any_column_privilege(r.oid,c.oid,'SELECT')
	                    OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE,REFERENCES')))
	            OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc f
	                WHERE f.pronamespace='kypost_receipt'::pg_catalog.regnamespace
	                  AND pg_catalog.has_function_privilege(r.oid,f.oid,'EXECUTE')))
	    )`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("hosted receipt verification requires a direct login as a SELECT-only key-table role and installed signer schema")
	}
	return nil
}

// checkRole refuses a signer login that can do more than its three functions: a server that was taken over could
// otherwise change the other servers' keys. This is also how a schema from before the functions is found.
func (s *Signer) checkRole(ctx context.Context) error {
	var safe bool
	err := s.db.QueryRowContext(ctx, `SELECT session_user = current_user AND NOT EXISTS (
	        SELECT 1 FROM pg_catalog.pg_roles r
	        WHERE pg_catalog.pg_has_role(current_user,r.oid,'SET')
	          AND (r.rolsuper OR r.rolcreaterole
	            OR pg_catalog.has_schema_privilege(r.oid,'kypost_receipt','CREATE')
	            OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c
	                WHERE c.relnamespace='kypost_receipt'::pg_catalog.regnamespace AND c.relkind='r'
	                  AND (pg_catalog.has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER')
	                    OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
	            OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc f
	                WHERE f.pronamespace='kypost_receipt'::pg_catalog.regnamespace
	                  AND f.proname NOT IN ('register_key','lease_key','maintain_keys')
	                  AND pg_catalog.has_function_privilege(r.oid,f.oid,'EXECUTE')))
	    )`).Scan(&safe)
	if err != nil {
		return fmt.Errorf("receipt signer role: %w", err)
	}
	if !safe {
		return errors.New("the receipt signer role must own nothing and only call its functions; run the receipt key setup")
	}
	return nil
}

// keyLockID is key_lock_id in schema.sql.
func keyLockID(kid string) int64 {
	h := sha256.Sum256([]byte("kypost-receipt-key\x00" + kid))
	return int64(binary.BigEndian.Uint64(h[:8]))
}

// transaction runs f and commits. The functions in schema.sql take the locks and make the commit durable.
func (s *Signer) transaction(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func readKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != ed25519.SeedSize {
		return nil, errNoKey
	}
	seed, err := os.ReadFile(path)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errNoKey
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func createKey(path string) error {
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	_, _ = rand.Read(seed[:])
	_, err := fsutil.CreateExclusive(path, seed[:], 0o600)
	return err
}

const localKeyFile = "local.key"

func localKeyID(public ed25519.PublicKey) string {
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:16])
}

func (s *Signer) localKey() (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkedDir(s.dir); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, localKeyFile)
	key, err := readKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := createKey(path); err != nil {
			return nil, err
		}
		return readKey(path)
	}
	return key, err
}

// Stamp signs all copies of a delivery under one short-lived signing fence.
func (s *Signer) Stamp(ctx context.Context, payloads []Payload) ([]string, error) {
	headers := make([]string, 0, len(payloads))
	stamp := func(kid string, key ed25519.PrivateKey, now time.Time) error {
		for _, p := range payloads {
			p.KeyID, p.Time = kid, now.Unix()
			header, err := sign(p, key)
			if err != nil {
				return err
			}
			headers = append(headers, header)
		}
		return nil
	}
	if s.db != nil {
		err := s.withActive(ctx, true, stamp)
		return headers, err
	}
	key, err := s.localKey()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	err = stamp(localKeyID(key.Public().(ed25519.PublicKey)), key, time.Now())
	return headers, err
}

// Heartbeat renews the lease of this process's key, and replaces a key that has ended.
func (s *Signer) Heartbeat(ctx context.Context) error { return s.withActive(ctx, false, nil) }

// CheckAPIView confirms that the application credential sees this cell's
// active verification key, without granting it access to signer metadata.
func (s *Signer) CheckAPIView(ctx context.Context, api *sql.DB) error {
	if err := CheckAPI(ctx, api); err != nil {
		return err
	}
	if err := s.checkRole(ctx); err != nil {
		return err
	}
	return s.withActive(ctx, false, func(kid string, key ed25519.PrivateKey, _ time.Time) error {
		var matching bool
		err := api.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM kypost_receipt.receipt_verify_keys
		    WHERE kid=$1 AND public_key=$2 AND state='active')`, kid, key.Public().(ed25519.PublicKey)).Scan(&matching)
		if err != nil || !matching {
			return errors.New("receipt signer and API credentials must see the same cell key table")
		}
		return nil
	})
}

// withActive runs f with this process's key while the key cannot change state. A process that has no
// key yet, or whose key was revoked or ended with its lease, makes a new one first.
func (s *Signer) withActive(ctx context.Context, signing bool, f func(string, ed25519.PrivateKey, time.Time) error) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.key != nil {
		if err := s.use(ctx, signing, f); !errors.Is(err, errNoKey) {
			return err
		}
	}
	if err := s.renew(ctx); err != nil {
		return err
	}
	return s.use(ctx, signing, f)
}

// renew publishes a new key together with the lease that keeps it active. Only a confirmed commit makes it
// this process's key; without one, the key never signs and maintain_keys deletes it after the lease.
func (s *Signer) renew(ctx context.Context) error {
	clear(s.key)
	s.kid, s.key = "", nil
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	_, _ = rand.Read(s.secret[:])
	kid := keyID(s.secret, public)
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `SELECT kypost_receipt.register_key($1,$2)`, kid, public)
		return err
	})
	if err != nil {
		clear(key)
		return fmt.Errorf("receipt signing key: %w", err)
	}
	s.kid, s.key = kid, key
	slog.Info("receipt signing key activated", "key_id", kid)
	return nil
}

// use renews the lease and runs f with the database's time. When signing, the same transaction records that time
// as the key's last signature. Its shared lock keeps the key as it is until the commit, however long f takes, and
// without that commit no signature leaves.
func (s *Signer) use(ctx context.Context, signing bool, f func(string, ed25519.PrivateKey, time.Time) error) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var now sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT kypost_receipt.lease_key($1,$2,$3)`,
			s.kid, s.secret[:], signing).Scan(&now)
		if err != nil {
			return err
		}
		if !now.Valid {
			return errNoKey
		}
		if f == nil {
			return nil
		}
		return f(s.kid, s.key, now.Time)
	})
}

// Maintain ends the keys of processes that are gone and deletes a key once no receipt it signed can count.
func (s *Signer) Maintain(ctx context.Context) error {
	var ended, deleted int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT ended,deleted FROM kypost_receipt.maintain_keys()`).Scan(&ended, &deleted)
	})
	if err == nil && ended+deleted != 0 {
		slog.Info("receipt keys cleaned up", "ended", ended, "removed", deleted)
	}
	return err
}

// Verify must be called inside the caller's READ COMMITTED transaction. The
// shared advisory lock remains held until that transaction ends. Binding comes
// from the authorized mailbox row, never the request's receipt.
func Verify(ctx context.Context, tx *sql.Tx, header string, binding Binding) (Payload, error) {
	return verify(ctx, tx, header, binding, true)
}

func verify(ctx context.Context, tx *sql.Tx, header string, binding Binding, fresh bool) (Payload, error) {
	p, raw, sig, err := parse(header)
	if err != nil || p.Binding != binding {
		return Payload{}, ErrInvalid
	}
	if fresh {
		if err := LockKey(ctx, tx, p.KeyID); err != nil {
			return Payload{}, err
		}
	}
	var public []byte
	var state string
	var active, last sql.NullTime
	var now time.Time
	err = tx.QueryRowContext(ctx, `SELECT public_key,state,activated_at,last_signed_t,clock_timestamp()
	    FROM kypost_receipt.receipt_verify_keys WHERE kid=$1 AND current_setting('transaction_isolation')='read committed'`, p.KeyID).Scan(&public, &state, &active, &last, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return Payload{}, ErrInvalid
	}
	if err != nil {
		return Payload{}, err
	}
	if !active.Valid || state != "active" && state != "verify_only" ||
		time.Unix(p.Time, 0).Before(active.Time.Add(-clockSkew)) ||
		// The cutoff is the time of the key's last signature, so it needs no allowance.
		state == "verify_only" && (!last.Valid || time.Unix(p.Time, 0).After(last.Time)) ||
		!verifySignature(p.Time, now, fresh, public, raw, sig) {
		return Payload{}, ErrInvalid
	}
	return p, nil
}

// VerifyLocal checks a single-container receipt against the current local key.
// The operator stops signing and verification before replacing or removing
// local.key. Either change invalidates all receipts signed by the old key.
func VerifyLocal(dir, header string, binding Binding) (Payload, error) {
	return verifyLocal(dir, header, binding, true)
}

func verifyLocal(dir, header string, binding Binding, fresh bool) (Payload, error) {
	p, raw, sig, err := parse(header)
	if err != nil || p.Binding != binding {
		return Payload{}, ErrInvalid
	}
	if err := checkedDir(dir); err != nil {
		return Payload{}, err
	}
	key, err := readKey(filepath.Join(dir, localKeyFile))
	if err != nil {
		return Payload{}, err
	}
	defer clear(key)
	public := key.Public().(ed25519.PublicKey)
	if p.KeyID != localKeyID(public) || !verifySignature(p.Time, time.Now(), fresh, public, raw, sig) {
		return Payload{}, ErrInvalid
	}
	return p, nil
}

func verifySignature(stamp int64, now time.Time, fresh bool, public ed25519.PublicKey, raw, sig []byte) bool {
	at := time.Unix(stamp, 0)
	return (!fresh || !at.Before(now.Add(-maxAge)) && !at.After(now.Add(clockSkew))) &&
		len(public) == ed25519.PublicKeySize &&
		ed25519.Verify(public, append([]byte(signaturePrefix), raw...), sig)
}

// Inspect returns untrusted routing data. It confers no authority.
func Inspect(header string) (Payload, error) {
	p, _, _, err := parse(header)
	return p, err
}

// LockKey serializes nonce users, including withdrawal after retirement, with revocation.
func LockKey(ctx context.Context, tx *sql.Tx, kid string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared($1)`, keyLockID(kid))
	return err
}

// Authenticate checks the signature, binding and key interval. The caller must
// check Fresh on the live DB clock after checking a cancellation fence.
func Authenticate(ctx context.Context, tx *sql.Tx, dir, header string, binding Binding) (Payload, error) {
	if dir != "" {
		return verifyLocal(dir, header, binding, false)
	}
	return verify(ctx, tx, header, binding, false)
}
func Fresh(stamp int64, now time.Time) bool {
	at := time.Unix(stamp, 0)
	return !at.Before(now.Add(-maxAge)) && !at.After(now.Add(clockSkew))
}
