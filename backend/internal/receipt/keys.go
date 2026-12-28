package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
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
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	SignerDatabaseEnv       = "KYPOST_RECEIPT_SIGNER_DATABASE_URL"
	rotationLock      int64 = 0x4b79526563656970
	leaseSeconds            = 45
	HeartbeatInterval       = 10 * time.Second
	maxAge                  = 30 * 24 * time.Hour
	clockSkew               = 5 * time.Minute
)

var errNoKey = errors.New("receiving receipt signer has no usable active key")

// receipt_target and seed_destroyed_at belong to the time when all signers shared one seed file. Nothing uses
// them now. They stay because existing cells have them and a restored database is compared with this list.
const schema = `
CREATE SCHEMA IF NOT EXISTS kypost_receipt;
REVOKE ALL ON SCHEMA kypost_receipt FROM PUBLIC;
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_verify_keys (
    kid text PRIMARY KEY CHECK (length(kid) BETWEEN 1 AND 32),
    public_key bytea NOT NULL CHECK (length(public_key) = 32),
    state text NOT NULL CHECK (state IN ('published','active','verify_only','retired','revoked')),
    published_at timestamptz NOT NULL,
    activated_at timestamptz,
    last_signed_t timestamptz
);
ALTER TABLE kypost_receipt.receipt_verify_keys ADD COLUMN IF NOT EXISTS seed_destroyed_at timestamptz;
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_target (
    id integer PRIMARY KEY CHECK (id = 1),
    target_active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid)
);
CREATE TABLE IF NOT EXISTS kypost_receipt.receipt_signers (
    signer_id text PRIMARY KEY,
    active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid),
    lease_until timestamptz NOT NULL
);
DELETE FROM kypost_receipt.receipt_target;
REVOKE ALL ON ALL TABLES IN SCHEMA kypost_receipt FROM PUBLIC;
`

// Signer is owned by one receiving process. A hosted one makes its own key and keeps the private half in
// memory only: the database has the public half, and a new process, or one whose key ended, makes a new key.
type Signer struct {
	db  *sql.DB
	dir string // Local only
	id  string

	// turn is held while kid and key are used. One signer's signatures wait for each other in the
	// database anyway, on its lease row; here a waiting one also takes no connection.
	turn chan struct{}
	kid  string
	key  ed25519.PrivateKey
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
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(2) // one signs, one maintains; docs/RECEIVING_SETUP.md counts them
	db.SetMaxIdleConns(2)
	return &Signer{db: db, id: randomID(), turn: make(chan struct{}, 1)}, nil
}

func (s *Signer) Close() error { return s.db.Close() }

func randomID() string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

// Install creates the protected schema under the signer credential and grants
// the API only schema usage and verification-key reads.
func (s *Signer) Install(ctx context.Context, apiRole string) error {
	if !token(apiRole, 1, 63) {
		return errors.New("invalid receipt API role")
	}
	return s.transaction(ctx, false, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		role := `"` + apiRole + `"`
		_, err := tx.ExecContext(ctx, `GRANT USAGE ON SCHEMA kypost_receipt TO `+role+
			`; GRANT SELECT ON kypost_receipt.receipt_verify_keys TO `+role)
		return err
	})
}

// CheckAPI rejects roles with a path to change receipt keys or leases. Hosted KyPost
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
	                    OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE,REFERENCES'))))
	    )`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("hosted receipt verification requires a direct login as a SELECT-only key-table role and installed signer schema")
	}
	return nil
}

func keyLockID(kid string) int64 {
	h := sha256.Sum256([]byte("kypost-receipt-key\x00" + kid))
	return int64(binary.BigEndian.Uint64(h[:8]))
}

func lock(ctx context.Context, tx *sql.Tx, id int64, shared bool) error {
	stmt := `SELECT pg_catalog.pg_advisory_xact_lock($1)`
	if shared {
		stmt = `SELECT pg_catalog.pg_advisory_xact_lock_shared($1)`
	}
	_, err := tx.ExecContext(ctx, stmt, id)
	return err
}

func (s *Signer) transaction(ctx context.Context, shared bool, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// No key, lease, cutoff or revocation may be lost in a crash after this commit returned, even when the
	// signer role has a weaker default.
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return err
	}
	if err := lock(ctx, tx, rotationLock, shared); err != nil {
		return err
	}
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
		err := s.withActive(ctx, stamp)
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
func (s *Signer) Heartbeat(ctx context.Context) error { return s.withActive(ctx, nil) }

// CheckAPIView confirms that the application credential sees this cell's
// active verification key, without granting it access to signer metadata.
func (s *Signer) CheckAPIView(ctx context.Context, api *sql.DB) error {
	if err := CheckAPI(ctx, api); err != nil {
		return err
	}
	return s.withActive(ctx, func(kid string, key ed25519.PrivateKey, _ time.Time) error {
		var matching bool
		err := api.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM kypost_receipt.receipt_verify_keys
		    WHERE kid=$1 AND public_key=$2 AND state='active')`, kid, key.Public().(ed25519.PublicKey)).Scan(&matching)
		if err != nil || !matching {
			return errors.New("receipt signer and API credentials must see the same cell key table")
		}
		return nil
	})
}

// withActive runs stamp with this process's key while the key cannot change state. A process that has no
// key yet, or whose key was revoked or ended with its lease, makes a new one first.
func (s *Signer) withActive(ctx context.Context, stamp func(string, ed25519.PrivateKey, time.Time) error) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.key != nil {
		if err := s.use(ctx, stamp); !errors.Is(err, errNoKey) {
			return err
		}
	}
	if err := s.renew(ctx); err != nil {
		return err
	}
	return s.use(ctx, stamp)
}

// renew publishes a new key together with the lease that keeps it active. Only a confirmed commit makes it
// this process's key; without one, the key has no signer after the lease and Maintain ends it.
func (s *Signer) renew(ctx context.Context) error {
	clear(s.key)
	s.kid, s.key = "", nil
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	kid := randomID()
	err = s.transaction(ctx, true, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at,activated_at)
		    VALUES ($1,$2,'active',clock_timestamp(),clock_timestamp())`, kid, public); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO kypost_receipt.receipt_signers (signer_id,active_kid,lease_until)
		    VALUES ($1,$2,clock_timestamp()+$3*interval '1 second')
		    ON CONFLICT (signer_id) DO UPDATE SET active_kid=excluded.active_kid,lease_until=excluded.lease_until`, s.id, kid, leaseSeconds)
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

// use renews the lease and signs. A lease that has expired is never revived: that key may end at any time.
// The shared lock keeps the key as it is until the commit, and without that commit no signature leaves.
func (s *Signer) use(ctx context.Context, stamp func(string, ed25519.PrivateKey, time.Time) error) error {
	return s.transaction(ctx, true, func(tx *sql.Tx) error {
		var now time.Time
		err := tx.QueryRowContext(ctx, `UPDATE kypost_receipt.receipt_signers s SET lease_until=clock_timestamp()+$3*interval '1 second'
		    FROM kypost_receipt.receipt_verify_keys k
		    WHERE s.signer_id=$1 AND s.active_kid=$2 AND s.lease_until > clock_timestamp()
		      AND k.kid=s.active_kid AND k.public_key=$4 AND k.state='active'
		    RETURNING clock_timestamp()`, s.id, s.kid, leaseSeconds, s.key.Public().(ed25519.PublicKey)).Scan(&now)
		if errors.Is(err, sql.ErrNoRows) {
			return errNoKey
		}
		if err != nil || stamp == nil {
			return err
		}
		return stamp(s.kid, s.key, now)
	})
}

// Maintain ends the keys of processes that are gone and deletes a key once no receipt it signed can count.
func (s *Signer) Maintain(ctx context.Context) error {
	var actions []struct{ kid, state string }
	err := s.transaction(ctx, false, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM kypost_receipt.receipt_signers WHERE lease_until <= clock_timestamp()`)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT k.kid,CASE k.state WHEN 'active' THEN 'verify_only' ELSE 'retired' END
		    FROM kypost_receipt.receipt_verify_keys k WHERE
		    (k.state='active' AND NOT EXISTS (SELECT 1 FROM kypost_receipt.receipt_signers s WHERE s.active_kid=k.kid))
		    OR (k.state='verify_only' AND k.last_signed_t+interval '2592300 seconds' <= clock_timestamp())
		    ORDER BY k.kid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a struct{ kid, state string }
			if err := rows.Scan(&a.kid, &a.state); err != nil {
				return err
			}
			actions = append(actions, a)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, a := range actions {
			if err := lock(ctx, tx, keyLockID(a.kid), false); err != nil {
				return err
			}
			// Every start of a receiving process makes a key, so ended ones are deleted: an unknown key verifies nothing.
			stmt := `DELETE FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`
			if a.state == "verify_only" {
				stmt = `UPDATE kypost_receipt.receipt_verify_keys SET state='verify_only',last_signed_t=clock_timestamp() WHERE kid=$1`
			}
			if _, err := tx.ExecContext(ctx, stmt, a.kid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, a := range actions {
		slog.Info("receipt key transitioned", "key_id", a.kid, "result", a.state)
	}
	return nil
}

// Revoke waits for all verifiers of this key to finish and commits the
// revocation before returning. A running process whose key it was makes a new one.
func (s *Signer) Revoke(ctx context.Context, kid string) error {
	if !token(kid, 1, 32) {
		return ErrInvalid
	}
	err := s.transaction(ctx, false, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, keyLockID(kid), false); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys SET state='revoked' WHERE kid=$1`, kid)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return ErrInvalid
		}
		return nil
	})
	if err == nil {
		slog.Info("receipt key revoked", "key_id", kid)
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
		// Signing times and the cutoff come from the same database clock, so the cutoff needs no allowance.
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
	return lock(ctx, tx, keyLockID(kid), true)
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
