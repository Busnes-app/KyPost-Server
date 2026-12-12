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
	SignerDir               = "/kypost/receipt-signer"
	rotationLock      int64 = 0x4b79526563656970
	leaseSeconds            = 45
	HeartbeatInterval       = 10 * time.Second
	maxAge                  = 30 * 24 * time.Hour
	clockSkew               = 5 * time.Minute
)

var errNoKey = errors.New("receiving receipt signer has no usable active key")

// ErrSeedCleanupPending signals that retired signing material still needs confirmed destruction.
var ErrSeedCleanupPending = errors.New("receipt signer seed destruction pending")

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
REVOKE ALL ON ALL TABLES IN SCHEMA kypost_receipt FROM PUBLIC;
`

// Signer is owned by one receiving process. It loads the active seed only
// while holding the rotation fence and clears it before releasing that fence.
type Signer struct {
	db  *sql.DB
	dir string
	id  string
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
func OpenSigner(url, dir string) (*Signer, error) {
	if url == "" {
		return nil, errors.New("set " + SignerDatabaseEnv + " for hosted receiving")
	}
	if err := checkedDir(dir); err != nil {
		return nil, err
	}
	cfg, err := pgdialect.Config(url)
	if err != nil {
		return nil, errors.New("invalid " + SignerDatabaseEnv)
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	return &Signer{db: db, dir: dir, id: randomID()}, nil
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

const writable = `pg_catalog.has_table_privilege(%s,'kypost_receipt.receipt_verify_keys','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')`

// CheckAPI rejects roles with a path to change receipt keys. Hosted KyPost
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
	          AND (r.rolsuper OR r.rolcreaterole OR `+fmt.Sprintf(writable, "r.oid")+`
	            OR pg_catalog.has_any_column_privilege(r.oid,'kypost_receipt.receipt_verify_keys','INSERT,UPDATE,REFERENCES')
	            OR pg_catalog.has_schema_privilege(r.oid,'kypost_receipt','CREATE'))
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

// Heartbeat acknowledges the target only after the local seed is usable.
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
		    WHERE kid=$1 AND public_key=$2 AND state='active' AND seed_destroyed_at IS NULL)`, kid, key.Public().(ed25519.PublicKey)).Scan(&matching)
		if err != nil || !matching {
			return errors.New("receipt signer and API credentials must see the same cell key table")
		}
		return nil
	})
}

func (s *Signer) hostedKey(kid string, pub []byte) (ed25519.PrivateKey, error) {
	if !token(kid, 1, 32) {
		return nil, errNoKey
	}
	key, err := readKey(filepath.Join(s.dir, kid+".key"))
	if err != nil {
		return nil, err
	}
	if !ed25519.PublicKey(pub).Equal(key.Public()) {
		clear(key)
		return nil, errNoKey
	}
	return key, nil
}

func (s *Signer) withActive(ctx context.Context, stamp func(string, ed25519.PrivateKey, time.Time) error) error {
	return s.transaction(ctx, true, func(tx *sql.Tx) error {
		var kid string
		var pub []byte
		err := tx.QueryRowContext(ctx, `SELECT k.kid,k.public_key
		    FROM kypost_receipt.receipt_target t JOIN kypost_receipt.receipt_verify_keys k ON k.kid=t.target_active_kid
		    WHERE t.id=1 AND k.state='active'`).Scan(&kid, &pub)
		if err != nil {
			return fmt.Errorf("receipt signing target: %w", err)
		}
		key, err := s.hostedKey(kid, pub)
		if err != nil {
			return err
		}
		defer clear(key)
		var now time.Time
		err = tx.QueryRowContext(ctx, `INSERT INTO kypost_receipt.receipt_signers VALUES ($1,$2,clock_timestamp()+$3*interval '1 second')
		    ON CONFLICT (signer_id) DO UPDATE SET active_kid=excluded.active_kid,lease_until=excluded.lease_until
		    RETURNING clock_timestamp()`, s.id, kid, leaseSeconds).Scan(&now)
		if err != nil || stamp == nil {
			return err
		}
		if err := stamp(kid, key, now); err != nil {
			return err
		}
		var live bool
		if err := tx.QueryRowContext(ctx, `SELECT lease_until > clock_timestamp() FROM kypost_receipt.receipt_signers WHERE signer_id=$1`, s.id).Scan(&live); err != nil {
			return err
		}
		if !live {
			return errNoKey
		}
		return nil
	})
}

// Rotate publishes a new key and then activates it. A crash after publication
// leaves a resumable candidate. It never starts another rotation while an
// earlier active key is still draining.
func (s *Signer) Rotate(ctx context.Context) error {
	err := s.transaction(ctx, false, func(tx *sql.Tx) error {
		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		    SELECT 1 FROM kypost_receipt.receipt_verify_keys k
		    WHERE k.state='published' OR (k.state='active' AND NOT EXISTS (
		        SELECT 1 FROM kypost_receipt.receipt_target t WHERE t.target_active_kid=k.kid)))`).Scan(&busy); err != nil || busy {
			return err
		}
		kid := randomID()
		path := filepath.Join(s.dir, kid+".key")
		var seed [ed25519.SeedSize]byte
		defer clear(seed[:])
		_, _ = rand.Read(seed[:])
		// Rename the only copy into place. A crash after a hard-link
		// publication could leave an extra name for a published key.
		if err := fsutil.AtomicWriteFile(path, seed[:], 0o600); err != nil {
			return err
		}
		key, err := readKey(path)
		if err != nil {
			return err
		}
		defer clear(key)
		_, err = tx.ExecContext(ctx, `INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at)
		    VALUES ($1,$2,'published',clock_timestamp())`, kid, key.Public().(ed25519.PublicKey))
		return err
	})
	if err != nil {
		return err
	}
	var activated string
	err = s.transaction(ctx, false, func(tx *sql.Tx) error {
		var public []byte
		err := tx.QueryRowContext(ctx, `SELECT kid,public_key FROM kypost_receipt.receipt_verify_keys WHERE state='published'`).Scan(&activated, &public)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("receipt rotation is still draining the previous key")
		}
		if err != nil {
			return err
		}
		key, err := s.hostedKey(activated, public)
		if err != nil {
			return err
		}
		clear(key)
		if err := lock(ctx, tx, keyLockID(activated), false); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys SET state='active',activated_at=clock_timestamp() WHERE kid=$1`, activated); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO kypost_receipt.receipt_target VALUES (1,$1)
		    ON CONFLICT (id) DO UPDATE SET target_active_kid=excluded.target_active_kid`, activated)
		return err
	})
	if err == nil {
		slog.Info("receipt signing key activated", "key_id", activated)
	}
	return err
}

// Maintain finalizes acknowledged rotations, retires expired verify-only
// keys, and retries destruction of seeds that are past signing.
func (s *Signer) Maintain(ctx context.Context) error {
	var actions []struct{ kid, state string }
	err := s.transaction(ctx, false, func(tx *sql.Tx) error {
		// Never let this commit return before the cutoff reaches durable WAL,
		// even when the signer role has a weaker session default.
		if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM kypost_receipt.receipt_signers WHERE lease_until <= clock_timestamp()`)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT k.kid,
		    CASE k.state WHEN 'active' THEN 'verify_only' WHEN 'verify_only' THEN 'retired' ELSE 'revoked' END
		    FROM kypost_receipt.receipt_verify_keys k WHERE
		    (k.state IN ('active','revoked') AND k.last_signed_t IS NULL AND NOT EXISTS
		        (SELECT 1 FROM kypost_receipt.receipt_target t WHERE t.target_active_kid=k.kid)
		        AND NOT EXISTS (SELECT 1 FROM kypost_receipt.receipt_signers s WHERE s.active_kid=k.kid))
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
			if a.state != "retired" {
				if _, err := tx.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys SET state=$2,last_signed_t=clock_timestamp() WHERE kid=$1`, a.kid, a.state); err != nil {
					return err
				}
			} else if _, err := tx.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys SET state='retired' WHERE kid=$1`, a.kid); err != nil {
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
	return s.destroySeeds(ctx)
}

func (s *Signer) destroySeeds(ctx context.Context) error {
	var pending error
	err := s.transaction(ctx, false, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT kid FROM kypost_receipt.receipt_verify_keys
		    WHERE seed_destroyed_at IS NULL
		        AND (state IN ('verify_only','retired') OR (state='revoked' AND last_signed_t IS NOT NULL))
		    ORDER BY kid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var kids []string
		for rows.Next() {
			var kid string
			if err := rows.Scan(&kid); err != nil {
				return err
			}
			kids = append(kids, kid)
		}
		if err := rows.Err(); err != nil || len(kids) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
			return err
		}
		for _, kid := range kids {
			if err := s.destroySeed(kid); err != nil {
				pending = errors.Join(pending, err)
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys
			    SET seed_destroyed_at=clock_timestamp() WHERE kid=$1`, kid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || pending != nil {
		return errors.Join(ErrSeedCleanupPending, err, pending)
	}
	return nil
}

func (s *Signer) destroySeed(kid string) error {
	if !token(kid, 1, 32) {
		return errNoKey
	}
	// Opening the directory is mandatory for confirming destruction.
	// fsutil.SyncDir tolerates open errors for ordinary writes.
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := os.Remove(filepath.Join(s.dir, kid+".key")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// If an earlier attempt unlinked the file but failed to sync, retry the
	// directory sync before marking the seed destroyed.
	return fsutil.Sync(dir)
}

// Revoke waits for all verifiers of this key to finish and commits the
// revocation before returning.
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
		_, err = tx.ExecContext(ctx, `DELETE FROM kypost_receipt.receipt_target WHERE target_active_kid=$1`, kid)
		return err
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
		state == "verify_only" && (!last.Valid || time.Unix(p.Time, 0).After(last.Time.Add(clockSkew))) ||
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
