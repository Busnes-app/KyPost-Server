package dbbackend

// Capability-scoped transactions for the shared_v2 layout (KyPost database
// redesign, spec §4.1 Layer 3). PostgreSQL row-level security on kypost_mail,
// kypost_user_state and the per-tenant fixed tables admits only rows of the
// tenant named by a short-lived HMAC capability that ScopedTx signs here and
// kypost_rls.verified_*_cap() verifies in the database. Raw GUCs are never
// trusted: a forged or expired capability verifies to (NULL, NULL).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// ScopeKind is the capability kind; the SQL verifiers match it exactly.
type ScopeKind string

const (
	ScopeOrg     ScopeKind = "org"     // org-keyed fixed tables (verified_org_cap)
	ScopeState   ScopeKind = "scope"   // kypost_user_state and user-keyed fixed tables (verified_scope_cap)
	ScopeMailbox ScopeKind = "mailbox" // kypost_mail and mailbox-keyed fixed tables (verified_mailbox_cap)
)

// Scope names the one tenant entity a transaction may touch. For ScopeOrg the
// entity is the org itself.
type Scope struct {
	Kind     ScopeKind
	OrgID    string
	EntityID string
}

// ScopeKeyFile in SECRET_DIR holds the capability signing keys, one per line:
// "<key id> <base64 32-byte secret>". The highest ID signs; every listed key
// must already be loaded into kypost_rls.scope_keys (kypost-server shared-v2
// provision) before a process signs with it.
const ScopeKeyFile = "rls-scope.key"

// CapabilityTTL leaves 5 s of clock skew under the verifier's 60 s hard ceiling.
const CapabilityTTL = 55 * time.Second

// ScopeKey is one capability signing key.
type ScopeKey struct {
	ID     int16
	Secret []byte
}

// ParseScopeKeys reads a ScopeKeyFile. Errors never quote key material.
func ParseScopeKeys(b []byte) ([]ScopeKey, error) {
	var keys []ScopeKey
	seen := map[int16]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s line %d: want \"<key id> <base64 secret>\"", ScopeKeyFile, line)
		}
		id, err := strconv.ParseInt(fields[0], 10, 16)
		if err != nil || id < 1 {
			return nil, fmt.Errorf("%s line %d: key id must be 1..32767", ScopeKeyFile, line)
		}
		secret, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("%s line %d: secret must be 32 bytes of base64", ScopeKeyFile, line)
		}
		if seen[int16(id)] {
			return nil, fmt.Errorf("%s line %d: duplicate key id %d", ScopeKeyFile, line, id)
		}
		seen[int16(id)] = true
		keys = append(keys, ScopeKey{ID: int16(id), Secret: secret})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s holds no key", ScopeKeyFile)
	}
	return keys, nil
}

// Pads returns the RFC 2104 inner and outer padded keys kypost_rls.scope_keys stores.
func (k ScopeKey) Pads() (ipad, opad []byte) {
	ipad, opad = make([]byte, sha256.BlockSize), make([]byte, sha256.BlockSize)
	copy(ipad, k.Secret)
	copy(opad, k.Secret)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	return ipad, opad
}

// capabilityInput is the verifier's length-prefixed canonical MAC input.
func capabilityInput(s Scope, exp int64, kid int16) []byte {
	b := []byte("v1")
	for _, f := range []string{string(s.Kind), s.OrgID, s.EntityID} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(exp))
	return binary.BigEndian.AppendUint16(b, uint16(kid))
}

// sign returns the kypost.cap_sig value "<kid>.<hex mac>".
func (k ScopeKey) sign(s Scope, exp int64) string {
	m := hmac.New(sha256.New, k.Secret)
	m.Write(capabilityInput(s, exp, k.ID))
	return strconv.Itoa(int(k.ID)) + "." + hex.EncodeToString(m.Sum(nil))
}

func (s Scope) check() error {
	switch s.Kind {
	case ScopeOrg, ScopeState, ScopeMailbox:
	default:
		return fmt.Errorf("dbbackend: unknown scope kind %q", s.Kind)
	}
	for _, v := range []string{s.OrgID, s.EntityID} {
		if v == "" || len(v) > 255 || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return errors.New("dbbackend: scope IDs must be 1-255 bytes of UTF-8 without NUL")
		}
	}
	if s.Kind == ScopeOrg && s.EntityID != s.OrgID {
		return errors.New("dbbackend: an org scope's entity is the org")
	}
	return nil
}

var scopeKeys sync.Map // key file path -> []ScopeKey (read once per process)

func signingKey() (ScopeKey, error) {
	path := filepath.Join(config.SecretDir(), ScopeKeyFile)
	if v, ok := scopeKeys.Load(path); ok {
		return newest(v.([]ScopeKey)), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ScopeKey{}, fmt.Errorf("dbbackend: reading %s: %w", ScopeKeyFile, err)
	}
	keys, err := ParseScopeKeys(b)
	if err != nil {
		return ScopeKey{}, err
	}
	v, _ := scopeKeys.LoadOrStore(path, keys)
	return newest(v.([]ScopeKey)), nil
}

func newest(keys []ScopeKey) ScopeKey {
	best := keys[0]
	for _, k := range keys[1:] {
		if k.ID > best.ID {
			best = k
		}
	}
	return best
}

// TxOptions shape a ScopedTx.
type TxOptions struct {
	ReadOnly bool // BEGIN READ ONLY: replica-compatible reads
	// Lock takes the entity's advisory transaction lock (pgdialect.MailboxWrite or
	// UserStateWrite) in the same round trip, for multi-table mutations. Pure
	// flag flips leave it off.
	Lock bool
	// LockWait, when set, bounds every lock wait in the transaction (the entity
	// lock included) with lock_timeout; a wait past it fails with SQLSTATE
	// 55P03, which IsLockWait reports.
	LockWait time.Duration
	// Settle leaves a mark in the same round trip, so that a COMMIT which brings no answer
	// is not taken for a failed one (pgdialect.Settled).
	Settle bool
}

// IsLockWait reports a lock wait that ran past TxOptions.LockWait or WaitForLock.
func IsLockWait(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// ScopedTx runs fn in one READ COMMITTED transaction on the shared pool whose
// capability admits exactly s. BEGIN, the transaction-local capability GUCs
// and the optional entity lock go out as one simple-protocol message, so a
// scoped transaction costs no round trip beyond an unscoped BEGIN. Queries keep
// their explicit org/entity predicates; RLS is the backstop, not the filter.
func ScopedTx(ctx context.Context, s Scope, o TxOptions, fn func(context.Context, pgx.Tx) error) error {
	if err := s.check(); err != nil {
		return err
	}
	if o.Lock && s.Kind == ScopeOrg {
		return errors.New("dbbackend: org scopes take no entity lock")
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	sel := current()
	if sel.err != nil {
		return sel.err
	}
	if sel.tenant == "" {
		return errors.New("dbbackend: scoped transactions need PostgreSQL")
	}
	var mark string
	if o.Settle && !o.ReadOnly {
		mark = pgdialect.NewMark()
	}
	return sharedTx(ctx, sel.tenant, mark, func(c *pgx.Conn) (string, error) {
		// Signed only once a connection is held, so time spent waiting for the
		// pool (up to pgdialect.PoolWait) never eats into the capability's TTL.
		exp := time.Now().Add(CapabilityTTL).Unix()
		begin, err := beginScoped(c, s, o, exp, key.sign(s, exp))
		if err != nil || mark == "" {
			return begin, err
		}
		return begin + "; " + pgdialect.MarkSQL(mark), nil
	}, fn)
}

// SystemTx runs fn in one READ COMMITTED transaction on the shared pool that
// carries no capability: RLS admits no tenant row, so it is only for the
// tenant-wide sys_* functions granted to the runtime role (spec §4.1 Layer
// 2.3), such as the decisions retention.
func SystemTx(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	sel := current()
	if sel.err != nil {
		return sel.err
	}
	if sel.tenant == "" {
		return errors.New("dbbackend: system transactions need PostgreSQL")
	}
	return sharedTx(ctx, sel.tenant, "", func(*pgx.Conn) (string, error) {
		if inspecting.Load() {
			return "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY", nil
		}
		return "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE", nil
	}, fn)
}

// Sweep's batch, which the sys_expire_* functions cap at the same number, and how many
// batches one call runs.
const (
	sweepBatch  = 1000
	sweepRounds = 20
)

// Sweep runs query, a tenant-wide sys_* function that deletes at most $1 rows and returns how
// many it deleted, in one SystemTx a batch until a batch is not full. args follow from $2.
// After sweepRounds batches it stops, so that one table's backlog can't keep the next table
// waiting: more says that rows may be left.
func Sweep(ctx context.Context, query string, args ...any) (total int64, more bool, err error) {
	for range sweepRounds {
		var n int64
		if err := SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, query, append([]any{sweepBatch}, args...)...).Scan(&n)
		}); err != nil {
			return total, false, err
		}
		if total += n; n < sweepBatch {
			return total, false, nil
		}
	}
	return total, true, nil
}

func sharedTx(ctx context.Context, url, mark string, begin func(*pgx.Conn) (string, error), fn func(context.Context, pgx.Tx) error) error {
	mu.Lock()
	pool, err := sharedLocked(url)
	mu.Unlock()
	if err != nil {
		return err
	}
	// clean=false: the borrow always gets the full session reset on release.
	committing := false
	err = pgdialect.WithCleanReadOnlyPGX(ctx, pool, func(ctx context.Context, c *pgx.Conn) (bool, error) {
		begin, err := begin(c)
		if err != nil {
			return false, err
		}
		tx, err := c.BeginTx(ctx, pgx.TxOptions{BeginQuery: begin})
		if err != nil {
			_, _ = c.Exec(context.WithoutCancel(ctx), "ROLLBACK")
			// A server-reported error (a lock wait, say) cannot quote the
			// client's URL; keep it typed so callers can tell it apart.
			if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) {
				return false, pgErr
			}
			return false, scrub(err, url)
		}
		began := time.Now()
		if err := fn(ctx, tx); err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			return false, err
		}
		mark, err = pgdialect.CommitMarked(ctx, tx, mark, began)
		committing = true
		return false, err
	})
	if !committing {
		return err
	}
	return pgdialect.Settle(pool, err, mark)
}

// ErrRescope refuses any Rescope other than the one transition it allows.
var ErrRescope = errors.New("dbbackend: a scoped transaction may move only from its mailbox capability to the same org's user-state scope of the same ID")

// Rescope re-signs a ScopedTx transaction's capability for s, so mailbox
// preparation can insert the mailbox under its mailbox capability and then its
// scope under the scope capability in one transaction. It allows exactly that
// transition: the transaction's capability must verify (in SQL, as policies
// do) as a mailbox capability, and s must be the user-state scope with that
// capability's org and entity ID; anything else is ErrRescope, refused before
// signing. The entity lock is not taken again.
func Rescope(ctx context.Context, tx pgx.Tx, s Scope) error {
	if err := s.check(); err != nil {
		return err
	}
	var org, entity *string
	if err := tx.QueryRow(ctx, `SELECT v.org_id, v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v`).Scan(&org, &entity); err != nil {
		return err
	}
	if s.Kind != ScopeState || org == nil || entity == nil || *org != s.OrgID || *entity != s.EntityID {
		return ErrRescope
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	q, args := bindSQL(key, s)
	_, err = tx.Exec(ctx, q, args...)
	return err
}

const bindQuery = `SELECT pg_catalog.set_config('kypost.cap_kind', $1, true), pg_catalog.set_config('kypost.org_id', $2, true),
 pg_catalog.set_config('kypost.entity_id', $3, true), pg_catalog.set_config('kypost.cap_exp', $4, true),
 pg_catalog.set_config('kypost.cap_sig', $5, true)`

func bindSQL(key ScopeKey, s Scope) (string, []any) {
	exp := time.Now().Add(CapabilityTTL).Unix()
	return bindQuery, []any{string(s.Kind), s.OrgID, s.EntityID, strconv.FormatInt(exp, 10), key.sign(s, exp)}
}

// BootstrapBegin opens a BootstrapConn transaction.
const BootstrapBegin = "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY"

// BootstrapConn lends fn one connection of the shared pool for a read-only
// transaction that starts with no capability, for a request that carries
// only a credential (a session token, a sign-in identity). fn queues
// BootstrapBegin at the head of its first batch, beside a bootstrap resolver
// (kypost_state.sys_resolve_session, kypost_volumes.sys_resolve_login). The
// resolver binds the transaction to the one scope the credential belongs to,
// in SQL, and returns it (read it with ResolvedScope); the runtime cannot
// bind a bootstrap transaction to anything else. fn ends the transaction with
// ROLLBACK, so resolving costs no round trip of its own. Until a resolver
// matches, RLS admits no tenant row. The connection is fully reset on release.
func BootstrapConn(ctx context.Context, fn func(context.Context, *pgx.Conn) error) error {
	return onSharedPool(ctx, "bootstrap transactions", func(ctx context.Context, c *pgx.Conn, _ string) (bool, error) {
		return false, fn(ctx, c)
	})
}

// Resolver proofs: a bootstrap resolver binds only for a caller that proves
// it holds the scope key (kypost_rls.verify_proof), so SQL run as the kypost
// role alone, which cannot read the key, cannot name an identity and bind
// it. Pass the returned expiry and proof as the resolver's last two
// arguments, in the same transaction, within ProofTTL.
const (
	ProofTTL     = 25 * time.Second // the database accepts at most 30 s ahead
	proofSession = "session-v1"
	proofLogin   = "login-v1"
)

// SessionProof proves the runtime resolves tokenHash
// (kypost_state.sys_resolve_session).
func SessionProof(tokenHash string) (exp int64, proof string, err error) {
	return resolverProof(proofSession, tokenHash)
}

// LoginProof proves the runtime resolves this sign-in for kind
// (kypost_volumes.sys_resolve_login).
func LoginProof(issuer, subject, username string, kind ScopeKind) (exp int64, proof string, err error) {
	return resolverProof(proofLogin, issuer, subject, username, string(kind))
}

func resolverProof(label string, fields ...string) (int64, string, error) {
	key, err := signingKey()
	if err != nil {
		return 0, "", err
	}
	exp := time.Now().Add(ProofTTL).Unix()
	m := hmac.New(sha256.New, key.Secret)
	m.Write(proofInput(label, exp, key.ID, fields...))
	return exp, strconv.Itoa(int(key.ID)) + "." + hex.EncodeToString(m.Sum(nil)), nil
}

// proofInput is verify_proof's MAC input: the label and each field
// length-prefixed, then the expiry and key ID. Its 4-byte length prefix
// keeps it apart from capabilityInput, which starts "v1".
func proofInput(label string, exp int64, kid int16, fields ...string) []byte {
	var b []byte
	for _, f := range append([]string{label}, fields...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(exp))
	return binary.BigEndian.AppendUint16(b, uint16(kid))
}

// ErrResolverRows reports a resolver that returned more than one row; the
// resolvers return at most one, so this never picks among them.
var ErrResolverRows = errors.New("dbbackend: a bootstrap resolver returned more than one row")

// ResolvedScope reads a resolver's result: the one (org, scope) a bootstrap
// resolver bound, or a dispatch resolver returned, or ok false when it
// matched nothing. More than one row is ErrResolverRows.
func ResolvedScope(rows pgx.Rows) (org, scope string, ok bool, err error) {
	defer rows.Close()
	for rows.Next() {
		if ok {
			return "", "", false, ErrResolverRows
		}
		if err := rows.Scan(&org, &scope); err != nil {
			return "", "", false, err
		}
		ok = true
	}
	if err := rows.Err(); err != nil {
		return "", "", false, err
	}
	return org, scope, ok, nil
}

func beginScoped(c *pgx.Conn, s Scope, o TxOptions, exp int64, sig string) (string, error) {
	org, err := c.PgConn().EscapeString(s.OrgID)
	if err != nil {
		return "", err
	}
	entity, err := c.PgConn().EscapeString(s.EntityID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("BEGIN ISOLATION LEVEL READ COMMITTED")
	// Explicit either way, so a session or role default_transaction_read_only
	// never decides the mode.
	if o.ReadOnly {
		b.WriteString(" READ ONLY")
	} else {
		b.WriteString(" READ WRITE")
	}
	fmt.Fprintf(&b, "; SELECT pg_catalog.set_config('kypost.cap_kind', '%s', true), pg_catalog.set_config('kypost.org_id', '%s', true),"+
		" pg_catalog.set_config('kypost.entity_id', '%s', true), pg_catalog.set_config('kypost.cap_exp', '%d', true),"+
		" pg_catalog.set_config('kypost.cap_sig', '%s', true)", s.Kind, org, entity, exp, sig)
	if o.LockWait > 0 {
		fmt.Fprintf(&b, "; SELECT pg_catalog.set_config('lock_timeout', '%dms', true)", o.LockWait.Milliseconds())
	}
	if o.Lock {
		scope := pgdialect.MailboxWrite
		if s.Kind == ScopeState {
			scope = pgdialect.UserStateWrite
		}
		k := scope.Key(s.OrgID, s.EntityID)
		fmt.Fprintf(&b, "; SELECT pg_catalog.pg_advisory_xact_lock(%d, %d)", int32(k>>32), int32(k))
	}
	return b.String(), nil
}

// FailingDB is a database/sql handle whose every call returns err. A
// shared_v2 store sets it as its legacy handle: every method has a ScopedTx
// branch, so nothing reaches it, and a path that forgot one fails closed
// instead of reaching a per-user schema.
// ponytail: one failing handle guards every legacy query path (and keeps
// Close uniform) instead of a nil check per method.
func FailingDB(err error) *sql.DB { return sql.OpenDB(failingConnector{err}) }

type failingConnector struct{ err error }

func (c failingConnector) Connect(context.Context) (driver.Conn, error) { return nil, c.err }
func (c failingConnector) Driver() driver.Driver                        { return failingDriver(c) }

type failingDriver failingConnector

func (d failingDriver) Open(string) (driver.Conn, error) { return nil, d.err }
