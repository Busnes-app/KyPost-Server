package pgdialect

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// WriteScope separates invariants that use the same identifiers. SES takes a
// message key before an account key because the mapping supplies the account.
type WriteScope uint8

// Append scopes without renumbering: replicas can run different versions.
const (
	SendOrg WriteScope = iota + 1
	SessionUser
	SESMessage
	SESAccount
	IngressDelivery
	ScheduledUser
	MaskedOrg
	VolOwner
	TenancyStorageOrg
	IngressRoute
	// shared_v2 per-entity locks (KyPost DB redesign §3.3), keyed by (org, entity).
	MailboxWrite
	UserStateWrite
	KeyLookupOrg
	// After SendOrg: a send locks its organisation, then the new domain it comes from.
	NewDomainSends
	// After MaskedOrg: the count of masked addresses made by all organisations.
	MaskedPlatform
)

// WriteKey uses PostgreSQL's two-int key space, disjoint from LockKeys.
type WriteKey uint64

func (scope WriteScope) Key(parts ...string) WriteKey {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return WriteKey(uint64(scope)<<56 | binary.BigEndian.Uint64(sum[:8])&((1<<56)-1))
}

func (k WriteKey) args() (int32, int32) { return int32(k >> 32), int32(k) }

type writeKeysKey struct{}
type atomicWriteKey struct{}
type reportWriteKey struct{}

// ReportWrite keeps the shared schema gate for purge and upgrades. The
// receipt, nonce and capability locks have a separate mandatory order and
// are acquired explicitly by the caller before reading any report state.
func ReportWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, reportWriteKey{}, true)
}
func scoped(ctx context.Context) bool {
	keys, _ := ctx.Value(writeKeysKey{}).([]WriteKey)
	return len(keys) > 0 || ctx.Value(reportWriteKey{}) == true
}

// ScopedWrite selects the keys for one BeginTx or standalone statement.
// Pass the returned context only to that call, never to nested store work.
// Empty keys keep the exclusive schema writer. SQLite ignores this policy.
func ScopedWrite(ctx context.Context, keys ...WriteKey) context.Context {
	keys = slices.Clone(keys)
	slices.Sort(keys)
	return context.WithValue(ctx, writeKeysKey{}, slices.Compact(keys))
}

// LockWriteKey adds a higher-ranked key to an already scoped PostgreSQL
// transaction, before touching any rows that key protects.
func LockWriteKey(ctx context.Context, tx *sql.Tx, key WriteKey) error {
	hi, lo := key.args()
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?::int,?::int)`, hi, lo)
	return err
}

type largeArgsKey struct{}

// LargeArgs is for a single statement with a []byte of many MiB: it is sent without the copy pgx
// makes of each argument. The others are strings and numbers, and the statement names their types
// where PostgreSQL can't tell.
func LargeArgs(ctx context.Context) context.Context {
	return context.WithValue(ctx, largeArgsKey{}, true)
}

func (c *conn) execLarge(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	params, formats := make([][]byte, len(args)), make([]int16, len(args))
	for i, a := range args {
		switch v := a.Value.(type) {
		case nil:
		case []byte:
			params[i], formats[i] = v, pgx.BinaryFormatCode
		case string, int, int64:
			params[i] = fmt.Append(nil, v)
		default:
			return nil, fmt.Errorf("LargeArgs: unsupported argument %T", v)
		}
	}
	if c.inner.Conn().IsClosed() {
		return nil, driver.ErrBadConn
	}
	res := c.inner.Conn().PgConn().ExecParams(ctx, query, params, nil, formats, nil).Read()
	if pgconn.SafeToRetry(res.Err) { // as stdlib does
		return nil, driver.ErrBadConn
	}
	if res.Err != nil {
		return nil, res.Err
	}
	return driver.RowsAffected(res.CommandTag.RowsAffected()), nil
}

// AtomicWrite selects a standalone statement whose SQL enforces its invariant
// without coordinating with any schema-wide transaction. The borrow uses only
// the store's schema (no public fallback) and READ COMMITTED.
func AtomicWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, atomicWriteKey{}, true)
}
