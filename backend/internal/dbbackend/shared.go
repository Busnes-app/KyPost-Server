package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// One process, one pool. Every store handle (Open, Pool) and the catalog borrow server
// connections from a single pgxpool per database URL, bounded by KYPOST_DATABASE_POOL_SIZE
// (default 16) with a warm idle floor of KYPOST_DATABASE_MIN_CONNS (default min(size, 4)),
// 1-minute idle burst reclamation, 5-minute connection lifetime recycling with jitter
// (KYPOST_DATABASE_MAX_CONN_LIFETIME), and a 64-schema per-connection retirement cap
// (KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN) to bound PostgreSQL RelCache/CatCache growth
// across per-user schemas. A handle keeps no idle connection of its own, so neither a
// store, an org nor a client session holds one between statements. Each borrow is scoped
// to its store's schema and checked, and each release resets the session
// (pgdialect.NewPool, scope); docs/superpowers/specs/2026-11-20-tenancy-design.md,
// "Database connections".

// EnvPoolSize is the maximum server connections one process opens on Postgres.
const EnvPoolSize = "KYPOST_DATABASE_POOL_SIZE"

// EnvSystemPoolSize is the same for the second pool, of EnvSystemURL on the shared_v2 layout.
const EnvSystemPoolSize = "KYPOST_SYSTEM_DATABASE_POOL_SIZE"

// EnvMinConns is the warm idle connection floor one process keeps open on Postgres.
// Defaults to min(PoolSize, 4) so first requests hit warm connections without pinning
// the entire pool size at idle across multi-replica PgBouncer session pools.
const EnvMinConns = "KYPOST_DATABASE_MIN_CONNS"

// EnvMaxConnLifetime bounds how long any pooled Postgres connection stays open
// before pgxpool retires it (with jitter) so backend processes recycle cleanly.
const EnvMaxConnLifetime = "KYPOST_DATABASE_MAX_CONN_LIFETIME"

// EnvMaxSchemasPerConn bounds how many distinct store schemas one pooled Postgres
// connection may scope to before AfterRelease closes it, capping PostgreSQL's
// per-backend RelCache/CatCache memory growth across per-user schemas.
const EnvMaxSchemasPerConn = "KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN"

const (
	defaultPoolSize          = 16
	defaultWarmFloor         = 4
	defaultMaxConnIdleTime   = 1 * time.Minute
	defaultMaxConnLifetime   = 5 * time.Minute
	minMaxConnLifetime       = 10 * time.Second
	maxMaxConnLifetime       = 24 * time.Hour
	defaultMaxSchemasPerConn = 64
	maxSchemasPerConnLimit   = 10000
)

// NativePoolMinimum leaves room for liveness, two elected roles, a directory fence,
// the authority transaction and a document read nested under that transaction.
// This is a startup floor; concurrent workloads still need capacity qualification.
const NativePoolMinimum = 6

// CheckNativePool refuses a PostgreSQL native-mail process that cannot complete
// even one admission while holding its runtime locks. SQLite keeps its own locks.
func CheckNativePool(native bool) error {
	if !native || !Postgres() {
		return nil
	}
	n, err := StorePoolSize()
	if err != nil {
		return err
	}
	if n < NativePoolMinimum {
		env := EnvPoolSize
		if s := current(); s.tenant != s.url {
			env = EnvSystemPoolSize
		}
		return fmt.Errorf("%s must be at least %d with native mail on PostgreSQL; use the default %d and budget all process pools", env, NativePoolMinimum, defaultPoolSize)
	}
	if _, err := PoolMinConns(n); err != nil {
		return err
	}
	if _, err := PoolMaxConnLifetime(); err != nil {
		return err
	}
	if _, err := PoolMaxSchemasPerConn(); err != nil {
		return err
	}
	return nil
}

// ErrPoolWait is a statement that found no free connection within 10 s; callers answer 503.
var ErrPoolWait = pgdialect.ErrPoolWait

// pools is keyed by URL: a test may point the process at another database. Guarded by mu.
var pools = map[string]*pgxpool.Pool{}

// PoolSize is KYPOST_DATABASE_POOL_SIZE: 16 by default, from 4 to 1000.
func PoolSize() (int, error) {
	if n := poolSizeForTest.Load(); n > 0 {
		return int(n), nil
	}
	raw := os.Getenv(EnvPoolSize)
	if raw == "" {
		return defaultPoolSize, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 4 || n > 1000 {
		return 0, fmt.Errorf("%s must be a whole number from 4 to 1000", EnvPoolSize)
	}
	return n, nil
}

// StorePoolSize is the size of the pool that the stores' handles and locks share: on the
// shared_v2 layout the system role's, else the one pool's.
func StorePoolSize() (int, error) {
	if s := current(); s.tenant != s.url {
		return systemPoolSize()
	}
	return PoolSize()
}

// systemPoolSize is KYPOST_SYSTEM_DATABASE_POOL_SIZE: PoolSize by default, from 4 to 1000.
func systemPoolSize() (int, error) {
	if os.Getenv(EnvSystemPoolSize) == "" || poolSizeForTest.Load() > 0 {
		return PoolSize()
	}
	n, err := strconv.Atoi(os.Getenv(EnvSystemPoolSize))
	if err != nil || n < 4 || n > 1000 {
		return 0, fmt.Errorf("%s must be a whole number from 4 to 1000", EnvSystemPoolSize)
	}
	return n, nil
}

// PoolMinConns is KYPOST_DATABASE_MIN_CONNS: min(size, 4) by default, from 0 to size.
func PoolMinConns(size int) (int, error) {
	if coldForTest.Load() {
		return 0, nil
	}
	raw := os.Getenv(EnvMinConns)
	if raw == "" {
		return min(size, defaultWarmFloor), nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 1000 || n > size {
		return 0, fmt.Errorf("%s must be a whole number from 0 to %d (%s)", EnvMinConns, size, EnvPoolSize)
	}
	return n, nil
}

// PoolMaxConnLifetime is KYPOST_DATABASE_MAX_CONN_LIFETIME: 5m by default, from 10s to 24h.
func PoolMaxConnLifetime() (time.Duration, error) {
	raw := os.Getenv(EnvMaxConnLifetime)
	if raw == "" {
		return defaultMaxConnLifetime, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minMaxConnLifetime || d > maxMaxConnLifetime {
		return 0, fmt.Errorf("%s must be a duration from %s to %s", EnvMaxConnLifetime, minMaxConnLifetime, maxMaxConnLifetime)
	}
	return d, nil
}

// PoolMaxSchemasPerConn is KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN: 64 by default,
// from 0 (disabled) to 10000.
func PoolMaxSchemasPerConn() (int, error) {
	raw := os.Getenv(EnvMaxSchemasPerConn)
	if raw == "" {
		return defaultMaxSchemasPerConn, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > maxSchemasPerConnLimit {
		return 0, fmt.Errorf("%s must be a whole number from 0 to %d", EnvMaxSchemasPerConn, maxSchemasPerConnLimit)
	}
	return n, nil
}

// Test hooks (SharedPoolForTest): a size below the configurable floor, a cold pool,
// and optional short idle/lifetime/schema-retirement bounds for pool tests.
var (
	poolSizeForTest          atomic.Int32
	coldForTest              atomic.Bool
	maxConnIdleForTest       atomic.Int64
	maxConnLifetimeForTest   atomic.Int64
	maxSchemasPerConnForTest atomic.Int32 // -1 = disabled, 0 = default/env, >0 = explicit cap
)

// sharedLocked is the pool for rawURL, opened on first use with a bounded warm floor,
// connection lifetime, idle reclamation, and per-connection schema retirement cap.
func sharedLocked(rawURL string) (*pgxpool.Pool, error) {
	if p := pools[rawURL]; p != nil {
		return p, nil
	}
	size := PoolSize
	if selected != nil && rawURL == selected.url && rawURL != selected.tenant {
		size = systemPoolSize
	}
	n, err := size()
	if err != nil {
		return nil, err
	}
	minConns, err := PoolMinConns(n)
	if err != nil {
		return nil, err
	}
	lifetime, err := PoolMaxConnLifetime()
	if err != nil {
		return nil, err
	}
	maxSchemas, err := PoolMaxSchemasPerConn()
	if err != nil {
		return nil, err
	}
	poolURL, err := multiTimeouts(rawURL)
	if err != nil {
		return nil, err
	}
	idleTime := defaultMaxConnIdleTime
	lifetimeJitter := min(time.Minute, lifetime/5)
	if testing.Testing() {
		idleTime = time.Duration(maxConnIdleForTest.Load())
		lifetime = time.Duration(maxConnLifetimeForTest.Load())
		if lifetime > 0 {
			lifetimeJitter = min(time.Minute, lifetime/5)
		} else {
			lifetimeJitter = 0
		}
		switch override := int(maxSchemasPerConnForTest.Load()); {
		case override < 0:
			maxSchemas = 0
		case override > 0:
			maxSchemas = override
		}
	}
	p, err := pgdialect.NewPool(poolURL, pgdialect.PoolOptions{
		MaxConns:              n,
		MinConns:              minConns,
		MaxConnIdleTime:       idleTime,
		MaxConnLifetime:       lifetime,
		MaxConnLifetimeJitter: lifetimeJitter,
		MaxSchemasPerConn:     maxSchemas,
	})
	if err != nil {
		return nil, err
	}
	pools[rawURL] = p
	return p, nil
}

// StatementTimeout bounds every statement in multi mode (KyPost H6), so one org's runaway
// query cannot keep a shared connection. A URL that sets statement_timeout keeps its own.
// Single mode sets none, as before.
const StatementTimeout = "60s"

func multiTimeouts(rawURL string) (string, error) {
	mode, _, err := config.Tenancy()
	if err != nil || mode != config.TenancyMulti {
		return rawURL, nil // an unreadable mode refuses startup elsewhere
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", pgdialect.ErrBadURL
	}
	q := u.Query()
	if !q.Has("statement_timeout") {
		q.Set("statement_timeout", StatementTimeout)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// CheckConnections runs check on every connection the process opens from now on, before
// anything uses it, and closes the ones it has as they come free, so that they are opened
// again under it. A database that is replaced underneath the process ends every connection,
// so nothing reads or writes the new one unchecked. nil ends the checks.
func CheckConnections(check func(context.Context, *pgx.Conn) error) {
	if check == nil {
		pgdialect.OnConnect.Store(nil)
		return
	}
	pgdialect.OnConnect.Store(&check)
	mu.Lock()
	defer mu.Unlock()
	for _, p := range pools {
		p.Reset()
	}
}

// LimitSessions makes every connection the process opens from now on hold the timeouts its
// pool asks for, also behind PgBouncer, which drops the ones sent at connect. Servers call it
// once their stores are open; a command (a restore, a migration, a dump) keeps its own. It
// borrows one connection, so a server whose connections would all be refused ends here and says
// why, instead of failing every request.
// Whoever calls it defers EndLimits.
func LimitSessions(ctx context.Context) error {
	pgdialect.LimitSessions.Store(true)
	mu.Lock()
	open := maps.Clone(pools)
	mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, pgdialect.PoolWait)
	defer cancel()
	for raw, p := range open {
		c, err := p.Acquire(ctx)
		if errors.Is(err, pgdialect.ErrLimits) {
			return fmt.Errorf("%w; check the settings of the database role, statement_timeout in the database URL, and that the pooler lets a session set statement_timeout, lock_timeout and idle_in_transaction_session_timeout", err) // a statement's error: no URL in it
		}
		if err != nil {
			return scrubbed(err, raw)
		}
		c.Release()
	}
	return nil
}

// EndLimits ends LimitSessions with the server, for the next one in a test process.
func EndLimits() { pgdialect.LimitSessions.Store(false) }

// WaitForLock lets conn's session wait for locks as long as ctx allows: the pool's own
// timeouts are for requests and shorter than some callers' patience. A wait that runs out is
// IsLockWait. The caller discards conn afterwards.
func WaitForLock(ctx context.Context, conn *sql.Conn) error {
	var lock, statement int64 // no limit
	if d, ok := ctx.Deadline(); ok {
		lock = max(1, time.Until(d).Milliseconds())
		statement = lock + 1000 // the lock's own answer comes first
	}
	_, err := conn.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, false), set_config('statement_timeout', $2, false)`, strconv.FormatInt(lock, 10), strconv.FormatInt(statement, 10))
	return err
}

// facadeLocked is a handle on schema over the shared pool. It keeps no idle connection.
func facadeLocked(rawURL, schema string, readOnly, rowWrites bool) (*sql.DB, error) {
	p, err := sharedLocked(rawURL)
	if err != nil {
		return nil, err
	}
	c := pgdialect.NewConnector(p, readOnly, schema)
	if rowWrites {
		c = pgdialect.NewRowWriterConnector(p, schema)
	}
	db := sql.OpenDB(c)
	db.SetMaxIdleConns(0)
	return db, nil
}

// Key holds use the shared pool but outlive statements, like the state fences.
var keyHoldSlots sync.Map // *pgxpool.Pool -> *Slots

// TakeKeyHoldSlot budgets multi-mode incoming-key sessions before they borrow.
func TakeKeyHoldSlot(ctx context.Context, org string) (func(), error) {
	s := current()
	if s.err != nil {
		return nil, s.err
	}
	mu.Lock()
	p, err := sharedLocked(s.url)
	mu.Unlock()
	if err != nil {
		return nil, err
	}
	budget, ok := keyHoldSlots.Load(p)
	if !ok {
		size := int(p.Config().MaxConns)
		limit := 1
		if size >= 7 { // two holds and still one connection past the tx/fence shares at 7
			limit = min(32, max(2, size/8))
		}
		budget, _ = keyHoldSlots.LoadOrStore(p, NewSlots(limit))
	}
	free, err := budget.(*Slots).Take(WithOrg(ctx, org))
	if err != nil {
		MarkBusy(ctx)
		return nil, fmt.Errorf("%w: incoming key hold", ErrPoolWait)
	}
	return free, nil
}

// NoteConnSchema records that a raw *pgx.Conn borrowed via WithCleanReadOnlyPGX
// queried schema, so the connection counts toward MaxSchemasPerConn retirement.
func NoteConnSchema(c *pgx.Conn, schema string) {
	pgdialect.NoteConnSchema(c, schema)
}

// WithCleanReadOnlyPGX runs fn on a raw *pgx.Conn borrowed from the process's
// shared pool under its txSlots budget. See pgdialect.WithCleanReadOnlyPGX.
func WithCleanReadOnlyPGX(ctx context.Context, fn func(context.Context, *pgx.Conn) (clean bool, err error)) error {
	if !Postgres() {
		return fmt.Errorf("dbbackend: not configured for PostgreSQL")
	}
	s := current()
	if s.err != nil {
		return s.err
	}
	if _, err := root(ctx); err != nil {
		return err
	}
	mu.Lock()
	p, err := sharedLocked(s.url)
	mu.Unlock()
	if err != nil {
		return err
	}
	return pgdialect.WithCleanReadOnlyPGX(ctx, p, fn)
}

// SharedAcquireCountForTest returns the cumulative connection acquire count of the
// process's shared PostgreSQL pool (0 when no pool is open).
func SharedAcquireCountForTest() int64 {
	s := current()
	if s.err != nil || s.url == "" {
		return 0
	}
	mu.Lock()
	defer mu.Unlock()
	p := pools[s.url]
	if p == nil {
		return 0
	}
	return p.Stat().AcquireCount()
}

// Per-org fairness (pgdialect.Slots): WithOrg marks a request's org for every pool budget
// it takes; TrackBusy reports a request whose database work timed out waiting for one.
type Slots = pgdialect.Slots

var (
	NewSlots  = pgdialect.NewSlots
	WithOrg   = pgdialect.WithOrg
	First     = pgdialect.First
	SameTurn  = pgdialect.SameTurn
	TrackBusy = pgdialect.TrackBusy
	MarkBusy  = pgdialect.MarkBusy
)
