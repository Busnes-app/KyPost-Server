package pgdialect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// The default writer keeps SQLite's one writer per store schema. Scoped writes
// take the same gate in shared mode, then lock only their invariant's keys.
// The catalog and whole-database copies use the unscoped writerLockKey.
const writerLockKey int64 = 0x4b79_506f_0001 // "KyPo", 1

func init() { sql.Register("kypg", Driver{}) }

// Driver is the kypg database/sql driver: pgx's stdlib driver with Translate applied to
// every statement, and the writer lock.
type Driver struct{}

// Open refuses sql.Open("kypg", ...): stores borrow from the process's pool (NewPool,
// NewConnector), never from connections of their own.
func (Driver) Open(string) (driver.Conn, error) {
	return nil, errors.New("kypg: open a store through dbbackend")
}

// ErrBadURL is returned for a database URL pgx cannot parse. It never repeats the URL,
// which carries a password.
var ErrBadURL = errors.New("the database URL cannot be parsed (check KYPOST_DATABASE_URL)")

// ErrSchemaGone refuses a stale store writer after its schema was dropped.
var ErrSchemaGone = errors.New("database schema was removed; refusing a stale store writer")

// Config parses a postgres:// URL and applies the store's connection rules: a 5 s connect
// timeout, a writable primary (target_session_attrs=read-write unless the URL sets it),
// lock_timeout 5 s (SQLite's busy timeout) and idle_in_transaction_session_timeout 30 s
// unless the URL sets them, and timestamps read back in UTC.
func Config(rawURL string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	q := u.Query()
	if !q.Has("connect_timeout") {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if !q.Has("target_session_attrs") {
		cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	}
	for k, v := range map[string]string{"lock_timeout": "5s", "idle_in_transaction_session_timeout": "30s"} {
		if _, set := cfg.RuntimeParams[k]; !set {
			cfg.RuntimeParams[k] = v
		}
	}
	return cfg, nil
}

// Describe names the server and database of a URL for logs: host and database only.
func Describe(rawURL string) string {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return "(unparsable database URL)"
	}
	return cfg.Host + "/" + cfg.Database
}

// Unscoped is the search_path a pooled connection has between borrows: no schema, so a
// statement on a connection nobody scoped finds no table and fails.
const Unscoped = `""`

// ErrPoolWait is a borrow that found no free connection within PoolWait.
var ErrPoolWait = errors.New("database: no connection free in the pool")

// PoolWait bounds a borrow, as PgBouncer's query_wait_timeout would. A variable so tests can
// shorten it.
var PoolWait = 10 * time.Second

// borrowFault, set by tests only, can fail a borrow.
var borrowFault atomic.Pointer[func(ctx context.Context, first bool) error]

// BorrowFaultForTest asks fault at every borrow, first when it goes before others (First), until
// the returned func is called.
func BorrowFaultForTest(fault func(ctx context.Context, first bool) error) (restore func()) {
	if !testing.Testing() {
		panic("borrow fault set outside tests")
	}
	old := borrowFault.Swap(&fault)
	return func() { borrowFault.Store(old) }
}

// resetSQL runs as a connection returns to the pool, off the caller's goroutine: it drops
// every session lock, setting (scope, read-only, lock_timeout), listener, cursor and temp
// table the borrower left. RESET ALL goes back to what the server session started with, which
// behind a pooler is another client's search_path. A connection it fails on is closed, never
// reused.
const resetSQL = `SELECT pg_advisory_unlock_all(); RESET ALL; UNLISTEN *; CLOSE ALL; DISCARD TEMP; ` + unscopeSQL

const unscopeSQL = `SELECT set_config('search_path', '""', false)`

// connState tracks per-connection release-reset mode and distinct store schemas
// touched by a pooled *pgx.Conn so AfterRelease can retire connections before
// PostgreSQL's per-backend RelCache/CatCache grows unboundedly across per-user
// schemas (kypost_f_*).
type connState struct {
	limited    bool        // limitSession has run
	limits     string      // SQL that sets its values again after RESET ALL
	clean      atomic.Bool // this release needs no reset
	maxSchemas int
	mu         sync.Mutex
	schemas    map[string]struct{}
	oneTrip    map[string]struct{} // reads this connection holds prepared (onetrip.go)
	reset      []string            // the full reset, one statement each (QueueReset)
}

func (s *connState) noteSchema(schema string) {
	if s.maxSchemas <= 0 || schema == "" || schema == "public" {
		return
	}
	s.mu.Lock()
	if s.schemas == nil {
		s.schemas = make(map[string]struct{})
	}
	s.schemas[schema] = struct{}{}
	s.mu.Unlock()
}

func (s *connState) shouldRetire() bool {
	if s.maxSchemas <= 0 {
		return false
	}
	s.mu.Lock()
	n := len(s.schemas)
	s.mu.Unlock()
	return n >= s.maxSchemas
}

// connStates maps each live pooled *pgx.Conn to its *connState (added in
// AfterConnect, removed in BeforeClose).
var connStates sync.Map // *pgx.Conn -> *connState

// NoteConnSchema records that a pooled *pgx.Conn queried a store schema so the
// pool's MaxSchemasPerConn retirement budget counts direct raw-conn queries
// (WithCleanReadOnlyPGX) alongside scoped database/sql borrows.
func NoteConnSchema(c *pgx.Conn, schema string) {
	if c == nil || schema == "" || schema == "public" {
		return
	}
	if v, ok := connStates.Load(c); ok {
		v.(*connState).noteSchema(schema)
	}
}

// NoteSchema is NoteConnSchema for the driver connection of a *sql.Conn (Conn.Raw), whose
// transaction reads more than one store.
func NoteSchema(driverConn any, schema string) {
	if c, ok := driverConn.(*conn); ok && c.inner != nil {
		NoteConnSchema(c.inner.Conn(), schema)
	}
}

// Test-observable reset and retirement counters (pgdialect tests only).
var noResetCount, fullResetCount, schemaRetireCount, oneTripCount atomic.Int64

// PoolOptions controls a shared pgxpool's connection sizing, lifetime, and
// per-connection schema retirement bounds.
type PoolOptions struct {
	MaxConns              int
	MinConns              int           // connections opened at start and kept warm while idle
	MaxConnIdleTime       time.Duration // when > 0, closes idle burst connections above MinConns
	MaxConnLifetime       time.Duration // when > 0, retires pooled connections after this age
	MaxConnLifetimeJitter time.Duration // optional random jitter added to MaxConnLifetime
	MaxSchemasPerConn     int           // when > 0, retires a connection after touching this many distinct schemas
}

// OnConnect, when set, checks every connection a pool opens before its first use; an error
// closes it and fails the borrow (dbbackend.CheckConnections).
var OnConnect atomic.Pointer[func(context.Context, *pgx.Conn) error]

// LimitSessions, when set, makes every connection a pool opens hold the timeouts its URL
// asks for (dbbackend.LimitSessions).
var LimitSessions atomic.Bool

// ErrLimits is a connection that was closed because it did not take the timeouts.
var ErrLimits = errors.New("the database or its pooler does not take the session's time limits")

// limitQuery sets each timeout of params that the session lacks or holds longer, or would after
// RESET ALL (a pooler may put a client's value on a server session that started without it), and
// returns those it set. A shorter one, from the role or the database, stays.
//
// ponytail: a URL's own timeout counts only in Go's notation ("90s", not "90000" or "2min");
// another one is still sent at connect, as ever, and lost behind PgBouncer.
func limitQuery(params map[string]string) string {
	var limits []string
	for _, name := range []string{"statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout"} {
		if d, err := time.ParseDuration(params[name]); err == nil && d >= time.Millisecond {
			limits = append(limits, fmt.Sprintf("('%s', %d)", name, d.Milliseconds()))
		}
	}
	if limits == nil {
		return ""
	}
	// CASE: PostgreSQL may otherwise cast the settings that are not numbers before it joins.
	return `SELECT pg_catalog.set_config(s.name, CASE WHEN s.setting::bigint BETWEEN 1 AND l.ms THEN s.setting ELSE l.ms::text END, false), s.name FROM (VALUES ` + strings.Join(limits, ", ") + `) AS l(name, ms)
 JOIN pg_catalog.pg_settings AS s ON s.name = l.name WHERE CASE WHEN s.name = l.name THEN s.setting::bigint NOT BETWEEN 1 AND l.ms OR s.reset_val::bigint NOT BETWEEN 1 AND l.ms END`
}

// limitSession runs limitQuery and returns the SQL that sets the same values again: RESET ALL
// goes back to what the server session started with, and PgBouncer started it.
func limitSession(ctx context.Context, c *pgx.Conn, query string) (again string, err error) {
	rows, err := c.Query(ctx, query)
	if err != nil {
		return "", err
	}
	var name, value string
	_, err = pgx.ForEachRow(rows, []any{&value, &name}, func() error {
		again += `; SELECT set_config('` + name + `', '` + value + `', false)`
		return nil
	})
	return again, err
}

// NewPool opens a process's shared pgxpool with bounded warm floor (MinConns),
// burst ceiling (MaxConns), optional idle burst reclamation (MaxConnIdleTime),
// optional connection lifetime recycling (MaxConnLifetime + jitter), and
// optional per-connection schema retirement (MaxSchemasPerConn).
// Connections start Unscoped and every release resets them (resetSQL).
func NewPool(rawURL string, opts PoolOptions) (*pgxpool.Pool, error) {
	cfg, err := Config(rawURL)
	if err != nil {
		return nil, err
	}
	if _, set := cfg.RuntimeParams["search_path"]; set {
		return nil, errors.New("the database URL must not set search_path")
	}
	if opts.MaxConns < 1 || opts.MaxConns > math.MaxInt32 {
		return nil, errors.New("database pool size must be between 1 and 2147483647")
	}
	minConns := max(0, min(opts.MinConns, opts.MaxConns))
	if minConns > math.MaxInt32 {
		minConns = math.MaxInt32
	}
	limits := limitQuery(cfg.RuntimeParams)
	cfg.RuntimeParams["search_path"] = Unscoped
	// Sent also when empty, and set again after RESET ALL, which goes back to what the server
	// session started with: behind PgBouncer that is another client's name, and
	// dbbackend.OnlySession tells sessions by it.
	name := cfg.RuntimeParams["application_name"]
	cfg.RuntimeParams["application_name"] = name
	fullReset := resetSQL + `; SELECT set_config('application_name', '` + strings.ReplaceAll(name, "'", "''") + `', false)`
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pc.ConnConfig = cfg
	pc.MaxConns = int32(opts.MaxConns)
	pc.MinConns = int32(minConns)
	if opts.MaxConnIdleTime > 0 {
		pc.MaxConnIdleTime = opts.MaxConnIdleTime
		if opts.MaxConnIdleTime < pc.HealthCheckPeriod {
			pc.HealthCheckPeriod = max(50*time.Millisecond, opts.MaxConnIdleTime/2)
		}
	}
	if opts.MaxConnLifetime > 0 {
		pc.MaxConnLifetime = opts.MaxConnLifetime
		if opts.MaxConnLifetimeJitter > 0 {
			pc.MaxConnLifetimeJitter = opts.MaxConnLifetimeJitter
		}
		if opts.MaxConnLifetime < pc.HealthCheckPeriod {
			pc.HealthCheckPeriod = max(50*time.Millisecond, opts.MaxConnLifetime/2)
		}
	}
	if testing.Testing() {
		// A synctest bubble's clock runs years ahead: disable default lifetime and
		// idle expiry unless a test explicitly requests one, so a borrow in a bubble
		// never closes a connection the process opened (puddle's WaitGroup).
		if opts.MaxConnLifetime == 0 {
			pc.MaxConnLifetime = 0
		}
		if opts.MaxConnIdleTime == 0 {
			pc.MaxConnIdleTime = 0
		}
	}
	maxSchemas := max(0, opts.MaxSchemasPerConn)
	pc.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		if check := OnConnect.Load(); check != nil {
			if err := (*check)(ctx, c); err != nil {
				return err
			}
		}
		c.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC}})
		st := &connState{maxSchemas: maxSchemas}
		if limits != "" && LimitSessions.Load() {
			if cfg.ConnectTimeout > 0 { // the pool gives this step no deadline
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
				defer cancel()
			}
			var err error
			if st.limits, err = limitSession(ctx, c, limits); err != nil {
				return fmt.Errorf("%w: %w", ErrLimits, err)
			}
			st.limited = true
		}
		st.reset, _ = Split(fullReset + st.limits)
		connStates.Store(c, st)
		return nil
	}
	// One opened before LimitSessions, or while it was being switched on, is closed here and
	// the borrow takes another.
	pc.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if fault := borrowFault.Load(); fault != nil {
			if err := (*fault)(ctx, isFirst(ctx)); err != nil {
				return true, err
			}
		}
		if limits == "" || !LimitSessions.Load() {
			return true, nil
		}
		v, ok := connStates.Load(c)
		return ok && v.(*connState).limited, nil
	}
	pc.BeforeClose = func(c *pgx.Conn) {
		connStates.Delete(c)
	}
	pc.AfterRelease = func(c *pgx.Conn) bool {
		var clean, retire bool
		sqlText := fullReset
		if v, ok := connStates.Load(c); ok {
			st := v.(*connState)
			sqlText += st.limits
			clean = st.clean.Swap(false)
			retire = st.shouldRetire()
		}
		if retire {
			schemaRetireCount.Add(1)
			if !clean {
				// Release any session advisory locks or session state before closing
				// rather than relying solely on TCP teardown.
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = c.Exec(ctx, resetSQL)
				cancel()
			}
			return false
		}
		if clean {
			// The reset went out with the borrow's own batch (QueueReset), or a read-only
			// transaction set nothing beyond itself (WithCleanReadOnlyPGX).
			noResetCount.Add(1)
			return true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		fullResetCount.Add(1)
		_, err := c.Exec(ctx, sqlText)
		return err == nil
	}
	p, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, err
	}
	if minConns == 0 {
		return p, nil
	}
	waitWarm(p, minConns)
	return p, nil
}

// waitWarm waits briefly for pgxpool's own startup createIdleResources(MinConns)
// to open minConns warm idle connections before the first borrow, without racing
// Acquire against createIdleResources (which would double-open connections when
// MinConns < MaxConns). If startup connects fail or finish short of minConns, it
// returns promptly once construction stops and leaves recovery to the pool's
// health check.
func waitWarm(p *pgxpool.Pool, minConns int) {
	start := time.Now()
	deadline := start.Add(2 * time.Second)
	sawActivity := false
	for time.Now().Before(deadline) {
		st := p.Stat()
		if int(st.IdleConns()) >= minConns {
			return
		}
		if st.ConstructingConns() > 0 || st.TotalConns() > 0 || st.NewConnsCount() > 0 {
			sawActivity = true
		}
		if st.ConstructingConns() == 0 && (sawActivity || time.Since(start) >= 50*time.Millisecond) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// NewConnector borrows from pool for one store. A readOnly store runs its transactions
// READ ONLY at REPEATABLE READ, a snapshot as a SQLite read transaction is, and never takes
// the writer lock. schema is the store's schema; "" is the catalog and whole-database work,
// scoped to public. Every borrow is scoped to schema and checked (scope).
func NewConnector(pool *pgxpool.Pool, readOnly bool, schema string) driver.Connector {
	return newConnector(pool, readOnly, false, schema)
}

// NewRowWriterConnector is for volumes.db accounts only. Account transactions
// lock changed rows and use SERIALIZABLE for set invariants; they must not hold
// the document writer lock while preparing a mailbox or recording a journal.
func NewRowWriterConnector(pool *pgxpool.Pool, schema string) driver.Connector {
	return newConnector(pool, false, true, schema)
}

func newConnector(pool *pgxpool.Pool, readOnly, rowWrites bool, schema string) driver.Connector {
	lock := ""
	if schema != "" {
		lock = schema + ",public" // names the lock on every version, whatever the path is
	}
	writer, _ := LockKeys(lock)
	return &connector{base: stdlib.GetPoolConnector(pool), pool: pool, txSlots: txSlotsFor(pool), turns: turnsFor(pool), readOnly: readOnly, lockKey: writer, rowWrites: rowWrites, schema: schema}
}

// Transactions may hold at most half of a pool, and fence sessions (state) a quarter. The rest is
// for single statements, less what the process keeps for good (its roles and instance lock): in a
// small pool nothing may be left. So nobody should ask for one more connection inside a
// transaction (a catalog lookup, a second store's read): holders could take every connection and
// wait on each other. A transaction takes its slot before it borrows.
// One org may hold at most half of the transaction slots (Slots).
var txSlots sync.Map // *pgxpool.Pool -> *Slots

func txSlotsFor(pool *pgxpool.Pool) *Slots {
	s, _ := txSlots.LoadOrStore(pool, NewSlots(int(pool.Config().MaxConns/2)))
	return s.(*Slots)
}

// connTurns orders the borrows of a pool: fence holders come first (First). The pool itself
// serves its waiters in the order they came.
var connTurns sync.Map // *pgxpool.Pool -> *turns

func turnsFor(pool *pgxpool.Pool) *turns {
	t, _ := connTurns.LoadOrStore(pool, newTurns(int(pool.Config().MaxConns)))
	return t.(*turns)
}

// acquire borrows a connection from pool in its turn. While a server runs, nothing may take one
// from the pool past the turns: a fence holder that waits for its turn would lose it.
func acquire(ctx context.Context, pool *pgxpool.Pool) (c *pgxpool.Conn, release func(), err error) {
	turns := turnsFor(pool)
	if err := turns.take(ctx); err != nil {
		return nil, nil, err
	}
	if c, err = pool.Acquire(ctx); err != nil {
		turns.give()
		return nil, nil, err
	}
	return c, func() { c.Release(); turns.give() }, nil
}

// QueueReset adds the full reset a release sends to the end of b, for a borrow that wants no round
// trip of its own for it. It reports false when c is no connection of a pool here.
func QueueReset(b *pgx.Batch, c *pgx.Conn) bool {
	v, ok := connStates.Load(c)
	if !ok {
		return false
	}
	for _, q := range v.(*connState).reset {
		b.Queue(q)
	}
	return true
}

// RollbackAndReset ends c's transaction and resets the session in one round trip, so that the
// release sends no reset of its own. It is the last thing a borrow does with c.
func RollbackAndReset(ctx context.Context, c *pgx.Conn) error {
	var b pgx.Batch
	b.Queue(`ROLLBACK`)
	reset := QueueReset(&b, c)
	if err := c.SendBatch(ctx, &b).Close(); err != nil {
		return err
	}
	if v, ok := connStates.Load(c); ok && reset {
		v.(*connState).clean.Store(true)
	}
	return nil
}

// WithCleanReadOnlyPGX borrows one raw *pgx.Conn from pool under its txSlots
// budget for a caller that runs a self-contained READ ONLY transaction using
// only transaction-local settings/locks (SET LOCAL, pg_advisory_xact_lock*) and
// ends it, or whose batch ended in QueueReset. When fn returns (clean=true, err=nil), AfterRelease sends no reset;
// any error or clean=false falls back to full resetSQL.
func WithCleanReadOnlyPGX(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, *pgx.Conn) (clean bool, err error)) error {
	wait, cancel := context.WithTimeout(ctx, PoolWait)
	defer cancel()
	timedOut := func(err error) error {
		if wait.Err() != nil && ctx.Err() == nil {
			MarkBusy(ctx)
			return ErrPoolWait
		}
		return err
	}
	freeSlot, err := txSlotsFor(pool).Take(wait)
	if err != nil {
		return timedOut(err)
	}
	defer freeSlot()
	pc, release, err := acquire(wait, pool)
	if err != nil {
		return timedOut(err)
	}
	defer release()
	clean, err := fn(ctx, pc.Conn())
	if clean && err == nil {
		if v, ok := connStates.Load(pc.Conn()); ok {
			v.(*connState).clean.Store(true)
		}
	}
	return err
}

// SearchPath is a store schema's search_path: the schema, then public (citext). The
// catalog's ("") is public. PostgreSQL creates tables in the first schema that exists, so
// pg_catalog stands before public: with the store's schema gone, creating one fails.
func SearchPath(schema string) string {
	if schema == "" {
		return ""
	}
	return schema + ",pg_catalog,public"
}

// LockKeys returns the writer lock key and the migration lock key for a store, given as its
// schema and ",public": the fixed keys for none, keys derived from it otherwise.
func LockKeys(schema string) (writer, migration int64) {
	if schema == "" {
		return writerLockKey, writerLockKey + 1
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(schema))
	k := int64(h.Sum64() &^ 1)
	return k, k + 1
}

type connector struct {
	base      driver.Connector
	pool      *pgxpool.Pool
	txSlots   *Slots
	turns     *turns
	readOnly  bool
	lockKey   int64
	rowWrites bool
	schema    string
}

// Connect borrows nothing: the conn borrows a server connection at its first use (borrow) and
// returns it at Close, which database/sql calls after every statement or transaction (the
// handles keep no idle connections); a *sql.Conn session keeps it until it is closed.
func (c *connector) Connect(context.Context) (driver.Conn, error) {
	return &conn{c: c, readOnly: c.readOnly, lockKey: c.lockKey, rowWrites: c.rowWrites, requiredSchema: c.schema}, nil
}

// borrow takes a server connection from the pool and scopes it to the store, waiting at most
// PoolWait. A transaction takes its slot first (tx), even on a connection it already holds,
// and gives it back at its end.
func (c *conn) borrow(ctx context.Context, tx bool) error { return c.take(ctx, tx, false) }

// take is borrow; with unscoped it leaves the scope to the caller (oneTrip).
func (c *conn) take(ctx context.Context, tx, unscoped bool) error {
	wait, cancel := context.WithTimeout(ctx, PoolWait)
	defer cancel()
	timedOut := func(err error) error {
		if wait.Err() != nil && ctx.Err() == nil {
			MarkBusy(ctx)
			return ErrPoolWait
		}
		return err
	}
	if tx {
		c.dirty = true
		release, err := c.c.txSlots.Take(wait)
		if err != nil {
			return timedOut(err)
		}
		c.txSlot = release
	}
	if c.inner != nil && !c.unscoped {
		return nil
	}
	if err := c.connect(wait); err != nil {
		c.freeSlot()
		return timedOut(err)
	}
	if unscoped {
		return nil
	}
	sc := c.inner
	// Scoping runs within the same bound: a server that stops answering cannot keep it.
	atomic, _ := ctx.Value(atomicWriteKey{}).(bool)
	atomic = atomic && !tx && !c.readOnly && !c.rowWrites && c.c.schema != ""
	if atomic {
		c.dirty = true
	}
	if err := scope(wait, sc.Conn(), c.c.schema, c.c.readOnly, atomic); err != nil {
		c.discard(wait)
		return timedOut(err)
	}
	c.unscoped, c.atomic = false, atomic
	return nil
}

// connect takes the server connection only; it has no search_path until scope gave it one.
func (c *conn) connect(ctx context.Context) error {
	if c.inner != nil {
		return nil
	}
	if err := c.c.turns.take(ctx); err != nil {
		return err
	}
	inner, err := c.c.base.Connect(ctx)
	if err != nil {
		c.c.turns.give()
		return err
	}
	c.inner, c.unscoped = inner.(*stdlib.Conn), true
	return nil
}

// discard closes a connection whose scope is in doubt, so that the pool destroys it.
func (c *conn) discard(ctx context.Context) {
	_ = c.inner.Conn().Close(ctx)
	_ = c.giveBack()
	c.unscoped = false
	c.freeSlot()
}

// giveBack returns the borrowed connection to the pool.
func (c *conn) giveBack() error {
	defer c.c.turns.give()
	inner := c.inner
	c.inner = nil
	return inner.Close()
}

func (c *conn) freeSlot() {
	if c.txSlot != nil {
		c.txSlot()
		c.txSlot = nil
	}
}

// ErrScope is a borrowed connection whose scope is not the store's after scoping.
var ErrScope = errors.New("database: a pooled connection is not scoped to its store")

// scope sets a borrowed connection's search_path and read-only default for one store, in
// one round trip, and checks them: the effective schema must be the store's, so a missing
// schema cannot fall through to public. The release reset clears both.
func scope(ctx context.Context, c *pgx.Conn, schema string, readOnly, atomic bool) error {
	path, ro := SearchPath(schema), "off"
	if path == "" {
		path = "public"
	}
	if readOnly {
		ro = "on"
	}
	var b pgx.Batch
	if atomic {
		path = schema
		b.Queue(`SELECT set_config('search_path', $1, false), set_config('default_transaction_read_only', $2, false), set_config('default_transaction_isolation', 'read committed', false)`, path, ro)
	} else {
		b.Queue(`SELECT set_config('search_path', $1, false), set_config('default_transaction_read_only', $2, false)`, path, ro)
	}
	b.Queue(`SELECT current_setting('search_path'), COALESCE(current_schema(), ''), current_setting('default_transaction_read_only')`)
	r := c.SendBatch(ctx, &b)
	var p2, cur, r2 string
	_, err := r.Exec()
	if err == nil {
		err = r.QueryRow().Scan(&p2, &cur, &r2)
	}
	if cerr := r.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	want := schema
	if want == "" {
		want = "public"
	}
	if p2 != path || r2 != ro || cur != want {
		if schema != "" && cur != schema && p2 == path {
			return ErrSchemaGone
		}
		return ErrScope
	}
	if schema != "" {
		NoteConnSchema(c, schema)
	}
	return nil
}

// A row-writer handle must not pass vol.NewTable's schema-writer driver check.
type rowDriver struct{ Driver }

func (c *connector) Driver() driver.Driver {
	if c.rowWrites {
		return rowDriver{}
	}
	return Driver{}
}

type conn struct {
	c              *connector
	inner          *stdlib.Conn // nil until borrow
	unscoped       bool         // inner has no search_path: nothing but oneTrip has used it
	txSlot         func()       // releases the transaction slot; nil when none is held
	readOnly       bool
	lockKey        int64
	atomic         bool // borrowed with the store-only search path
	inTx           bool
	owed           string // the BEGIN of a ReadsOnly transaction, until its first statement
	dirty          bool   // true if borrow ran a tx, write, error, or non-clean query
	rowWrites      bool
	requiredSchema string
}

// namespaceSQL reports whether the schema $1 is there. A session answers current_schema() from its
// cache, and waiting for an advisory lock does not refresh that: only locking a table does, so
// the query reads one row of a catalog table. The row itself says nothing; under REPEATABLE READ
// its snapshot is from before the wait.
const namespaceSQL = `SELECT COALESCE(current_schema()=$1,false) FROM pg_catalog.pg_namespace WHERE nspname='pg_catalog'`

// lock takes the store's locks, checks the schema and then leaves mark, unless it is "", in one
// round trip. A refusal ends the transaction, and the mark with it.
func (c *conn) lock(ctx context.Context, mark string) error {
	pg := c.inner.Conn().PgConn()
	// Not pgx's own batch: that prepares every statement first, and would take the table's lock
	// before it waits.
	var batch pgconn.Batch
	statements, namespace := 0, -1
	add := func(query string, args ...string) {
		values := make([][]byte, len(args))
		for i, a := range args {
			values[i] = []byte(a)
		}
		batch.ExecParams(query, values, nil, nil, nil)
		statements++
	}
	key := strconv.FormatInt(c.lockKey, 10)
	if scoped(ctx) {
		add("SELECT pg_catalog.pg_advisory_xact_lock_shared($1)", key)
		keys, _ := ctx.Value(writeKeysKey{}).([]WriteKey)
		for _, key := range keys {
			hi, lo := key.args()
			add("SELECT pg_catalog.pg_advisory_xact_lock($1, $2)", strconv.Itoa(int(hi)), strconv.Itoa(int(lo)))
		}
	} else {
		add("SELECT pg_catalog.pg_advisory_xact_lock($1)", key)
	}
	if c.requiredSchema != "" {
		namespace = statements
		add(namespaceSQL, c.requiredSchema)
	}
	if mark != "" {
		add(leaveMark, mark)
	}
	results, err := pg.ExecBatch(ctx, &batch).ReadAll()
	if err != nil {
		return err
	}
	if namespace >= 0 {
		if rows := results[namespace].Rows; len(rows) != 1 || string(rows[0][0]) != "t" {
			return ErrSchemaGone
		}
	}
	return nil
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) Close() error {
	c.freeSlot()
	if c.inner == nil {
		return nil
	}
	if c.unscoped && !c.dirty && !c.inTx { // only oneTrip used it, and each reset it
		if v, ok := connStates.Load(c.inner.Conn()); ok {
			v.(*connState).clean.Store(true)
		}
	}
	return c.giveBack()
}

func (c *conn) Begin() (driver.Tx, error) { return c.BeginTx(context.Background(), driver.TxOptions{}) }

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.beginTx(ctx, opts, true)
}

// beginTx begins a transaction; slot is false for a statement's own (autoWrap), which holds
// its connection no longer than a statement does.
func (c *conn) beginTx(ctx context.Context, opts driver.TxOptions, slot bool) (driver.Tx, error) {
	if begin := c.readBegin(ctx, opts); begin != "" {
		if err := c.take(ctx, true, true); err != nil {
			return nil, err
		}
		c.owed, c.inTx = begin, true
		return &readTxn{ctx: ctx, c: c}, nil
	}
	c.dirty = true
	if scoped(ctx) &&
		!c.readOnly && !opts.ReadOnly && !c.rowWrites &&
		sql.IsolationLevel(opts.Isolation) != sql.LevelDefault && sql.IsolationLevel(opts.Isolation) != sql.LevelReadCommitted {
		return nil, errors.New("scoped writes require READ COMMITTED")
	}
	if err := c.borrow(ctx, slot); err != nil {
		return nil, err
	}
	if c.readOnly {
		opts.ReadOnly = true
		if sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
			opts.Isolation = driver.IsolationLevel(sql.LevelRepeatableRead)
		}
	} else if !c.rowWrites && sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
		// The writer lock is taken after BEGIN, so each statement must see what the
		// previous holder committed: READ COMMITTED, whatever the server's default is.
		// Row writers have no schema lock and retain their requested/server isolation.
		opts.Isolation = driver.IsolationLevel(sql.LevelReadCommitted)
	}
	tx, err := c.inner.BeginTx(ctx, opts)
	if err != nil {
		c.freeSlot()
		return nil, err
	}
	var mark string
	if !opts.ReadOnly && !c.rowWrites {
		if settled(ctx) {
			mark = NewMark()
		}
		if err := c.lock(ctx, mark); err != nil {
			_ = tx.Rollback()
			c.freeSlot()
			return nil, err
		}
	}
	c.inTx = true
	return &txn{tx: tx, c: c, mark: mark, began: time.Now()}, nil
}

type txn struct {
	tx    driver.Tx
	c     *conn
	mark  string // left by a Settled transaction
	began time.Time
}

func (t *txn) Commit() error {
	t.c.inTx = false
	defer t.c.freeSlot()
	if t.mark != "" && stale(t.began) {
		t.mark = NewMark()
		if _, err := t.c.inner.ExecContext(context.Background(), leaveMark, []driver.NamedValue{{Ordinal: 1, Value: t.mark}}); err != nil {
			_ = t.tx.Rollback() // no COMMIT was sent, so there is nothing to ask
			return err
		}
	}
	return t.c.settle(t.tx.Commit(), t.mark)
}

func (t *txn) Rollback() error {
	t.c.inTx = false
	defer t.c.freeSlot()
	return t.tx.Rollback()
}

// autoWrap reports whether a statement must run in its own locked transaction: a write
// outside a transaction on a read-write pool.
func (c *conn) autoWrap(ctx context.Context, query string) bool {
	if atomic, _ := ctx.Value(atomicWriteKey{}).(bool); atomic && c.atomic {
		return false
	}
	return !c.inTx && !c.readOnly && !c.rowWrites && !IsRead(query)
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.dirty = true
	if c.owed != "" {
		if err := c.start(ctx); err != nil {
			return nil, err
		}
	}
	if err := c.borrow(ctx, false); err != nil {
		return nil, err
	}
	run := func() (driver.Result, error) {
		if ctx.Value(largeArgsKey{}) != nil {
			return c.execLarge(ctx, Translate(query), args)
		}
		return c.inner.ExecContext(ctx, Translate(query), args)
	}
	if stmts, params := Split(query); len(args) > 0 && len(stmts) > 1 && c.inTx && dataOnly(stmts) {
		run = func() (driver.Result, error) { return c.execBatch(ctx, stmts, params, args) }
	} else if len(args) > 0 && len(stmts) > 1 {
		run = func() (driver.Result, error) {
			var res driver.Result
			for i, q := range stmts {
				part := args[:params[i]]
				args = args[params[i]:]
				for j := range part {
					part[j].Ordinal = j + 1
				}
				var err error
				if res, err = c.inner.ExecContext(ctx, Translate(q), part); err != nil {
					return nil, err
				}
			}
			return res, nil
		}
	}
	if !c.autoWrap(ctx, query) {
		return run()
	}
	tx, err := c.beginTx(ctx, driver.TxOptions{}, false)
	if err != nil {
		return nil, err
	}
	res, err := run()
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return res, tx.Commit()
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.inTx && len(args) == 0 && strings.Contains(query, ";") {
		if stmts, _ := Split(query); len(stmts) > 1 {
			if c.owed != "" {
				if err := c.start(ctx); err != nil {
					return nil, err
				}
			}
			return c.queryBatch(ctx, stmts)
		}
	}
	query = Translate(query)
	if c.owed != "" {
		return c.startWith(ctx, query, args)
	}
	atomic, _ := ctx.Value(atomicWriteKey{}).(bool)
	single := !atomic && (c.inner == nil || c.unscoped) && !c.dirty && !c.inTx && IsRead(query) && isCleanReadQuery(query)
	if single {
		if err := c.take(ctx, false, true); err != nil {
			return nil, err
		}
		r, done, err := c.oneTrip(ctx, query, args)
		if err != nil {
			c.dirty = true
			return nil, err
		}
		if done {
			return &cleanReadRows{Rows: r, c: c}, nil
		}
	}
	if err := c.borrow(ctx, false); err != nil {
		return nil, err
	}
	if !c.autoWrap(ctx, query) {
		clean := !c.dirty && !c.inTx && !c.atomic && isCleanReadQuery(query)
		if !clean {
			c.dirty = true
		}
		r, err := c.inner.QueryContext(ctx, query, args)
		if err != nil {
			c.dirty = true
			return nil, err
		}
		if clean {
			if single {
				c.noteOneTrip(query, r)
			}
			return &cleanReadRows{Rows: r, c: c}, nil
		}
		return r, nil
	}
	c.dirty = true
	tx, err := c.beginTx(ctx, driver.TxOptions{}, false)
	if err != nil {
		return nil, err
	}
	r, err := c.inner.QueryContext(ctx, query, args)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return &wrappedRows{Rows: r, tx: tx}, nil
}

// cleanReadRows marks its borrow dirty if streaming or closing rows returns any error,
// so AfterRelease falls back to full resetSQL.
type cleanReadRows struct {
	driver.Rows
	c *conn
}

func (r *cleanReadRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil && err != io.EOF {
		r.c.dirty = true
	}
	return err
}

func (r *cleanReadRows) Close() error {
	err := r.Rows.Close()
	if err != nil {
		r.c.dirty = true
	}
	return err
}

// isCleanReadQuery reports whether q is a single SELECT without the obvious ways to change the
// session (advisory locks, set_config, SELECT INTO), so that oneTrip may take it. What a function
// in it does is not to be seen here: the full reset follows every read.
func isCleanReadQuery(q string) bool {
	stmts, _ := Split(q)
	if len(stmts) != 1 {
		return false
	}
	s := stmts[0]
	for {
		s = strings.TrimLeft(s, " \t\r\n(")
		switch {
		case strings.HasPrefix(s, "--"):
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = s[i:]
				continue
			}
			return false
		case strings.HasPrefix(s, "/*"):
			if i := strings.Index(s, "*/"); i >= 0 {
				s = s[i+2:]
				continue
			}
			return false
		}
		break
	}
	j := 0
	for j < len(s) && isWordByte(s[j]) {
		j++
	}
	if !strings.EqualFold(s[:j], "SELECT") {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "advisory") || strings.Contains(lower, "set_config") || containsWord(lower, "into") {
		return false
	}
	return true
}

func containsWord(s, word string) bool {
	for start := 0; start < len(s); {
		i := strings.Index(s[start:], word)
		if i < 0 {
			return false
		}
		pos := start + i
		end := pos + len(word)
		beforeOK := pos == 0 || !isWordByte(s[pos-1])
		afterOK := end == len(s) || !isWordByte(s[end])
		if beforeOK && afterOK {
			return true
		}
		start = pos + 1
	}
	return false
}

// wrappedRows ends the transaction of an auto-wrapped write that returns rows (UPDATE ...
// RETURNING): commit when the rows run out, or at Close if the caller stopped early with
// no error; roll back on any error. A failed commit is reported by Next, so rows.Err and
// QueryRow's Scan see it.
type wrappedRows struct {
	driver.Rows
	tx   driver.Tx
	done bool
}

func (r *wrappedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	switch {
	case err == nil || r.done:
	case err == io.EOF:
		r.done = true
		if cerr := r.tx.Commit(); cerr != nil {
			return cerr
		}
	default:
		r.done = true
		_ = r.tx.Rollback()
	}
	return err
}

func (r *wrappedRows) Close() error {
	err := r.Rows.Close()
	if !r.done {
		r.done = true
		if err != nil {
			_ = r.tx.Rollback()
			return err
		}
		return r.tx.Commit()
	}
	return err
}

// Ping fails on a server that cannot take writes, so readiness fails while the database
// is a read-only standby and the pool reconnects to the new primary afterwards.
func (c *conn) Ping(ctx context.Context) error {
	if err := c.borrow(ctx, false); err != nil {
		c.dirty = true
		return err
	}
	if err := c.inner.Ping(ctx); err != nil {
		c.dirty = true
		return err
	}
	if c.readOnly {
		return nil
	}
	var ro string
	if err := c.inner.Conn().QueryRow(ctx, "SHOW transaction_read_only").Scan(&ro); err != nil || ro == "on" {
		c.dirty = true
		// Closed, so the pool destroys it rather than lending a standby's connection again.
		_ = c.inner.Conn().Close(ctx)
		return driver.ErrBadConn
	}
	return nil
}

func (c *conn) ResetSession(ctx context.Context) error {
	if c.inner == nil {
		return nil
	}
	return c.inner.ResetSession(ctx)
}

func (c *conn) IsValid() bool { return c.inner == nil || !c.inner.Conn().IsClosed() }

// CheckNamedValue passes every argument to pgx unchanged, as pgx's own driver does, except
// a bool: SQLite stores it as 1 or 0 and the store's flags are BIGINT columns, so it binds
// to a bigint parameter as 1 or 0 and to a boolean one (CASE WHEN ?) as itself.
func (c *conn) CheckNamedValue(nv *driver.NamedValue) error {
	if b, ok := nv.Value.(bool); ok {
		nv.Value = sqliteBool(b)
		return nil
	}
	return nil // pgx takes every other value as it is (stdlib.Conn.CheckNamedValue)
}

type sqliteBool bool

func (b sqliteBool) BoolValue() (pgtype.Bool, error) {
	return pgtype.Bool{Bool: bool(b), Valid: true}, nil
}

func (b sqliteBool) Int64Value() (pgtype.Int8, error) {
	if b {
		return pgtype.Int8{Int64: 1, Valid: true}, nil
	}
	return pgtype.Int8{Valid: true}, nil
}

type stmt struct {
	c     *conn
	query string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), named(args))
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), named(args))
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.c.ExecContext(ctx, s.query, args)
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.QueryContext(ctx, s.query, args)
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
