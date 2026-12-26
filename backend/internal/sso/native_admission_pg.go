package sso

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const pgAdmitSlotWait = 10 * time.Second

var pgAdmitSlotPool struct {
	sync.Mutex
	byDSN map[string]*dbbackend.Slots
}

// pgAdmitSlots bounds concurrent transactional-fence admissions to at most
// PoolSize/4 (strictly half of pgdialect's PoolSize/2 txSlots). That leaves at
// least PoolSize/4 txSlots always free for an exclusive fence holder (such as
// ApplyDirectoryUser) on the same process, preventing txSlot/fence AB-BA deadlocks.
func pgAdmitSlots(poolSize func() (int, error)) (*dbbackend.Slots, error) {
	key := dbbackend.Describe()
	pgAdmitSlotPool.Lock()
	defer pgAdmitSlotPool.Unlock()
	if s := pgAdmitSlotPool.byDSN[key]; s != nil {
		return s, nil
	}
	size, err := poolSize()
	if err != nil {
		return nil, err
	}
	s := dbbackend.NewSlots(size / 4)
	if pgAdmitSlotPool.byDSN == nil {
		pgAdmitSlotPool.byDSN = map[string]*dbbackend.Slots{}
	}
	pgAdmitSlotPool.byDSN[key] = s
	return s, nil
}

func validPGSchemaName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

type pgAdmitRootMeta struct {
	absStateRoot string
	volPath      string
	authPath     string
	volSchema    string
	authSchema   string
	fenceKey     int64
	fenceKind    string
	volAuthQ     string
}

var pgAdmitRootCache sync.Map // key: DSN|configDir|stateRoot -> *pgAdmitRootMeta

func getPGAdmitRootMeta(configDir, stateRoot string) (*pgAdmitRootMeta, time.Duration, error) {
	absStateRoot, err := filepath.Abs(stateRoot)
	if err != nil {
		return nil, 0, err
	}
	fenceKey, fenceWait, fenceKind, err := state.FenceKey64(absStateRoot, vol.FenceSSOLifecycle)
	if err != nil {
		return nil, 0, err
	}
	cacheKey := dbbackend.Describe() + "|" + configDir + "|" + absStateRoot
	if v, ok := pgAdmitRootCache.Load(cacheKey); ok {
		m := v.(*pgAdmitRootMeta)
		if m.fenceKey == fenceKey {
			return m, fenceWait, nil
		}
	}
	volPath := filepath.Join(absStateRoot, volumes.File)
	authPath := filepath.Join(configDir, NativeAuthorityFile)
	volSchema, _, err := dbbackend.SchemaName(volPath)
	if err != nil || !validPGSchemaName(volSchema) {
		return nil, 0, err
	}
	authSchema, _, err := dbbackend.SchemaName(authPath)
	if err != nil || !validPGSchemaName(authSchema) {
		return nil, 0, err
	}
	volAuthQ := `SELECT
 ua.id, ua.username, ua.issuer, ua.subject, ua.record,
 EXISTS(SELECT 1 FROM "` + volSchema + `".documents WHERE root = 'state' AND path = $1),
 (SELECT body FROM "` + volSchema + `".documents WHERE root = 'config' AND path = $2),
 pd.body, pd.owner, pk.wrapped,
 (SELECT value FROM "` + authSchema + `".meta WHERE key = 'initialized'),
 d.*,
 a.revision, a.digest, a.desired_active, a.status, a.failure, a.primary_mailbox, a.legacy_mixed_use,
 m.kind, m.issuer, m.subject, m.state_root, m.message_bytes, m.payload_bytes, m.records, m.source,
 (SELECT address FROM "` + authSchema + `".addresses WHERE mailbox = a.primary_mailbox AND kind = 'primary' LIMIT 1)
FROM "` + volSchema + `".accounts ua
LEFT JOIN "` + volSchema + `".documents pd ON pd.root = 'state' AND pd.path = $3
LEFT JOIN "` + volSchema + `".doc_keys pk ON pk.org_id = COALESCE(convert_from(ua.record, 'UTF8')::jsonb->>'orgId', '')
LEFT JOIN LATERAL (SELECT * FROM "` + authSchema + `".directory WHERE issuer = $4 AND subject = ua.subject LIMIT 1) d ON true
LEFT JOIN LATERAL (SELECT * FROM "` + authSchema + `".accounts WHERE issuer = $4 AND subject = ua.subject LIMIT 1) a ON true
LEFT JOIN "` + authSchema + `".mailboxes m ON m.id = a.primary_mailbox
WHERE ua.id = $5`
	m := &pgAdmitRootMeta{
		absStateRoot: absStateRoot,
		volPath:      volPath,
		authPath:     authPath,
		volSchema:    volSchema,
		authSchema:   authSchema,
		fenceKey:     fenceKey,
		fenceKind:    fenceKind,
		volAuthQ:     volAuthQ,
	}
	pgAdmitRootCache.Store(cacheKey, m)
	return m, fenceWait, nil
}

// pgUserSubCache caches the immutable userID -> SSOSub binding solely to select
// the per-subject shared advisory lock key; every admission verifies the live
// account row's SSOSub inside the transaction and falls back on any mismatch.
var pgUserSubCache sync.Map // key: DSN|absStateRoot|userID -> subject string

func rememberPGUserSubject(stateRoot, userID, subject string) {
	if !dbbackend.Postgres() || userID == "" || subject == "" {
		return
	}
	abs, err := filepath.Abs(stateRoot)
	if err != nil {
		return
	}
	pgUserSubCache.Store(dbbackend.Describe()+"|"+abs+"|"+userID, subject)
}

func lookupPGUserSubject(absStateRoot, userID string) (string, bool) {
	v, ok := pgUserSubCache.Load(dbbackend.Describe() + "|" + absStateRoot + "|" + userID)
	if !ok {
		return "", false
	}
	sub, _ := v.(string)
	return sub, sub != ""
}

// pgDomainsCache caches the parsed NativeDomainSet keyed by the exact live
// bytes read from PostgreSQL, matching mailbox.Prepared's p.raw pattern: any
// change in live bytes immediately re-parses without staleness.
var pgDomainsCache struct {
	mu  sync.RWMutex
	raw []byte
	set NativeDomainSet
}

func decodeNativeDomainSetCached(body []byte) (NativeDomainSet, error) {
	if len(body) == 0 {
		return decodeNativeDomainSetBytes(body)
	}
	pgDomainsCache.mu.RLock()
	if len(pgDomainsCache.raw) > 0 && bytes.Equal(pgDomainsCache.raw, body) {
		set := pgDomainsCache.set
		pgDomainsCache.mu.RUnlock()
		return set, nil
	}
	pgDomainsCache.mu.RUnlock()
	set, err := decodeNativeDomainSetBytes(body)
	if err != nil {
		return set, err
	}
	pgDomainsCache.mu.Lock()
	pgDomainsCache.raw = bytes.Clone(body)
	pgDomainsCache.set = set
	pgDomainsCache.mu.Unlock()
	return set, nil
}

// admitOpenMailboxTablePG executes primary-mailbox admission in PostgreSQL
// table mode inside a single READ COMMITTED READ ONLY transaction holding
// pg_advisory_xact_lock_shared(fence:sso-lifecycle) and
// pg_advisory_xact_lock_shared(fence:sso-subject:<issuer>:<subject>) through
// snapshot loading AND full authorization validation before ROLLBACK. All
// constant-SQL checks (BEGIN, lock_timeout, shared fences, catalog
// verification, combined account + volumes + authority read, and pg_class
// 19-table check) are pipelined in one prepared pgx.Batch, followed by the
// per-schema simple-protocol content check, in-transaction validation of the
// loaded snapshot, and ROLLBACK (zero per-user prepared statements and zero
// session-state mutation).
func (s *LifecycleStore) admitOpenMailboxTablePG(ctx context.Context, stateRoot, issuer, userID, mailboxID string) (NativeAssignment, bool, error) {
	if !dbbackend.Postgres() || s.offline || !s.tableV3.Load() || mailboxID != userID || issuer == "" || !fsutil.SafePathComponent(userID) || state.HasHeldFence(ctx) {
		return NativeAssignment{}, false, nil
	}
	configDir := filepath.Dir(s.path)
	rootMeta, fenceWait, err := getPGAdmitRootMeta(configDir, stateRoot)
	if err != nil || rootMeta == nil {
		return NativeAssignment{}, false, nil
	}
	absStateRoot := rootMeta.absStateRoot
	expectedSub, hasSub := lookupPGUserSubject(absStateRoot, userID)
	if !hasSub {
		return NativeAssignment{}, false, nil
	}
	fenceKey := rootMeta.fenceKey
	fenceKind := rootMeta.fenceKind
	subFenceKey, _, subFenceKind, err := state.FenceKey64(absStateRoot, vol.FenceSSOSubjectName(issuer, expectedSub))
	if err != nil {
		return NativeAssignment{}, false, nil
	}
	volAuthQ := rootMeta.volAuthQ
	prepRelPath := filepath.Join("users", userID, "native-mailbox.json")
	prepDoc := vol.OpenDocument(filepath.Join(absStateRoot, prepRelPath))
	if !prepDoc.IsTable() {
		return NativeAssignment{}, false, nil
	}

	userStatePath := filepath.Join(absStateRoot, "users", userID, "state.db")
	userMailPath := filepath.Join(absStateRoot, "users", userID, "mailbox", "mailbox.db")
	catCheck, computed := dbbackend.NewCatalogCheck(map[string]string{
		rootMeta.volPath:  volumes.Kind,
		rootMeta.authPath: "",
		userStatePath:     state.Kind,
		userMailPath:      mailbox.Kind,
	})
	stateSchema := computed[userStatePath]
	mailSchema := computed[userMailPath]
	contentSQL, okContent := mailbox.PreparedPGContentSQL(stateSchema, mailSchema)
	if !okContent {
		return NativeAssignment{}, false, nil
	}

	slots, err := pgAdmitSlots(dbbackend.StorePoolSize)
	if err != nil {
		return NativeAssignment{}, true, err
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, pgAdmitSlotWait)
	freeSlot, err := slots.Take(waitCtx)
	cancelWait()
	if err != nil {
		if ctx.Err() == nil {
			dbbackend.MarkBusy(ctx)
			return NativeAssignment{}, true, fmt.Errorf("%w: %s", state.ErrFenceWait, fenceKind)
		}
		return NativeAssignment{}, true, err
	}
	defer freeSlot()

	var (
		fallback       bool
		admitted       NativeAssignment
		catRows        []dbbackend.CatalogRow
		accountFound   bool
		accID, accName string
		accIssuer      sql.NullString
		accSub         sql.NullString
		accRecord      []byte
		restoreHold    bool
		domainsBody    []byte
		prepBody       []byte
		prepOwner      sql.NullString
		prepWrapped    []byte
		authInitVal    string
		authVals       []any
		prepCheck      mailbox.PreparedPGCheck
		prepRowFound   bool
	)

	pauseHook := admitAfterSnapshotHook
	validatedHook := admitAfterValidationHook
	fenceHook := admitFenceHook

	err = dbbackend.WithCleanReadOnlyPGX(ctx, func(ctx context.Context, c *pgx.Conn) (bool, error) {
		var b pgx.Batch
		b.Queue(`BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY`)
		b.Queue(`SELECT set_config('lock_timeout', $1, true)`, fmt.Sprintf("%dms", fenceWait.Milliseconds()))
		b.Queue(`SELECT pg_advisory_xact_lock_shared($1), pg_advisory_xact_lock_shared($2)`, fenceKey, subFenceKey)
		b.Queue(`SELECT path, schema, kind FROM kypost_catalog.stores WHERE path = ANY($1)`, catCheck.QueryPaths)
		b.Queue(volAuthQ, NativeRestoreHoldFile, NativeDomainsFile, filepath.ToSlash(prepRelPath), issuer, userID)
		b.Queue(mailbox.PreparedPGTablesSQL, stateSchema, mailSchema)

		wait, cancel := context.WithTimeout(ctx, fenceWait)
		defer cancel()
		br := c.SendBatch(wait, &b)
		closed := false
		closeBatch := func() error {
			if closed {
				return nil
			}
			closed = true
			return br.Close()
		}
		inTx := false
		fenceAcquired := false
		endTx := func() error {
			if !inTx {
				return nil
			}
			inTx = false
			if fenceAcquired && fenceHook != nil {
				fenceHook(true)
			}
			_, rerr := c.Exec(ctx, `ROLLBACK`, pgx.QueryExecModeSimpleProtocol)
			return rerr
		}
		defer func() {
			_ = closeBatch()
			_ = endTx()
		}()

		// 1. BEGIN
		if _, err := br.Exec(); err != nil {
			return false, err
		}
		inTx = true
		// 2. SET LOCAL lock_timeout
		if _, err := br.Exec(); err != nil {
			return false, mapFenceBatchErr(ctx, wait, fenceKind, err)
		}
		// 3. pg_advisory_xact_lock_shared (sso-lifecycle + sso-subject)
		if _, err := br.Exec(); err != nil {
			return false, mapFenceBatchErr(ctx, wait, subFenceKind, err)
		}
		fenceAcquired = true
		if fenceHook != nil {
			fenceHook(false)
		}

		// 4. kypost_catalog.stores
		rows, err := br.Query()
		if err != nil {
			fallback = true
			return false, nil
		}
		for rows.Next() {
			var r dbbackend.CatalogRow
			if serr := rows.Scan(&r.Path, &r.Schema, &r.Kind); serr != nil {
				rows.Close()
				return false, serr
			}
			catRows = append(catRows, r)
		}
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			return false, rerr
		}
		rows.Close()
		if !catCheck.Verify(catRows) {
			fallback = true
			return false, nil
		}

		// 5. Combined volumes.db + native-authority.db row (10 + 1 + 24 = 35 cols)
		varows, err := br.Query()
		if err != nil {
			return false, err
		}
		if varows.Next() {
			vals, verr := varows.Values()
			if verr != nil {
				varows.Close()
				return false, verr
			}
			if len(vals) != 35 {
				varows.Close()
				return false, ErrNativeProvisioning
			}
			accountFound = true
			accID, _ = vals[0].(string)
			accName, _ = vals[1].(string)
			if v, ok := vals[2].(string); ok {
				accIssuer = sql.NullString{String: v, Valid: true}
			}
			if v, ok := vals[3].(string); ok {
				accSub = sql.NullString{String: v, Valid: true}
			}
			accRecord, _ = vals[4].([]byte)
			restoreHold, _ = vals[5].(bool)
			domainsBody, _ = vals[6].([]byte)
			prepBody, _ = vals[7].([]byte)
			if v, ok := vals[8].(string); ok {
				prepOwner = sql.NullString{String: v, Valid: true}
			}
			prepWrapped, _ = vals[9].([]byte)
			authInitVal, _ = vals[10].(string)
			authVals = vals[11:35]
		}
		if verr := varows.Err(); verr != nil {
			varows.Close()
			return false, verr
		}
		varows.Close()

		// 6. pg_class 10 state + 9 mailbox tables
		if err := br.QueryRow().Scan(&prepCheck.StateTables, &prepCheck.MailTables); err != nil {
			return false, err
		}
		if err := closeBatch(); err != nil {
			return false, err
		}

		// 7. Per-schema user content check while keeping the transaction and its
		// shared advisory fences (sso-lifecycle, sso-subject) held until all
		// authorization validation completes below.
		txAborted := false
		if accountFound && prepCheck.StateTables == 10 && prepCheck.MailTables == 9 {
			dbbackend.NoteConnSchema(c, stateSchema)
			dbbackend.NoteConnSchema(c, mailSchema)
			mrr := c.PgConn().Exec(ctx, contentSQL)
			res, rerr := mrr.ReadAll()
			if rerr != nil {
				var pgErr *pgconn.PgError
				if errors.As(rerr, &pgErr) && pgErr.Code == "42P01" {
					prepRowFound = false
					txAborted = true
				} else {
					return false, rerr
				}
			} else {
				if len(res) < 1 {
					return false, ErrNativeProvisioning
				}
				r0 := res[0]
				if r0.Err != nil {
					var pgErr *pgconn.PgError
					if errors.As(r0.Err, &pgErr) && pgErr.Code == "42P01" {
						prepRowFound = false
						txAborted = true
					} else {
						return false, r0.Err
					}
				} else if len(r0.Rows) >= 1 {
					if err := scanPreparedSimpleRow(r0.Rows[0], len(r0.Rows), &prepCheck); err != nil {
						return false, err
					}
					prepRowFound = true
				}
			}
		}

		// 8. Validate the loaded account, directory, domain, and prepared-mailbox
		// snapshot INSIDE the fenced transaction before releasing the shared locks.
		if !accountFound {
			return false, users.ErrNotFound
		}
		u, err := users.DecodeAccountRow(accID, accName, accIssuer, accSub, accRecord)
		if err != nil {
			return false, err
		}
		if u.SSOSub != expectedSub {
			// Subject hint did not match live account row: fail closed and retry
			// through the full fallback path with the live subject.
			if u.SSOSub != "" {
				rememberPGUserSubject(absStateRoot, u.ID, u.SSOSub)
			}
			fallback = true
			if err := endTx(); err != nil {
				return false, err
			}
			return !txAborted, nil
		}
		if u.NativeMailboxIssuer != issuer || u.NativeMailboxSource == "" || !u.Active || u.SSOLinkRevoked() {
			return false, ErrNativeProvisioning
		}
		if len(authVals) != 24 {
			return false, ErrNativeProvisioning
		}
		stx := &sqliteTx{
			postgres: true,
			meta:     authorityRows{},
			pre:      &subjectRows{issuer: issuer, subject: u.SSOSub},
		}
		if authInitVal != "" {
			stx.meta.add("meta", "initialized", authInitVal)
		}
		if authVals[0] != nil {
			stx.pre.dir = authVals[0:8]
		}
		if authVals[8] != nil {
			stx.pre.account = authVals[8:24]
		}
		snap, err := readAdmissionSnapshot(stx, issuer, u, mailboxID)
		if err != nil {
			return false, err
		}
		if pauseHook != nil {
			pauseHook()
		}
		if restoreHold {
			return false, ErrNativeRestoreHold
		}
		if u.SSOSub == "" {
			return false, ErrNativeProvisioning
		}
		a := snap.acct
		if !snap.acctOK || a.Owner != (mailbox.Owner{Issuer: u.NativeMailboxIssuer, Subject: u.SSOSub, Mailbox: u.ID}) || a.Source != u.NativeMailboxSource || a.StateRoot != absStateRoot {
			return false, ErrNativeProvisioning
		}
		if !prepRowFound || !prepOwner.Valid || prepOwner.String != u.ID || len(prepBody) == 0 {
			return false, mailbox.ErrPreparation
		}
		rawPrepDoc, err := prepDoc.OpenTableUserBytes(prepBody, prepWrapped, u.ID, u.OrgID)
		if err != nil {
			return false, mailbox.ErrPreparation
		}
		source, err := mailbox.ValidatePreparedPGResult(rawPrepDoc, prepCheck, a.Owner, a.Address, a.Limits)
		if err != nil {
			return false, err
		}
		if source != a.Source {
			return false, ErrNativeProvisioning
		}
		if snap.role == users.RoleAdmin && !a.LegacyMixedUse {
			return false, ErrNativeAdministrator
		}
		domains, err := decodeNativeDomainSetCached(domainsBody)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrNativeUnavailable, err)
		}
		domain := AddressDomain(a.Address)
		if _, configured := domains.Domains[domain]; domains.Issuer != issuer || !configured {
			return false, ErrNativeProvisioning
		}
		address, err := nativePrimary(*snap.dir.Resource, domain, u.OrgID != "")
		if err != nil || address != a.Address || a.Revision > snap.dir.Revision {
			return false, ErrNativeProvisioning
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if validatedHook != nil {
			validatedHook()
		}
		admitted = a
		if err := endTx(); err != nil {
			return false, err
		}
		return !txAborted, nil
	})
	if fallback {
		return NativeAssignment{}, false, nil
	}
	if err != nil {
		return NativeAssignment{}, true, err
	}
	return admitted, true, nil
}

func scanPreparedSimpleRow(row [][]byte, rowCount int, dst *mailbox.PreparedPGCheck) error {
	if len(row) != 10 {
		return mailbox.ErrPreparation
	}
	if row[0] != nil {
		dst.Source = string(row[0])
	}
	dst.StoredOwner = mailbox.Owner{
		Issuer:  string(row[1]),
		Subject: string(row[2]),
		Mailbox: string(row[3]),
	}
	mb, err := strconv.ParseInt(string(row[4]), 10, 64)
	if err != nil {
		return mailbox.ErrPreparation
	}
	pb, err := strconv.ParseInt(string(row[5]), 10, 64)
	if err != nil {
		return mailbox.ErrPreparation
	}
	rec, err := strconv.Atoi(string(row[6]))
	if err != nil {
		return mailbox.ErrPreparation
	}
	dst.StoredLimits = mailbox.Limits{MessageBytes: mb, PayloadBytes: pb, Records: rec}
	dst.Namespace = string(row[7])
	if row[8] == nil || row[9] == nil {
		return mailbox.ErrPreparation
	}
	rgID, err := strconv.Atoi(string(row[8]))
	if err != nil {
		return mailbox.ErrPreparation
	}
	dst.RefCount = rowCount
	dst.RefID = rgID
	dst.RefToken = string(row[9])
	return nil
}

func mapFenceBatchErr(ctx, wait context.Context, kind string, err error) error {
	var pg *pgconn.PgError
	if wait.Err() != nil && ctx.Err() == nil || errors.As(err, &pg) && (pg.Code == "55P03" || pg.Code == "40P01") {
		dbbackend.MarkBusy(ctx)
		return fmt.Errorf("%w: %s", state.ErrFenceWait, kind)
	}
	return err
}
