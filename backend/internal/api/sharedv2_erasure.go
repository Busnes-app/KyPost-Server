package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Erasing mail on the shared_v2 layout (database redesign, purge row #7). The purge runner
// (runPurges) ends the access and the receiving of a purge, and then waits: only the daemon has
// the database role that may erase, and that role needs an order signed by KyIdentity, which
// signs only what it recorded as erased itself. The database makes the list of what goes,
// KyIdentity signs its hash, and the database makes the list again and compares. Then the
// daemon erases the rows, the ledger's addresses and the bucket's objects. The purge runner
// looks at the bucket itself, goes on with the rest and the final check and marks the purge
// done; then the daemon looks at the bucket for another hour and forgets the objects' names.
// It looks again every day until the backups have expired: no lock holds back an upload, and a
// process that stops right after one can't take the object back.
//
// Every step is safe to repeat, and org_purges.state says how far it got, so an erasure
// interrupted anywhere goes on at the next pass. An order that ran out before the database
// took it leaves nothing behind; the next pass asks for another.

// Eraser is the daemon's side of it.
type Eraser struct {
	DB      *sql.DB // tenancy
	SSO     *sso.Store
	Ledger  *sso.LifecycleStore
	Objects *vol.Object
	Cells   []string
	Audit   func(action, actor, target, outcome string, details map[string]any) error
	Logger  *logging.Logger

	refused map[tenancy.PurgeScope]refusedErasure
	noted   map[tenancy.PurgeScope]bool // whose recorded order this process has audited
	looked  map[tenancy.PurgeScope]time.Time
}

// refusedErasure is the last failure to get an order for a scope.
type refusedErasure struct {
	reason string    // audited, so that a repeat is not
	until  time.Time // KyIdentity said no: not asked again before
}

const (
	erasureInterval = time.Minute
	// refusalInterval: KyIdentity audits every refusal and alerts its staff, and only a person
	// can settle one.
	refusalInterval = time.Hour
	// settleTime is how long after the runner finished an upload may still end: far longer than
	// the object client's time limit. lookInterval catches what a stopped process sends later.
	settleTime   = time.Hour
	lookInterval = 24 * time.Hour
)

// Run erases what is due until ctx ends. It returns on today's layout.
func (e *Eraser) Run(ctx context.Context) {
	if e.DB == nil {
		return
	}
	t := time.NewTicker(erasureInterval)
	defer t.Stop()
	for {
		shared, err := dbbackend.ServesShared(ctx)
		if err == nil && !shared {
			return
		}
		if err == nil {
			err = e.pass(ctx, time.Now())
		}
		if err != nil && ctx.Err() == nil {
			// The error can name an org or a mailbox; the audit entry has the org.
			e.Logger.Error("an erasure did not finish; it is tried again in a minute", "error", erasureReason(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Eraser) pass(ctx context.Context, now time.Time) error {
	live, err := tenancy.UnerasedPurges(ctx, e.DB)
	if err != nil {
		return err
	}
	expired, err := tenancy.UnexpiredPurges(ctx, e.DB, now, true)
	if err != nil {
		return err
	}
	waiting, err := tenancy.UnexpiredPurges(ctx, e.DB, now, false)
	if err != nil {
		return err
	}
	var errs []error
	for _, scope := range waiting {
		if now.Sub(e.looked[scope]) >= lookInterval {
			_, err := e.lookAgain(ctx, scope, now)
			errs = append(errs, err)
		}
	}
	if len(live)+len(expired) == 0 {
		return errors.Join(errs...)
	}
	conn, err := dbbackend.PurgeConn(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	for _, scope := range live {
		errs = append(errs, e.erase(ctx, conn, scope, now))
	}
	for _, scope := range expired {
		late, err := e.lookAgain(ctx, scope, now)
		if err == nil && !late {
			err = advancePurge(ctx, conn, scope, tenancy.BackupsExpired)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// lookAgain deletes the objects of a finished purge that came since. If there were any, late,
// its backups expire later, and the next pass looks once more.
func (e *Eraser) lookAgain(ctx context.Context, scope tenancy.PurgeScope, now time.Time) (late bool, err error) {
	snap, err := tenancy.PurgeMembers(ctx, e.DB, scope)
	if err == nil {
		late, err = e.sweepLate(ctx, scope, snap, now)
	}
	if err == nil && !late {
		if e.looked == nil {
			e.looked = map[tenancy.PurgeScope]time.Time{}
		}
		e.looked[scope] = now
	}
	return late, err
}

// sweepLate is sweepObjects for a purge that the runner has finished.
func (e *Eraser) sweepLate(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot, now time.Time) (late bool, err error) {
	err = sweepObjects(ctx, e.Objects, e.Cells, scope, snap, func() error {
		if late {
			return nil
		}
		late = true
		return tenancy.ObjectsFoundLate(ctx, e.DB, scope, now)
	})
	return late, err
}

// erase does the daemon's part of one purge. It looks at the bucket again at every pass until
// settleTime after the runner has finished: a write that was under way can bring an object.
func (e *Eraser) erase(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope, now time.Time) error {
	at, err := tenancy.ReadSharedPurge(ctx, e.DB, scope)
	if err != nil || at.Step < 2 {
		return err // the runner has not ended access and receiving yet
	}
	if at.Order == nil {
		if now.Before(e.refused[scope].until) {
			return nil
		}
		if at.Order, err = e.authorize(ctx, conn, scope, now); err != nil {
			return err
		}
	}
	snap, err := tenancy.PurgeMembers(ctx, e.DB, scope)
	if err != nil {
		return err
	}
	if at.State == tenancy.AdmissionBlocked {
		// Before the first row goes, also when the process that recorded the order stopped there.
		if !e.noted[scope] {
			if err := e.Audit("tenancy.purge_order", "system", "org:"+scope.Org, "verified", map[string]any{"order": hex.EncodeToString(at.Order)}); err != nil {
				return err
			}
			if e.noted == nil {
				e.noted = map[tenancy.PurgeScope]bool{}
			}
			e.noted[scope] = true
		}
		rows, err := eraseRows(ctx, conn, scope, snap)
		if err != nil {
			return err
		}
		n, err := e.eraseLedger(ctx, conn, scope, snap)
		if err != nil {
			return err
		}
		if err := e.Audit("tenancy.purge_rows", "system", "org:"+scope.Org, "verified", purgeDetails(scope, snap, at.Order, map[string]any{"rows": rows + n})); err != nil {
			return err
		}
		if err := advancePurge(ctx, conn, scope, tenancy.RowsRemoved); err != nil {
			return err
		}
	}
	if at.DoneAt == 0 {
		return sweepObjects(ctx, e.Objects, e.Cells, scope, snap, nil)
	}
	late, err := e.sweepLate(ctx, scope, snap, now)
	if err != nil || late || now.Before(time.Unix(at.DoneAt, 0).Add(settleTime)) {
		return err // after a late object, the next pass looks once more
	}
	if err := e.Audit("tenancy.purge_storage", "system", "org:"+scope.Org, "verified", purgeDetails(scope, snap, at.Order, nil)); err != nil {
		return err
	}
	return advancePurge(ctx, conn, scope, tenancy.ObjectsDeleted)
}

// purgeDetails is what the audit log keeps of an erasure: counts and the order's hash.
func purgeDetails(scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot, order []byte, more map[string]any) map[string]any {
	details := map[string]any{"scope": "org", "accounts": len(snap.Users), "mailboxes": len(snap.Mailboxes), "subjects": len(snap.Subjects)}
	if scope.Subject != "" {
		details["scope"] = "member"
	}
	if order != nil {
		details["order"] = hex.EncodeToString(order)
	}
	for k, v := range more {
		details[k] = v
	}
	return details
}

func advancePurge(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope, state string) error {
	_, err := conn.Exec(ctx, `SELECT kypost_tenancy.sys_advance_purge($1, $2, $3)`, scope.Org, scope.Subject, state)
	return err
}

// eraseRows erases the mail and the mailbox state of every entry.
func eraseRows(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) (total int64, err error) {
	run := func(query, id string) {
		var n int64
		if err == nil {
			err = conn.QueryRow(ctx, query, scope.Org, id).Scan(&n)
			total += n
		}
	}
	for _, id := range snap.Mailboxes {
		run(`SELECT kypost_mail.sys_purge_mailbox($1, $2)`, id)
	}
	// A mailbox may have a scope of its own; an account's shares its primary mailbox's ID.
	ids := append(slices.Clone(snap.Mailboxes), snap.Users...)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		run(`SELECT kypost_user_state.sys_purge_scope($1, $2)`, id)
	}
	return total, err
}

// eraseLedger tombstones every address of the mailboxes and then scrubs the ledger.
func (e *Eraser) eraseLedger(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) (rows int64, err error) {
	key, err := tenancy.TombstoneKey(ctx, e.DB, config.SecretDir())
	if err != nil {
		return 0, err
	}
	err = e.Ledger.PurgeNative(ctx, purgeOwners(snap.Subjects, scope.Subject != ""),
		func() error { return tenancy.PurgeLive(ctx, e.DB, scope) },
		func(addresses []string) error { return tombstoneAddresses(ctx, e.DB, key, addresses) },
		func() error {
			ipad, opad := dbbackend.ScopeKey{Secret: key}.Pads()
			return conn.QueryRow(ctx, `SELECT kypost_native_authority.sys_purge_ledger($1, $2, $3, $4)`, scope.Org, scope.Subject, ipad, opad).Scan(&rows)
		})
	if errors.Is(err, sso.ErrNoNativeLedger) {
		err = nil
	}
	return rows, err
}

// purgeRequest asks KyIdentity to sign the erasure of what List names.
type purgeRequest struct {
	OrgID    string `json:"org_id"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	Database string `json:"database"`
	List     []byte `json:"list"` // kypost_tenancy.sys_purge_list
}

// purgeOrder is the signed order (kypost_tenancy.sys_authorize_purge).
type purgeOrder struct {
	Order   []byte `json:"order"`
	KeyID   int16  `json:"key_id"`
	Ed25519 []byte `json:"ed25519"`
	SLHDSA  []byte `json:"slhdsa"`
}

// orderRefused is KyIdentity's answer that it does not sign: its word for the reason.
type orderRefused struct {
	status int
	reason string
}

func (e *orderRefused) Error() string {
	return fmt.Sprintf("KyIdentity did not sign the erasure: status %d %s", e.status, e.reason)
}

var refusalWord = regexp.MustCompile(`^[a-z_]{1,64}$`)

// erasureReason is what may be logged and audited of an error: never a list entry.
func erasureReason(err error) string {
	var refused *orderRefused
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &refused):
		return refused.Error()
	case errors.As(err, &pg):
		return "the database refused: " + pg.Code + " " + pg.Message
	case errors.Is(err, dbbackend.ErrNoPurgeURL), errors.Is(err, errNoSuiteDirectory), errors.Is(err, errPurgeLeft):
		return err.Error()
	}
	return "a step of the erasure failed"
}

// authorize gets an order for scope and has the database check and record it. It returns the
// order's hash, and audits each new reason for a failure; erase audits the order.
func (e *Eraser) authorize(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope, now time.Time) ([]byte, error) {
	hash, err := e.requestAndAuthorize(ctx, conn, scope)
	if err == nil {
		delete(e.refused, scope)
		return hash, nil
	}
	var refused *orderRefused
	if errors.As(err, &refused) && refused.status == http.StatusServiceUnavailable {
		return nil, err // it was busy and refused nothing; the next pass asks again
	}
	last, this := e.refused[scope], refusedErasure{reason: erasureReason(err)}
	if refused != nil && refused.status == http.StatusConflict {
		this.until = now.Add(refusalInterval)
	}
	if e.refused == nil {
		e.refused = map[tenancy.PurgeScope]refusedErasure{}
	}
	if last.reason != this.reason {
		// Unaudited, it is not remembered: the next pass asks and audits again.
		if auditErr := e.Audit("tenancy.purge_order", "system", "org:"+scope.Org, "failed", map[string]any{"reason": this.reason}); auditErr != nil {
			return nil, errors.Join(err, auditErr)
		}
	}
	e.refused[scope] = this
	return nil, err
}

func (e *Eraser) requestAndAuthorize(ctx context.Context, conn *pgx.Conn, scope tenancy.PurgeScope) (hash []byte, err error) {
	dir, ok := e.SSO.Load().SuiteDirectory()
	if !ok {
		return nil, errNoSuiteDirectory
	}
	req := purgeRequest{OrgID: scope.Org, Subject: scope.Subject}
	if scope.Subject != "" {
		subjects, err := tenancy.OrgSubjects(ctx, e.DB, scope.Org, scope.Subject)
		if err != nil {
			return nil, err
		}
		if len(subjects) != 1 {
			return nil, errors.New("an erased member needs exactly one issuer")
		}
		req.Issuer = subjects[0].Issuer
	}
	if err := conn.QueryRow(ctx, `SELECT d.id, kypost_tenancy.sys_purge_list($1, $2, $3) FROM kypost_rls.database_id AS d`, req.OrgID, req.Issuer, req.Subject).Scan(&req.Database, &req.List); err != nil {
		return nil, err
	}
	order, err := requestPurgeOrder(ctx, dir, req)
	if err != nil {
		return nil, err
	}
	err = conn.QueryRow(ctx, `SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3, $4)`, order.Order, order.KeyID, order.Ed25519, order.SLHDSA).Scan(&hash)
	return hash, err
}

// requestPurgeOrder has KyIdentity check and sign one request. Its slower signature takes
// seconds, and it makes one at a time.
func requestPurgeOrder(ctx context.Context, dir suitedir.Client, req purgeRequest) (order purgeOrder, err error) {
	body, err := json.Marshal(req)
	if err != nil {
		return order, err
	}
	raw, status, err := suiteCall(ctx, dir, http.MethodPost, []string{"api", "suite", "purge-orders"}, nil, bytes.NewReader(body), time.Minute)
	switch {
	case err != nil:
		return order, fmt.Errorf("suite directory: purge order: %w", err)
	case status != http.StatusOK:
		var refusal struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &refusal) != nil || !refusalWord.MatchString(refusal.Error) {
			refusal.Error = ""
		}
		return order, &orderRefused{status, refusal.Error}
	case json.Unmarshal(raw, &order) != nil:
		return order, errors.New("suite directory: purge order: malformed answer")
	}
	return order, nil
}
