package mailbox

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Hooks for the external shared_v2 tests (shared_test.go), which import the
// fixed stores and so cannot live in this package.

// WatchSearchFetchesForTest records every search body fetch until the
// returned func is called. Until then a search has a minute, however slow the machine is.
func WatchSearchFetchesForTest() (fetches *[][]int64, stop func()) {
	fetches = new([][]int64)
	limit := searchTime
	searchTime = time.Minute
	searchFetched = func(ids []int64) { *fetches = append(*fetches, append([]int64(nil), ids...)) }
	return fetches, func() { searchFetched, searchTime = nil, limit }
}

const SearchBatchBytes = searchBatchBytes

func (s *Store) LabelsForTest(ctx context.Context) ([]string, error) { return s.labels(ctx) }

func (s *Store) EditLabelForTest(ctx context.Context, id int64, label string, add bool) error {
	return s.editFlags(ctx, "", id, nil, label, add)
}

func (s *Store) SetSeenForTest(ctx context.Context, folder string, id int64, seen bool) error {
	return s.editFlags(ctx, folder, id, &seen, "", false)
}

const SharedListLiveSQL = sharedListLive

var (
	OutboxTestJob    = outboxTestJob
	IndependentJob   = independentJob
	OutboxMaster     = outboxMaster
	NothingLeftOf    = nothingLeftOf
	OutboxGeneration = outboxGeneration
)

const OutboxTestID = outboxTestID

var LargeRaw = largeRaw

// FakeObjectBodiesForTest installs a fake object store for every store
// opened after it; keys lists one mailbox's objects.
func FakeObjectBodiesForTest(t *testing.T) (keys func(mailbox string) []string) {
	f := objectBodiesOnHetzner(t)
	return func(mbx string) []string { return f.keys(t, Owner{Mailbox: mbx}) }
}

func (s *Store) LegacyHandleForTest() error { return s.db.PingContext(context.Background()) }

// SetApplyVerdictHookForTest installs a hook inside applyVerdictTx/applyVerdictShared
// right before writing import_verdicts and returns a cleanup function.
func SetApplyVerdictHookForTest(fn func(ctx context.Context, exec func(string) error) error) func() {
	prev := applyVerdictTestHook
	applyVerdictTestHook = fn
	return func() { applyVerdictTestHook = prev }
}

// PauseThreadVersionForTest makes the next writer that reads the active token
// version signal read and then wait for release.
func PauseThreadVersionForTest(t *testing.T) (read <-chan struct{}, release func()) {
	r, done := make(chan struct{}), make(chan struct{})
	threadVersionHook = func() {
		threadVersionHook = nil
		close(r)
		<-done
	}
	t.Cleanup(func() { threadVersionHook = nil })
	var once sync.Once
	return r, func() { once.Do(func() { close(done) }) }
}

// FakeObjectBucketForTest is FakeObjectBodiesForTest that hands back the
// bucket and its vol.Object, for tests that lose or damage a stored body.
func FakeObjectBucketForTest(t *testing.T) (*vol.Object, *s3.Client) {
	f := objectBodiesOnHetzner(t)
	return f.o, f.c
}

// BodyKeyForTest is the bucket key of message id's object body.
func (s *Store) BodyKeyForTest(ctx context.Context, id int64) (string, error) {
	var object string
	err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT object FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
			s.org(), s.mbx(), id).Scan(&object)
	})
	return s.bodyPrefix + object, err
}

// ThreadBackfillHookForTest runs fn right after the backfill reads each
// row's body, with that row's id.
func ThreadBackfillHookForTest(t *testing.T, fn func(id int64)) {
	threadBackfillHook = fn
	t.Cleanup(func() { threadBackfillHook = nil })
}

// SetThreadBackfillBatchForTest shrinks the backfill's read batch.
func SetThreadBackfillBatchForTest(t *testing.T, n int) {
	old := threadBackfillBatch
	threadBackfillBatch = n
	t.Cleanup(func() { threadBackfillBatch = old })
}

// ReplacedDuringLossCheckForTest has the body of the one message with a failed read replaced
// (replace) between that read and what is recorded about it: first its end, then another try.
func (s *Store) ReplacedDuringLossCheckForTest(ctx context.Context, replace func()) error {
	missing, err := s.missingBodies(ctx)
	if err != nil || len(missing) != 1 {
		return fmt.Errorf("%d bodies with a failed read: %w", len(missing), err)
	}
	replace()
	if err := s.clearLoss(ctx, missing[0]); err != nil {
		return err
	}
	s.bodyLost(ctx, missing[0].id, fmt.Errorf("%w: %w", errUnavailable, fs.ErrNotExist), nil)
	return nil
}

// DueNowForTest ends the pause before job id's next attempt.
func DueNowForTest(t *testing.T, s *Store, id string) {
	t.Helper()
	var err error
	if s.shared == nil {
		_, err = s.db.ExecContext(t.Context(), "UPDATE outbox_deliveries SET next_attempt=0 WHERE job=?", id)
	} else {
		err = s.tx(t.Context(), false, true, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE kypost_mail.outbox_deliveries SET next_attempt = 0 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3", s.org(), s.mbx(), id)
			return err
		})
	}
	if err != nil {
		t.Fatal(err)
	}
}

// OnSearchFetchForTest runs fn before every search body fetch until the returned stop runs.
func OnSearchFetchForTest(fn func(ids []int64)) (stop func()) {
	searchFetched = fn
	return func() { searchFetched = nil }
}

// BodiesCounted is the query that reads several bodies.
const BodiesCounted = bodiesCounted

// ReadAhead is readAhead without a limit, for the tests of the shared layout.
func ReadAhead(s *Store, ctx context.Context, folder string, ids []int64) func(int) ([]byte, error) {
	read := s.readAhead(ctx, folder, ids, 1<<30, nil)
	return func(i int) ([]byte, error) { return read(i, 1<<30) }
}

// ExecForTest runs query on the account's own database (today's layout).
func (s *Store) ExecForTest(query string, args ...any) error {
	_, err := s.db.Exec(query, args...)
	return err
}

// QueryForTest reads from the account's own database (today's layout).
func (s *Store) QueryForTest(query string, args ...any) (*sql.Rows, error) {
	return s.db.Query(query, args...)
}
