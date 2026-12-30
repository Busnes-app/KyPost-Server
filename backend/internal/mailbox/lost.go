package mailbox

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// A body object that is gone or damaged for good must not hold up its mailbox's later mail.
// Its bodies row counts the failed reads (missing_tries, the first at missing_since); from
// lostTries on the body counts as lost and the mail runtime steps over the message. The row,
// the object name and every other field stay, so a body the operator brings back is read
// again at once; LostBodies then takes the mark off.
const (
	lostTries = 7
	// lostStep apart, the tries take one hour.
	lostStep = 10 * time.Minute
	// lossSearch bounds one search for an older body that reads; the next one goes on from there.
	lossSearch = 2 * time.Second
)

// lossRow is a body's row as a failed read finds it.
type lossRow struct {
	body              storedBody
	since, tries, now int64
}

// bodyLost reports whether message id's body, whose read failed with readErr, counts as lost,
// after counting this try if one is due. An outage, a refusal or a key that will not open is
// never a loss. Another bucket or prefix is refused at start (replica.CheckConfig). A try counts
// only while an older body of the mailbox reads: where none does, anything written since, in
// this mailbox or another, may still read fine. Without that proof the first try is recorded
// again and again, so the hour starts when there is one and LostBodies can say that the
// mailbox waits.
//
// access is asked again before anything is recorded, nil where the caller needs none.
//
// ponytail: a mailbox with no older body that reads waits for the operator, however long.
func (s *Store) bodyLost(ctx context.Context, id int64, readErr error, access func(context.Context) error) bool {
	if !bodyGone(readErr) {
		return false
	}
	ctx = context.WithValue(ctx, patientKey{}, false) // it reads others too
	r, err := s.lossRow(ctx, id)
	if err != nil {
		return false
	}
	if r.tries >= lostTries {
		return true
	}
	if r.now < r.since+r.tries*int64(lostStep/time.Second) {
		return false
	}
	if access != nil && access(ctx) != nil {
		return false
	}
	// The body may have been replaced since the read that failed: the row's own object counts.
	if _, err := s.readObject(ctx, r.body.object, r.body.size, r.body.sum); !bodyGone(err) {
		return false
	}
	tries := r.tries + 1
	switch reads, all := s.olderReads(ctx, id, r.now); {
	case reads:
		// The next try is one step from now, also when this one comes late.
		r.since = max(r.since, r.now-r.tries*int64(lostStep/time.Second))
	case r.tries > 1 || r.tries == 1 && !all:
		return false // the next read searches on
	default:
		tries, r.since = 1, r.now
	}
	counted, err := s.countLoss(ctx, id, r, tries)
	return err == nil && counted && tries >= lostTries
}

// olderReads reports whether a body older than message id's reads, or that it tried them all.
// It takes the newest first and records the first failed read of each one that is gone, which
// is then no candidate any more: the next search goes on behind them and begins with the body
// that read this time, however few of the mailbox's bodies still do.
func (s *Store) olderReads(ctx context.Context, id, now int64) (reads, all bool) {
	search, stop := context.WithTimeout(ctx, lossSearch)
	defer stop()
	for n := 1; search.Err() == nil; n = 16 {
		older, err := s.olderBodies(search, id, n)
		if err != nil || len(older) == 0 {
			return false, err == nil
		}
		var mu sync.Mutex
		var gone []string
		var g errgroup.Group
		g.SetLimit(4) // as resolveMany
		for _, b := range older {
			g.Go(func() error {
				_, err := s.readObject(search, b.object, b.size, b.sum)
				mu.Lock()
				defer mu.Unlock()
				reads = reads || err == nil
				if bodyGone(err) {
					gone = append(gone, b.object)
				}
				return nil
			})
		}
		_ = g.Wait()
		if len(gone) > 0 && s.firstLoss(ctx, gone, now) != nil || reads {
			return reads, false
		}
		id = older[len(older)-1].id
	}
	return false, false
}

// olderBodies are the n newest bodies older than message id's without a failed read.
func (s *Store) olderBodies(ctx context.Context, id int64, n int) ([]storedBody, error) {
	if s.shared != nil {
		return s.olderBodiesShared(ctx, id, n)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT message_id,object,size,sha256 FROM bodies WHERE message_id<? AND missing_tries=0 ORDER BY message_id DESC LIMIT ?", id, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedBody
	for rows.Next() {
		var b storedBody
		if err := rows.Scan(&b.id, &b.object, &b.size, &b.sum); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// firstLoss records the first failed read of objects, those still in use and not counted yet.
func (s *Store) firstLoss(ctx context.Context, objects []string, now int64) error {
	if s.shared != nil {
		return s.firstLossShared(ctx, objects, now)
	}
	args := []any{now}
	for _, o := range objects {
		args = append(args, o)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE bodies SET missing_since=?,missing_tries=1 WHERE missing_tries=0 AND object IN (?"+strings.Repeat(",?", len(objects)-1)+")", args...)
	return err
}

// bodyGone reports a failed read that says the object is missing or damaged.
func bodyGone(err error) bool {
	return errors.Is(err, errUnavailable) && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, errBody) || errors.Is(err, vol.ErrDamaged))
}

func (s *Store) lossRow(ctx context.Context, id int64) (lossRow, error) {
	if s.shared != nil {
		return s.lossRowShared(ctx, id)
	}
	var r lossRow
	err := s.db.QueryRowContext(ctx, "SELECT object,size,sha256,missing_since,missing_tries,"+s.epoch()+" FROM bodies WHERE message_id=?", id).Scan(&r.body.object, &r.body.size, &r.body.sum, &r.since, &r.tries, &r.now)
	return r, err
}

// countLoss records tries failed reads of the object r names, unless another process counted
// one or the message's body was replaced in between.
func (s *Store) countLoss(ctx context.Context, id int64, r lossRow, tries int64) (bool, error) {
	if s.shared != nil {
		return s.countLossShared(ctx, id, r, tries)
	}
	res, err := s.db.ExecContext(ctx, "UPDATE bodies SET missing_since=?,missing_tries=? WHERE message_id=? AND object=? AND missing_tries=?", r.since, tries, id, r.body.object, r.tries)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LostBodies reads every body with a failed read again, clears the count of those that are
// back, and returns how many are still lost, and how many are gone but do not count as lost
// (yet, or for want of an older body that reads). The elected api-sweepers worker runs it.
func (s *Store) LostBodies(ctx context.Context) (lost, waiting int, err error) {
	if s.objects == nil {
		return 0, 0, nil
	}
	missing, err := s.missingBodies(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, b := range missing {
		_, err := s.readObject(ctx, b.object, b.size, b.sum)
		if err == nil {
			if err := s.clearLoss(ctx, b); err != nil {
				return lost, waiting, err
			}
			continue
		}
		if ctx.Err() != nil {
			return lost, waiting, ctx.Err()
		}
		if _, err := s.lossRow(ctx, b.id); errors.Is(err, sql.ErrNoRows) {
			continue // expunged since the list was read
		}
		if s.bodyLost(ctx, b.id, err, nil) || b.tries >= lostTries {
			lost++
		} else if bodyGone(err) {
			waiting++
		}
	}
	return lost, waiting, nil
}

// LostMessages returns the messages whose body counts as lost, as last recorded: nothing is
// read from the bucket.
func (c *Client) LostMessages(ctx context.Context) (ids []int64, err error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	missing, err := c.store.missingBodies(ctx)
	for _, b := range missing {
		if b.tries >= lostTries {
			ids = append(ids, b.id)
		}
	}
	return ids, err
}

// missingBody is a body with at least one counted failed read.
type missingBody struct {
	storedBody
	tries int64
}

func (s *Store) missingBodies(ctx context.Context) ([]missingBody, error) {
	if s.shared != nil {
		return s.missingBodiesShared(ctx)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT message_id,object,size,sha256,missing_tries FROM bodies WHERE missing_tries>0 ORDER BY message_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []missingBody
	for rows.Next() {
		var b missingBody
		if err := rows.Scan(&b.id, &b.object, &b.size, &b.sum, &b.tries); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// clearLoss ends the count of b, which was read, unless the message's body was replaced since.
func (s *Store) clearLoss(ctx context.Context, b missingBody) error {
	if s.shared != nil {
		return s.clearLossShared(ctx, b)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE bodies SET missing_since=0,missing_tries=0 WHERE message_id=? AND object=? AND size=? AND sha256=?", b.id, b.object, b.size, b.sum)
	return err
}
