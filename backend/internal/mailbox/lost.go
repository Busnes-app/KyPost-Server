package mailbox

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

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
	// lostStepAlone applies while no older body can show that the bucket still gives what
	// was written before: one day.
	lostStepAlone = 4 * time.Hour
)

// lossRow is a body's row as a failed read finds it. older are a few of the mailbox's
// earlier bodies, picked at random among those with no failed read.
type lossRow struct {
	object            string
	since, tries, now int64
	older             []storedBody
}

// bodyLost reports whether message id's body, whose read failed with readErr, counts as lost,
// after counting this try if one is due. An outage, a refusal or a key that will not open is
// never a loss. A try counts only while an older body reads: a wrong bucket or prefix makes
// every older body "missing" while new ones, written under it, read fine.
//
// ponytail: if every older body of the mailbox is gone too, nothing counts and the mailbox
// waits, as in an outage; telling that from a wrong prefix needs the operator.
func (s *Store) bodyLost(ctx context.Context, id int64, readErr error) bool {
	missing := errors.Is(readErr, fs.ErrNotExist)
	if !errors.Is(readErr, errUnavailable) || !missing && !errors.Is(readErr, errBody) && !errors.Is(readErr, vol.ErrDamaged) {
		return false
	}
	r, err := s.lossRow(ctx, id)
	if err != nil {
		return false
	}
	if r.tries >= lostTries {
		return true
	}
	step := lostStep
	if len(r.older) == 0 {
		if !missing { // a damaged body looks like a wrong key
			return false
		}
		step = lostStepAlone
	}
	if r.now < r.since+r.tries*int64(step/time.Second) {
		return false
	}
	if len(r.older) > 0 && !slices.ContainsFunc(r.older, func(b storedBody) bool {
		_, err := s.readObject(ctx, b.object, b.size, b.sum)
		return err == nil
	}) {
		return false
	}
	counted, err := s.countLoss(ctx, id, r)
	return err == nil && counted && r.tries+1 >= lostTries
}

func (s *Store) lossRow(ctx context.Context, id int64) (lossRow, error) {
	if s.shared != nil {
		return s.lossRowShared(ctx, id)
	}
	var r lossRow
	if err := s.db.QueryRowContext(ctx, "SELECT object,missing_since,missing_tries,"+s.epoch()+" FROM bodies WHERE message_id=?", id).Scan(&r.object, &r.since, &r.tries, &r.now); err != nil {
		return r, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT object,size,sha256 FROM bodies WHERE message_id<? AND missing_tries=0 ORDER BY random() LIMIT 3", id)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var b storedBody
		if err := rows.Scan(&b.object, &b.size, &b.sum); err != nil {
			return r, err
		}
		r.older = append(r.older, b)
	}
	return r, rows.Err()
}

// countLoss counts one failed read of the object r names, unless another process counted it
// or the message's body was replaced in between.
func (s *Store) countLoss(ctx context.Context, id int64, r lossRow) (bool, error) {
	if r.tries == 0 {
		r.since = r.now
	}
	if s.shared != nil {
		return s.countLossShared(ctx, id, r)
	}
	res, err := s.db.ExecContext(ctx, "UPDATE bodies SET missing_since=?,missing_tries=missing_tries+1 WHERE message_id=? AND object=? AND missing_tries=?", r.since, id, r.object, r.tries)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LostBodies reads every body with a failed read again, clears the count of those that are
// back, and returns how many are still lost. The elected api-sweepers worker runs it.
func (s *Store) LostBodies(ctx context.Context) (lost int, err error) {
	if s.objects == nil {
		return 0, nil
	}
	missing, err := s.missingBodies(ctx)
	if err != nil {
		return 0, err
	}
	for _, b := range missing {
		_, err := s.readObject(ctx, b.object, b.size, b.sum)
		if err == nil {
			if err := s.clearLoss(ctx, b.id); err != nil {
				return lost, err
			}
			continue
		}
		if ctx.Err() != nil {
			return lost, ctx.Err()
		}
		if s.bodyLost(ctx, b.id, err) || b.tries >= lostTries {
			lost++
		}
	}
	return lost, nil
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

func (s *Store) clearLoss(ctx context.Context, id int64) error {
	if s.shared != nil {
		return s.clearLossShared(ctx, id)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE bodies SET missing_since=0,missing_tries=0 WHERE message_id=?", id)
	return err
}
