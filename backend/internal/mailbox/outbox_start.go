package mailbox

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// startHold is how long a started job is left alone. After a stop of the server nothing else
// ends it, so it is also the pause before the next try.
const startHold = 15 * time.Minute

// A started delivery that isn't claimed yet has a claim of its own: "start-", what it was ("q"
// queued, "r" retryable, "a" accepted, with something left to do), how often the server will
// have stopped on the job if it stops now, and the start's own part. It is retryable
// meanwhile, which every version reads. The claim of a job the server stopped on before
// ("taken-") keeps the count, for ReleaseOutbound.
const (
	startTail  = 8 // where a claim's own part begins; uuids are cut there too
	startMax   = 9
	startMarks = "'start-%'"
	// endedMarks are deliveries AbandonOutbound ended: no pass reads their job again.
	endedMarks = "'ended-%'"
)

// OutboundStart is a job StartOutbound has started, or found.
type OutboundStart struct {
	Size  int64        // of the stored job
	Stops int          // how often the server stopped while it worked on the job
	Due   map[int]bool // the deliveries that are this start's; none: nothing is due
	Alone bool         // not started: large, or the server stopped on it
	tail  string
}

type startKey struct{}

// InStart lets ClaimOutbound claim the deliveries of start.
func InStart(ctx context.Context, start OutboundStart) context.Context {
	return context.WithValue(ctx, startKey{}, start)
}

// newClaim is a new claim, and the part of the start's own that it may replace.
func newClaim(ctx context.Context) (claim, tail string, err error) {
	if claim, err = fsutil.NewUUIDv4(); err != nil {
		return "", "", err
	}
	start, ok := ctx.Value(startKey{}).(OutboundStart)
	if !ok {
		return claim, "-", nil // no claim's own part
	}
	if start.Stops > 0 {
		claim = "taken-r" + stops(start.Stops) + claim[startTail:]
	}
	return claim, start.tail, nil
}

func stops(n int) string { return strconv.Itoa(min(n, startMax)) }

// claimAttempts counts a claim; startSet has counted a queued delivery's first.
const claimAttempts = "attempts=CASE WHEN claim LIKE 'start-q%' THEN attempts ELSE attempts+1 END"

// startSet marks what startDue picked, for the n-th stop.
func startSet(n int, tail string) string {
	return "claim='start-'||CASE WHEN claim LIKE " + startMarks + " THEN substr(claim,7,1) WHEN state='queued' THEN 'q' WHEN state='accepted' THEN 'a' ELSE 'r' END||'" + stops(n) + "'||" + tail +
		",state=CASE WHEN state='accepted' THEN state ELSE 'retryable' END,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END"
}

// stopSet takes startSet back; what the server stopped on before keeps that count.
func stopSet(n int) string {
	if n > 0 {
		return "claim=substr(claim,1,7)||'" + stops(n) + "'||substr(claim,9)"
	}
	return "claim=CASE WHEN claim LIKE 'start-q%' THEN '' ELSE 'tried-'||substr(claim,7) END,state=CASE WHEN claim LIKE 'start-q%' THEN 'queued' ELSE state END,attempts=CASE WHEN claim LIKE 'start-q%' THEN 0 ELSE attempts END"
}

// quarantineSet leaves no trace of a start in a delivery nobody tried.
const quarantineSet = "state='quarantined',next_attempt=0,attempts=CASE WHEN claim LIKE 'start-q%' THEN 0 ELSE attempts END,claim=CASE WHEN claim LIKE 'start-q%' THEN '' ELSE claim END"

// started reads one due delivery into start.
func (o *OutboundStart) started(sequence int, claim string) {
	if o.Due == nil {
		o.Due = map[int]bool{}
	}
	o.Due[sequence] = true
	if len(claim) > startTail && claim[:6] == "start-" {
		o.Stops = max(o.Stops, int(claim[startTail-1]-'0'))
	}
}

// mark decides whether what started read can start, and gives the start its own part.
func (o *OutboundStart) mark(alone bool) (bool, error) {
	if len(o.Due) == 0 {
		return false, nil
	}
	if o.Alone = !alone && (o.Size > largeOpen || o.Stops > 0); o.Alone {
		o.Due = nil
		return false, nil
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		return false, err
	}
	o.tail = id[startTail:]
	return true, nil
}

// StartOutbound notes that this process begins to work on what is due of job id, before it reads
// the job: a server that stops while it does leaves the note behind, and the next start counts
// it (OutboundStart.Stops). Until StopOutbound or startHold nobody else starts it. Only with
// alone does it start a job that is large or that the server stopped on. After an error the note
// may be stored: StopOutbound takes it back.
func (s *Store) StartOutbound(ctx context.Context, id string, alone bool) (start OutboundStart, err error) {
	if !outboundID(id) {
		return start, ErrOutbound
	}
	if s.shared != nil {
		return s.startOutboundShared(ctx, id, alone)
	}
	release, err := s.clearOutboundIdle()
	if err != nil {
		return start, err
	}
	defer release()
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return start, err
	}
	defer func() { _ = tx.Rollback() }()
	const due = ` FROM outbox_deliveries WHERE job=? AND ` + startDue
	rows, err := tx.QueryContext(ctx, "SELECT sequence,claim,(SELECT length(ciphertext) FROM outbox o WHERE o.id=job)"+due, id)
	if err != nil {
		return start, err
	}
	defer rows.Close()
	for rows.Next() {
		var sequence int
		var claim string
		if err := rows.Scan(&sequence, &claim, &start.Size); err != nil {
			return start, err
		}
		start.started(sequence, claim)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return start, err
	}
	if ok, err := start.mark(alone); !ok {
		return start, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET "+startSet(start.Stops+1, "?")+",next_attempt=unixepoch()+? WHERE job=? AND "+startDue, start.tail, int64(startHold/time.Second), id)
	if err != nil {
		return start, err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		start.Due = nil // another process was faster
		return start, err
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return start, err
	}
	return start, tx.Commit()
}

// startDue is what Recover has to do, as PendingOutbound finds it.
const startDue = `next_attempt<=unixepoch() AND (state IN ('queued','retryable') OR (state='accepted' AND claim NOT LIKE ` + endedMarks + ` AND (EXISTS (SELECT 1 FROM outbox o WHERE o.id=job AND o.sent_reserved=1) OR EXISTS (SELECT 1 FROM outbox_feedback f WHERE f.job=outbox_deliveries.job AND f.sequence=outbox_deliveries.sequence))))`

// StopOutbound ends start: what it didn't claim is due again, as it was. It is safe to repeat.
func (s *Store) StopOutbound(ctx context.Context, id string, start OutboundStart) error {
	if start.tail == "" {
		return nil
	}
	if s.shared != nil {
		return s.stopOutboundShared(ctx, id, start)
	}
	release, err := s.clearOutboundIdle()
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET "+stopSet(start.Stops)+",next_attempt=CASE WHEN state='accepted' THEN 0 ELSE unixepoch() END WHERE job=? AND "+startStates+" AND substr(claim,9)=?", id, start.tail); err != nil {
		return err
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AbandonOutbound ends a job that not even its return to the sender survives, without reading it,
// and stores notice in the Inbox. The job stays as it is, but no pass looks at it again. unsent
// says that some of it wasn't sent, or that nobody knows.
func (s *Store) AbandonOutbound(ctx context.Context, id string, start OutboundStart, notice func(unsent bool) []byte) error {
	if start.tail == "" {
		return ErrOutbound
	}
	claim, err := fsutil.NewUUIDv4()
	if err != nil {
		return err
	}
	claim = "ended-r0" + claim[startTail:]
	return s.returnTx(ctx, nil, func(tx returnTx) (*pendingBody, error) {
		unsent, mine, err := tx.abandon(id, start.tail, claim)
		if err != nil {
			return nil, err
		}
		if !mine {
			return nil, errNothingToReturn
		}
		raw := notice(unsent)
		_, err = tx.insert("INBOX", raw, raw, nil, hashIncoming(raw), false, false, noticeLabels(0))
		return nil, err
	})
}

// abandonSet ends what may still be sent, or was and has something left to do. An attempt that is
// under way keeps its claim.
const abandonSet = "state=CASE WHEN state='accepted' THEN state ELSE 'failed' END,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END"

// startStates are the states of a delivery that a start holds; abandonStates those it can end.
const (
	startStates   = "state IN ('retryable','accepted') AND claim LIKE " + startMarks
	abandonStates = "state IN ('queued','retryable','uncertain','quarantined','accepted')"
)

func (r returnFile) abandon(id, tail, claim string) (unsent, mine bool, err error) {
	if err := r.tx.QueryRowContext(r.ctx, "SELECT EXISTS(SELECT 1 FROM outbox_deliveries WHERE job=? AND "+startStates+" AND substr(claim,9)=?),EXISTS(SELECT 1 FROM outbox_deliveries WHERE job=? AND state<>'accepted')", id, tail, id).Scan(&mine, &unsent); err != nil || !mine {
		return false, false, err
	}
	_, err = r.tx.ExecContext(r.ctx, "UPDATE outbox_deliveries SET claim=?,next_attempt=CASE WHEN state='accepted' THEN 0 ELSE ? END,"+abandonSet+" WHERE job=? AND "+abandonStates, claim, toldFailed, id)
	return unsent, mine, err
}
