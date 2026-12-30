package mailbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// startHold is how long a started job is left alone. After a stop of the server nothing else
// ends it, so it is also the pause before the next try. It is far longer than a server that runs
// works on one: Recover begins no delivery after five minutes, and one ends within about two.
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
	// finishMark begins the claim of a delivery whose job StartFinish noted. The count of stops
	// follows it, and the claim ends with when that was (12 digits, Unix seconds; 0: it is over).
	finishMark = "final-f"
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
func (s *Store) AbandonOutbound(ctx context.Context, id string, start OutboundStart, now time.Time, notice func(unsent bool) []byte) error {
	if start.tail == "" {
		return ErrOutbound
	}
	claim, err := fsutil.NewUUIDv4()
	if err != nil {
		return err
	}
	claim = "ended-r0" + claim[startTail:]
	return s.returnTx(ctx, nil, func(tx returnTx) (*pendingBody, error) {
		unsent, unfiled, mine, err := tx.abandon(id, start.tail, claim, now.Add(-unconfirmedLimit).Unix())
		if err != nil {
			return nil, err
		}
		if !mine {
			return nil, errNothingToReturn
		}
		if !unsent && !unfiled {
			return nil, nil // it was sent and is in Sent: nothing to tell
		}
		raw := notice(unsent)
		_, err = tx.insert("INBOX", raw, raw, nil, hashIncoming(raw), false, false, noticeLabels(0))
		return nil, err
	})
}

// abandonSet ends what may still be sent, or was and has something left to do, and what the
// finishing pass would look at. An attempt that may be under way keeps its claim.
const abandonSet = "state=CASE WHEN state='accepted' THEN state ELSE 'failed' END,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END"

// owedWhere is a delivery d of job o that a start holds and that nobody has ended since: an older
// version ends a job without looking at the note, and leaves it.
const owedWhere = "(d.claim LIKE " + startMarks + " AND (d.state='retryable' OR d.state='accepted' AND o.sent_reserved=1) OR d.claim LIKE '" + finishMark + "%' AND (" + unfinishedWhere + "))"

// startStates are the states of a delivery that a start holds; abandonStates what it can end, with
// attempts from before the parameter.
const (
	startStates   = "state IN ('retryable','accepted') AND claim LIKE " + startMarks
	abandonStates = "(state IN ('queued','retryable','uncertain','quarantined','accepted','failed') OR state='submitting' AND next_attempt BETWEEN 1 AND "
)

func (r returnFile) abandon(id, tail, claim string, claimed int64) (unsent, unfiled, mine bool, err error) {
	if err := r.tx.QueryRowContext(r.ctx, "SELECT EXISTS(SELECT 1 FROM outbox_deliveries d JOIN outbox o ON o.id=d.job WHERE d.job=? AND substr(d.claim,9)=? AND "+owedWhere+"),EXISTS(SELECT 1 FROM outbox_deliveries WHERE job=? AND state<>'accepted'),EXISTS(SELECT 1 FROM outbox WHERE id=? AND sent_reserved=1)", id, tail, claimed, id, id).Scan(&mine, &unsent, &unfiled); err != nil || !mine {
		return false, false, false, err
	}
	_, err = r.tx.ExecContext(r.ctx, "UPDATE outbox_deliveries SET claim=?,next_attempt=CASE WHEN state='accepted' THEN 0 ELSE ? END,"+abandonSet+" WHERE job=? AND "+abandonStates+"?)", claim, toldFailed, id, claimed)
	return unsent, unfiled, mine, err
}

// finishClaim is a claim that notes the n-th stop on a job at the time at.
func finishClaim(n int, at int64) (string, error) {
	id, err := fsutil.NewUUIDv4()
	return fmt.Sprintf("%s%s%s%012d", finishMark, stops(n), id[startTail:24], at), err
}

// finishRow is the first delivery the finishing pass has to do with: its claim holds the note.
type finishRow struct {
	sequence int
	claim    string
	now      int64 // by the database's clock, which all processes share
}

// note reads row into start and answers the claim that replaces its own; "" when nobody may
// start: there is no such row, another process works on the job, or alone is needed.
func (o *OutboundStart) note(row *finishRow, alone bool) (string, error) {
	if row == nil {
		return "", nil
	}
	if rest, ok := strings.CutPrefix(row.claim, finishMark); ok && len(row.claim) == 36 {
		o.Stops = int(rest[0] - '0')
		at, err := strconv.ParseInt(row.claim[24:], 10, 64)
		if err == nil && at > 0 && row.now-at < int64(startHold/time.Second) {
			return "", nil
		}
	}
	if o.Alone = !alone && (o.Size > largeOpen || o.Stops > 0); o.Alone {
		return "", nil
	}
	claim, err := finishClaim(o.Stops+1, row.now)
	if err != nil {
		return "", err
	}
	o.Due, o.tail = map[int]bool{row.sequence: true}, claim[startTail:]
	return claim, nil
}

// StartFinish is StartOutbound for a job that UnfinishedOutbound listed: it notes that this
// process begins to end it, before it reads it. The note changes nothing but a claim that no
// submission holds any more. No Due and not Alone: another process works on it, or it is done.
func (s *Store) StartFinish(ctx context.Context, id string, now time.Time, alone bool) (start OutboundStart, err error) {
	if !outboundID(id) {
		return start, ErrOutbound
	}
	err = s.returnTx(ctx, nil, func(tx returnTx) (*pendingBody, error) {
		start = OutboundStart{}
		row, size, err := tx.finishRow(id, now.Add(-unconfirmedLimit).Unix())
		if err != nil {
			return nil, err
		}
		start.Size = size
		claim, err := start.note(row, alone)
		if err != nil {
			return nil, err
		}
		if claim == "" {
			return nil, errNothingToReturn
		}
		return nil, tx.reclaim(id, row.sequence, row.claim, claim)
	})
	return start, err
}

// StopFinish ends what StartFinish started: survived says that the job was read and dealt with,
// so what the server stopped on before says nothing about it any more. It is safe to repeat.
func (s *Store) StopFinish(ctx context.Context, id string, start OutboundStart, survived bool) error {
	if start.tail == "" {
		return nil
	}
	n := start.Stops
	if survived {
		n = 0
	}
	claim, err := finishClaim(n, 0)
	if err != nil {
		return err
	}
	return s.returnTx(ctx, nil, func(tx returnTx) (*pendingBody, error) {
		for sequence := range start.Due { // one
			if err := tx.reclaim(id, sequence, finishMark+stops(start.Stops+1)+start.tail, claim); err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
}

func (r returnFile) finishRow(id string, claimed int64) (*finishRow, int64, error) {
	var row finishRow
	var size int64
	err := r.tx.QueryRowContext(r.ctx, "SELECT d.sequence,d.claim,unixepoch(),length(o.ciphertext) FROM outbox o JOIN outbox_deliveries d ON d.job=o.id WHERE o.id=? AND ("+unfinishedWhere+") ORDER BY d.sequence LIMIT 1", id, claimed).Scan(&row.sequence, &row.claim, &row.now, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	return &row, size, err
}

// reclaim replaces the claim of one delivery: others that nobody tried have the same, none.
func (r returnFile) reclaim(id string, sequence int, from, to string) error {
	_, err := r.tx.ExecContext(r.ctx, "UPDATE outbox_deliveries SET claim=? WHERE job=? AND sequence=? AND claim=?", to, id, sequence, from)
	return err
}
