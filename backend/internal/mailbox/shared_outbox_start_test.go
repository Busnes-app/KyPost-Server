package mailbox_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// startBox is a mailbox whose outbox rows the test reads and ages.
type startBox struct {
	*mailbox.Store
	// rows are "state claim-kind attempts due" of job, by sequence.
	rows func(job string) []string
	// lapse makes everything of job due, as time does.
	lapse func(job string)
	// noted moves the time in job's finishing notes, by the database's clock.
	noted func(job string, by time.Duration)
	// ends has an older version end job: it returns it to its sender and leaves the claims.
	ends func(job string)
}

func eachStartBox(t *testing.T, test func(t *testing.T, b startBox)) {
	line := func(state, claim string, attempts int, next int64) string {
		if len(claim) > 8 {
			claim = claim[:8]
		}
		if !strings.HasPrefix(claim, "start-") && !strings.HasPrefix(claim, "taken-") && !strings.HasPrefix(claim, "ended-") && !strings.HasPrefix(claim, "final-") && claim != "" {
			claim = "own"
		}
		due := "later"
		if next <= time.Now().Unix() {
			due = "due"
		}
		return fmt.Sprintf("%s %q %d %s", state, claim, attempts, due)
	}
	t.Run("per account", func(t *testing.T) {
		b := startBox{Store: cutStore(t, "per account")}
		b.rows = func(job string) (got []string) {
			t.Helper()
			rows, err := b.QueryForTest("SELECT state,claim,attempts,next_attempt FROM outbox_deliveries WHERE job=? ORDER BY sequence", job)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var state, claim string
				var attempts int
				var next int64
				if err := rows.Scan(&state, &claim, &attempts, &next); err != nil {
					t.Fatal(err)
				}
				got = append(got, line(state, claim, attempts, next))
			}
			return got
		}
		b.lapse = func(job string) {
			t.Helper()
			if err := b.ExecForTest("UPDATE outbox_deliveries SET next_attempt=0 WHERE job=?", job); err != nil {
				t.Fatal(err)
			}
		}
		b.noted = func(job string, by time.Duration) {
			t.Helper()
			// 1000000000000 keeps the leading zeros on both databases.
			if err := b.ExecForTest("UPDATE outbox_deliveries SET claim=substr(claim,1,24)||substr(CAST(1000000000000+unixepoch()+? AS text),2) WHERE job=? AND claim LIKE 'final-f%'", int64(by/time.Second), job); err != nil {
				t.Fatal(err)
			}
		}
		b.ends = func(job string) {
			t.Helper()
			if err := errors.Join(b.ExecForTest("UPDATE outbox_deliveries SET state='failed',next_attempt=1 WHERE job=? AND state<>'accepted'", job),
				b.ExecForTest("UPDATE outbox SET sent_reserved=0 WHERE id=?", job)); err != nil {
				t.Fatal(err)
			}
		}
		test(t, b)
	})
	t.Run("shared", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		e := sharedv2test.Setup(t)
		b := startBox{Store: sharedStore(t, "mbxA")}
		b.rows = func(job string) (got []string) {
			t.Helper()
			rows, err := e.Super.Query(context.Background(), "SELECT state, claim, attempts::int, next_attempt FROM kypost_mail.outbox_deliveries WHERE job = $1 ORDER BY sequence", job)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var state, claim string
				var attempts int
				var next int64
				if err := rows.Scan(&state, &claim, &attempts, &next); err != nil {
					t.Fatal(err)
				}
				got = append(got, line(state, claim, attempts, next))
			}
			return got
		}
		b.lapse = func(job string) {
			t.Helper()
			if _, err := e.Super.Exec(context.Background(), "UPDATE kypost_mail.outbox_deliveries SET next_attempt = 0 WHERE job = $1", job); err != nil {
				t.Fatal(err)
			}
		}
		b.noted = func(job string, by time.Duration) {
			t.Helper()
			if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_mail.outbox_deliveries SET claim = left(claim, 24) || lpad((extract(epoch FROM now())::bigint + $2)::text, 12, '0')
 WHERE job = $1 AND claim LIKE 'final-f%'`, job, int64(by/time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		b.ends = func(job string) {
			t.Helper()
			for _, query := range []string{"UPDATE kypost_mail.outbox_deliveries SET state = 'failed', next_attempt = 1 WHERE job = $1 AND state <> 'accepted'",
				"UPDATE kypost_mail.outbox SET sent_reserved = 0 WHERE id = $1"} {
				if _, err := e.Super.Exec(context.Background(), query, job); err != nil {
					t.Fatal(err)
				}
			}
		}
		test(t, b)
	})
}

func (b startBox) start(t *testing.T, alone bool) mailbox.OutboundStart {
	t.Helper()
	start, err := b.StartOutbound(t.Context(), mailbox.OutboxTestID, alone)
	if err != nil {
		t.Fatal(err)
	}
	return start
}

func (b startBox) stop(t *testing.T, start mailbox.OutboundStart) {
	t.Helper()
	if err := b.StopOutbound(t.Context(), mailbox.OutboxTestID, start); err != nil {
		t.Fatal(err)
	}
}

func (b startBox) want(t *testing.T, what string, rows ...string) {
	t.Helper()
	if got := b.rows(mailbox.OutboxTestID); !slices.Equal(got, rows) {
		t.Fatalf("%s:\n got %q\nwant %q", what, got, rows)
	}
}

// pending is whether a pass would look at the job.
func (b startBox) pending(t *testing.T, want bool) {
	t.Helper()
	ids, err := b.PendingOutbound(t.Context(), 10)
	if err != nil || slices.Contains(ids, mailbox.OutboxTestID) != want {
		t.Fatalf("pending %q %v, want %v", ids, err, want)
	}
}

// three queues a job with an accepted delivery that owes its Sent copy, one refused for now, and
// one that nobody tried.
func (b startBox) three(t *testing.T) {
	t.Helper()
	job := mailbox.OutboxTestJob()
	for _, to := range []string{"second@outside.test", "third@outside.test"} {
		job.Deliveries = append(job.Deliveries, mailbox.OutboundDelivery{Recipients: []string{to}, Raw: job.Deliveries[0].Raw})
	}
	if err := b.QueueOutbound(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID, job); err != nil {
		t.Fatal(err)
	}
	for sequence, outcome := range []error{nil, &textproto.Error{Code: 451}} {
		b.send(t.Context(), t, sequence, outcome)
	}
	b.lapse(mailbox.OutboxTestID)
}

func (b startBox) send(ctx context.Context, t *testing.T, sequence int, outcome error) {
	t.Helper()
	_, claim, err := b.ClaimOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, sequence, mailbox.OutboxGeneration)
	if err != nil {
		t.Fatal(sequence, err)
	}
	if err := b.CompleteOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, sequence, claim, outcome); err != nil {
		t.Fatal(sequence, err)
	}
}

// A process that works on a queued message holds it, and gives it back as it was.
func TestOutboundStartAndStop(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		b.three(t)
		before := []string{`accepted "own" 1 due`, `retryable "own" 1 due`, `queued "" 0 due`}
		b.want(t, "before", before...)
		start := b.start(t, false)
		if len(start.Due) != 3 || start.Stops != 0 || start.Alone || start.Size == 0 {
			t.Fatalf("%+v", start)
		}
		b.want(t, "started", `accepted "start-a1" 1 later`, `retryable "start-r1" 1 later`, `retryable "start-q1" 1 later`)
		if other := b.start(t, true); len(other.Due) != 0 || other.Alone {
			t.Fatalf("started twice: %+v", other)
		}
		for _, ctx := range []context.Context{t.Context(), mailbox.InStart(t.Context(), mailbox.OutboundStart{})} {
			if _, _, err := b.ClaimOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, 2, mailbox.OutboxGeneration); !errors.Is(err, mailbox.ErrOutbound) {
				t.Fatalf("another process claimed it: %v", err)
			}
		}
		b.stop(t, start)
		b.want(t, "stopped", `accepted "own" 1 due`, `retryable "own" 1 due`, `queued "" 0 due`)
		b.pending(t, true)

		// A stop that comes late, or again, touches nobody else's start.
		second := b.start(t, false)
		b.stop(t, start)
		b.want(t, "a late stop", `accepted "start-a1" 1 later`, `retryable "start-r1" 1 later`, `retryable "start-q1" 1 later`)

		// Within the start both can be claimed, and count as they do without one.
		ctx := mailbox.InStart(t.Context(), second)
		b.send(ctx, t, 1, nil)
		_, claim, err := b.ClaimOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, 2, mailbox.OutboxGeneration)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.ReleaseOutbound(t.Context(), mailbox.OutboxTestID, 2, claim); err != nil {
			t.Fatal(err)
		}
		b.stop(t, second)
		b.stop(t, second)
		b.want(t, "sent and released", `accepted "own" 1 due`, `accepted "own" 2 due`, `queued "" 0 later`)
	})
}

// A server that stops leaves its start behind. The next one counts it, works on the message
// alone, and an orderly end in between forgets nothing.
func TestOutboundStartCountsStops(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		b.three(t)
		for stops := range 12 {
			if stops > 0 {
				if seen := b.start(t, false); !seen.Alone || len(seen.Due) != 0 {
					t.Fatalf("%d: %+v", stops, seen)
				}
			}
			start := b.start(t, true)
			if start.Stops != min(stops, 9) || len(start.Due) != 3 {
				t.Fatalf("%d: %+v", stops, start)
			}
			if stops == 2 { // it ends as it should, twice
				for range 2 {
					b.stop(t, start)
					b.want(t, "stopped", `accepted "start-a2" 1 due`, `retryable "start-r2" 1 due`, `retryable "start-q2" 1 due`)
					start = b.start(t, true)
				}
				// A claim that comes back keeps the count too.
				ctx := mailbox.InStart(t.Context(), start)
				_, claim, err := b.ClaimOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, 2, mailbox.OutboxGeneration)
				if err != nil {
					t.Fatal(err)
				}
				if err := b.ReleaseOutbound(t.Context(), mailbox.OutboxTestID, 2, claim); err != nil {
					t.Fatal(err)
				}
				b.stop(t, start)
				b.want(t, "released", `accepted "start-a2" 1 due`, `retryable "start-r2" 1 due`, `retryable "start-r2" 1 later`)
				b.lapse(mailbox.OutboxTestID)
				start = b.start(t, true)
			}
			b.lapse(mailbox.OutboxTestID)
		}
		start := b.start(t, true)
		ctx := mailbox.InStart(t.Context(), start)
		b.send(ctx, t, 1, nil)
		b.send(ctx, t, 2, nil)
		if _, err := b.FileOutboundSent(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID); err != nil {
			t.Fatal(err)
		}
		b.stop(t, start)
		b.pending(t, false)
	})
}

// A large message starts only alone.
func TestLargeOutboundStartsAlone(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		job := mailbox.OutboxTestJob()
		job.Deliveries[0].Raw = append(job.Deliveries[0].Raw, bytes.Repeat([]byte("a line of a large message\r\n"), 40000)...)
		if err := b.QueueOutbound(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID, job); err != nil {
			t.Fatal(err)
		}
		seen := b.start(t, false)
		if !seen.Alone || len(seen.Due) != 0 || seen.Size < int64(len(job.Deliveries[0].Raw)) {
			t.Fatalf("%+v", seen)
		}
		b.stop(t, seen)
		b.want(t, "not started", `queued "" 0 due`)
		if start := b.start(t, true); len(start.Due) != 1 || start.Alone {
			t.Fatalf("%+v", start)
		}
		b.pending(t, false)
	})
}

// A message that stops the server each time ends unread, with a word to its sender, once.
func TestAbandonOutbound(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		b.three(t)
		inbox := func(want int) {
			t.Helper()
			if list, err := b.List(t.Context(), "INBOX", 0, 10); err != nil || len(list) != want {
				t.Fatalf("%d notices (%v), want %d", len(list), err, want)
			}
		}
		told := func(unsent bool) []byte {
			if !unsent {
				t.Error("all of it is called sent")
			}
			return msg("ended", "body")
		}
		if err := b.AbandonOutbound(t.Context(), mailbox.OutboxTestID, mailbox.OutboundStart{}, time.Now(), told); !errors.Is(err, mailbox.ErrOutbound) {
			t.Fatalf("without a start: %v", err)
		}
		start := b.start(t, true)
		for range 2 {
			if err := b.AbandonOutbound(t.Context(), mailbox.OutboxTestID, start, time.Now(), told); err != nil {
				t.Fatal(err)
			}
			inbox(1)
		}
		b.stop(t, start)
		b.want(t, "ended", `accepted "ended-r0" 1 due`, `failed "ended-r0" 1 due`, `failed "ended-r0" 1 due`)
		b.pending(t, false)
		if ids, err := b.UnfinishedOutbound(t.Context(), time.Now().Add(365*24*time.Hour)); err != nil || len(ids) != 0 {
			t.Fatalf("a pass reads it again: %q %v", ids, err)
		}
		if again := b.start(t, true); len(again.Due) != 0 || again.Alone {
			t.Fatalf("started again: %+v", again)
		}
		if job, _, _, err := b.ReadOutbound(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID); err != nil || len(job.Deliveries) != 3 {
			t.Fatalf("it isn't kept: %v", err)
		}
	})
}

// The finishing pass notes that it works on a job, and counts when the server stopped on it.
func TestFinishStartAndStop(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		id, now := mailbox.OutboxTestID, time.Now()
		start := func(alone bool) mailbox.OutboundStart {
			t.Helper()
			start, err := b.StartFinish(t.Context(), id, now, alone)
			if err != nil {
				t.Fatal(err)
			}
			return start
		}
		stop := func(start mailbox.OutboundStart, survived bool) {
			t.Helper()
			for range 2 {
				if err := b.StopFinish(t.Context(), id, start, survived); err != nil {
					t.Fatal(err)
				}
			}
		}
		b.three(t)
		if none := start(true); len(none.Due) != 0 || none.Alone {
			t.Fatalf("still to be sent: %+v", none)
		}
		if err := b.QuarantineOutbound(t.Context(), id, 2); err != nil {
			t.Fatal(err)
		}
		if err := b.StopFinish(t.Context(), id, mailbox.OutboundStart{}, true); err != nil {
			t.Fatal(err)
		}
		b.want(t, "before", `accepted "own" 1 due`, `retryable "own" 1 due`, `quarantined "" 0 due`)
		first := start(false)
		if len(first.Due) != 1 || first.Stops != 0 || first.Alone || first.Size == 0 {
			t.Fatalf("%+v", first)
		}
		if none := start(true); len(none.Due) != 0 || none.Alone {
			t.Fatalf("two at once: %+v", none)
		}
		// Another server's clock doesn't end a note early.
		for _, ahead := range []time.Duration{-time.Hour, time.Hour} {
			if none, err := b.StartFinish(t.Context(), id, now.Add(ahead), true); err != nil || len(none.Due) != 0 {
				t.Fatalf("a clock off by %v: %+v %v", ahead, none, err)
			}
		}
		stop(first, false)

		for stops := range 12 {
			b.noted(id, -time.Hour)
			if again := start(false); again.Alone != (stops > 0) || again.Stops != min(stops, 9) {
				t.Fatalf("after %d stops: %+v", stops, again)
			} else if stops > 0 {
				if again = start(true); len(again.Due) != 1 || again.Stops != min(stops, 9) {
					t.Fatalf("after %d stops, alone: %+v", stops, again)
				}
			}
		}
		if ids, err := b.UnfinishedOutbound(t.Context(), now); err != nil || len(ids) != 1 {
			t.Fatalf("a pass doesn't find it: %q %v", ids, err)
		}
		if _, _, _, err := b.ReadOutbound(t.Context(), mailbox.OutboxMaster, id); err != nil {
			t.Fatal(err)
		}
		b.noted(id, time.Hour)
		if none := start(true); len(none.Due) != 0 {
			t.Fatalf("noted ahead of the clock: %+v", none)
		}
		b.noted(id, -time.Hour)
		last := start(true)
		stop(first, true) // of long ago
		stop(last, false)
		if again := start(false); !again.Alone || again.Stops != 9 {
			t.Fatalf("given back: %+v", again)
		}
		last = start(true)
		stop(last, true)
		if again := start(false); again.Alone || len(again.Due) != 1 || again.Stops != 0 {
			t.Fatalf("survived: %+v", again)
		}
	})
}

// The finishing pass notes its work on one delivery: another that still waits stays as it is.
func TestFinishLeavesQueuedDeliveries(t *testing.T) {
	for _, survived := range []bool{true, false} {
		t.Run(fmt.Sprint("survived ", survived), func(t *testing.T) {
			eachStartBox(t, func(t *testing.T, b startBox) {
				id := mailbox.OutboxTestID
				if err := b.QueueOutbound(t.Context(), mailbox.OutboxMaster, id, mailbox.IndependentJob()); err != nil {
					t.Fatal(err)
				}
				if err := b.QuarantineOutbound(t.Context(), id, 0); err != nil {
					t.Fatal(err)
				}
				readable := func(what, note string) {
					t.Helper()
					b.want(t, what, `quarantined "`+note+`" 0 due`, `queued "" 0 due`)
					if _, _, _, err := b.ReadOutbound(t.Context(), mailbox.OutboxMaster, id); err != nil {
						t.Fatal(what, err)
					}
				}
				start, err := b.StartFinish(t.Context(), id, time.Now(), false)
				if err != nil || len(start.Due) != 1 {
					t.Fatalf("%+v %v", start, err)
				}
				readable("noted", "final-f1")
				if err := b.StopFinish(t.Context(), id, start, survived); err != nil {
					t.Fatal(err)
				}
				readable("ended", "final-f0")
				b.pending(t, true)
				b.send(t.Context(), t, 1, nil)
			})
		})
	}
}

// A job that an older version ended after the note isn't ended again, nor told about again.
func TestAbandonEndedMeanwhile(t *testing.T) {
	for _, finishing := range []bool{true, false} {
		for _, ended := range []bool{true, false} {
			t.Run(fmt.Sprintf("finishing %v ended %v", finishing, ended), func(t *testing.T) {
				eachStartBox(t, func(t *testing.T, b startBox) {
					id := mailbox.OutboxTestID
					b.three(t)
					var start mailbox.OutboundStart
					if finishing {
						if err := b.QuarantineOutbound(t.Context(), id, 2); err != nil {
							t.Fatal(err)
						}
						var err error
						if start, err = b.StartFinish(t.Context(), id, time.Now(), true); err != nil {
							t.Fatal(err)
						}
					} else {
						start = b.start(t, true)
					}
					if len(start.Due) == 0 {
						t.Fatalf("%+v", start)
					}
					notices := 1
					if ended {
						b.ends(id)
						notices = 0
					}
					rows := b.rows(id)
					if err := b.AbandonOutbound(t.Context(), id, start, time.Now(), func(bool) []byte { return msg("ended", "body") }); err != nil {
						t.Fatal(err)
					}
					if list, err := b.List(t.Context(), "INBOX", 0, 10); err != nil || len(list) != notices {
						t.Fatalf("%d notices, want %d: %v", len(list), notices, err)
					}
					if ended {
						b.want(t, "ended before", rows...)
					}
				})
			})
		}
	}
}

// If nothing that is left can be read, an ended delivery and an attempt nobody ended end with it;
// one that may be under way doesn't.
func TestAbandonFinish(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		job := mailbox.OutboxTestJob()
		for _, to := range []string{"second@outside.test", "third@outside.test"} {
			job.Deliveries = append(job.Deliveries, mailbox.OutboundDelivery{Recipients: []string{to}, Raw: job.Deliveries[0].Raw})
		}
		id := mailbox.OutboxTestID
		if err := b.QueueOutbound(t.Context(), mailbox.OutboxMaster, id, job); err != nil {
			t.Fatal(err)
		}
		b.send(t.Context(), t, 0, &textproto.Error{Code: 552})
		if _, _, err := b.ClaimOutbound(t.Context(), mailbox.OutboxMaster, id, 1, mailbox.OutboxGeneration); err != nil {
			t.Fatal(err)
		}
		if err := b.QuarantineOutbound(t.Context(), id, 2); err != nil {
			t.Fatal(err)
		}
		told := func(bool) []byte { return msg("ended", "body") }
		abandon := func(now time.Time) {
			t.Helper()
			start, err := b.StartFinish(t.Context(), id, now, true)
			if err != nil || len(start.Due) != 1 {
				t.Fatalf("%+v %v", start, err)
			}
			if err := b.AbandonOutbound(t.Context(), id, start, now, told); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now()
		abandon(now)
		rows := b.rows(id)
		if rows[0] != `failed "ended-r0" 1 due` || !strings.HasPrefix(rows[1], `submitting "own" 1`) || rows[2] != rows[0] {
			t.Fatalf("%q", rows)
		}
		if ids, err := b.UnfinishedOutbound(t.Context(), now); err != nil || len(ids) != 0 {
			t.Fatalf("looked at again: %q %v", ids, err)
		}
		abandon(now.Add(48 * time.Hour))
		b.want(t, "a day later", rows[0], rows[0], rows[0])
		if ids, err := b.UnfinishedOutbound(t.Context(), now.Add(365*24*time.Hour)); err != nil || len(ids) != 0 {
			t.Fatalf("looked at again: %q %v", ids, err)
		}
	})
}

// Without memory for a large job it can't be read or claimed, and stays as it was. What became of
// a delivery is recorded all the same: only its text stays stored until a later pass.
func TestLargeOutboundWithoutMemory(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		job := mailbox.OutboxTestJob()
		job.Sent = nil
		job.Deliveries[0].Raw = append(job.Deliveries[0].Raw, bytes.Repeat([]byte("a line of it\r\n"), 2<<20/14)...)
		id := mailbox.OutboxTestID
		busy := func(what string, want bool, do func() error) {
			t.Helper()
			restore := func() {}
			if want {
				restore = mailbox.SendBusyForTest()
			}
			err := do()
			restore()
			if errors.Is(err, imapadapter.ErrOpenBusy) != want || err != nil && !want {
				t.Fatalf("%s, busy %v: %v", what, want, err)
			}
		}
		var claim string
		queue := func() error { return b.QueueOutbound(t.Context(), mailbox.OutboxMaster, id, job) }
		take := func() (err error) {
			_, claim, err = b.ClaimOutbound(t.Context(), mailbox.OutboxMaster, id, 0, mailbox.OutboxGeneration)
			return err
		}
		read := func() error {
			got, _, _, err := b.ReadOutbound(t.Context(), mailbox.OutboxMaster, id)
			if err == nil && !bytes.Equal(got.Deliveries[0].Raw, job.Deliveries[0].Raw) {
				t.Error("another text")
			}
			return err
		}
		busy("queue", true, queue)
		b.want(t, "not queued")
		busy("queue", false, queue)
		busy("read", true, read)
		busy("claim", true, take)
		b.want(t, "not claimed", `queued "" 0 due`)
		busy("read", false, read)
		busy("claim", false, take)

		restore := mailbox.SendBusyForTest()
		err := b.CompleteOutbound(t.Context(), mailbox.OutboxMaster, id, 0, claim, nil)
		restore()
		if err != nil {
			t.Fatal("the outcome:", err)
		}
		if got := b.rows(id); len(got) != 1 || !strings.HasPrefix(got[0], `accepted "own" 1`) {
			t.Fatalf("the outcome: %q", got)
		}
		busy("read", false, read)
	})
}

// A pass reads a job once, however often it asks for it.
func TestPassReadsAJobOnce(t *testing.T) {
	eachStartBox(t, func(t *testing.T, b startBox) {
		job := mailbox.OutboxTestJob()
		job.Deliveries[0].Raw = append(job.Deliveries[0].Raw, bytes.Repeat([]byte("a line of it\r\n"), 2<<20/14)...)
		if err := b.QueueOutbound(t.Context(), mailbox.OutboxMaster, mailbox.OutboxTestID, job); err != nil {
			t.Fatal(err)
		}
		ctx, done := mailbox.Sending(t.Context())
		defer done()
		text := func(ctx context.Context) *byte {
			t.Helper()
			got, _, _, err := b.ReadOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID)
			if err != nil || !bytes.Equal(got.Deliveries[0].Raw, job.Deliveries[0].Raw) {
				t.Fatal("not the job", err)
			}
			return &got.Deliveries[0].Raw[0]
		}
		first := text(ctx)
		if text(ctx) != first {
			t.Error("the pass read it twice")
		}
		if text(t.Context()) == first {
			t.Error("another pass has this one's")
		}
		delivery, _, err := b.ClaimOutbound(ctx, mailbox.OutboxMaster, mailbox.OutboxTestID, 0, mailbox.OutboxGeneration)
		if err != nil || &delivery.Raw[0] != first {
			t.Error("the claim read it again", err)
		}
	})
}
