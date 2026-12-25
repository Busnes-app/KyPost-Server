package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func receivingHealthCodes(h *receivingHealth) (live, ready int) {
	ask := func(path string) int {
		rec := httptest.NewRecorder()
		h.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}
	return ask("/livez"), ask("/readyz")
}

// Only workers that are all busy and never finish ask for a restart: not an idle server, not a
// busy one, and not one that waits for its database. The log says it once.
func TestReceivingLiveness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		h := &receivingHealth{workers: 2}
		want := func(what string, code int) {
			t.Helper()
			for range 3 {
				if live, _ := receivingHealthCodes(h); live != code {
					t.Fatalf("%s: /livez %d, want %d", what, live, code)
				}
			}
		}
		time.Sleep(time.Hour)
		want("idle, no database", 200)
		h.enter()
		time.Sleep(time.Hour)
		want("one worker hangs, one is free", 200)
		for range 10 { // the free one is always busy, but finishes
			h.enter()
			time.Sleep(receivingStuckAfter - time.Second)
			want("busy", 200)
			h.leave()
		}
		want("busy before", 200)
		if log.Len() != 0 {
			t.Fatal(log.String())
		}
		h.enter()
		time.Sleep(receivingStuckAfter)
		want("both hang", 503)
		if n := strings.Count(log.String(), "every receiving worker hangs"); n != 1 {
			t.Fatalf("logged %d times: %s", n, log.String())
		}
		h.leave()
		want("one came back", 200)
	})
}

// A short failover takes no replica out, a long one does, and the first answer brings it back.
// Rspamd is the pod's own: it counts at once, but one lost ping doesn't.
func TestReceivingReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := &receivingHealth{workers: 2, scans: true}
		database, rspamd := make(chan bool), make(chan bool)
		answers := func(set <-chan bool) func(context.Context) error {
			up := true
			return func(ctx context.Context) error {
				select {
				case up = <-set:
				default:
				}
				if up {
					return nil
				}
				<-ctx.Done() // hangs until its time is over
				return errors.New("no answer")
			}
		}
		set := func(c chan bool, up bool) { go func() { c <- up }() }
		want := func(what string, code int) {
			t.Helper()
			synctest.Wait()
			if live, ready := receivingHealthCodes(h); live != 200 || ready != code {
				t.Fatalf("%s: /livez %d, /readyz %d, want 200 and %d", what, live, ready, code)
			}
		}
		h.setServing(true)
		want("nothing checked yet", 503)
		go h.keep(ctx, &h.database, receivingPoolWait, answers(database))
		want("no Rspamd yet", 503)
		go h.keep(ctx, &h.rspamd, receivingCheckEvery, answers(rspamd))
		time.Sleep(time.Second)
		want("both answer", 200)

		set(database, false)
		time.Sleep(60 * time.Second)
		want("a failover", 200)
		time.Sleep(5 * time.Second)
		want("the database stays away", 503)
		set(database, true)
		time.Sleep(receivingPoolWait + receivingCheckEvery)
		want("the database is back", 200)

		set(rspamd, false)
		time.Sleep(3 * time.Second)
		want("one lost ping", 200)
		time.Sleep(receivingRspamdAway)
		want("Rspamd is away", 503)
		set(rspamd, true)
		time.Sleep(2 * receivingCheckEvery)
		want("Rspamd is back", 200)

		h.setServing(false)
		want("stopping", 503)
		h.setServing(true)
		cancel()
		time.Sleep(time.Hour)
		want("nobody checks any more", 503)
	})
}
