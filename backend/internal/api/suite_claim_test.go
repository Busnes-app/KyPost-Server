//go:build linux

package api

import (
	"bufio"
	"context"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// suiteSends are the two sends a suite app repeats until it has an answer, each with its claim.
func suiteSends(t *testing.T) map[string]func(*testing.T) (post func() *httptest.ResponseRecorder, f *kycalFixture, claim string) {
	t.Helper()
	return map[string]func(*testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string){
		"sealed invitation": func(t *testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string) {
			f := newSealedFixture(t)
			mail := sealedMail("CCCCCCCCCCCCCCCCCCCCCC")
			body := f.sealedReq(t, mail, sealedICS, nil)
			return func() *httptest.ResponseRecorder { return postSealed(t, f.srv, body) }, f.kycalFixture, state.KyCalendarClaim(f.userID, mail.MessageID)
		},
		"alert": func(t *testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string) {
			f := newPulseFixture(t)
			return func() *httptest.ResponseRecorder {
				return pulseSend(t, f.srv, pulseSecret, kypulseEventAlert, "ev-claim", alertBody(nil))
			}, f.kycalFixture, state.KyPulseClaim(f.userID, "ev-claim")
		},
	}
}

// The claim is stored and its answer is lost: the message goes out in the same request, once.
func TestSuiteSendWhoseClaimBroughtNoAnswer(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			after, cut := dbbackend.CutAfterForTest(t)
			post, f, _ := setup(t)
			after("INSERT INTO calendar_sealed_sends", 0)
			if rec := post(); rec.Code != http.StatusAccepted || answerCode(rec) != "sent" || cut() != 1 {
				t.Fatalf("%d %s, %d answers lost", rec.Code, rec.Body, cut())
			}
			select {
			case <-f.delivered:
			case <-time.After(smtpWaitTime):
				t.Fatal("nothing delivered")
			}
			if rec := post(); rec.Code != http.StatusOK || answerCode(rec) != "duplicate" {
				t.Fatalf("retry: %d %s", rec.Code, rec.Body)
			}
			noDelivery(t, f, "retry")
		})
	}
}

// "duplicate" says sent. An earlier claim that never ended says nothing: through an IMAP account
// the message may have gone out, so it is not sent again, and the caller is told so.
func TestSuiteSendWithAnUnendedClaim(t *testing.T) {
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			post, f, claim := setup(t)
			if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), state.SealedSend{MessageID: claim, UserID: f.userID, Job: "earlier", ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != nil || !fresh {
				t.Fatal(fresh, err)
			}
			for range 2 { // the second is a replay for the signature guard too
				if rec := post(); rec.Code != http.StatusConflict || answerCode(rec) != "not_confirmed" {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
			}
			noDelivery(t, f, "an unended claim")
		})
	}
}

// A KyPulse alert's claim ends after a day, but not while its message may still be delivered.
func TestKyPulseClaimLastsAsLongAsItsJob(t *testing.T) {
	s, u, _ := maskedFixture(t)
	ctx := t.Context()
	key, err := cryptutil.LoadOrCreateKey(filepath.Join(config.SecretDir(), "native-relay.key"))
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := s.nativeMailAssignment(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(s.userStateDir(u.ID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	const job, generation = "11111111-1111-4111-8111-111111111111", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	message := mailbox.OutboundJob{From: a.Address, RelayGeneration: generation, DirectoryRevision: 1, Deliveries: []mailbox.OutboundDelivery{{
		Recipients: []string{"ops@x.test"}, Raw: []byte("From: " + a.Address + "\r\nTo: ops@x.test\r\nSubject: s\r\n\r\nb\r\n")}}}
	if err := box.QueueOutbound(ctx, key, job, message); err != nil {
		t.Fatal(err)
	}
	r := state.SealedSend{MessageID: state.KyPulseClaim(u.ID, "ev"), UserID: u.ID, Mailbox: u.ID, Job: job, ExpiresAt: 100}
	if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	now := time.Unix(100, 0)
	kept := func(want bool) {
		t.Helper()
		s.sweepSealedSends(ctx, now)
		now = now.Add(kypulseClaimFor + claimKeptPast)
		if rows, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), state.SealedSend{}, 10); err != nil || (len(rows) == 1) != want {
			t.Fatalf("claims %+v (%v), want one: %v", rows, err, want)
		}
	}
	// Before that: the sweep read an expired claim whose job isn't in the outbox, or failed for
	// good. A retry takes it up and renews it, so the sweep can't free the ID any more.
	const failed = "22222222-2222-4222-8222-222222222222"
	if err := box.QueueOutbound(ctx, key, failed, message); err != nil {
		t.Fatal(err)
	}
	_, claimed, err := box.ClaimOutbound(ctx, key, failed, 0, generation)
	if err == nil {
		err = box.CompleteOutbound(ctx, key, failed, 0, claimed, &textproto.Error{Code: 550})
	}
	if err != nil {
		t.Fatal(err)
	}
	for id, old := range map[string]string{"none": "33333333-3333-4333-8333-333333333333", "failed": failed} {
		old := state.SealedSend{MessageID: state.KyPulseClaim(u.ID, id), UserID: u.ID, Mailbox: u.ID, Job: old, ExpiresAt: 50}
		if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, old); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
		retry := old
		retry.Job, retry.ExpiresAt = "44444444-4444-4444-8444-444444444444", 1<<40
		want := map[string]string{"none": old.Job, "failed": retry.Job}[id]
		if got, f := s.claimSend(ctx, retry); f != nil || got != want {
			t.Fatalf("%s: job %q %+v, want %q", id, got, f, want)
		}
		if err := s.globalStore.ForgetSealedSend(ctx, old); err != nil {
			t.Fatal(err)
		}
		if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, state.SealedSend{MessageID: old.MessageID, UserID: u.ID, Mailbox: u.ID, Job: "third", ExpiresAt: 1 << 40}); err != nil || fresh {
			t.Fatal(id, "the event ID was free again", fresh, err)
		}
	}
	kept(true) // queued
	_, claim, err := box.ClaimOutbound(ctx, key, job, 0, generation)
	if err != nil {
		t.Fatal(err)
	}
	kept(true) // being sent
	// Another answer than "duplicate" meanwhile: it may still fail.
	retry := r
	retry.Job, retry.ExpiresAt = "55555555-5555-4555-8555-555555555555", 1<<40
	if _, f := s.claimSend(ctx, retry); f != errUnavailable {
		t.Fatalf("while it is being sent: %+v", f)
	}
	// Another mailbox of the same person says nothing about this one.
	retry.Mailbox = "mbx-other"
	if _, f := s.claimSend(ctx, retry); f != errNotConfirmed {
		t.Fatalf("claimed for another mailbox: %+v", f)
	}
	// Nothing is known while the mailbox can't be read: the claim stays as it is.
	before, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), state.SealedSend{}, 10)
	if err != nil || len(before) != 1 {
		t.Fatal(before, err)
	}
	rename := func(from, to string) {
		t.Helper()
		path := filepath.Join(s.userStateDir(u.ID), "mailbox", "mailbox.db")
		open := func() (*sql.DB, error) { return dbbackend.OpenSQLiteFile(path, "_pragma=busy_timeout(5000)") }
		if dbbackend.Postgres() {
			open = func() (*sql.DB, error) { return dbbackend.Open(path, dbbackend.Options{Kind: mailbox.Kind}) }
		}
		db, err := open()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`ALTER TABLE outbox_deliveries RENAME COLUMN ` + from + ` TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("state", "away")
	s.sweepSealedSends(ctx, now)
	rename("away", "state")
	if after, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), state.SealedSend{}, 10); err != nil || !slices.Equal(after, before) {
		t.Fatalf("an unreadable mailbox changed the claim: %+v, %+v (%v)", before, after, err)
	}
	if err := box.CompleteOutbound(ctx, key, job, 0, claim, nil); err != nil {
		t.Fatal(err)
	}
	kept(false)
}

// Two requests find the same earlier claim, whose job failed for good. One takes it up; the other
// would send under a job of its own.
func TestTwoRetriesTakeUpOneClaim(t *testing.T) {
	s, u, _ := maskedFixture(t)
	ctx := t.Context()
	old := state.SealedSend{MessageID: state.KyPulseClaim(u.ID, "ev"), UserID: u.ID, Mailbox: u.ID, Job: "11111111-1111-4111-8111-111111111111", ExpiresAt: 1 << 40}
	if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, old); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	retry := old
	retry.Job = "22222222-2222-4222-8222-222222222222"
	s.beforeClaimMove = func() {
		s.beforeClaimMove = nil
		if job, f := s.claimSend(ctx, retry); f != nil || job != old.Job {
			t.Errorf("the other request: %q %+v", job, f)
		}
	}
	if job, f := s.claimSend(ctx, retry); f != errUnavailable {
		t.Fatalf("both took it up: %q %+v", job, f)
	}
}

// Somebody else's message ID says nothing: neither whether it was sent, nor is it used up.
func TestSealedSendsOfTwoPeopleShareNoClaim(t *testing.T) {
	f := newSealedFixture(t)
	mail := sealedMail("DDDDDDDDDDDDDDDDDDDDDD")
	other := state.SealedSend{MessageID: state.KyCalendarClaim("somebody-else", mail.MessageID), UserID: "somebody-else", Job: "theirs", ExpiresAt: mail.Expires}
	if _, fresh, err := f.srv.globalStore.ClaimSealedSend(t.Context(), other); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if moved, err := f.srv.globalStore.MoveSealedSend(t.Context(), other, "", other.ExpiresAt); err != nil || !moved { // handed over
		t.Fatal(moved, err)
	}
	if rec := postSealed(t, f.srv, f.sealedReq(t, mail, sealedICS, nil)); rec.Code != http.StatusAccepted || answerCode(rec) != "sent" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// The account's relay takes the message, and its answer is lost. It may have gone out, so a retry
// sends nothing and says so.
func TestSuiteSendWhoseRelayAnswerIsLost(t *testing.T) {
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			post, f, _ := setup(t)
			host, port, taken := deafRelay(t)
			if err := writeIMAPConfigPayload(f.srv.userIMAPConfigPath(f.userID), f.srv.imapConfigKeyPath, imapConfigPayload{
				Host: "imap.example.com", Port: 993, Username: "alice@example.com", Password: "pw", Mailbox: "INBOX", SMTPHost: host, SMTPPort: port, UpdatedAt: "test"}); err != nil {
				t.Fatal(err)
			}
			if rec := post(); rec.Code != http.StatusServiceUnavailable || answerCode(rec) != "smtp_failed" || taken.Load() != 1 {
				t.Fatalf("%d %s, %d taken", rec.Code, rec.Body, taken.Load())
			}
			if rec := post(); rec.Code != http.StatusConflict || answerCode(rec) != "not_confirmed" || taken.Load() != 1 {
				t.Fatalf("retry: %d %s, %d taken", rec.Code, rec.Body, taken.Load())
			}
		})
	}
}

// deafRelay takes each message and hangs up without an answer to it.
func deafRelay(t *testing.T) (host string, port int, taken *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	taken = &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.WriteString(conn, "220 relay\r\n")
				lines, data := bufio.NewScanner(conn), false
				for lines.Scan() {
					line := lines.Text()
					switch {
					case data && line == ".":
						taken.Add(1)
						return
					case data:
					case strings.HasPrefix(line, "EHLO"):
						_, _ = io.WriteString(conn, "250-relay\r\n250 AUTH PLAIN\r\n")
					case strings.HasPrefix(line, "AUTH"):
						_, _ = io.WriteString(conn, "235 ok\r\n")
					case line == "DATA":
						data = true
						_, _ = io.WriteString(conn, "354 go on\r\n")
					default:
						_, _ = io.WriteString(conn, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, taken
}

// Nobody could say in time whether the claim is stored; nothing was sent under it. It is given
// back, so a retry sends.
func TestSuiteClaimNobodyCouldSettle(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			after, cut := dbbackend.CutAfterForTest(t)
			post, f, _ := setup(t)
			restore := pgdialect.SettleWaitForTest(150 * time.Millisecond) // long enough to ask once
			after("INSERT INTO calendar_sealed_sends", 0)
			rec := post()
			restore()
			if rec.Code != http.StatusServiceUnavailable || cut() != 1 {
				t.Fatalf("%d %s, %d answers lost", rec.Code, rec.Body, cut())
			}
			noDelivery(t, f, "an unsettled claim")
			if rec := post(); rec.Code != http.StatusAccepted || answerCode(rec) != "sent" {
				t.Fatalf("retry: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// The relay took the message, and the database can't store that right now. It is stored later, so a
// retry is told that the message was sent.
func TestSuiteSendIsRecordedLater(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("the test puts a trigger into the database file")
	}
	defer dbbackend.OweEveryForTest(20 * time.Millisecond)()
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			post, f, _ := setup(t)
			db, err := dbbackend.OpenSQLiteFile(filepath.Join(f.srv.stateDir, "state.db"), "_pragma=busy_timeout(5000)")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			exec := func(q string) {
				t.Helper()
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE TRIGGER away BEFORE UPDATE ON calendar_sealed_sends BEGIN SELECT RAISE(ABORT, 'away'); END`)
			if rec := post(); rec.Code != http.StatusAccepted {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if rec := post(); answerCode(rec) != "not_confirmed" {
				t.Fatalf("not stored yet: %d %s", rec.Code, rec.Body)
			}
			exec(`DROP TRIGGER away`)
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if rec := post(); answerCode(rec) == "duplicate" {
					return
				} else if time.Now().After(end) {
					t.Fatalf("never stored: %d %s", rec.Code, rec.Body)
				}
			}
		})
	}
}
