//go:build linux

package sso

import (
	"net/textproto"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// A failover while an attempt is claimed breaks more than the claim's own connection. However
// many commits bring no answer, the mail is sent exactly once: now, or by the next attempt, and
// one that sent nothing doesn't count.
func TestClaimWithoutAnAnswerIsStillSent(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	sender, u, job := outboundFixture(t)
	devices, err := state.OpenNative(filepath.Join(sender.StateRoot, "users", u.ID), u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer devices.Close()
	device := state.NativeDevice{DeviceID: "phone", SecretHash: "credential", Platform: "android", PushToken: "push"}
	if err := devices.UpsertNativeDevice(device); err != nil {
		t.Fatal(err)
	}
	job.DeviceID, job.DeviceWitness = device.DeviceID, state.NativeDeviceWitness(device)
	sends := 0
	mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { sends++; return "", nil })
	t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
	next := int32(0)
	sender.Now = func() time.Time { // asked right before the job is queued or claimed
		arm(next)
		next = 0
		return time.Now()
	}
	gaveBack := false
	for _, how := range []string{"send", "submit"} {
		for commits := int32(1); commits <= 4; commits++ {
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				t.Fatal(err)
			}
			if how == "submit" {
				if err := sender.Queue(t.Context(), u.ID, id, job); err != nil {
					t.Fatal(err)
				}
			}
			sends = 0
			before := cut()
			next = commits
			var result NativeOutboundResult
			if how == "send" {
				result, err = sender.Send(t.Context(), u.ID, id, job)
			} else {
				_, err = sender.Submit(t.Context(), u.ID, id, 0)
			}
			arm(0)
			if cut() == before {
				t.Fatalf("%s: no commit lost its answer", how)
			}
			statuses, _, statusErr := sender.Status(t.Context(), u.ID, id)
			if statusErr != nil || len(statuses) != 1 {
				t.Fatalf("%s, %d commits: %+v %v (%v)", how, commits, statuses, statusErr, err)
			}
			state := statuses[0].State
			t.Logf("%s, %d of %d commits: %s, %d sent, %v", how, cut()-before, commits, state, sends, err)
			switch {
			case state == "accepted" && sends == 1:
			case state == "queued" && statuses[0].Attempts == 0 && sends == 0 && err != nil:
				gaveBack = true
				if result.NotStored || !WillRetry(statuses[0], err) {
					t.Errorf("%s, %d commits: the sender hears that it isn't kept", how, commits)
				}
			default:
				t.Errorf("%s, %d commits: %s and sent %d times (%v)", how, commits, state, sends, err)
			}
		}
	}
	if !gaveBack {
		t.Error("the authority never failed after the claim")
	}
}

// The database can stay away for longer than a request waits. The claim is given back once it
// answers, here once it takes writes to the delivery again.
func TestClaimIsGivenBackAfterALongOutage(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	defer dbbackend.OweEveryForTest(50 * time.Millisecond)()
	sender, u, job := outboundFixture(t)
	devices, err := state.OpenNative(filepath.Join(sender.StateRoot, "users", u.ID), u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer devices.Close()
	device := state.NativeDevice{DeviceID: "phone", SecretHash: "credential", Platform: "android", PushToken: "push"}
	if err := devices.UpsertNativeDevice(device); err != nil {
		t.Fatal(err)
	}
	job.DeviceID, job.DeviceWitness = device.DeviceID, state.NativeDeviceWitness(device)
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Queue(t.Context(), u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	a, _, err := NewLifecycleStore(sender.ConfigDir).NativeMailboxAssignment(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	db, err := dbbackend.Open(filepath.Join(a.Dir(sender.StateRoot), "mailbox", "mailbox.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE FUNCTION away() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'read-only' USING ERRCODE = '25006'; END $$;
CREATE TRIGGER away BEFORE UPDATE ON outbox_deliveries FOR EACH ROW WHEN (OLD.state = 'submitting') EXECUTE FUNCTION away()`); err != nil {
		t.Fatal(err)
	}
	sender.Now = func() time.Time { arm(2); return time.Now() }
	if _, err := sender.Submit(t.Context(), u.ID, id, 0); err == nil || cut() != 2 {
		t.Fatal(err, cut())
	}
	status := func() mailbox.OutboundStatus {
		t.Helper()
		statuses, _, err := sender.Status(t.Context(), u.ID, id)
		if err != nil || len(statuses) != 1 {
			t.Fatal(statuses, err)
		}
		return statuses[0]
	}
	if st := status(); st.State != "submitting" {
		t.Fatalf("the test's outage didn't hold: %+v", st)
	}
	if _, err := db.Exec(`DROP FUNCTION away() CASCADE`); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); status().State == "submitting"; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never given back")
		}
	}
	if st := status(); st.State != "queued" || st.Attempts != 0 {
		t.Fatalf("%+v", st)
	}
}

// The mail has left and the database then takes no write. The outcome is recorded once it does,
// and nothing is sent twice.
func TestOutcomeIsRecordedAfterALongOutage(t *testing.T) {
	dbbackend.RequirePostgres(t)
	defer dbbackend.OweEveryForTest(50 * time.Millisecond)()
	for want, answer := range map[string]error{
		"accepted":  nil,
		"retryable": &textproto.Error{Code: 451, Msg: "later"},
		"failed":    &textproto.Error{Code: 550, Msg: "no"},
		"uncertain": mailmsg.ErrSMTPAcceptanceUncertain,
	} {
		t.Run(want, func(t *testing.T) {
			sender, u, job := outboundFixture(t)
			var sends atomic.Int32
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { sends.Add(1); return "", answer })
			t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				t.Fatal(err)
			}
			if err := sender.Queue(t.Context(), u.ID, id, job); err != nil {
				t.Fatal(err)
			}
			a, _, err := NewLifecycleStore(sender.ConfigDir).NativeMailboxAssignment(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			db, err := dbbackend.Open(filepath.Join(a.Dir(sender.StateRoot), "mailbox", "mailbox.db"), dbbackend.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`CREATE FUNCTION away() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'read-only' USING ERRCODE = '25006'; END $$;
CREATE TRIGGER away BEFORE UPDATE ON outbox_deliveries FOR EACH ROW WHEN (OLD.state = 'submitting') EXECUTE FUNCTION away()`); err != nil {
				t.Fatal(err)
			}
			if _, err := sender.Submit(t.Context(), u.ID, id, 0); err == nil {
				t.Fatal("the test's outage didn't hold")
			}
			status := func() mailbox.OutboundStatus {
				t.Helper()
				statuses, _, err := sender.Status(t.Context(), u.ID, id)
				if err != nil || len(statuses) != 1 {
					t.Fatal(statuses, err)
				}
				return statuses[0]
			}
			if st := status(); st.State != "submitting" {
				t.Fatalf("before the database is back: %+v", st)
			}
			if _, err := db.Exec(`DROP FUNCTION away() CASCADE`); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(5 * time.Second); status().State == "submitting"; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("never recorded")
				}
			}
			if st := status(); st.State != want || st.Attempts != 1 || sends.Load() != 1 {
				t.Fatalf("%+v, sent %d times", st, sends.Load())
			}
		})
	}
}

// Nobody can say in time whether the claim itself is stored. It is, and it is given back.
func TestUnsettledClaimIsGivenBack(t *testing.T) {
	after, cut := dbbackend.CutAfterForTest(t)
	defer pgdialect.SettleWaitForTest(time.Nanosecond)()
	sender, u, job := outboundFixture(t)
	for _, how := range []string{"send", "submit"} {
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		before := cut()
		if how == "submit" {
			if err := sender.Queue(t.Context(), u.ID, id, job); err != nil {
				t.Fatal(err)
			}
		}
		after("SET state='submitting'", 1)
		if how == "send" {
			_, err = sender.Send(t.Context(), u.ID, id, job)
		} else {
			_, err = sender.Submit(t.Context(), u.ID, id, 0)
		}
		if err == nil || cut() != before+1 {
			t.Fatalf("%s: %v, %d answers lost", how, err, cut()-before)
		}
		statuses, _, err := sender.Status(t.Context(), u.ID, id)
		if err != nil || len(statuses) != 1 || statuses[0].State != "queued" || statuses[0].Attempts != 0 {
			t.Errorf("%s: %+v %v", how, statuses, err)
		}
	}
}
