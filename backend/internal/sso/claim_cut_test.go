//go:build linux

package sso

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// A failover while an attempt is claimed breaks more than the claim's own connection. However
// many commits bring no answer, the mail is sent exactly once: now, or by the next attempt.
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
			if how == "send" {
				_, err = sender.Send(t.Context(), u.ID, id, job)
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
			case state == "retryable" && sends == 0 && err != nil:
				gaveBack = true
			default:
				t.Errorf("%s, %d commits: %s and sent %d times (%v)", how, commits, state, sends, err)
			}
		}
	}
	if !gaveBack {
		t.Error("the authority never failed after the claim")
	}
}
