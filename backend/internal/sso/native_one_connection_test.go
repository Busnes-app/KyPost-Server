//go:build linux

package sso

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// A send and a delivery hold the domain fence on one connection and then need one more, never
// two: with two, holders could wait for each other's while everybody else waits for the fence.
func TestSendNeedsOneConnectionBesideItsFence(t *testing.T) {
	sender, u, job, _ := fencedOutbound(t)
	raw := []byte("From: one@example.test\r\nTo: one@example.test\r\nSubject: self\r\n\r\nmessage\r\n")
	local := job
	local.Deliveries = []mailbox.OutboundDelivery{{Recipients: []string{"one@example.test"}, Raw: raw}}
	remote, self := queueSend(t, sender, u, job), queueSend(t, sender, u, local)
	dbbackend.FillPoolForTest(t, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, _ = sender.Submit(ctx, u.ID, remote, 0) // the loopback relay refuses; the claim is what counts
	if statuses, _, err := sender.Status(ctx, u.ID, remote); err != nil || len(statuses) != 1 || statuses[0].Attempts != 1 {
		t.Error("the send did not claim its delivery", statuses, err)
	}
	if result, err := sender.Submit(ctx, u.ID, self, 0); err != nil || !result.Accepted {
		t.Error("the local delivery stopped", result, err)
	}
	queueSend(t, sender, u, job)
}

// A fence held for long names its kind and the operation in the log, and no ID.
func TestLongFenceHoldIsLogged(t *testing.T) {
	sender, _, _, _ := fencedOutbound(t)
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)
	hold := func(d time.Duration) {
		ctx, release, err := vol.Lock(t.Context(), filepath.Join(sender.ConfigDir, NativeDomainsFile), vol.FenceNativeDomains, vol.Shared)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		_, nested, err := vol.Lock(ctx, filepath.Join(sender.ConfigDir, "x"), vol.FenceMailbox+"private-id", vol.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		defer nested()
		time.Sleep(d)
	}
	hold(0)
	if strings.Contains(log.String(), "held for long") {
		t.Fatal("a short hold was logged", log.String())
	}
	hold(1100 * time.Millisecond)
	line := log.String()
	for _, want := range []string{`target="native-domains(shared) mailbox"`, "duration_ms=1", "sso.TestLongFenceHoldIsLogged"} {
		if !strings.Contains(line, want) {
			t.Error("missing", want, "in", line)
		}
	}
	if strings.Contains(line, "private-id") || strings.Count(line, "held for long") != 1 {
		t.Error("wrong log", line)
	}
}
