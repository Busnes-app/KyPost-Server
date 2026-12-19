package app

import (
	"context"
	"testing"
	"time"
)

func TestNativeOutboundWorkerStopsWithoutWork(t *testing.T) {
	for _, native := range []bool{false, true} {
		d := newGracefulShutdownTestDeps(t)
		d.nativeMail = native
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := startNativeOutbound(ctx, d)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("outbox worker did not stop before claiming work")
		}
	}
}

func TestOutboxAllQuietRules(t *testing.T) {
	now := time.Now()
	stamps := map[string]int64{"mb_a": 5, "mb_b": 9}
	quiet := map[string]outboxQuietEntry{
		"mb_a": {stamp: 5, at: now.Add(-time.Minute)},
		"mb_b": {stamp: 9, at: now.Add(-time.Minute)},
	}
	if outboxAllQuiet(false, quiet, stamps, now) {
		t.Fatal("uninitialized quiet map must not skip")
	}
	if !outboxAllQuiet(true, quiet, stamps, now) {
		t.Fatal("matching fresh quiet map should skip")
	}
	// Any bumped stamp wakes discovery.
	bumped := map[string]int64{"mb_a": 6, "mb_b": 9}
	if outboxAllQuiet(true, quiet, bumped, now) {
		t.Fatal("bumped stamp must not skip")
	}
	// Any new mailbox schema wakes discovery.
	added := map[string]int64{"mb_a": 5, "mb_b": 9, "mb_c": 1}
	if outboxAllQuiet(true, quiet, added, now) {
		t.Fatal("new mailbox schema must not skip")
	}
	// Any dropped schema wakes discovery to prune stale entries.
	dropped := map[string]int64{"mb_a": 5}
	if outboxAllQuiet(true, quiet, dropped, now) {
		t.Fatal("dropped mailbox schema must not skip")
	}
	// Backstop expiry wakes discovery even with unchanged stamps.
	expired := map[string]outboxQuietEntry{
		"mb_a": {stamp: 5, at: now.Add(-outboxQuietRecheck)},
		"mb_b": {stamp: 9, at: now.Add(-time.Minute)},
	}
	if outboxAllQuiet(true, expired, stamps, now) {
		t.Fatal("expired backstop must not skip")
	}
}
