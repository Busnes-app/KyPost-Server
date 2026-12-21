package processor

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The shared quiet skip passes over a mailbox only while nothing changed
// since its last quiet pass, wakes it for a new write or a due snooze, and a
// restarted poller (or one taking a mailbox over) skips nothing until its own
// pass, however much went dirty while it was away.
func TestSharedQuietSkipSurvivesRestart(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	limits := mailbox.NativeLimits(1 << 30)
	stores := map[string]*mailbox.Store{}
	for _, id := range []string{"uA", "uB"} {
		o := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-" + id, Mailbox: id}
		if err := mailbox.PrepareShared(ctx, "orgA", o, limits, true); err != nil {
			t.Fatal(err)
		}
		s, err := mailbox.OpenShared(ctx, "orgA", o, limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		stores[id] = s
	}
	n := 0
	write := func(id string) {
		t.Helper()
		n++
		r := mailbox.Receipt{Gateway: "gw", Delivery: "d" + string(rune('0'+n)), Sender: "a@example.org",
			Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}}
		raw := "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nbody\r\n"
		if _, err := stores[id].Import(ctx, r, bytes.NewReader([]byte(raw))); err != nil {
			t.Fatal(err)
		}
	}
	a, b := mailbox.MailboxRef{Org: "orgA", Mailbox: "uA"}, mailbox.MailboxRef{Org: "orgA", Mailbox: "uB"}
	sa, sb := state.ScopeRef{Org: "orgA", Scope: "uA"}, state.ScopeRef{Org: "orgA", Scope: "uB"}
	now := time.Now()
	load := func(q *sharedQuiet) {
		t.Helper()
		if err := q.load(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	pass := func(q *sharedQuiet, box mailbox.MailboxRef) { q.setQuiet(box, q.stamp(box), now) }

	write("uA")
	q := &sharedQuiet{}
	load(q)
	pass(q, a)
	pass(q, b)
	if !q.skip(a, sa, now) || !q.skip(b, sb, now) {
		t.Fatal("unchanged mailboxes after a quiet pass must be skipped")
	}

	write("uA")
	load(q)
	if q.skip(a, sa, now) || !q.skip(b, sb, now) {
		t.Fatal("only the mailbox written since its pass may be woken")
	}
	pass(q, a)

	// Mail arrives for uB while this poller is down; the restarted poller
	// starts empty and passes everything once.
	write("uB")
	restarted := &sharedQuiet{}
	load(restarted)
	if restarted.skip(a, sa, now) || restarted.skip(b, sb, now) {
		t.Fatal("a restarted poller skipped a mailbox before its own pass")
	}
	if restarted.stamp(b) != e.Int(t, `SELECT dirty_seq FROM kypost_mail.mailbox_dirty WHERE mailbox_id = 'uB'`) {
		t.Fatal("the restarted poller missed a write made while it was down")
	}
	pass(restarted, a)
	pass(restarted, b)
	if !restarted.skip(a, sa, now) || !restarted.skip(b, sb, now) {
		t.Fatal("after its first pass the restarted poller must skip unchanged mailboxes")
	}

	// A due snooze wakes its scope's mailbox even when nothing was written.
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at) VALUES ('orgA', 'uB', 'm', $1)`, now.Unix()-1); err != nil {
		t.Fatal(err)
	}
	load(restarted)
	if restarted.skip(b, sb, now) || !restarted.skip(a, sa, now) {
		t.Fatal("a due snooze must wake only its own mailbox")
	}

	// The quiet recheck still bounds every skip.
	if restarted.skip(a, sa, now.Add(quietRecheck)) {
		t.Fatal("a skip outlived the quiet recheck")
	}
}

// More scopes with a due snooze than one discovery page: load reads every
// page, so each is due and none of their mailboxes is skipped.
func TestSharedQuietLoadsEveryDueSnoozePage(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now()
	var scopes []state.ScopeRef
	for _, org := range []string{"orgA", "orgB"} {
		for _, id := range []string{"u1", "u2", "u3"} {
			scopes = append(scopes, state.ScopeRef{Org: org, Scope: org + "-" + id})
		}
	}
	for _, sc := range scopes {
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at) VALUES ($1, $2, 'user', 'active', 0)`, sc.Org, sc.Scope); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at) VALUES ($1, $2, 'm1', $3), ($1, $2, 'm2', $3)`, sc.Org, sc.Scope, now.Unix()-1); err != nil {
			t.Fatal(err)
		}
	}
	page := sharedQuietPage
	t.Cleanup(func() { sharedQuietPage = page })
	sharedQuietPage = 2
	q := &sharedQuiet{}
	if err := q.load(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(q.due) != len(scopes) {
		t.Fatalf("%d scopes due, want %d", len(q.due), len(scopes))
	}
	for _, sc := range scopes {
		box := mailbox.MailboxRef{Org: sc.Org, Mailbox: sc.Scope}
		q.setQuiet(box, q.stamp(box), now)
		if !q.due[sc] || q.skip(box, sc, now) {
			t.Errorf("scope %+v: due %t, skipped %t; want due and not skipped", sc, q.due[sc], q.skip(box, sc, now))
		}
	}
}
