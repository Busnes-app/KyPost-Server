//go:build linux

package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// The hourly pass reaches a mailbox with a stopped message on either database: PostgreSQL gives
// a hint per mailbox, a SQLite file gives none and is always looked at.
func TestFinishOutboxReachesEveryMailbox(t *testing.T) {
	ctx := context.Background()
	r, created := receivingFixture(t)
	secretDir := t.TempDir()
	sender := sso.NativeOutbound{ConfigDir: r.configDir, StateRoot: r.stateDir, SecretDir: secretDir, Accounts: r.accounts, Domains: r.domains, Settings: sso.NewStore(r.configDir)}
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(r.configDir, "native-relay.json"), filepath.Join(secretDir, "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: created[0].NativeMailboxIssuer, Host: "127.0.0.1", Port: 25, Username: "operator", Password: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for i, u := range created {
		from := []string{"one@example.test", "two@example.test"}[i]
		raw := mailmsg.Message{From: from, To: []string{"recipient@outside.test"}, Subject: "stopped", Body: "body"}.Build()
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		job := mailbox.OutboundJob{From: from, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, AutoReply: true, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"recipient@outside.test"}, Raw: raw}}}
		if err := sender.Queue(ctx, u.ID, id, job); err != nil {
			t.Fatal(err)
		}
		ids[u.ID] = id
	}
	expect := func(want ...string) {
		t.Helper()
		finishOutbox(ctx, runDeps{users: r.accounts, logger: newTestLogger(t)}, sender, r.life)
		for i, u := range created {
			statuses, _, err := sender.Status(ctx, u.ID, ids[u.ID])
			if err != nil || len(statuses) != 1 || statuses[0].State != want[i] {
				t.Errorf("mailbox %d: %+v %v, want %s", i, statuses, err, want[i])
			}
		}
	}
	expect("queued", "queued")
	for i, u := range created {
		if err := sender.Quarantine(ctx, u.ID, ids[u.ID], 0); err != nil {
			t.Fatal(i, err)
		}
	}
	expect("failed", "failed")
}

// A mailbox that is stuck gives way to the next one, and has its turn again an hour later.
func TestFinishOutboxPassesAStuckMailbox(t *testing.T) {
	ctx := context.Background()
	r, created := receivingFixture(t)
	secretDir := t.TempDir()
	sender := sso.NativeOutbound{ConfigDir: r.configDir, StateRoot: r.stateDir, SecretDir: secretDir, Accounts: r.accounts, Domains: r.domains, Settings: sso.NewStore(r.configDir)}
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(r.configDir, "native-relay.json"), filepath.Join(secretDir, "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: created[0].NativeMailboxIssuer, Host: "127.0.0.1", Port: 25, Username: "operator", Password: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for i, u := range created {
		from := []string{"one@example.test", "two@example.test"}[i]
		raw := mailmsg.Message{From: from, To: []string{"recipient@outside.test"}, Subject: "stopped", Body: "body"}.Build()
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		if err := sender.Queue(ctx, u.ID, id, mailbox.OutboundJob{From: from, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Sent: raw, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"recipient@outside.test"}, Raw: raw}}}); err != nil {
			t.Fatal(err)
		}
		if err := sender.Quarantine(ctx, u.ID, id, 0); err != nil {
			t.Fatal(err)
		}
		ids[u.ID] = id
	}
	stuck := "" // the first one the pass comes to
	remove := mailbox.InstallSeal(func(ctx context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if stuck == "" {
			stuck = owner.Subject
		}
		if stuck == owner.Subject {
			<-ctx.Done()
			return nil, nil, nil, ctx.Err()
		}
		return raw, nil, func() {}, nil
	})
	defer remove()
	limit := finishOutboxMax
	finishOutboxMax = 2 * time.Second
	defer func() { finishOutboxMax = limit }()
	expect := func(waiting int) {
		t.Helper()
		finishOutbox(ctx, runDeps{users: r.accounts, logger: newTestLogger(t)}, sender, r.life)
		for _, u := range created {
			statuses, _, err := sender.Status(ctx, u.ID, ids[u.ID])
			if err != nil || len(statuses) != 1 {
				t.Fatal(statuses, err)
			}
			if statuses[0].State == "quarantined" {
				waiting--
			}
		}
		if waiting != 0 {
			t.Errorf("%d more mailboxes should wait", waiting)
		}
	}
	expect(1)
	finishOutboxMax = limit
	remove()
	expect(0)
}
