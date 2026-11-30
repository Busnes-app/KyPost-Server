package ingress

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestForwardAttemptRequiresFirstRCPTConsent(t *testing.T) {
	cases := []struct {
		name              string
		bindBeforeConsent bool
		change            string
	}{
		{name: "current"},
		{name: "first bind before consent", bindBeforeConsent: true},
		{name: "ordinary bind", change: "ordinary"},
		{name: "late alias", bindBeforeConsent: true, change: "alias"},
		{name: "new consent revision", bindBeforeConsent: true, change: "revision"},
		{name: "reconsent after RCPT", change: "reconsent"},
		{name: "changed stamp", change: "stamp"},
		{name: "expired arrival", change: "expiry"},
		{name: "unavailable witness", change: "fault"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := t.Context()
			home := filepath.Join(t.TempDir(), "holding")
			s, err := Open(home, proofLimits)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			other, err := OpenExisting(home, proofLimits)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = other.Close() })
			const owner, source, alias = "alice", "alice@example.test", "alias@example.test"
			const sender, destination, path = "sender@external.test", "target@external.test", "return@relay.test"
			const id = "test-arrival"
			stamp := "original-source-and-target"
			key := bytes.Repeat([]byte{11}, 32)
			original := []byte("From: " + sender + "\r\n\r\nOriginal local content.\r\n")
			payload := []byte("From: " + sender + "\r\n\r\nPrepared content.\r\n")
			for _, address := range []string{source, alias} {
				if err := s.SetRoute(ctx, proofRoute(address, owner, 1)); err != nil {
					t.Fatal(err)
				}
			}
			bind := func(address string) {
				t.Helper()
				if err := s.BindNativeSMTP(ctx, id, sender, address, owner); err != nil {
					t.Fatal(err)
				}
			}
			confirm, err := other.RequestForwardConfirmation(ctx, owner, "", destination, stamp, key)
			if err != nil {
				t.Fatal(err)
			}
			challenge, err := other.ForwardChallenge(ctx, confirm.Token)
			if err != nil {
				t.Fatal(err)
			}
			if err := other.ConfirmForwardDestination(ctx, confirm.Token, challenge, stamp); err != nil {
				t.Fatal(err)
			}
			if c.bindBeforeConsent {
				bind(source)
			}
			if err := other.UpdateForwardConsent(ctx, owner, confirm.DestinationID, stamp, true, true, 0); err != nil {
				t.Fatal(err)
			}
			if c.change == "fault" {
				_, err := s.db.ExecContext(ctx, pick(s.postgres,
					`CREATE TRIGGER fail_arrival BEFORE INSERT ON forward_arrivals BEGIN SELECT RAISE(ABORT,'witness unavailable'); END`,
					`ALTER TABLE forward_arrivals ADD CONSTRAINT fail_arrival CHECK (revision<0)`))
				if err != nil {
					t.Fatal(err)
				}
			}
			if c.change == "ordinary" {
				if err := s.Bind(ctx, LocalSMTPGateway, id, sender, source); err != nil {
					t.Fatal(err)
				}
			} else {
				bind(source)
			}
			revision := int64(1)
			switch c.change {
			case "alias":
				bind(alias)
			case "revision", "reconsent":
				if err := other.UpdateForwardConsent(ctx, owner, confirm.DestinationID, stamp, true, false, 1); err != nil {
					t.Fatal(err)
				}
				revision = 2
			case "stamp":
				stamp = "restored-or-reassigned"
				if _, err := other.db.ExecContext(ctx, `UPDATE forward_destinations SET authority=? WHERE owner=?`, stamp, owner); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				if _, err := other.db.ExecContext(ctx, `UPDATE forward_arrivals SET expires=unixepoch() WHERE owner=?`, owner); err != nil {
					t.Fatal(err)
				}
			}
			scope := ForwardScope{Cell: "install", Owner: owner, Mailbox: owner, Gateway: LocalSMTPGateway, Delivery: id, Destination: confirm.DestinationID, Revision: revision}
			job, err := SealForwardJob(scope, key, payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := other.AcceptSettling(ctx, LocalSMTPGateway, id, sender, original, nil, nil, nil, ScanClean, job); err != nil {
				t.Fatal(err)
			}
			eligible := c.change == "" && !c.bindBeforeConsent
			if !eligible {
				var queued bool
				if err := other.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM forward_jobs)`).Scan(&queued); err != nil || queued {
					t.Fatalf("staged ciphertext without valid first-RCPT consent: %v", err)
				}
				// Verify durable begin also refuses a stale row independently of acceptance.
				if _, err := other.db.ExecContext(ctx, `INSERT INTO forward_jobs(gateway,delivery,mailbox,destination,cell,org,owner,revision,expires,payload)
				  VALUES (?,?,?,?,?,'',?,?,unixepoch()+900,?)`, scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, owner, scope.Revision, job.payload); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := s.BeginForwardAttempt(ctx, scope, stamp, path, key)
			if eligible {
				if err != nil || !bytes.Equal(raw, payload) {
					t.Fatalf("current RCPT consent did not authorize the matching payload: %v", err)
				}
			} else if !errors.Is(err, ErrForwardAttempt) || len(raw) != 0 {
				t.Fatalf("egress allowed without current first-RCPT consent: %v", err)
			}
			if d, err := other.Get(ctx, LocalSMTPGateway, id); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, original) {
				t.Fatalf("original obligation was not preserved: %v", err)
			}
		})
	}
}
