package ingress

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func TestForwardAttemptScopeAndBudget(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "holding")
	s, err := Open(path, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	other, err := OpenExisting(path, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	const owner, source, address = "alice-id", "alice@example.test", "target@external.test"
	const stamp, sender = "source-and-target-generations", "sender@external.test"
	key := bytes.Repeat([]byte{13}, 32)
	original := []byte("From: " + sender + "\r\n\r\nWhat the local mailbox is owed.\r\n")
	outbound := []byte("From: " + sender + "\r\n\r\nPrepared for one destination.\r\n")
	c := activateTestForward(t, s, owner, address, stamp, key)
	if err := s.SetRoute(ctx, proofRoute(source, owner, 1)); err != nil {
		t.Fatal(err)
	}
	accept := func(i int, revision int64) ForwardScope {
		t.Helper()
		scope := ForwardScope{Cell: "install", Owner: owner, Mailbox: owner, Gateway: LocalSMTPGateway, Delivery: fmt.Sprintf("inbound-%d", i), Destination: c.DestinationID, Revision: revision}
		job, err := SealForwardJob(scope, key, outbound)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.BindNativeSMTP(ctx, scope.Delivery, sender, source, owner); err != nil {
			t.Fatal(err)
		}
		if err := s.AcceptSettling(ctx, scope.Gateway, scope.Delivery, sender, original, nil, nil, nil, ScanClean, job); err != nil {
			t.Fatal(err)
		}
		return scope
	}
	first := accept(0, 1)
	if _, err := s.BeginForwardAttempt(ctx, first, "changed-route", "return-0@example.test", key); !errors.Is(err, ErrForwardAttempt) {
		t.Fatalf("attempt began after source or target generation changed: %v", err)
	}
	results := make(chan error, 2)
	for _, st := range []*Store{s, other} {
		go func() {
			raw, err := st.BeginForwardAttempt(ctx, first, stamp, "return-0@example.test", key)
			if err == nil && !bytes.Equal(raw, outbound) {
				err = errors.New("attempt opened the wrong MIME payload")
			}
			results <- err
		}()
	}
	var took int
	for range 2 {
		if err := <-results; err == nil {
			took++
		} else if !errors.Is(err, ErrForwardAttempt) {
			t.Fatal(err)
		}
	}
	if took != 1 {
		t.Fatalf("%d replicas began one forward", took)
	}
	if err := other.FinishForwardAttempt(ctx, first, "foreign-return@example.test", "accepted"); !errors.Is(err, ErrForwardAttempt) {
		t.Fatalf("wrong attempt authorized outcome: %v", err)
	}
	if err := other.FinishForwardAttempt(ctx, first, "return-0@example.test", "uncertain"); err != nil {
		t.Fatal(err)
	}
	// Giving back an attempt that has ended changes nothing: it may have gone out.
	if err := other.ReleaseForwardAttempt(ctx, "return-0@example.test"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM forward_attempts WHERE delivery=? AND outcome='uncertain'`, first.Delivery).Scan(&left); err != nil || left != 1 {
		t.Fatalf("an ended attempt was forgotten: %d %v", left, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM forward_jobs WHERE delivery=?`, first.Delivery).Scan(&left); err != nil || left != 0 {
		t.Fatalf("terminal attempt retained its ciphertext: %v", err)
	}
	if d, err := s.Get(ctx, first.Gateway, first.Delivery); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, original) {
		t.Fatalf("uncertain attempt lost the original obligation: %v", err)
	}
	for i := 1; i < 9; i++ {
		scope := accept(i, 1)
		ret := fmt.Sprintf("return-%d@example.test", i)
		if _, err := s.BeginForwardAttempt(ctx, scope, stamp, ret, key); err != nil {
			t.Fatalf("allowed spend %d: %v", i, err)
		}
		if err := s.FinishForwardAttempt(ctx, scope, ret, "failed"); err != nil {
			t.Fatal(err)
		}
	}
	ninth, tenth := accept(9, 1), accept(10, 1)
	for _, claim := range []struct {
		store *Store
		scope ForwardScope
		path  string
	}{{s, ninth, "return-9@example.test"}, {other, tenth, "return-10@example.test"}} {
		go func() {
			_, err := claim.store.BeginForwardAttempt(ctx, claim.scope, stamp, claim.path, key)
			results <- err
		}()
	}
	took = 0
	for range 2 {
		if err := <-results; err == nil {
			took++
		} else if !errors.Is(err, ErrCapacity) {
			t.Fatal(err)
		}
	}
	if took != 1 {
		t.Fatalf("%d replicas spent the same last budget slot", took)
	}
	blocked := accept(11, 1)
	ret := "return-11@example.test"
	if _, err := s.db.ExecContext(ctx, `UPDATE forward_attempts SET began=unixepoch()-3600`); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, c.DestinationID, stamp, false, true, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := other.BeginForwardAttempt(ctx, blocked, stamp, ret, key); !errors.Is(err, ErrForwardAttempt) {
		t.Fatalf("revoked consent started an attempt: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM forward_jobs WHERE owner=?`, owner).Scan(&left); err != nil || left != 0 {
		t.Fatalf("revoked consent retained ciphertext: %d, %v", left, err)
	}
	if d, err := s.Get(ctx, blocked.Gateway, blocked.Delivery); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, original) {
		t.Fatalf("revocation discarded the local obligation: %v", err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, c.DestinationID, stamp, true, false, 2); err != nil {
		t.Fatal(err)
	}
	queued := accept(12, 3)
	if _, err := s.RequestForwardConfirmation(ctx, "foreign-owner", "", "foreign@external.test", stamp, key); err != nil {
		t.Fatal(err)
	}
	tables := []string{"forward_destinations", "forward_settings", "forward_confirmation_admissions", "forward_audit", "forward_jobs", "forward_attempts", "forward_arrivals"}
	for _, table := range tables {
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE owner=?", owner).Scan(&left); err != nil || left == 0 {
			t.Fatalf("no %s row to erase: %d, %v", table, left, err)
		}
	}
	if err := other.PurgeForwardOwners(ctx, []string{owner, ""}); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("purge accepted an empty owner: %v", err)
	}
	if rows, err := s.ForwardOwnerRows(ctx, []string{owner}); err != nil || rows == 0 {
		t.Fatalf("invalid scope did not roll back: %d, %v", rows, err)
	}
	if err := other.PurgeForwardOwners(ctx, []string{owner}); err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE owner=?", owner).Scan(&left); err != nil || left != 0 {
			t.Fatalf("purged owner retained %d %s rows: %v", left, table, err)
		}
	}
	if rows, err := s.ForwardOwnerRows(ctx, []string{"foreign-owner"}); err != nil || rows != 3 {
		t.Fatalf("purge changed another owner's %d rows: %v", rows, err)
	}
	if d, err := s.Get(ctx, queued.Gateway, queued.Delivery); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, original) {
		t.Fatalf("purging forwarding state discarded the local obligation: %v", err)
	}
}

func activateTestForward(t *testing.T, s *Store, owner, address, stamp string, key []byte) ForwardConfirmation {
	t.Helper()
	ctx := t.Context()
	c, err := s.RequestForwardConfirmation(ctx, owner, "", address, stamp, key)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := s.ForwardChallenge(ctx, c.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmForwardDestination(ctx, c.Token, challenge, stamp); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, c.DestinationID, stamp, true, false, 0); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestForwardRetryRequiresDefinitePreDATA(t *testing.T) {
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
	const owner, source = "alice", "alice@example.test"
	const stamp, sender = "admitted-restore-and-route", "sender@outside.test"
	key := bytes.Repeat([]byte{71}, 32)
	c := activateTestForward(t, s, owner, "target@external.test", stamp, key)
	if err := s.SetRoute(ctx, proofRoute(source, owner, 1)); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: " + sender + "\r\n\r\nLocal original.\r\n")
	scope := ForwardScope{Cell: "install", Owner: owner, Mailbox: owner, Gateway: LocalSMTPGateway, Delivery: "retry", Destination: c.DestinationID, Revision: 1}
	job, err := SealForwardJob(scope, key, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindNativeSMTP(ctx, scope.Delivery, sender, source, owner); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptSettling(ctx, scope.Gateway, scope.Delivery, sender, raw, nil, nil, nil, ScanClean, job); err != nil {
		t.Fatal(err)
	}
	refuse := func(path string) {
		t.Helper()
		if data, err := other.BeginForwardAttempt(ctx, scope, stamp, path, key); !errors.Is(err, ErrForwardAttempt) || len(data) != 0 {
			t.Fatalf("an attempt not due or already in flight yielded payload: %v", err)
		}
	}
	for n := 1; n <= 3; n++ {
		path := fmt.Sprintf("return-%d@relay.test", n)
		if data, err := s.BeginForwardAttempt(ctx, scope, stamp, path, key); err != nil || !bytes.Equal(data, raw) {
			t.Fatalf("attempt %d could not begin: %v", n, err)
		}
		refuse("unknown-result@relay.test")
		if err := s.FinishForwardAttempt(ctx, scope, path, "pre-data-retry"); err != nil {
			t.Fatal(err)
		}
		refuse("too-soon@relay.test")
		if err := other.FinishForwardAttempt(ctx, scope, path, "accepted"); !errors.Is(err, ErrForwardAttempt) {
			t.Fatalf("late completion altered an earlier retry: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE forward_attempts SET retry_after=unixepoch() WHERE attempt=?`, n); err != nil {
			t.Fatal(err)
		}
		refuse(path)
	}
	refuse("exhausted@relay.test")
	var charged, queued, exhausted int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM forward_attempts), (SELECT count(*) FROM forward_jobs),
	  (SELECT count(*) FROM forward_attempts WHERE attempt=3 AND outcome='failed')`).Scan(&charged, &queued, &exhausted); err != nil || charged != 3 || queued != 0 || exhausted != 1 {
		t.Fatalf("after exhaustion: charges=%d queued=%d failed=%d err=%v", charged, queued, exhausted, err)
	}
	if d, err := other.Get(ctx, scope.Gateway, scope.Delivery); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("attempt exhaustion lost the local obligation: %v", err)
	}
}

func TestForwardRetryMigratesExistingAttempts(t *testing.T) {
	ctx := t.Context()
	home := filepath.Join(t.TempDir(), "holding")
	s, err := Open(home, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.ExecContext(ctx, `DROP TABLE forward_attempts;
CREATE TABLE forward_attempts (gateway TEXT NOT NULL, delivery TEXT NOT NULL, mailbox TEXT NOT NULL, destination TEXT NOT NULL,
 cell TEXT NOT NULL, owner TEXT NOT NULL, revision BIGINT NOT NULL, return_tag TEXT NOT NULL UNIQUE,
 began BIGINT NOT NULL, outcome TEXT NOT NULL, PRIMARY KEY(gateway,delivery,mailbox,destination));
CREATE INDEX forward_attempt_clock ON forward_attempts(began);
INSERT INTO forward_attempts VALUES ('maddy-local','old','owner','target','install','owner',7,'existing-tag',100,'begun');`)
	closeErr := s.Close()
	if err := errors.Join(err, closeErr); err != nil {
		t.Fatal(err)
	}
	s, err = OpenExisting(home, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var outcome string
	var attempt, began, due int64
	if err := s.db.QueryRowContext(ctx, `SELECT outcome,attempt,began,retry_after FROM forward_attempts WHERE return_tag='existing-tag'`).Scan(&outcome, &attempt, &began, &due); err != nil || outcome != "begun" || attempt != 1 || began != 100 || due != 0 {
		t.Fatalf("migration changed an in-flight attempt: outcome=%q attempt=%d began=%d retry_after=%d err=%v", outcome, attempt, began, due, err)
	}
}
