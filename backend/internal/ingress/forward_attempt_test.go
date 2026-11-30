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
	var left int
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
