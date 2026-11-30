package ingress

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestForwardConfirmAndConsentStore(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := filepath.Join(root, "holding")
	s, err := Open(path, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const owner, foreign, stamp = "account-a", "account-b", "authority-generation-1"
	const address = "Alias+Tag@remote.test"
	key := bytes.Repeat([]byte{71}, 32)
	for _, bad := range []string{"display <one@remote.test>", "one@remote.test, two@remote.test", "one@remote.test\r\n", "<one@remote.test>", "one@[192.0.2.1]"} {
		if _, err := CanonicalForwardAddress(bad); !errors.Is(err, ErrForwardDestination) {
			t.Fatalf("non-literal destination %q accepted: %v", bad, err)
		}
	}
	first, err := s.RequestForwardConfirmation(ctx, owner, "", "Alias+Tag@REMOTE.TEST", stamp, key)
	if err != nil || first.Address != address {
		t.Fatalf("canonical confirmation address: %+v %v", first.Address, err)
	}
	if _, err = s.RequestForwardConfirmation(ctx, owner, "", address, stamp, key); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("duplicate got a challenge: %v", err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, first.DestinationID, stamp, true, true, 0); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("unverified destination activated: %v", err)
	}
	c, err := s.ForwardChallenge(ctx, first.Token)
	if err != nil || c.Owner != owner || c.ID != first.DestinationID || c.Authority != stamp {
		t.Fatalf("lookup failed to return only its own challenge: %v", err)
	}
	if err := s.ConfirmForwardDestination(ctx, first.Token, c, "different-authority"); !errors.Is(err, ErrForwardChallenge) {
		t.Fatalf("changed authority consumed a challenge: %v", err)
	}
	again, err := s.RequestForwardConfirmation(ctx, owner, first.DestinationID, address, stamp, key)
	if err != nil || again.Token == first.Token {
		t.Fatalf("resend did not rotate challenge: %v", err)
	}
	if _, err := s.ForwardChallenge(ctx, first.Token); !errors.Is(err, ErrForwardChallenge) {
		t.Fatalf("resend did not invalidate prior challenge: %v", err)
	}
	if err := s.ConfirmForwardDestination(ctx, first.Token, c, stamp); !errors.Is(err, ErrForwardChallenge) {
		t.Fatalf("earlier lookup still allowed a superseded challenge: %v", err)
	}
	if _, err := s.RequestForwardConfirmation(ctx, foreign, again.DestinationID, address, stamp, key); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("another owner could resend: %v", err)
	}
	var hash string
	if err := s.db.QueryRowContext(ctx, `SELECT token_hash FROM forward_destinations WHERE owner=?`, owner).Scan(&hash); err != nil || hash != forwardTokenHash(again.Token) || hash == again.Token {
		t.Fatalf("challenge did not persist only its hash: %v", err)
	}
	if !s.postgres {
		dirHasNo(t, root, again.Token)
	}
	c, err = s.ForwardChallenge(ctx, again.Token)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenExisting(path, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	done := make(chan error, 2)
	for _, store := range []*Store{s, other} {
		go func() { done <- store.ConfirmForwardDestination(ctx, again.Token, c, stamp) }()
	}
	var succeeded int
	for range 2 {
		err := <-done
		if err == nil {
			succeeded++
		} else if !errors.Is(err, ErrForwardChallenge) {
			t.Fatal(err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("challenge consumed %d times", succeeded)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM forward_settings`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("verification enabled forwarding: %v", err)
	}
	if err := s.UpdateForwardConsent(ctx, foreign, again.DestinationID, stamp, true, true, 0); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("another owner used destination verification: %v", err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, again.DestinationID, stamp, true, true, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, again.DestinationID, stamp, false, true, 0); !errors.Is(err, ErrForwardRevision) {
		t.Fatalf("stale settings write committed: %v", err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, again.DestinationID, stamp, false, true, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateForwardConsent(ctx, owner, again.DestinationID, "replacement", true, true, 2); !errors.Is(err, ErrForwardDestination) {
		t.Fatalf("verification survived an authority change: %v", err)
	}
	third, err := s.RequestForwardConfirmation(ctx, owner, "", "fresh@remote.test", stamp, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = s.ForwardChallenge(ctx, third.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE forward_destinations SET verify_by=unixepoch() WHERE owner=? AND id=?`, owner, third.DestinationID); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmForwardDestination(ctx, third.Token, c, stamp); !errors.Is(err, ErrForwardChallenge) {
		t.Fatalf("confirmation consumed after database-clock expiry: %v", err)
	}
	if _, err := s.RequestForwardConfirmation(ctx, owner, "", "fourth@remote.test", stamp, key); !errors.Is(err, ErrCapacity) {
		t.Fatalf("member daily challenge limit did not apply: %v", err)
	}
	if _, err := s.RequestForwardConfirmation(ctx, foreign, "", "alias+tag@remote.test", stamp, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequestForwardConfirmation(ctx, "account-c", "", "ALIAS+TAG@remote.test", stamp, key); !errors.Is(err, ErrCapacity) {
		t.Fatalf("destination cap missed an ASCII case variant: %v", err)
	}
}
