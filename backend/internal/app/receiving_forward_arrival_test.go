//go:build linux

package app

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func TestNativeReceivingWitnessesForwardConsentAtRCPT(t *testing.T) {
	r, owners := receivingFixture(t)
	other := separateReceiver(t, r)
	ctx := t.Context()
	const sender, recipient, destination = "sender@outside.test", "one@example.test", "target@outside.test"
	const before, after = "rcpt-before-consent", "rcpt-after-consent"
	const returnPath = "return@relay.test"
	owner := owners[0].ID
	key := bytes.Repeat([]byte{71}, 32)
	if err := r.bind(ctx, before, sender, recipient); err != nil {
		t.Fatal(err)
	}
	var confirmation ingress.ForwardConfirmation
	withAuthority := func(action func(context.Context, string) error) {
		t.Helper()
		if err := other.life.WithNativeForwardingAccess(ctx, other.stateDir, other.configDir,
			sso.NewStore(other.configDir), other.domains, other.accounts, owner, destination, action); err != nil {
			t.Fatal(err)
		}
	}
	withAuthority(func(ctx context.Context, stamp string) error {
		var err error
		confirmation, err = other.holding.RequestForwardConfirmation(ctx, owner, "", destination, stamp, key)
		if err != nil {
			return err
		}
		challenge, err := other.holding.ForwardChallenge(ctx, confirmation.Token)
		if err != nil {
			return err
		}
		if err := other.holding.ConfirmForwardDestination(ctx, confirmation.Token, challenge, stamp); err != nil {
			return err
		}
		return other.holding.UpdateForwardConsent(ctx, owner, confirmation.DestinationID, stamp, true, true, 0)
	})
	for _, id := range []string{before, after} {
		if err := r.bind(ctx, id, sender, recipient); err != nil {
			t.Fatal(err)
		}
		raw := []byte("From: " + sender + "\r\n\r\n" + id + "\r\n")
		scope := ingress.ForwardScope{Cell: "install", Owner: owner, Mailbox: owner, Gateway: receivingGateway,
			Delivery: id, Destination: confirmation.DestinationID, Revision: 1}
		job, err := ingress.SealForwardJob(scope, key, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := other.holding.AcceptSettling(ctx, receivingGateway, id, sender, raw, nil, nil, nil, ingress.ScanClean, job); err != nil {
			t.Fatal(err)
		}
		withAuthority(func(ctx context.Context, stamp string) error {
			got, err := other.holding.BeginForwardAttempt(ctx, scope, stamp, returnPath, key)
			if id == before && !(errors.Is(err, ingress.ErrForwardAttempt) && len(got) == 0) {
				t.Fatalf("a repeated RCPT armed a pre-consent delivery: %v", err)
			}
			if id == after && (err != nil || !bytes.Equal(got, raw)) {
				t.Fatalf("native RCPT did not witness active consent: %v", err)
			}
			return nil
		})
	}
}
