package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// Direct FCM sends spend the install's own Firebase project, so they carry the relay's abuse
// limits here instead (KyIdentity's push_budget.go has the same numbers). The windows live in
// the global state store, so every replica and process counts against one total.
const (
	pushesPerOrgHour    = 300
	pushesPerInstallDay = 20_000
)

// errPushBudget is a direct send skipped over a limit. Not retried, and it names no token.
var errPushBudget = errors.New("direct push skipped: push limit reached")

type pushBudget struct {
	store *state.Store
}

// take spends one push from org's hourly window, then the install's daily one. The org goes
// first, so an org over its own limit spends none of the install's; an install refusal hands
// the org's push back. No store, or a store that cannot answer, refuses.
func (b pushBudget) take(ctx context.Context, org string) error {
	if b.store == nil {
		return errors.New("direct push skipped: no push limit store")
	}
	var orgKey string
	var orgGen int64
	if org != "" {
		sum := sha256.Sum256([]byte(org))
		orgKey = "push-org:" + hex.EncodeToString(sum[:])
		gen, _, ok, err := b.store.TakeAttempt(ctx, orgKey, pushesPerOrgHour, time.Hour)
		if err != nil {
			return errors.New("direct push skipped: push limit store unavailable")
		}
		if !ok {
			return errPushBudget
		}
		orgGen = gen
	}
	_, _, ok, err := b.store.TakeAttempt(ctx, "push-install", pushesPerInstallDay, 24*time.Hour)
	if err == nil && ok {
		return nil
	}
	if orgKey != "" {
		_ = b.store.ReleaseAttempt(ctx, orgKey, pushesPerOrgHour, orgGen)
	}
	if err != nil {
		return errors.New("direct push skipped: push limit store unavailable")
	}
	return errPushBudget
}

// budgetedSender spends a push from the budget before every direct send.
type budgetedSender struct {
	fcm    *FCMSender
	budget pushBudget
}

func (s budgetedSender) Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error {
	if err := s.budget.take(ctx, message.Org); err != nil {
		return err
	}
	return s.fcm.Send(ctx, device, message)
}
