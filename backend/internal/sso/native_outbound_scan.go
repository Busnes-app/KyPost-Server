package sso

import (
	"context"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// FilePolicy is what a sender may attach: the install's own established
// domains, and whether the account is still in its no-files warm-up.
func FilePolicy(store *NativeDomainStore) (local []string, warmup bool, err error) {
	if store == nil {
		return nil, false, outboundscan.ErrPending
	}
	domains, err := store.ReadSet()
	if err != nil {
		return nil, false, outboundscan.ErrPending
	}
	for domain, d := range domains.Domains {
		if d.Established {
			local = append(local, domain)
		}
	}
	// ponytail: KyPost has no first-payment signal yet, so every hosted account
	// is treated as before its first payment. Replace with the paid-send ramp
	// (warm-up until 7 days after first payment) when that feed lands.
	return local, config.HostedBuild, nil
}

// CheckSafety checks a whole message before scheduling or queue admission.
// Scanner network I/O precedes authority fences; queue/claim recheck authority afterward.
func (s NativeOutbound) CheckSafety(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob) error {
	c, err := config.OutboundScanning()
	if err != nil {
		return outboundscan.ErrPending
	}
	if !c.Enabled {
		return nil
	}
	if s.Safety == nil || s.Accounts == nil {
		return outboundscan.ErrPending
	}
	a, ok, err := NewLifecycleStore(s.ConfigDir).NativeMailboxAssignment(mailboxID)
	if err != nil || !ok {
		return ErrNativeProvisioning
	}
	u, err := s.Accounts.Get(a.UserID())
	if err != nil {
		return ErrNativeProvisioning
	}
	local, warmup, err := FilePolicy(s.Domains)
	if err != nil {
		return err
	}
	var recipients []string
	for _, d := range job.Deliveries {
		recipients = append(recipients, d.Recipients...)
	}
	if err := s.Safety.SendRefusal(ctx, u.ID, u.OrgID, recipients, time.Now().Unix()); err != nil {
		var suppressed *state.SuppressedError
		if errors.Is(err, state.ErrSendPaused) {
			return ErrNativeOutboundHeld
		}
		if errors.As(err, &suppressed) {
			return ErrNativeOutboundSuppressed
		}
		return outboundscan.ErrPending
	}
	verdict, err := outboundscan.Check(ctx, c, job.Deliveries, local, warmup)
	if s.Logger != nil {
		if errors.Is(err, outboundscan.ErrPending) {
			s.Logger.Error("outbound safety scanner unavailable; queued mail must not be sent; restore scanner service", "user_id", u.ID, "correlation_id", id, "result", "unavailable")
		} else {
			result := "allowed"
			if err != nil {
				result = "refused"
			}
			s.Logger.Info("outbound safety verdict", "user_id", u.ID, "correlation_id", id, "result", result, "verdict", verdict)
		}
	}
	// Malicious links score as spam in Rspamd, so one strike path covers both.
	if errors.Is(err, outboundscan.ErrSpam) {
		if recordErr := s.Safety.RecordSpamStrike(ctx, u.ID, id, c.Strikes, time.Now()); recordErr != nil && s.Logger != nil {
			s.Logger.Error("outbound spam strike could not be recorded; message remains refused; restore account safety storage", "user_id", u.ID, "correlation_id", id)
		}
	}
	return err
}

// Refused reports a definite safety refusal, as opposed to a retryable outage.
func Refused(err error) bool {
	for _, target := range []error{outboundscan.ErrSpam, outboundscan.ErrMetadata, outboundscan.ErrFiles, outboundscan.ErrOpaqueSize} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
