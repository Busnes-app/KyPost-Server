package sso

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// receiveLocalGate is implemented by tenancy.Gate to enforce recipient org
// receiving status, cell membership and org storage pool for same-cell local
// delivery, returning a context bound to the recipient's org.
type receiveLocalGate interface {
	ReceiveLocal(ctx context.Context, issuer, subject string, bytes int64) (context.Context, func(), error)
}

// mailBlockGate is implemented by tenancy.Gate for MailBlockScopes.
type mailBlockGate interface {
	MailBlockOwners() func(ctx context.Context, issuer, subject, mailbox string) (org string, shared bool, err error)
}

// LocalArrival is a message that a person on this server wrote to another one, who is away.
// Mail the server writes itself never is one, whatever its headers say: encryption hides them,
// so two people who are away would otherwise answer each other.
type LocalArrival struct {
	ID          string // of the delivery, in this server's outboxes
	Owner       mailbox.Owner
	Account, To string // the recipient's own address, and the one it was sent to
	From        string
	Period      string // of the absence it came in (config.OutOfOffice.Period)
	Raw         []byte // the delivery's own: whoever keeps the arrival keeps no more than it needs
}

func jobDeliveryKinds(job mailbox.OutboundJob) (hasRemote, hasLocal bool) {
	for _, d := range job.Deliveries {
		if d.Local {
			hasLocal = true
		} else {
			hasRemote = true
		}
	}
	return hasRemote, hasLocal
}

// deliverLocal stores the message (storeLocal) and then, with every lock released, offers it
// for an answer.
func (s NativeOutbound) deliverLocal(ctx context.Context, c nativeOutboundClaim, raw []byte) error {
	arrived, err := s.storeLocal(ctx, c, raw)
	if err == nil && arrived != nil {
		s.Arrived(*arrived)
	}
	return err
}

// storeLocal performs a same-cell native-to-native handoff directly into the
// recipient's mailbox without external SMTP or MX reachability. All sender
// authority locks have already been released before deliver() calls this, so
// self-send cannot deadlock. Every refusal returns a bounded *textproto.Error
// (4xx retryable in the outbox, 5xx definite refusal), or ErrOpenBusy
// before anything was done.
func (s NativeOutbound) storeLocal(ctx context.Context, c nativeOutboundClaim, raw []byte) (arrived *LocalArrival, result error) {
	if len(c.delivery.Recipients) != 1 {
		return nil, &textproto.Error{Code: 550, Msg: "invalid local recipient"}
	}
	if err := RequireNativeRestoreReleased(s.StateRoot); err != nil {
		return nil, &textproto.Error{Code: 451, Msg: "local delivery temporarily held"}
	}
	rcpt := strings.ToLower(strings.TrimSpace(c.delivery.Recipients[0]))
	rcptDomain := AddressDomain(rcpt)
	if rcptDomain == "" || !strings.Contains(rcpt, "@") || directfeedback.InNamespace(rcptDomain) {
		return nil, &textproto.Error{Code: 550, Msg: "unknown recipient"}
	}

	// A large one has the memory of its job.
	if lines := mailbox.ManyLines(raw); lines > 0 {
		release, err := mailbox.ImportingNow(ctx, c.owner, lines)
		if err != nil {
			return nil, err
		}
		defer release()
	}

	// Fresh live DNS proof of the recipient domain before acquiring any lock.
	proof, err := s.Domains.VerifyDomain(ctx, rcptDomain)
	if err != nil {
		if set, rerr := s.Domains.ReadSet(); rerr == nil {
			if d, ok := set.Domains[rcptDomain]; !ok || !d.Established {
				return nil, &textproto.Error{Code: 550, Msg: "recipient domain not served"}
			}
		}
		return nil, &textproto.Error{Code: 451, Msg: "recipient domain verification unavailable"}
	}

	deliverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	deliverCtx, expire := context.WithDeadline(deliverCtx, time.Unix(proof.VerifiedUntil, 0))
	defer expire()

	life := NewLifecycleStore(s.ConfigDir)

	// Pre-delivery sorting runs outside the authority fences so slow rules never
	// hold directory/users locks. Check personal/org sender blocks read-only FIRST
	// so a blocked sender costs zero sort work and learns nothing from rule timing;
	// the authoritative block check still runs under the fences below (recording
	// mail_block_days once and closing any TOCTOU window).
	if ctx.Err() == nil && s.Accounts != nil {
		if previewAddr, _, aerr := life.NativeAddressForContext(deliverCtx, rcpt); aerr == nil && previewAddr.Mailbox != "" {
			if preview, ok, merr := life.NativeMailboxAssignment(previewAddr.Mailbox); merr == nil && ok {
				if previewUser, uerr := s.Accounts.Get(preview.UserID()); uerr == nil {
					if blocked, berr := s.isLocalBlockedReadOnly(deliverCtx, preview, previewUser.OrgID, c.from, raw); berr == nil && !blocked {
						if v, sorted := mailbox.SortLocal(ctx, preview.Owner, raw); sorted {
							deliverCtx = mailbox.WithVerdicts(deliverCtx, map[mailbox.Owner]mailbox.Verdict{preview.Owner: v})
						}
					}
				}
			}
		}
	}

	// Canonical lock order: native-domains (shared) -> settings (shared) -> sso-lifecycle (shared) -> users -> recipient mailbox.
	deliverCtx, releaseDomains, err := vol.Lock(deliverCtx, filepath.Join(s.ConfigDir, NativeDomainsFile), vol.FenceNativeDomains, vol.Shared)
	if err != nil {
		return nil, &textproto.Error{Code: 451, Msg: "domain lock unavailable"}
	}
	defer releaseDomains()
	read, end := HeldRead(deliverCtx)
	current, err := s.Domains.ReadSetContext(read)
	end()
	if err != nil {
		return nil, &textproto.Error{Code: 451, Msg: "domain configuration unavailable"}
	}
	if d, ok := current.Domains[rcptDomain]; !ok || !d.Established {
		return nil, &textproto.Error{Code: 550, Msg: "recipient domain not served"}
	}
	if !current.CurrentProof(proof) {
		return nil, &textproto.Error{Code: 451, Msg: "recipient domain proof changed"}
	}

	settingsErr := s.Settings.withCurrentSettingsShared(deliverCtx, func(ctx context.Context, settings SSOSettings) error {
		if !settings.Enabled || settings.IssuerURL != current.Issuer {
			result = &textproto.Error{Code: 451, Msg: "identity settings unavailable"}
			return nil
		}
		ctx, releaseDir, err := life.lockDirectoryShared(ctx)
		if err != nil {
			result = &textproto.Error{Code: 451, Msg: "directory lock unavailable"}
			return nil
		}
		defer releaseDir()
		// Resolve the recipient mailbox owner under the shared directory fence
		// so accounts only loads that single owner instead of scanning all users.
		var ownerUserID string
		preViewErr := life.authority().View(ctx, func(r authorityReader) error {
			x, ok, err := r.Address(rcpt)
			if err == nil && !ok && PlusBase(rcpt) != rcpt {
				x, ok, err = r.Address(PlusBase(rcpt))
			}
			if err != nil {
				result = &textproto.Error{Code: 451, Msg: "address lookup unavailable"}
				return nil
			}
			if !ok || x.State != "active" || x.Mailbox == "" {
				result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
				return nil
			}
			ma, mbx, ok, err := r.Mailbox(x.Mailbox)
			if err != nil {
				result = &textproto.Error{Code: 451, Msg: "mailbox lookup unavailable"}
				return nil
			}
			if !ok || ma.Owner.Issuer != current.Issuer || mbx.State != "active" || ma.UserID() == "" {
				result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
				return nil
			}
			ownerUserID = ma.UserID()
			return nil
		})
		if preViewErr != nil {
			result = &textproto.Error{Code: 451, Msg: "authority store unavailable"}
			return nil
		}
		if result != nil {
			return nil
		}
		return s.Accounts.WithCurrentUsersByIDs(ctx, []string{ownerUserID}, func(all []users.User) error {
			var ra NativeAssignment
			var rx NativeAddress
			var ru users.User
			var tagged bool
			var admit admissionCheck
			refuse := func(err error) {
				if errors.Is(err, ErrNativeMailboxUnknown) || errors.Is(err, ErrNativeAdministrator) {
					result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
				} else {
					result = &textproto.Error{Code: 451, Msg: "recipient mailbox unavailable"}
				}
			}
			viewErr := life.authority().View(ctx, func(r authorityReader) error {
				addrKey := rcpt
				x, ok, err := r.Address(rcpt)
				if err == nil && !ok && PlusBase(rcpt) != rcpt {
					addrKey = PlusBase(rcpt)
					x, ok, err = r.Address(addrKey)
					tagged = true
				}
				if err != nil {
					result = &textproto.Error{Code: 451, Msg: "address lookup unavailable"}
					return nil
				}
				if !ok || x.State != "active" || x.Mailbox == "" {
					result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
					return nil
				}
				rx = x.public(addrKey)
				ma, mbx, ok, err := r.Mailbox(x.Mailbox)
				if err != nil {
					result = &textproto.Error{Code: 451, Msg: "mailbox lookup unavailable"}
					return nil
				}
				if !ok || ma.Owner.Issuer != current.Issuer || mbx.State != "active" {
					result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
					return nil
				}
				foundUser := false
				for _, u := range all {
					if u.ID == ma.UserID() {
						ru = u
						foundUser = true
						break
					}
				}
				if ma.DesiredActive && ma.Source == "" && ru.Role != users.RoleAdmin && (!foundUser || ru.Active) {
					// The mailbox is still being made, as external receiving answers.
					result = &textproto.Error{Code: 451, Msg: "recipient mailbox unavailable"}
					return nil
				}
				if !foundUser || !ru.Active && ma.Kept == "" || ru.Role == users.RoleAdmin {
					result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
					return nil
				}
				if ru.Paused && ma.Kept == "" || ma.Kept == MembersPaused { // as an organisation that is not receiving now
					result = &textproto.Error{Code: 451, Msg: "recipient mailbox unavailable"}
					return nil
				}
				if admit, err = life.admitForMembers(r, s.StateRoot, current.Issuer, ru, x.Mailbox); err != nil {
					refuse(err)
				}
				return nil
			})
			if viewErr != nil {
				result = &textproto.Error{Code: 451, Msg: "authority store unavailable"}
				return nil
			}
			if result != nil {
				return nil
			}
			if ra, err = admit.run(ctx); err != nil {
				refuse(err)
				return nil
			}
			now := time.Now()
			if s.Now != nil {
				now = s.Now()
			}
			read, end := HeldRead(ctx)
			userSettings, err := config.LoadUserSettingsContext(read, config.UserSettingsPath(s.ConfigDir, ru.ID))
			end()
			if err != nil {
				result = &textproto.Error{Code: 451, Msg: "recipient settings unavailable"}
				return nil
			}
			if userSettings.RefusesAddress(rx.Address, tagged, now) {
				result = &textproto.Error{Code: 550, Msg: "unknown recipient"}
				return nil
			}
			if int64(len(raw)) > ra.Limits.MessageBytes {
				result = &textproto.Error{Code: 552, Msg: "message exceeds recipient size limit"}
				return nil
			}
			if mailbox.ImportValid(raw, ra.Limits.MessageBytes) != nil {
				result = &textproto.Error{Code: 550, Msg: "message is not importable"}
				return nil
			}
			// Check personal/org sender blocks before charging the recipient's org pool.
			blocked, err := s.isLocalBlocked(ctx, ra, ru.OrgID, c.from, raw)
			if err != nil {
				result = &textproto.Error{Code: 451, Msg: "recipient sender blocks unavailable"}
				return nil
			}
			if blocked {
				return nil // silently accepted without storing, matching receiving.go
			}
			read, end = HeldRead(ctx)
			defer end()
			if err := requireNativeRestoreReleased(read, s.StateRoot); err != nil {
				result = &textproto.Error{Code: 451, Msg: "local delivery temporarily held"}
				return nil
			}
			rcptBox, err := mailbox.OpenExistingContext(read, filepath.Join(ra.Dir(s.StateRoot), "mailbox"), ra.Owner, ra.Limits, ra.Source)
			if err != nil {
				result = &textproto.Error{Code: 451, Msg: "recipient mailbox unavailable"}
				return nil
			}
			defer rcptBox.Close()
			receipt := mailbox.Receipt{
				Gateway:    mailbox.LocalDeliveryGateway,
				Delivery:   c.id + ":" + strconv.Itoa(c.sequence),
				Sender:     c.from,
				Recipients: []mailbox.Recipient{{Address: rx.Address, Generation: rx.Generation}},
				Folder:     "INBOX",
			}
			// Check idempotent receipt before charging the recipient's org storage pool so
			// replayed deliveries never double-count pool bytes.
			importCtx := dbbackend.WithOrg(ctx, ru.OrgID)
			if done, err := rcptBox.HasReceipt(importCtx, receipt.Gateway, receipt.Delivery); err != nil {
				result = &textproto.Error{Code: 451, Msg: "recipient receipt check unavailable"}
				return nil
			} else if done {
				return nil
			}
			// Multi-tenant org receiving gate, cell check and org storage pool.
			release := func() {}
			if ru.OrgID != "" {
				gate, ok := s.Orgs.(receiveLocalGate)
				if !ok {
					result = &textproto.Error{Code: 451, Msg: "recipient organisation gate unavailable"}
					return nil
				}
				var gateErr error
				importCtx, release, gateErr = gate.ReceiveLocal(ctx, ra.Owner.Issuer, ra.Owner.Subject, int64(len(raw)))
				if gateErr != nil {
					result = gateErr
					return nil
				}
			}
			if _, err := rcptBox.Import(importCtx, receipt, bytes.NewReader(raw)); err != nil {
				release() // not stored: a retry must not be charged again
				switch {
				case errors.Is(err, mailbox.ErrSealTooLarge):
					result = &textproto.Error{Code: 552, Msg: "message too large to store encrypted"}
				case errors.Is(err, mailbox.ErrCapacity):
					result = &textproto.Error{Code: 452, Msg: "recipient mailbox full"}
				case errors.Is(err, mailbox.ErrUnimportable):
					result = &textproto.Error{Code: 550, Msg: "message is not importable"}
				default:
					result = &textproto.Error{Code: 451, Msg: "local delivery storage error"}
				}
			} else if s.Arrived != nil && !c.system && userSettings.OutOfOffice.ActiveAt(now) {
				arrived = &LocalArrival{ID: receipt.Delivery, Owner: ra.Owner, Account: ra.Address, To: rcpt, From: c.from, Period: userSettings.OutOfOffice.Period, Raw: raw}
			}
			return nil
		})
	})
	if settingsErr != nil {
		return nil, &textproto.Error{Code: 451, Msg: "local delivery authority unavailable"}
	}
	return arrived, result
}

func (s NativeOutbound) isLocalBlocked(ctx context.Context, recipient NativeAssignment, orgID, from string, raw []byte) (bool, error) {
	if s.LocalBlocked != nil {
		return s.LocalBlocked(ctx, recipient, orgID, from, raw)
	}
	return s.checkLocalMailBlock(ctx, recipient, orgID, from, raw, true)
}

func (s NativeOutbound) isLocalBlockedReadOnly(ctx context.Context, recipient NativeAssignment, orgID, from string, raw []byte) (bool, error) {
	if s.LocalBlocked != nil {
		return s.LocalBlocked(ctx, recipient, orgID, from, raw)
	}
	return s.checkLocalMailBlock(ctx, recipient, orgID, from, raw, false)
}

// checkLocalMailBlock checks the optional receiving ingress store for personal or
// org sender blocks matching (from, raw), in the scope mail from outside has
// (MailBlockScopes): only the org's for a shared mailbox. When no receiving store has been
// initialized anywhere, no blocks exist; any other read error is returned so the
// delivery retries instead of skipping blocks. A match reports blocked=true, so the caller
// drops the message silently, and with recordDrop increments mail_block_days.
func (s NativeOutbound) checkLocalMailBlock(ctx context.Context, recipient NativeAssignment, orgID, from string, raw []byte, recordDrop bool) (bool, error) {
	var resolve MailBlockOwnerResolver
	if gate, ok := s.Orgs.(mailBlockGate); ok {
		resolve = gate.MailBlockOwners()
	}
	if resolve == nil && orgID != "" {
		return false, ErrNativeProvisioning
	}
	read, end := HeldRead(ctx)
	defer end()
	// Before the store is looked for: on a hosted server a recipient without an organisation is
	// refused, as mail from outside is.
	scopes, err := MailBlockScopes(read, map[string]NativeAssignment{recipient.Owner.Mailbox: recipient}, resolve)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(s.StateRoot, "receiving")
	if dbbackend.Postgres() {
		// Replica state is ephemeral: blocks live in Postgres, so ask the catalog.
		held, err := dbbackend.ExistsContext(read, filepath.Join(dir, "ingress.db"))
		if err != nil || !held {
			return false, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, err
		}
	} else if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	holding, err := ingress.OpenExistingContext(read, dir, ingress.ReceivingLimits)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer holding.Close()
	blocked, err := holding.BlockedMailboxes(read, scopes, from, raw)
	if err != nil {
		return false, err
	}
	if _, hit := blocked[recipient.Owner.Mailbox]; !hit {
		return false, nil
	}
	if recordDrop {
		if err := holding.RecordMailBlockDrop(ctx, scopes[recipient.Owner.Mailbox]); err != nil {
			return false, err
		}
	}
	return true, nil
}
