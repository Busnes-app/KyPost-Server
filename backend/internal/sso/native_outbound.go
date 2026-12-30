package sso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

var ErrNativeOutboundStale = errors.New("queued sender authority changed; retain the job and reconcile instead of resubmitting")

// ErrNativeOutboundHeld keeps a queued job unsent while its owner's org is not served
// (tenancy design "Org status"); it is retried, never quarantined.
var ErrNativeOutboundHeld = errors.New("sending is held for this account; the job stays queued")

// ErrNativeOutboundSuppressed refuses a queued delivery to an address that
// went on the account's SES suppression list after the job was admitted; the
// job is quarantined, never sent.
var ErrNativeOutboundSuppressed = errors.New("a recipient of this queued delivery is on the account's suppression list")

// ErrNativeOutboundUnsealed refuses a queued delivery that the hosted send rule no longer
// allows; Recover gives it back to its sender.
var ErrNativeOutboundUnsealed = errors.New("a recipient of this queued delivery takes mail only encrypted to their current key")

// errNativeOutboundKeys holds one delivery while its recipients' keys can't be read.
var errNativeOutboundKeys = fmt.Errorf("recipient keys can't be read now: %w", ErrNativeOutboundHeld)

// NativeOutbound coordinates current authority and durable storage, shared by
// foreground sends and recovery workers. Construction alone authorizes nothing.
// Callers select this only in explicit native mode and preflight MIME/PGP policy.
type NativeOutbound struct {
	ConfigDir, StateRoot, SecretDir string
	Logger                          *logging.Logger
	Accounts                        *users.Store
	SendLedger                      *state.Store
	Admission                       func(ctx context.Context, id string, u users.User, recipients []string, newDomain string, install config.SendQuota, now time.Time) (time.Duration, error)
	Install                         config.SendQuota // install quota handed to Admission; hosted mode applies KYPOST_SEND_* caps itself
	Now                             func() time.Time // ordinary budget clock; PostgreSQL uses its shared clock
	Domains                         *NativeDomainStore
	Settings                        *Store
	// Customers grants a send from an organisation's own domain; nil refuses each.
	Customers CustomerSending
	// Orgs gates an org-bound (multi-tenant) owner's sends (tenancy.Gate); nil holds
	// every one.
	Orgs interface {
		Serve(ctx context.Context, org string) error
	}
	// Feedback is the shared policy ledger, independent of the transport.
	// It records accepted relay IDs and rechecks pauses and suppressions on retry.
	Feedback interface {
		RecordDomainMessage(ctx context.Context, messageID, userID, orgID, domain string, recipients int, now int64) error
		RecordRelayDirectMessage(ctx context.Context, messageID, directID string, now int64) error
		SendRefusal(ctx context.Context, userID, orgID string, recipients []string, now int64) error
		RecordDirectAttempt(ctx context.Context, delivery state.DirectDelivery, now int64) error
		AcceptDirectDelivery(ctx context.Context, id string) error
		BindDomainMessage(ctx context.Context, messageID, domain string) error
	}
	// SESConfigSet, with Feedback, is the cell's SES configuration set, which
	// the relay path stamps on every message (mailmsg.StampSESConfigSet).
	SESConfigSet string
	CellSigner   mailmsg.FeedbackSigner
	Safety       *state.Store
	// CheckEncryption is the hosted send rule, asked before anything is stored. Nil refuses
	// every new job of an org-bound owner that ServerWritten doesn't except.
	CheckEncryption func(context.Context, mailbox.OutboundJob) error
	// Sealed asks the same rule again before each attempt at a stored delivery: the message
	// may have waited since before the rule applied, or a key was replaced since. An error
	// holds the delivery. Nil holds every delivery of an org-bound owner.
	Sealed func(context.Context, mailbox.OutboundDelivery) (bool, error)
	// Arrived, if set, is told of each new message to somebody who is away, after it is stored
	// and every lock is released. It must not wait.
	Arrived func(LocalArrival)
	// LocalBlocked optionally overrides the default receiving-store sender-block
	// lookup for same-cell native-to-native local delivery.
	LocalBlocked func(ctx context.Context, recipient NativeAssignment, orgID, from string, raw []byte) (bool, error)
}

type NativeOutboundResult struct {
	Accepted, SentSaved bool
	Queued              bool
	Independent         bool
	// NotStored: Send failed before it wrote anything, so the message is nowhere.
	NotStored  bool
	Deliveries int
}
type nativeOutboundClaim struct {
	id, token, from, source, dir string
	userID, orgID                string
	sequence                     int
	independent                  bool
	cellFeedback, system         bool
	stored                       bool // Send wrote the message, or may have
	deliveries                   int
	owner                        mailbox.Owner
	limits                       mailbox.Limits
	relay                        mailmsg.DomainRelay
	delivery                     mailbox.OutboundDelivery
}

func (s NativeOutbound) keyPath() string { return filepath.Join(s.SecretDir, "native-relay.key") }

// DNS precedes every disk fence. Lock order is domain -> settings (both shared) -> directory
// -> users -> device SQLite -> mailbox SQLite. Network never runs in action.
// A lapsed proof does not skip the staleness checks: action still runs with
// unproven set, so a stale job is quarantined even while DNS is down, and
// withJobAuthority refuses to commit (the job stays for retry). x is the
// current ledger record of from (zero when unknown), read under the fence.
// mailboxID selects the sending mailbox; a primary one's ID is its user's.
func (s NativeOutbound) withAuthority(ctx context.Context, mailboxID, from string, localCheck []string, action func(ctx context.Context, u users.User, a NativeAssignment, x NativeAddress, d DirectoryState, relay mailmsg.DomainRelay, relayErr error, localSet map[string]bool, box *mailbox.Store, key []byte, unproven error) error) error {
	if s.Accounts == nil || s.Domains == nil || s.Settings == nil || s.ConfigDir == "" || s.StateRoot == "" || s.SecretDir == "" || !fsutil.SafePathComponent(mailboxID) || !strings.Contains(from, "@") || action == nil {
		return ErrNativeProvisioning
	}
	if err := RequireNativeRestoreReleased(s.StateRoot); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	life := NewLifecycleStore(s.ConfigDir)
	sender, known, err := life.NativeMailboxAssignment(mailboxID)
	if err != nil {
		return err
	}
	if !known || sender.Address == "" {
		return ErrNativeProvisioning
	}
	userID := sender.UserID()
	domain := AddressDomain(from)
	proof, unproven := s.Domains.VerifyDomain(ctx, domain)
	if unproven == nil {
		var expire context.CancelFunc
		ctx, expire = context.WithDeadline(ctx, time.Unix(proof.VerifiedUntil, 0))
		defer expire()
	}
	// Read-only use of the domain set: sends share the fence and exclude writers.
	ctx, release, err := vol.Lock(ctx, filepath.Join(s.ConfigDir, NativeDomainsFile), vol.FenceNativeDomains, vol.Shared)
	if err != nil {
		return err
	}
	defer release()
	ctx = mailbox.SendingNow(ctx)
	read, end := HeldRead(ctx)
	current, err := s.Domains.ReadSetContext(read)
	end()
	if err != nil {
		return err
	}
	// Unconfigured or retired never comes back: end the job. A lapsed or
	// changed proof on a configured domain is retried. Any other domain is a customer's or
	// nobody's: that needs the sender's organisation, below.
	_, configured := current.Domains[domain]
	custom := !configured && s.Customers != nil && !current.Known(domain)
	if !configured && !custom {
		if config.HostedCell() && !current.Known(domain) {
			// Customers' domains are switched off here. Their mail waits for the switch.
			return ErrCustomerDomainWaits
		}
		return ErrNativeOutboundStale
	}
	if custom {
		unproven = nil
	} else if unproven == nil && !current.CurrentProof(proof) {
		return ErrNativeDomain
	}
	return s.Settings.withCurrentSettingsShared(ctx, func(ctx context.Context, settings SSOSettings) error {
		if !settings.Enabled || settings.IssuerURL != current.Issuer {
			return ErrNativeDomain
		}
		// Sends write only the mailbox outbound queue: share the directory fence.
		ctx, release, err := life.lockDirectoryShared(ctx)
		if err != nil {
			return err
		}
		defer release()
		return s.Accounts.WithCurrentUsersByIDs(ctx, []string{userID}, func(all []users.User) error {
			for _, u := range all {
				if u.ID != userID {
					continue
				}
				var a NativeAssignment
				var fromAddress NativeAddress
				var d DirectoryState
				var localSet map[string]bool
				if len(localCheck) > 0 {
					localSet = make(map[string]bool, len(localCheck))
				}
				ledgerKey := func(address string) string { return address }
				var grant CustomerGrant
				if custom {
					// A read of this server's own store: the network's part is done.
					read, end := HeldRead(ctx)
					grant, err = s.customerGrant(read, domain, u.OrgID)
					end()
					if errors.Is(err, ErrCustomerDomainWaits) {
						unproven = err
					} else if err != nil {
						return err
					} else {
						var expire context.CancelFunc
						ctx, expire = context.WithDeadline(ctx, grant.Until)
						defer expire()
					}
					ledgerKey = func(address string) string { return customKey(address, grant.Scope) }
				}
				var admit admissionCheck
				err := life.authority().View(ctx, func(r authorityReader) error {
					var err error
					if admit, err = life.admitNativeMailbox(r, s.StateRoot, current.Issuer, u, mailboxID, nil); err != nil {
						return err
					}
					// A plus-tagged From sends as its base address's record,
					// unless the ledger holds the full address (NativeAddressFor).
					x, ok, err := r.Address(ledgerKey(from))
					if err == nil && !ok && PlusBase(from) != from {
						x, ok, err = r.Address(ledgerKey(PlusBase(from)))
					}
					if err != nil {
						return err
					}
					if ok {
						fromAddress = x.public(ledgerKey(from))
					}
					if u.MustChangePassword {
						return ErrNativeOutboundStale
					}
					var known bool
					if d, known, err = r.Directory(current.Issuer, u.SSOSub); err != nil {
						return err
					} else if !known {
						return ErrNativeProvisioning
					}
					for _, rcpt := range localCheck {
						canonical := strings.ToLower(strings.TrimSpace(rcpt))
						if canonical == "" || !strings.Contains(canonical, "@") {
							continue
						}
						rcptDomain := AddressDomain(canonical)
						dom, configured := current.Domains[rcptDomain]
						if !configured || !dom.Established {
							continue
						}
						rx, ok, rerr := r.Address(canonical)
						if rerr == nil && !ok && PlusBase(canonical) != canonical {
							rx, ok, rerr = r.Address(PlusBase(canonical))
						}
						if rerr != nil {
							return rerr
						}
						if !ok || rx.Mailbox == "" {
							continue
						}
						ma, _, ok, rerr := r.Mailbox(rx.Mailbox)
						if rerr != nil {
							return rerr
						}
						if ok && ma.Owner.Issuer == current.Issuer {
							localSet[canonical] = true
						}
					}
					return nil
				})
				if admit != nil { // a refused sender goes before anything read after it
					var refused error
					if a, refused = admit.run(ctx); refused != nil {
						return refused
					}
				}
				if err != nil {
					return err
				}
				read, end := HeldRead(ctx)
				defer end()
				relay, exists, readErr := mailmsg.ReadDomainRelayContext(read, filepath.Join(s.ConfigDir, "native-relay.json"), s.keyPath())
				if Temporary(readErr) {
					return readErr
				}
				if readErr != nil {
					return mailmsg.ErrDomainRelay
				}
				var relayErr error
				switch {
				case !exists || relay.Issuer != current.Issuer:
					relay = mailmsg.DomainRelay{}
					relayErr = mailmsg.ErrDomainRelay
				case !custom && !relay.Sends(domain):
					relay = mailmsg.DomainRelay{}
					relayErr = ErrNativeOutboundStale
				case !relay.Signs() && config.HostedCell():
					// Hosted cells sign relay mail themselves (out1 holds no
					// customer key); an unsigned relay profile holds mail until
					// it is saved again, which turns signing on.
					relay = mailmsg.DomainRelay{}
					relayErr = mailmsg.ErrDomainRelay
				case custom:
					relay = relay.ForCustomer(grant.Key)
					relay.NewDomain = grant.NewDomain
				}
				relay.Binding = grant.Binding // also where only the relay is unusable: local mail still goes
				key, err := cryptutil.LoadKey(s.keyPath())
				if errors.Is(err, os.ErrNotExist) && !exists {
					key, err = cryptutil.LoadOrCreateKey(s.keyPath())
				}
				if err != nil {
					return mailmsg.ErrDomainRelay
				}
				box, err := mailbox.OpenExistingContext(read, filepath.Join(a.Dir(s.StateRoot), "mailbox"), a.Owner, a.Limits, a.Source)
				if err != nil {
					return err
				}
				defer box.Close()
				if err := requireNativeRestoreReleased(read, s.StateRoot); err != nil {
					return err
				}
				end()
				return action(ctx, u, a, fromAddress, d, relay, relayErr, localSet, box, key, unproven)
			}
			return ErrNativeProvisioning
		})
	})
}

// unproven, when set, is returned instead of committing once every staleness
// check has passed.
func (s NativeOutbound) withJobAuthority(ctx context.Context, u users.User, a NativeAssignment, from NativeAddress, d DirectoryState, relay mailmsg.DomainRelay, job mailbox.OutboundJob, unproven error, action func(context.Context) error) error {
	if job.ExpiresAt != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.Unix(job.ExpiresAt, 0))
		defer cancel()
	}
	commit := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if job.ExpiresAt != 0 && job.ExpiresAt <= time.Now().Unix() {
			return ErrNativeOutboundStale
		}
		if unproven != nil {
			return unproven
		}
		return action(ctx)
	}
	// From must be an active ledger address of this mailbox at the recorded
	// generation. Jobs queued before generations existed carry 0 and the
	// primary; the directory-revision fence below still covers them. A
	// verified legacy send-as row never transfers native domain authority.
	if job.ExpiresAt != 0 && job.ExpiresAt <= time.Now().Unix() {
		return ErrNativeOutboundStale
	}
	if job.From != from.Address || from.Mailbox != a.Owner.Mailbox || from.State != "active" || job.FromGeneration != from.Generation && (job.FromGeneration != 0 || job.From != a.Address) {
		return ErrNativeOutboundStale
	}
	hasRemote, hasLocal := jobDeliveryKinds(job)
	pureLocal := len(job.Deliveries) > 0 && !hasRemote
	wantGen := relay.Generation
	if pureLocal {
		wantGen = mailbox.LocalDeliveryGeneration
	}
	wantIndependent := (!pureLocal && relay.Mode == "direct") || (hasLocal && len(job.Deliveries) > 1)
	if job.Independent != wantIndependent || job.RelayGeneration != wantGen || job.DirectoryRevision != d.Revision {
		return ErrNativeOutboundStale
	}
	if queuedByAnother(job, u, a) {
		return ErrNativeOutboundStale
	}
	if err := SenderAuthorityCurrent(u, job); err != nil {
		return err
	}
	if job.DeviceID == "" {
		if job.DeviceWitness != "" {
			return ErrNativeOutboundStale
		}
		return commit()
	}
	// Devices live only in the owner's primary state, under its source.
	read, end := HeldRead(ctx)
	devices, err := state.OpenNativeContext(read, filepath.Join(s.StateRoot, "users", u.ID), u.NativeMailboxSource)
	end()
	if err != nil {
		return err
	}
	defer devices.Close()
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	return devices.WithNativeSendDevice(ctx, job.DeviceID, func(device state.NativeDevice) error {
		if err := DeviceAuthorityCurrent(u, job, device, now); err != nil {
			return err
		}
		return commit()
	})
}

// SenderAuthorityCurrent reports whether u still holds the account authority
// frozen into job: send epoch, PGP revision and fingerprint, keyring generation.
// Scheduled IMAP sends reuse it; they have no relay or directory to fence.
func SenderAuthorityCurrent(u users.User, job mailbox.OutboundJob) error {
	if job.NativeSendEpoch != u.NativeSendEpoch || job.PGPRevision != u.PGPRevision || job.PGPFingerprint != u.PGPFingerprint {
		return ErrNativeOutboundStale
	}
	if u.PGPKeyring != nil {
		if job.MaterialGeneration != u.PGPKeyring.MaterialGeneration {
			return ErrNativeOutboundStale
		}
	} else if job.MaterialGeneration != 0 {
		return ErrNativeOutboundStale
	}
	return nil
}

// DeviceAuthorityCurrent checks the sending device, read under its fence,
// against the credential and enrollment frozen into job at now (or time.Now()
// when now is zero). Hosted (org-bound) accounts apply state.HostedNativeDeviceBounds
// (failing closed when timestamps are absent); single-tenant devices treat zero
// expiry columns as uncapped.
func DeviceAuthorityCurrent(u users.User, job mailbox.OutboundJob, device state.NativeDevice, now time.Time) error {
	if job.DeviceWitness == "" || job.DeviceWitness != state.NativeDeviceWitness(device) || device.UserID != "" && device.UserID != u.ID {
		return ErrNativeOutboundStale
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := now.UTC().Unix()
	if u.OrgID != "" {
		idleExp, hardExp, ok := state.HostedNativeDeviceBounds(device)
		if !ok || nowUnix >= idleExp || nowUnix >= hardExp {
			return ErrNativeOutboundStale
		}
	} else if (device.ExpiresAt > 0 && nowUnix >= device.ExpiresAt) || (device.HardExpiresAt > 0 && nowUnix >= device.HardExpiresAt) {
		return ErrNativeOutboundStale
	}
	if job.RequiresEnrollment && u.PGPKeyring != nil && (!device.EncryptionEnrolled || device.EnrolledGeneration != job.MaterialGeneration || !strings.EqualFold(device.EnrolledFingerprint, u.PGPFingerprint)) {
		return ErrNativeOutboundStale
	}
	return nil
}

// queue holds current authority through both enqueue and the primary claim so
// a worker cannot win the first attempt between the foreground's transactions.
func (s NativeOutbound) queue(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob, claimPrimary bool) (nativeOutboundClaim, error) {
	// Before the fences below: it takes its own.
	if s.CheckEncryption != nil && !job.ServerWritten() {
		if err := s.CheckEncryption(ctx, job); err != nil {
			return nativeOutboundClaim{}, err
		}
	}
	scanErr := s.CheckSafety(ctx, mailboxID, id, job)
	if scanErr != nil && !errors.Is(scanErr, outboundscan.ErrPending) {
		return nativeOutboundClaim{}, scanErr
	}
	var allRecipients []string
	for _, delivery := range job.Deliveries {
		allRecipients = append(allRecipients, delivery.Recipients...)
	}
	var claim nativeOutboundClaim
	err := s.withAuthority(ctx, mailboxID, job.From, allRecipients, func(ctx context.Context, u users.User, a NativeAssignment, x NativeAddress, d DirectoryState, relay mailmsg.DomainRelay, relayErr error, localSet map[string]bool, box *mailbox.Store, key []byte, unproven error) error {
		if u.OrgID != "" && s.CheckEncryption == nil && !job.ServerWritten() {
			return ErrNativeProvisioning
		}
		external, err := s.checkExternal(ctx, u.OrgID, allRecipients, job)
		if err != nil {
			return err
		}
		useCellFeedback := s.CellSigner.Domain() != "" && u.OrgID != ""
		if job.NativeSendEpoch != u.NativeSendEpoch || job.PGPRevision != u.PGPRevision {
			return ErrNativeOutboundStale
		}
		var split []mailbox.OutboundDelivery
		hasRemote, hasLocal := false, false
		for _, delivery := range job.Deliveries {
			var remote []string
			for _, recipient := range delivery.Recipients {
				if localSet[strings.ToLower(strings.TrimSpace(recipient))] {
					hasLocal = true
					split = append(split, mailbox.OutboundDelivery{Recipients: []string{recipient}, Raw: delivery.Raw, Local: true})
				} else {
					hasRemote = true
					remote = append(remote, recipient)
				}
			}
			if len(remote) > 0 {
				var grouped []string
				for _, recipient := range remote {
					interCell := useCellFeedback && relay.Mode != "direct" && !slices.Contains(external, recipient)
					if relay.Mode == "direct" || interCell {
						split = append(split, mailbox.OutboundDelivery{Recipients: []string{recipient}, Raw: delivery.Raw, InterCell: interCell})
					} else {
						grouped = append(grouped, recipient)
					}
				}
				if len(grouped) > 0 {
					split = append(split, mailbox.OutboundDelivery{Recipients: grouped, Raw: delivery.Raw})
				}
			}
		}
		if hasRemote && relayErr != nil {
			return relayErr
		}
		if !hasRemote && !hasLocal && relayErr != nil {
			return relayErr
		}
		wantGen := mailbox.LocalDeliveryGeneration
		if hasRemote || !hasLocal {
			wantGen = relay.Generation
		}
		// A scheduled job arrives with its From generation and fingerprint
		// frozen at schedule time; foreground sends leave them unset.
		if job.RelayGeneration != "" && job.RelayGeneration != wantGen || job.FromGeneration != 0 && job.FromGeneration != x.Generation || job.PGPFingerprint != "" && job.PGPFingerprint != u.PGPFingerprint {
			return ErrNativeOutboundStale
		}
		wantIndependent := (hasRemote && relay.Mode == "direct") || (hasLocal && len(split) > 1)
		if !wantIndependent && job.Independent {
			return ErrNativeOutboundStale
		}
		if wantIndependent {
			var expanded []mailbox.OutboundDelivery
			for _, delivery := range split {
				if len(delivery.Recipients) <= 1 {
					expanded = append(expanded, delivery)
					continue
				}
				for _, recipient := range delivery.Recipients {
					expanded = append(expanded, mailbox.OutboundDelivery{Recipients: []string{recipient}, Raw: delivery.Raw, Local: delivery.Local})
				}
			}
			split = expanded
		}
		job.Deliveries = split
		job.Independent = wantIndependent
		job.RelayGeneration = wantGen
		job.DirectoryRevision = d.Revision
		job.FromGeneration = x.Generation
		job.PGPFingerprint = u.PGPFingerprint
		return s.withJobAuthority(ctx, u, a, x, d, relay, job, unproven, func(ctx context.Context) error {
			if err := s.admitHostedJob(ctx, u, id, job.CalendarKind, allRecipients, relay.NewDomain); err != nil {
				return err
			}
			if err := box.QueueOutbound(ctx, key, id, job); err != nil {
				claim.stored = !errors.Is(err, imapadapter.ErrOpenBusy) && !errors.Is(err, mailmsg.ErrMessageTooLarge)
				return err
			}
			claim.stored = true
			if !claimPrimary || scanErr != nil {
				return nil
			}
			if !job.Deliveries[0].Local {
				if err := s.spendCellBudget(ctx, u.OrgID, id, 0, job.CalendarKind, job.Deliveries[0].Recipients); err != nil {
					return err
				}
			}
			delivery, token, err := box.ClaimOutbound(ctx, key, id, 0, job.RelayGeneration)
			claim = nativeOutboundClaim{id: id, userID: u.ID, orgID: u.OrgID, token: token, from: job.From, stored: true,
				cellFeedback: useCellFeedback && (delivery.Local || relay.Mode == "direct" || delivery.InterCell),
				system:       job.AutoReply || job.System, source: a.Source, dir: a.Dir(s.StateRoot), owner: a.Owner, limits: a.Limits, relay: relay, delivery: delivery, independent: job.Independent, deliveries: len(job.Deliveries)}
			return err // with an error only giveBack uses claim
		})
	})
	if err == nil && claimPrimary {
		err = scanErr
	}
	return claim, err
}

// paidCalendar reports whether job is calendar mail that goes outside only after a payment, not
// under a grant. The cancellation of an open invitation isn't: its guest must hear of it.
func paidCalendar(job mailbox.OutboundJob) bool {
	return job.CalendarPart || job.Calendar != "" && job.CalendarKind != state.CalendarCancel
}

// readableCalendar reports whether job, mail that its sender's client may have built, carries a
// readable calendar part to one of the external recipients.
func readableCalendar(job mailbox.OutboundJob, external []string) bool {
	return job.Calendar == "" && slices.ContainsFunc(job.Deliveries, func(d mailbox.OutboundDelivery) bool {
		return slices.ContainsFunc(d.Recipients, func(to string) bool { return slices.Contains(external, to) }) && outboundscan.HasCalendar(d.Raw)
	})
}

// checkExternal rechecks payment policy at enqueue and every retry. An org
// gate lacking recipient admission grants no hosted send, even if it serves.
func (s NativeOutbound) checkExternal(ctx context.Context, org string, recipients []string, job mailbox.OutboundJob) ([]string, error) {
	if err := config.CheckRecipientCount(len(recipients), org != ""); err != nil {
		return nil, err
	}
	if org == "" {
		return nil, nil
	}
	gate, ok := s.Orgs.(interface {
		CheckCalendar(context.Context, string, []string, []string, time.Time) ([]string, config.SendQuota, error)
	})
	if !ok {
		return nil, ErrNativeOutboundHeld
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	read, end := HeldRead(ctx)
	defer end()
	local, err := s.Domains.InternalSendDomainsContext(read)
	if err != nil {
		return nil, err
	}
	external, _, err := gate.CheckCalendar(read, org, recipients, local, now)
	var blocked interface{ CalendarOnly() bool }
	if errors.As(err, &blocked) && blocked.CalendarOnly() && !paidCalendar(job) && !readableCalendar(job, external) {
		err = nil // only calendar mail is refused, and this is none
	}
	if err != nil || len(external) == 0 {
		return external, err
	}
	limit, err := config.ExternalCellRecipientsPerDay.Get()
	if err != nil {
		return nil, err
	}
	if len(external) > limit-config.ExternalCellReserve(limit) {
		return nil, state.ErrExternalCellTooLarge
	}
	return external, nil
}

func (s NativeOutbound) payGate(ctx context.Context, org string, recipients []string, job mailbox.OutboundJob, retry bool) error {
	_, err := s.checkExternal(ctx, org, recipients, job)
	if err != nil && retry && !errors.Is(err, state.ErrExternalCellTooLarge) {
		return ErrNativeOutboundHeld
	}
	return err
}

// Every hosted retry re-admits the entire immutable message. An expired quota
// ID is charged again in the current window; within a window it counts once.
func (s NativeOutbound) admitHostedJob(ctx context.Context, u users.User, id, calendar string, recipients []string, newDomain string) error {
	if u.OrgID == "" {
		return nil
	}
	if s.Admission == nil {
		return &state.SendAdmissionError{Cause: errors.New("sending quota unavailable")}
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	read, end := HeldRead(ctx) // it writes once in a cell's life, all or nothing
	err := s.SendLedger.EnsureExternalCellBudget(read, now)
	end()
	if err != nil {
		return &state.SendAdmissionError{Cause: err}
	}
	prefix := "native:"
	switch calendar {
	case "":
	case state.CalendarChange, state.CalendarCancel:
		prefix = state.CalendarFreeSendID
	default:
		prefix = state.CalendarSendID
	}
	wait, err := s.Admission(ctx, prefix+id, u, recipients, newDomain, s.Install, now)
	if err != nil {
		return &state.SendAdmissionError{Cause: err, Wait: wait}
	}
	return nil
}

func (s NativeOutbound) spendCellBudget(ctx context.Context, org, id string, sequence int, calendar string, recipients []string) error {
	if org == "" {
		return nil
	}
	gate, ok := s.Orgs.(interface {
		CheckExternal(context.Context, string, []string, []string, time.Time) ([]string, config.SendQuota, error)
	})
	if !ok {
		return ErrNativeOutboundHeld
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	read, end := HeldRead(ctx)
	defer end()
	local, err := s.Domains.InternalSendDomainsContext(read)
	if err != nil {
		return err
	}
	external, _, err := gate.CheckExternal(read, org, recipients, local, now)
	if err != nil {
		return err
	}
	if len(external) == 0 {
		return nil
	}
	limit, err := config.ExternalCellRecipientsPerDay.Get()
	if err != nil {
		return err
	}
	reserve := config.ExternalCellReserve(limit)
	if calendar == state.CalendarCancel {
		reserve = 0
	}
	budget, err := s.SendLedger.SpendExternalCell(ctx, "delivery:"+id+":"+strconv.Itoa(sequence), len(external), limit, reserve, now)
	if budget.Alert > 0 && s.Logger != nil {
		s.Logger.Warn("outside sending cell budget alert", "task_id", "external-send-budget", "target", "cell", "result", strconv.Itoa(budget.Alert)+"_percent", "recipient_count", strconv.Itoa(budget.Used), "limit", strconv.Itoa(budget.Limit))
	}
	return err
}

// TooLargeError refuses, before anything is stored or sent, a message that the mailbox of
// Recipient, on this server, would never take. Fits is the size that it takes.
type TooLargeError struct {
	Recipient string
	Fits      int64
}

func (e *TooLargeError) Error() string {
	// Files are a third larger inside a message.
	return fmt.Sprintf("This message is too large for %s. Nothing was sent. Files of up to about %d MB in total fit.", e.Recipient, e.Fits/4*3>>20)
}
func (e *TooLargeError) Unwrap() error { return mailmsg.ErrMessageTooLarge }

// CheckSize returns a TooLargeError for a job that a recipient on this server can't get. What
// it can't find out is left to the delivery.
func (s NativeOutbound) CheckSize(ctx context.Context, job mailbox.OutboundJob) error {
	life := NewLifecycleStore(s.ConfigDir)
	for _, delivery := range job.Deliveries {
		if len(delivery.Raw) <= mailbox.SmallMessage {
			continue
		}
		for _, recipient := range delivery.Recipients {
			address, _, err := life.NativeAddressForContext(ctx, strings.ToLower(strings.TrimSpace(recipient)))
			if err != nil || address.Mailbox == "" || address.State != "active" {
				continue
			}
			a, ok, err := life.NativeMailboxAssignmentContext(ctx, address.Mailbox)
			if err == nil && ok && mailbox.NeverFits(ctx, a.Owner, delivery.Raw, a.Limits.MessageBytes) {
				return &TooLargeError{Recipient: recipient, Fits: mailbox.SealedFits(a.Limits.MessageBytes)}
			}
		}
	}
	return nil
}

// Queue persists intent without contacting the provider. It is never a send
// success response. Internal callers supply a server-generated immutable ID.
// Every mailboxID below names the sending mailbox; a primary's is its user ID.
func (s NativeOutbound) Queue(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob) error {
	_, err := s.queueRoom(ctx, mailboxID, id, job, false)
	return err
}

// queueRoom is queue with the memory for job, taken before any lock.
func (s NativeOutbound) queueRoom(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob, claimPrimary bool) (claim nativeOutboundClaim, err error) {
	size, err := mailbox.OutboundSize(job)
	if err != nil {
		return claim, err
	}
	ctx, done := mailbox.Sending(ctx)
	defer done()
	// And what queue adds. If that is more, as when each recipient gets a delivery of their own,
	// SendingPass asks again.
	if err := mailbox.SendingRoom(ctx, size+4<<10); err != nil {
		return claim, err
	}
	if err := s.CheckSize(ctx, job); err != nil {
		return claim, err
	}
	stored := false
	err = mailbox.SendingPass(ctx, func(ctx context.Context) error {
		claim, err = s.queue(ctx, mailboxID, id, job, claimPrimary)
		stored = stored || claim.stored
		return err
	})
	claim.stored = stored
	return claim, err
}

// Send records every delivery and Sent obligation before dialing the first.
func (s NativeOutbound) Send(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob) (NativeOutboundResult, error) {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	claim, err := s.queueRoom(ctx, mailboxID, id, job, true)
	if err != nil {
		s.giveBack(claim)
		return NativeOutboundResult{Queued: errors.Is(err, state.ErrExternalCellBudget), NotStored: !claim.stored}, err
	}
	return s.deliver(ctx, claim)
}

// giveBack ends a claim after which nothing was sent: its authority then failed, as when a
// failover breaks the connection holding the fences, or nobody could say whether it is stored.
// The delivery waits for its next attempt, which checks the authority again, and this one
// doesn't count; left alone it would never be sent.
func (s NativeOutbound) giveBack(c nativeOutboundClaim) {
	if c.token == "" {
		return
	}
	path, owner, limits, source, id, sequence, token := filepath.Join(c.dir, "mailbox"), c.owner, c.limits, c.source, c.id, c.sequence, c.token
	dbbackend.Owe(func(ctx context.Context) error { // it can be kept for long: without the mail and the relay's password
		box, err := mailbox.OpenExisting(path, owner, limits, source)
		if err != nil {
			return err
		}
		defer box.Close()
		return box.ReleaseOutbound(ctx, id, sequence, token)
	})
}

// recordLater records the outcome of an attempt that couldn't be recorded at once. Left alone the
// delivery would stay submitting: never tried again after a 4xx, unconfirmed though accepted. What
// follows an acceptance (Sent, accounting) is Recover's.
func (s NativeOutbound) recordLater(c nativeOutboundClaim, submission error, directID string) {
	path, owner, limits, source, id, sequence, token, keyPath := filepath.Join(c.dir, "mailbox"), c.owner, c.limits, c.source, c.id, c.sequence, c.token, s.keyPath()
	submission = bareOutcome(submission)
	dbbackend.Owe(func(ctx context.Context) error { // as in giveBack
		box, err := mailbox.OpenExisting(path, owner, limits, source)
		if err != nil {
			return err
		}
		defer box.Close()
		if err := completeOutbound(ctx, box, keyPath, id, sequence, token, submission, directID); !errors.Is(err, mailbox.ErrOutbound) {
			return err
		}
		return nil // recorded by a commit whose answer was lost, or ended since
	})
}

// completeOutbound records an outcome even without the key: only compaction then waits.
func completeOutbound(ctx context.Context, box *mailbox.Store, keyPath, id string, sequence int, token string, submission error, directID string) error {
	key, _ := cryptutil.LoadKey(keyPath)
	if directID != "" {
		return box.CompleteTrackedOutbound(ctx, key, id, sequence, token, submission, directID)
	}
	return box.CompleteOutbound(ctx, key, id, sequence, token, submission)
}

// bareOutcome is what CompleteOutbound needs of a submission's result, without the server's words.
func bareOutcome(submission error) error {
	var reply *textproto.Error
	switch {
	case submission == nil, errors.Is(submission, mailmsg.ErrSMTPAcceptedThenFailed):
		return nil
	case !errors.Is(submission, mailmsg.ErrSMTPAcceptanceUncertain) && errors.As(submission, &reply):
		return &textproto.Error{Code: reply.Code}
	}
	return mailmsg.ErrSMTPAcceptanceUncertain
}

// Submit rechecks current authority for a stored attempt, never a cached grant.
func (s NativeOutbound) Submit(ctx context.Context, mailboxID, id string, sequence int) (NativeOutboundResult, error) {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	if err := mailbox.SendingBack(ctx); err != nil { // another delivery of the job was on its way
		return NativeOutboundResult{}, err
	}
	// The stored From selects the domain to prove; the job is reread under the fence.
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return NativeOutboundResult{}, err
	}
	stored, _, _, err := box.ReadOutbound(ctx, key, id)
	_ = box.Close()
	if err != nil {
		return NativeOutboundResult{}, err
	}
	if sequence < 0 || sequence >= len(stored.Deliveries) {
		return NativeOutboundResult{}, mailbox.ErrOutbound
	}
	// Read before the fences below, since it takes its own; it counts only once they let the
	// delivery go. A held, paused or stale job is theirs to decide.
	var unsealed error
	if s.Sealed != nil {
		delivery := stored.Deliveries[sequence]
		delivery.Class = stored.Calendar
		sealed, err := s.Sealed(ctx, delivery)
		noteKeys(mailboxID, id, sequence, err != nil, s.now())
		if err != nil {
			unsealed = errNativeOutboundKeys
		} else if !sealed {
			unsealed = ErrNativeOutboundUnsealed
		}
	}
	if err := s.checkSafety(ctx, mailboxID, id, stored, stored.Deliveries[sequence].Recipients, true); err != nil {
		return NativeOutboundResult{}, err
	}
	var claim nativeOutboundClaim
	err = s.withAuthority(ctx, mailboxID, stored.From, nil, func(ctx context.Context, u users.User, a NativeAssignment, x NativeAddress, d DirectoryState, relay mailmsg.DomainRelay, relayErr error, _ map[string]bool, box *mailbox.Store, key []byte, unproven error) error {
		job, statuses, _, err := box.ReadOutbound(ctx, key, id)
		if err != nil {
			return err
		}
		hasRemote, _ := jobDeliveryKinds(job)
		if (hasRemote || len(job.Deliveries) == 0) && relayErr != nil {
			return relayErr
		}
		total := 0
		for _, delivery := range job.Deliveries {
			total += len(delivery.Recipients)
		}
		if err := config.CheckRecipientCount(total, u.OrgID != ""); err != nil {
			return err
		}
		if !job.Independent && sequence > 0 && (len(statuses) == 0 || statuses[0].State != "accepted") {
			return mailbox.ErrOutbound
		}
		if s.held(ctx, u) || u.OrgID != "" && s.Sealed == nil {
			return ErrNativeOutboundHeld
		}
		if sequence < 0 || sequence >= len(job.Deliveries) {
			return mailbox.ErrOutbound
		}
		slot := job.Deliveries[sequence]
		external, err := s.checkExternal(ctx, u.OrgID, slot.Recipients, job)
		if err != nil {
			if errors.Is(err, state.ErrExternalCellTooLarge) {
				return err
			}
			return ErrNativeOutboundHeld
		}
		cellFeedback := s.CellSigner.Domain() != "" && u.OrgID != "" && (slot.Local || relay.Mode == "direct" || slot.InterCell || len(external) < len(slot.Recipients))
		// A pre-enrollment relay job can have grouped cross-cell recipients.
		// Its immutable slot cannot be attributed to any one recipient.
		if cellFeedback && len(slot.Recipients) != 1 {
			return ErrNativeOutboundHeld
		}
		// Feedback since admission: a pause holds the job until staff lift
		// it; a newly suppressed recipient quarantines it.
		if s.Feedback != nil && sequence < len(job.Deliveries) {
			var suppressed *state.SuppressedError
			switch err := s.Feedback.SendRefusal(ctx, u.ID, u.OrgID, job.Deliveries[sequence].Recipients, time.Now().Unix()); {
			case errors.Is(err, state.ErrSendPaused):
				return ErrNativeOutboundHeld
			case errors.As(err, &suppressed):
				return ErrNativeOutboundSuppressed
			case err != nil:
				return err
			}
		}
		return s.withJobAuthority(ctx, u, a, x, d, relay, job, unproven, func(ctx context.Context) error {
			if unsealed != nil {
				return unsealed
			}
			var recipients []string
			for _, delivery := range job.Deliveries {
				recipients = append(recipients, delivery.Recipients...)
			}
			if err := s.admitHostedJob(ctx, u, id, job.CalendarKind, recipients, relay.NewDomain); err != nil {
				return err
			}
			if !job.Deliveries[sequence].Local {
				if err := s.spendCellBudget(ctx, u.OrgID, id, sequence, job.CalendarKind, job.Deliveries[sequence].Recipients); err != nil {
					return err
				}
			}
			delivery, token, err := box.ClaimOutbound(ctx, key, id, sequence, job.RelayGeneration)
			claim = nativeOutboundClaim{id: id, userID: u.ID, orgID: u.OrgID, token: token, from: job.From, sequence: sequence,
				cellFeedback: cellFeedback, system: job.AutoReply || job.System, source: a.Source, dir: a.Dir(s.StateRoot), owner: a.Owner, limits: a.Limits, relay: relay, delivery: delivery, independent: job.Independent, deliveries: len(job.Deliveries)}
			return err // with an error only giveBack uses claim
		})
	})
	if err != nil {
		s.giveBack(claim)
		return NativeOutboundResult{Queued: errors.Is(err, state.ErrExternalCellBudget)}, err
	}
	return s.deliver(ctx, claim)
}

// customerGrant is SendGrant whose other errors are errCustomerUnknown.
func (s NativeOutbound) customerGrant(ctx context.Context, domain, org string) (CustomerGrant, error) {
	g, err := s.Customers.SendGrant(ctx, domain, org)
	if err != nil && !errors.Is(err, ErrCustomerDomainWaits) && !errors.Is(err, ErrCustomerDomainGone) {
		err = fmt.Errorf("%w: %w", errCustomerUnknown, err)
	}
	return g, err
}

// checkCustomer asks again, after the fences, whether the claim's customer domain may send: the
// answer it was claimed under is older by then, and staff, a payment or DNS may have ended it.
// What changes after this no longer recalls the message.
func (s NativeOutbound) checkCustomer(ctx context.Context, c nativeOutboundClaim) error {
	if c.relay.Binding == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	g, err := s.customerGrant(ctx, AddressDomain(c.from), c.orgID)
	if err != nil {
		return err
	}
	if g.Binding != c.relay.Binding || len(c.relay.DKIM) > 0 && !bytes.Equal(g.Key.Private, c.relay.DKIM[0].Private) || !time.Now().Before(g.Until) {
		return ErrNativeOutboundHeld // the next attempt takes the new binding or key
	}
	return nil
}

// gatewayDomainMarker is in the outbound gateway's 450 answer for a customer's domain that its own
// list does not name yet, or no longer (docs/RECEIVING_SETUP.md, "The sending gateway's list"). It
// answers so to MAIL FROM.
const gatewayDomainMarker = "KY-DOMAIN-NOT-LISTED"

// unlisted reports that answer. Only our own gateway's counts, never a recipient's server.
func (c nativeOutboundClaim) unlisted(submission error) bool {
	var reply *textproto.Error
	return c.relay.Binding != "" && c.relay.Mode != "direct" && !c.delivery.Local && errors.Is(submission, mailmsg.ErrSMTPSenderRefused) &&
		errors.As(submission, &reply) && reply.Code == 450 && strings.Contains(reply.Msg, gatewayDomainMarker)
}

func (s NativeOutbound) deliver(ctx context.Context, c nativeOutboundClaim) (NativeOutboundResult, error) {
	if err := s.checkCustomer(ctx, c); err != nil {
		s.giveBack(c)
		return NativeOutboundResult{Independent: c.independent, Deliveries: c.deliveries}, err
	}
	// All authority/device locks are released before TLS/AUTH/DATA. Record the
	// real outcome even if the HTTP caller disconnected after the durable claim.
	if !c.delivery.Local {
		mailbox.SendingOut(ctx)
	}
	messageID, directID, submission := s.submitDelivery(ctx, c)
	if errors.Is(submission, imapadapter.ErrOpenBusy) { // nothing was handed over
		s.giveBack(c)
		return NativeOutboundResult{Independent: c.independent, Deliveries: c.deliveries}, submission
	}
	c.delivery.Raw = nil // filing Sent reads the job again
	result := NativeOutboundResult{Accepted: submission == nil || errors.Is(submission, mailmsg.ErrSMTPAcceptedThenFailed), Independent: c.independent, Deliveries: c.deliveries}
	if !result.Accepted && c.unlisted(submission) {
		// Refused before the message was handed over. It waits like any other message from a domain
		// that can't send now: six attempts would be used up within minutes.
		if s.Logger != nil {
			s.Logger.Warn("the outbound gateway does not list the sender's domain; the message waits", "correlation_id", c.id, "slot", strconv.Itoa(c.sequence))
		}
		s.giveBack(c)
		return result, ErrCustomerDomainWaits
	}
	if result.Accepted && messageID != "" && s.Feedback != nil {
		if directID != "" {
			if s.recordRelayDirectMessage(ctx, c, messageID, directID) {
				// The canonical direct-delivery row now owns acceptance accounting
				// (recipients=1) and maps the relay message ID to it.
				directID = ""
			}
		} else {
			s.recordSESMessage(ctx, c, messageID)
		}
	}
	if submission != nil && s.Logger != nil {
		// Provider text can echo credentials or correspondence. Retain only a
		// bounded reply code and existing acceptance classification, never Error().
		reason := "transport_error"
		var reply *textproto.Error
		if errors.As(submission, &reply) && reply.Code >= 400 && reply.Code <= 599 {
			reason = "smtp_" + strconv.Itoa(reply.Code)
		}
		outcome := "not_confirmed"
		if errors.Is(submission, mailmsg.ErrSMTPAcceptanceUncertain) {
			outcome = "uncertain"
		} else if result.Accepted {
			outcome = "accepted_teardown_failed"
		}
		s.Logger.Error("native relay attempt requires delivery evidence before resubmitting", "correlation_id", c.id, "slot", strconv.Itoa(c.sequence), "reason", reason, "result", outcome)
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	box, err := mailbox.OpenExisting(filepath.Join(c.dir, "mailbox"), c.owner, c.limits, c.source)
	if err != nil {
		s.recordLater(c, submission, directID)
		return result, mailbox.ErrOutbound
	}
	defer box.Close()
	if err := completeOutbound(finish, box, s.keyPath(), c.id, c.sequence, c.token, submission, directID); err != nil {
		if !errors.Is(err, mailbox.ErrOutbound) {
			s.recordLater(c, submission, directID)
		}
		return result, mailbox.ErrOutbound
	}
	key, keyErr := cryptutil.LoadKey(s.keyPath()) // without it Sent waits
	if directID != "" && result.Accepted {
		if err := s.reconcileOutboundFeedback(finish, box, key, c.id); err != nil && s.Logger != nil {
			s.Logger.Error("direct acceptance accounting deferred", "correlation_id", c.id, "result", "ledger_unavailable")
		}
	}
	if result.Accepted {
		err := keyErr
		if err == nil {
			_, err = box.FileOutboundSent(finish, key, c.id)
		}
		result.SentSaved = err == nil
	}
	return result, submission
}

func (s NativeOutbound) submitDelivery(ctx context.Context, c nativeOutboundClaim) (messageID, directID string, err error) {
	raw := c.delivery.Raw
	direct := !c.delivery.Local && c.relay.Mode == "direct"
	if !c.delivery.Local && s.SESConfigSet != "" && !direct {
		if stamped, err := mailmsg.StampSESConfigSet(raw, s.SESConfigSet); err == nil {
			raw = stamped // else DeliverID refuses raw for the same reason
		}
	}
	refused := &textproto.Error{Code: 451, Msg: "delivery attribution, signing key or egress identity unavailable"}
	var signer mailmsg.FeedbackSigner
	if c.cellFeedback {
		signer = s.CellSigner
	}
	if c.cellFeedback || direct && (s.Feedback != nil || c.orgID != "") {
		if direct && c.orgID != "" && (c.relay.SourceIP == "" || signer.Domain() == "" && c.relay.FeedbackDomain == "") {
			return "", "", refused
		}
		directID, err = s.recordDirectAttempt(ctx, c)
		if err != nil {
			return "", "", refused
		}
		if !direct {
			raw, err = c.relay.SignFeedback(c.from, raw, directID, c.system, signer)
			if err != nil {
				return "", directID, refused
			}
		}
	}
	switch {
	case c.delivery.Local:
		return "", directID, s.deliverLocal(ctx, c, raw)
	case directID != "" && direct:
		return "", directID, c.relay.DeliverDirect(c.from, c.delivery.Recipients, raw, directID, c.system, signer)
	case directID != "":
		// SignFeedback already signed with the customer key.
		messageID, err = c.relay.DeliverSignedID(c.from, c.delivery.Recipients, raw)
		return messageID, directID, err
	default:
		messageID, err = c.relay.DeliverID(c.from, c.delivery.Recipients, raw)
		return messageID, directID, err
	}
}

func (s NativeOutbound) recordDirectAttempt(ctx context.Context, c nativeOutboundClaim) (string, error) {
	if s.Feedback == nil || len(c.delivery.Recipients) != 1 {
		return "", state.ErrDirectFeedback
	}
	key, err := cryptutil.LoadKey(s.keyPath())
	if err != nil {
		return "", err
	}
	id := mailmsg.DirectDeliveryID(key, c.source, c.id, c.sequence)
	registration, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err = s.Feedback.RecordDirectAttempt(registration, state.DirectDelivery{ID: id, UserID: c.userID, OrgID: c.orgID, Mailbox: c.owner.Mailbox, Job: c.id, Sequence: c.sequence, Recipient: c.delivery.Recipients[0]}, time.Now().Unix())
	if err == nil && c.relay.Binding != "" {
		err = s.Feedback.BindDomainMessage(registration, state.DirectMessageID(id), AddressDomain(c.from))
	}
	return id, err
}

func (s NativeOutbound) reconcileOutboundFeedback(ctx context.Context, box *mailbox.Store, key []byte, id string) error {
	pending, err := box.PendingOutboundFeedback(ctx, id)
	if err != nil {
		return err
	}
	for _, f := range pending {
		if s.Feedback == nil {
			return state.ErrDirectFeedback
		}
		if err := s.Feedback.AcceptDirectDelivery(ctx, f.ID); err != nil {
			return err
		}
		if err := box.AcknowledgeOutboundFeedback(ctx, key, id, f.Sequence, f.ID); err != nil {
			return err
		}
	}
	return nil
}

// sesRecordRetries spaces the attempts to map an accepted message's SES ID.
var sesRecordRetries = []time.Duration{0, 250 * time.Millisecond, time.Second, 4 * time.Second}

func (s NativeOutbound) recordRelayDirectMessage(ctx context.Context, c nativeOutboundClaim, messageID, directID string) bool {
	base := context.WithoutCancel(ctx)
	var err error
	for _, wait := range sesRecordRetries {
		time.Sleep(wait)
		attempt, cancel := context.WithTimeout(base, 5*time.Second)
		err = s.Feedback.RecordRelayDirectMessage(attempt, messageID, directID, time.Now().Unix())
		cancel()
		if err == nil {
			return true
		}
	}
	if s.Logger != nil {
		s.Logger.Error("relay delivery id not bound to canonical feedback row; relay feedback will be unmapped", "correlation_id", c.id, "error", err.Error())
	}
	return false
}

// recordSESMessage maps an accepted delivery's SES message ID, retrying a
// transient failure. With feedback on, admission and Submit needed the same
// store moments before, so only a blip in between reaches the last attempt;
// the send stands either way, and that message's feedback is then unmapped.
func (s NativeOutbound) recordSESMessage(ctx context.Context, c nativeOutboundClaim, messageID string) {
	ctx = context.WithoutCancel(ctx)
	domain := "" // only a customer's own counts
	if c.relay.Binding != "" {
		domain = AddressDomain(c.from)
	}
	var err error
	for _, wait := range sesRecordRetries {
		time.Sleep(wait)
		err = s.Feedback.RecordDomainMessage(ctx, messageID, c.userID, c.orgID, domain, len(c.delivery.Recipients), time.Now().Unix())
		if err == nil {
			return
		}
	}
	if s.Logger != nil {
		s.Logger.Error("ses message id not recorded; its bounces and complaints will be unmapped", "correlation_id", c.id, "error", err.Error())
	}
}

// openStorage proves immutable historical storage only. It deliberately allows
// inactive users' and disabled mailboxes' accepted Sent obligations to finish,
// without network authority. What it can't read now is Temporary, never a refusal: the caller
// may end a delivery for one.
func (s NativeOutbound) openStorage(mailboxID string) (*mailbox.Store, []byte, error) {
	if !fsutil.SafePathComponent(mailboxID) || s.Accounts == nil {
		return nil, nil, ErrNativeProvisioning
	}
	life := NewLifecycleStore(s.ConfigDir)
	a, u, err := s.sender(life, mailboxID)
	if err != nil {
		return nil, nil, err
	}
	if a.Source == "" || u.NativeMailboxIssuer != a.Owner.Issuer || !a.extra && u.SSOSub != a.Owner.Subject || u.NativeMailboxSource == "" {
		return nil, nil, ErrNativeProvisioning
	}
	if err := life.ValidateNativeUserStorage(s.StateRoot, u); err != nil {
		return nil, nil, err
	}
	source, err := mailbox.ValidatePreparedMailbox(filepath.Dir(a.Dir(s.StateRoot)), a.Owner, a.Address, a.Limits)
	if err != nil {
		return nil, nil, undecided(err)
	}
	if source != a.Source {
		return nil, nil, ErrNativeProvisioning
	}
	key, err := cryptutil.LoadKey(s.keyPath())
	if err != nil {
		return nil, nil, mailbox.ErrOutbound
	}
	box, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.StateRoot), "mailbox"), a.Owner, a.Limits, a.Source)
	return box, key, err
}

// sender is the mailbox and the account it belongs to. ErrNativeProvisioning says that one of
// them is gone; what can't be read is Temporary.
func (s NativeOutbound) sender(life *LifecycleStore, mailboxID string) (NativeAssignment, users.User, error) {
	a, known, err := life.NativeMailboxAssignment(mailboxID)
	if err != nil {
		return NativeAssignment{}, users.User{}, undecided(err)
	}
	if !known {
		return NativeAssignment{}, users.User{}, ErrNativeProvisioning
	}
	u, err := s.Accounts.Get(a.UserID())
	if errors.Is(err, users.ErrNotFound) {
		return NativeAssignment{}, users.User{}, ErrNativeProvisioning
	}
	return a, u, undecided(err)
}

// Stored reports whether the outbox has job id, finished or not.
func (s NativeOutbound) Stored(ctx context.Context, mailboxID, id string) (bool, error) {
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return false, err
	}
	defer box.Close()
	return box.HasOutbound(ctx, id)
}

func (s NativeOutbound) Status(ctx context.Context, mailboxID, id string) ([]mailbox.OutboundStatus, bool, error) {
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return nil, false, err
	}
	defer box.Close()
	ctx, done := mailbox.Sending(ctx)
	defer done()
	// A filed Sent copy is sent > 0 for whole and compacted jobs alike.
	_, statuses, sent, err := box.ReadOutbound(ctx, key, id)
	for i := range statuses {
		if statuses[i].State != "retryable" { // of any other it isn't an attempt to come
			statuses[i].NextAttempt = 0
		}
	}
	return statuses, sent > 0, err
}

// Progress is mailbox.OutboundProgress in the sending mailbox.
func (s NativeOutbound) Progress(ctx context.Context, mailboxID, id string) (progress string, open bool, err error) {
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return "", false, err
	}
	defer box.Close()
	return box.OutboundProgress(ctx, id)
}

func (s NativeOutbound) Pending(ctx context.Context, mailboxID string, limit int) ([]string, error) {
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return nil, err
	}
	defer box.Close()
	return box.PendingOutbound(ctx, limit)
}
func (s NativeOutbound) FileSent(ctx context.Context, mailboxID, id string) error {
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	_, err = box.FileOutboundSent(ctx, key, id)
	return err
}

// Expire ends and compacts an expired job and says how it had ended (mailbox.Store.ExpireOutbound);
// done reports the job is compacted or gone.
func (s NativeOutbound) Expire(ctx context.Context, mailboxID, id string, now time.Time) (end string, done bool, err error) {
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return "", false, err
	}
	defer box.Close()
	return box.ExpireOutbound(ctx, key, id, now)
}

func (s NativeOutbound) Quarantine(ctx context.Context, mailboxID, id string, sequence int) error {
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	return box.QuarantineOutbound(ctx, id, sequence)
}

// tooLarge is a job larger than a lowered operator cap; retrying would hold it forever.
func tooLarge(err error) bool {
	return errors.Is(err, state.ErrExternalCellTooLarge) || errors.Is(err, state.ErrSendTooLarge)
}

// endsDelivery reports an error after which the worker gives an unsent delivery up. A Temporary
// one never is, whatever else it says: authorityErr marks a failed read as both.
func endsDelivery(err error) bool {
	if Temporary(err) {
		return false
	}
	return errors.Is(err, ErrNativeOutboundStale) || errors.Is(err, ErrNativeProvisioning) || errors.Is(err, state.ErrNativeSendDevice) || errors.Is(err, ErrNativeOutboundSuppressed) || errors.Is(err, ErrNativeOutboundUnsealed) || tooLarge(err) || Refused(err)
}

// endReason names what ended a delivery, for logs. It never holds a name, address or path.
func endReason(err error) string {
	for _, r := range []struct {
		err  error
		name string
	}{
		{ErrNativeOutboundStale, "stale_authority"},
		{state.ErrNativeSendDevice, "device"},
		{ErrNativeOutboundSuppressed, "suppressed"},
		{ErrNativeOutboundUnsealed, "unsealed"},
		{ErrNativeMailDisabled, "mail_disabled"},
		{ErrNativeAdministrator, "administrator"},
		{ErrNativeMailboxUnknown, "mailbox_unknown"},
		{ErrNativeProvisioning, "provisioning"},
	} {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	switch {
	case tooLarge(err):
		return "too_large"
	case Refused(err):
		return "send_safety"
	}
	return "other"
}

// CalendarEnd is the code KyCalendar gets for a message of class that ends because of err.
func CalendarEnd(class string, err error) string {
	switch {
	case errors.Is(err, ErrNativeOutboundUnsealed) && class == "outside":
		return "encryption_required"
	case errors.Is(err, ErrNativeOutboundUnsealed):
		return "now_outside"
	case errors.Is(err, ErrNativeOutboundSuppressed):
		return "suppressed"
	case tooLarge(err):
		return "too_many_recipients"
	case Refused(err):
		return "send_safety"
	}
	return "unavailable" // the sender's account, address or key changed since
}

// WillRetry reports that the worker tries a stored delivery again by itself. cause is what the
// caller's own attempt got.
func WillRetry(status mailbox.OutboundStatus, cause error) bool {
	return (status.State == "queued" || status.State == "retryable") && !endsDelivery(cause)
}

// postpone sets when a message whose customer's domain can't send now is tried again: after half
// the time it has been queued, within the same 30 seconds to 8 minutes as after a refusal.
func (s NativeOutbound) postpone(ctx context.Context, mailboxID, id string) error {
	pause := min(max(s.queuedFor(ctx, mailboxID, id, s.now())/2, 30*time.Second), 8*time.Minute)
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	return box.DeferOutbound(ctx, id, pause)
}

// recoverDeliveries tries what is due, and lists what ends here instead of being sent: what
// the send rule no longer allows, and what waited too long for keys that can't be read.
func (s NativeOutbound) recoverDeliveries(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob, statuses []mailbox.OutboundStatus, run recovery) (refused map[int]returnReason, failed error) {
	refused = map[int]returnReason{}
	primaryAccepted, until := statuses[0].State == "accepted", time.Now().Add(recoverFor)
	recoverCtx := mailbox.WithLocalSortBudget(ctx)
	for _, status := range statuses {
		if ctx.Err() != nil {
			return refused, ctx.Err()
		}
		if !job.Independent && status.Sequence > 0 && !primaryAccepted {
			break
		}
		if (status.State != "queued" && status.State != "retryable") || !run.start.Due[status.Sequence] && status.NextAttempt > time.Now().Unix() {
			continue
		}
		if time.Now().After(until) {
			return refused, failed // the rest is due again
		}
		if job.Calendar != "" && job.ExpiresAt <= s.now().Unix() {
			continue // its sweeper ends it (api StartSealedSendSweeper)
		}
		if job.AutoReply && job.ExpiresAt != 0 && job.ExpiresAt <= s.now().Unix() {
			refused[status.Sequence] = returnedUnsealed // too late to be of use
			continue
		}
		result, submitErr := s.Submit(recoverCtx, mailboxID, id, status.Sequence)
		unread := errors.Is(submitErr, errNativeOutboundKeys)
		if job.Calendar != "" && endsDelivery(submitErr) {
			if job.ExpiresAt <= s.now().Unix() {
				continue // expired meanwhile: the sweeper's, as above
			}
			// The reason first: once the delivery has ended, nobody could tell it.
			if err := s.SendLedger.NoteSealedSendEnd(ctx, id, CalendarEnd(job.Calendar, submitErr)); err != nil {
				return refused, err
			}
			refused[status.Sequence] = returnedUnsealed
			return refused, failed
		}
		if gone := errors.Is(submitErr, ErrCustomerDomainGone); gone || (errors.Is(submitErr, ErrCustomerDomainWaits) || errors.Is(submitErr, errCustomerUnknown)) && s.queuedFor(ctx, mailboxID, id, s.now()) >= customerDomainWait {
			// The whole message is from that domain, so nothing else of it goes out either.
			why := returnedDomain
			if gone {
				why = returnedDomainGone
			}
			for _, status := range statuses {
				if status.State == "queued" || status.State == "retryable" {
					refused[status.Sequence] = why
				}
			}
			return refused, failed
		}
		if unknown := errors.Is(submitErr, errCustomerUnknown); unknown || errors.Is(submitErr, ErrCustomerDomainWaits) || errors.Is(submitErr, state.ErrNewDomainQuota) {
			// All of it waits. Still due, it would keep newer mail of its mailbox out of the worker's
			// passes (Pending).
			run.stop() // it makes them due
			failed = errors.Join(failed, s.postpone(ctx, mailboxID, id))
			if unknown {
				failed = errors.Join(failed, submitErr)
			}
			return refused, failed
		}
		overdue := unread && job.Calendar == "" && s.keysOverdue(ctx, mailboxID, id, status.Sequence)
		if errors.Is(submitErr, ErrNativeOutboundUnsealed) || overdue || job.AutoReply && errors.Is(submitErr, ErrNativeOutboundStale) {
			refused[status.Sequence] = returnedUnsealed
			if overdue {
				refused[status.Sequence] = returnedUnread
			}
			if !job.Independent {
				return refused, failed
			}
			continue
		}
		if unread && job.Independent {
			continue // the others don't wait for this one's keys
		}
		if errors.Is(submitErr, imapadapter.ErrOpenBusy) {
			return refused, errors.Join(failed, submitErr) // all of it waits, still due
		}
		if errors.Is(submitErr, ErrNativeOutboundHeld) || errors.Is(submitErr, state.ErrExternalCellBudget) || errors.Is(submitErr, state.ErrSendQuota) {
			return refused, failed
		}
		if status.Sequence == 0 {
			primaryAccepted = result.Accepted
		}
		if submitErr != nil {
			if endsDelivery(submitErr) {
				if quarantineErr := s.Quarantine(ctx, mailboxID, id, status.Sequence); quarantineErr != nil {
					return refused, quarantineErr
				}
				if s.Logger != nil {
					s.Logger.Error("native outbox delivery ended unsent", "correlation_id", id, "slot", strconv.Itoa(status.Sequence), "reason", endReason(submitErr))
				}
			}
			failed = errors.Join(failed, submitErr)
			if !job.Independent {
				return refused, failed
			}
		}
	}
	return refused, failed
}
