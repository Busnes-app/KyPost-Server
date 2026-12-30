package app

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/semaphore"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

const receivingGateway = ingress.LocalSMTPGateway

var receivingLimits = ingress.ReceivingLimits

// errMailboxMessageLimit is one message over one frozen mailbox's limit, not
// a full receiving store.
var errMailboxMessageLimit = fmt.Errorf("%w: the message exceeds a recipient mailbox's per-message limit", ingress.ErrCapacity)

// errMailboxFull is a recipient mailbox at its quota: a temporary refusal
// (exit 9, 452 4.2.2), so the sender retries once its owner frees space. It
// is not ErrCapacity: hosted pickup leaves only this message waiting in R2.
var errMailboxFull = errors.New("recipient mailbox is full")

// errPoolRefused is a recipient org past its pool's grace and the 3 days of temporary
// refusals after it: exit 14, 552 5.2.2, hosted profile only.
var errPoolRefused = errors.New("recipient organisation's storage is full")

// errUnimportable is a message permanent storage would refuse on every import
// (for example a header field over its metadata limit): exit 11, 554 5.6.0,
// so it is refused at DATA instead of holding receiving capacity forever.
var errUnimportable = &receivingCommandError{err: mailbox.ErrUnimportable, code: 11}

// mailboxRoom refuses a message of size bytes that a's mailbox cannot hold,
// counting accepted mail still waiting to import into it. Acceptance runs
// under the directory fence, so concurrent deliveries see each other.
// quotaFence holds each mailbox's receiving quota lock, in ID order, so a
// quota check and the accept it admits, or an import, run one at a time per
// mailbox even under the shared directory fence. Lock order: directory ->
// users -> quota -> holding and mailbox SQLite.
func (r *receivingRuntime) quotaFence(ctx context.Context, current map[string]sso.NativeAssignment, action func(context.Context) error) error {
	for _, id := range slices.Sorted(maps.Keys(current)) {
		if !fsutil.SafePathComponent(id) {
			return sso.ErrNativeProvisioning
		}
		var release func()
		var err error
		ctx, release, err = vol.Lock(ctx, filepath.Join(r.stateDir, "receiving", "quota-"+id), vol.FenceQuota+id, vol.Exclusive)
		if err != nil {
			return err
		}
		defer release()
	}
	return action(ctx)
}

func (r *receivingRuntime) mailboxRoom(ctx context.Context, a sso.NativeAssignment, size, copies int64) error {
	ctx, end := sso.HeldRead(ctx) // every caller holds the receiving fences
	defer end()
	u, err := mailbox.ReadUsageContext(ctx, filepath.Join(a.Dir(r.stateDir), "mailbox"))
	if err != nil {
		return err
	}
	held, err := r.holding.HeldBytes(ctx, a.Owner.Mailbox)
	if err != nil {
		return err
	}
	u.Bytes += held
	if !u.Fits(a.Limits, size) {
		return &receivingCommandError{err: errMailboxFull, code: 9}
	}
	return r.orgRoom(ctx, a, u.Bytes, size, copies)
}

// orgRoom applies a multi-tenant owner's org quotas (tenancy design "Abuse limits per
// org"): mailboxBytes on this mailbox and storageBytes over every mailbox of the org,
// both counting mail held for import. copies is how many of the delivery's mailboxes are
// in the org, each storing its own copy (sameOrgCopies). A full answer is the mailbox-full exit 9; a lower
// quota refuses new mail only. It runs inside the users fence, so the owner's org and
// the members come from tenancy.db (subject_orgs, user_orgs), never the users store.
// Org-wide counters are cached by the report; DATA reserves all copies atomically.
func (r *receivingRuntime) orgRoom(ctx context.Context, a sso.NativeAssignment, used, size, copies int64) error {
	if r.tenancy == nil {
		return nil
	}
	full := &receivingCommandError{err: errMailboxFull, code: 9}
	org, err := tenancy.SubjectOrg(ctx, r.tenancy, a.Owner.Issuer, a.Owner.Subject)
	if err != nil {
		return err
	}
	if org == "" {
		return full
	}
	o, err := tenancy.LookupOrg(ctx, r.tenancy, org)
	if err != nil {
		return err
	}
	if q := o.Quotas.MailboxBytes; q != nil && used+size > *q {
		return full
	}
	if q := o.Quotas.StorageBytes; q != nil {
		if err := r.orgStorageBytes(ctx, org, *q, size*copies); err != nil {
			return err
		}
	}
	return r.poolRoom(ctx, org, size*copies)
}

// poolRoom applies the org storage pool to incoming mail (tenancy design "Org storage
// pool as built"; K open question 16, owner decision of 2026-11-23): within the grant it
// is accepted; past it, 7 days' grace up to tenancy.PoolOverage, then 452 for 3 days, then
// 552 (exit 14). An org with no reported pool gets 452 at once. The staff org is exempt.
// Org status answers come first: bind checks them before any room (orgReceives).
func (r *receivingRuntime) poolRoom(ctx context.Context, org string, add int64) error {
	if _, staff, err := config.Tenancy(); err != nil || org == staff {
		return err
	}
	g, err := tenancy.StorageGrant(ctx, r.tenancy, org)
	if err != nil {
		return err
	}
	answer, firstOver, graceEnd := g.Mail(g.Used, add, time.Now())
	if err := tenancy.MarkOverrun(ctx, r.tenancy, org, g.Revision, firstOver, graceEnd); err != nil {
		return err
	}
	switch answer {
	case tenancy.PoolMailTemporary:
		return &receivingCommandError{err: errMailboxFull, code: 9}
	case tenancy.PoolMailRefuse:
		return &receivingCommandError{err: errPoolRefused, code: 14}
	}
	return nil
}

// orgStorageBytes is the storageBytes safety key: KyPost's mail and held mail across the
// org, against q.
func (r *receivingRuntime) orgStorageBytes(ctx context.Context, org string, q, add int64) error {
	full := &receivingCommandError{err: errMailboxFull, code: 9}
	g, err := tenancy.StorageGrant(ctx, r.tenancy, org)
	if err != nil {
		return err
	}
	if g.Used > q || add > q-g.Used {
		return full
	}
	return nil
}

// sameOrgCopies counts, for each destination mailbox, the delivery's mailboxes whose owner
// is in the same org: one copy is stored per mailbox, so the org quota must hold them all.
// Single mode (no tenancy.db) counts 1 each.
func (r *receivingRuntime) sameOrgCopies(ctx context.Context, current map[string]sso.NativeAssignment) (map[string]int64, error) {
	copies, orgOf := map[string]int64{}, map[string]string{}
	for id, a := range current {
		copies[id] = 1
		if r.tenancy == nil {
			continue
		}
		read, end := sso.HeldRead(ctx)
		org, err := tenancy.SubjectOrg(read, r.tenancy, a.Owner.Issuer, a.Owner.Subject)
		end()
		if err != nil {
			return nil, err
		}
		orgOf[id] = org
	}
	for id, org := range orgOf {
		n := int64(0)
		for _, other := range orgOf {
			if org != "" && other == org {
				n++
			}
		}
		copies[id] = max(n, 1)
	}
	return copies, nil
}

type receivingRuntime struct {
	gateway        string
	feedbackDomain string
	configDir      string
	stateDir       string
	accounts       *users.Store
	life           *sso.LifecycleStore
	domains        *sso.NativeDomainStore
	holding        *ingress.Store
	// senders is the sender block list: the files in single mode, tenancy.db's tables in
	// multi mode (receiving tier R7). tenancy is that store, nil in single mode.
	senders ingress.SenderStore
	tenancy *sql.DB
	// state is the install's state.db in multi mode only: the relay domain setting and
	// the probe budget's windows (receiving_probe.go).
	state *state.Store
	// policy is state.db read-only, for the incoming encryption policy; nil (unreadable)
	// counts as the default, required.
	policy *state.Store
	// unseal removes the incoming seal this runtime installed (none when the daemon's is).
	unseal func()
	// unplace releases the multi process's object-body placement (useObjectBodies).
	unplace          func()
	forwarding       *forwardProfile
	forwardState     *state.Store
	forwardSort      func(context.Context, mailbox.Owner, []byte) (mailbox.Verdict, bool)
	closeForwardSort func()
	hostedPoller     *processor.Poller
	hostedLookupTXT  func(context.Context, string) ([]string, error)
	receiptSigner    *receipt.Signer
	receiptCell      string
	// calendarTags is set where calendar parts of arriving mail are kept (calendar_arrival.go), and
	// with it calendarTXT, which looks up a DNS record.
	calendarTags *kycalendar.Tags
	calendarTXT  func(context.Context) func(string) ([]string, error)
	// arrivalKeys sign those parts; nil signs none. Connections share it.
	arrivalKeys *kycalendar.ArrivalKeys
	// customDomains is set where customers' own mail domains are on (receiving_custom_domains.go);
	// connections share it.
	customDomains *customDomains
	// sendingGateway is set on a connection whose key may only read the list of sending domains.
	sendingGateway bool
}

// placeBodies puts the multi runtime's large message bodies in object storage (MH11).
func (r *receivingRuntime) placeBodies() error {
	_, staff, err := config.Tenancy()
	if err != nil {
		return err
	}
	cells, err := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil {
		return err
	}
	client, err := config.ObjectStorage()
	if err != nil {
		return err
	}
	_, r.unplace, err = useObjectBodies(client, staff, cells, r.stateDir)
	return err
}

func (r *receivingRuntime) close() error {
	if r.hostedPoller != nil {
		r.hostedPoller.Stop()
	}
	if r.unplace != nil {
		r.unplace()
	}
	err := r.holding.Close()
	if r.tenancy != nil {
		err = errors.Join(err, r.tenancy.Close())
	}
	if r.state != nil {
		err = errors.Join(err, r.state.Close())
	}
	if r.unseal != nil {
		r.unseal()
	}
	if r.policy != nil {
		err = errors.Join(err, r.policy.Close())
	}
	if r.forwardState != nil {
		r.closeForwardSort()
		err = errors.Join(err, r.forwardState.Close())
	}
	return err
}

func (r *receivingRuntime) gatewayID() string {
	if r.gateway == "" {
		return receivingGateway
	}
	return r.gateway
}

type receivingCommandError struct {
	err  error
	code int
}

func (e *receivingCommandError) Error() string { return e.err.Error() }
func (e *receivingCommandError) Unwrap() error { return e.err }
func (e *receivingCommandError) ExitCode() int { return e.code }

func runReceivingCommand(args []string, input io.Reader) (result error) {
	if err := checkReceivingArgs(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// An MX host (RX) forwards over TLS, with no socket and no local fallback.
	remote, err := loadReceivingRemote()
	if err != nil {
		return &receivingCommandError{err: err, code: 1}
	}
	if remote != nil {
		return remote.forward(ctx, args, input)
	}
	if args[0] == "feedback" || args[0] == "accept" && len(args) == 6 {
		return &receivingCommandError{err: errors.New("routed accept requires the hosted MX profile"), code: 1}
	}
	if args[0] != "init" {
		if err, served := forwardReceiving(ctx, args, &input); served {
			return err
		}
	}
	// Without a server this command works itself: nothing may do that on a restored database.
	ctx, ended, err := guardCommand(ctx)
	if err != nil {
		logReceiving(receivingGateway, args, false, err)
		return &receivingCommandError{err: err, code: 1}
	}
	defer func() { result = ended(result) }()
	if args[0] == "init" {
		// Init opens the stores as serve and the daemon do: in table mode the
		// accounts and documents live in PostgreSQL (Run 6a P3).
		mode, _, err := config.Tenancy()
		if err != nil {
			return &receivingCommandError{err: err, code: 1}
		}
		release, err := startDocuments(ctx, config.ConfigDir(), config.StateDir(), config.SecretDir(), mode)
		if err != nil {
			logReceiving(receivingGateway, args, false, err)
			return &receivingCommandError{err: err, code: 1}
		}
		defer release()
	}
	r, err := openReceivingRuntime(ctx, args[0] == "init")
	if err != nil {
		logReceiving(receivingGateway, args, false, err)
		return &receivingCommandError{err: err, code: receivingExit(err)}
	}
	defer r.close()
	if args[0] != "init" && r.tenancy != nil {
		if err := awaitRestoreRun(ctx, r.state); err != nil {
			return &receivingCommandError{err: err, code: 1}
		}
	}
	if r.tenancy != nil && args[0] == "accept" {
		if err := errors.Join(r.openCalendarParts(), r.openHostedSorter()); err != nil {
			return &receivingCommandError{err: err, code: 1}
		}
	}
	return r.run(ctx, args, input)
}

// checkReceivingArgs validates a receiving command line before any state opens.
func checkReceivingArgs(args []string) error {
	if len(args) == 3 && args[0] == "feedback" && receivingMultiEnv() == nil && ingress.ValidIdentifier(args[1]) && validReceivingRecipients(args[2]) {
		hasMailbox, hasFeedback := classifyReceivingRecipients(args[2])
		if hasMailbox || !hasFeedback {
			return &receivingCommandError{err: errors.New("feedback recipients cannot mix with mailbox recipients"), code: 4}
		}
		return nil
	}
	// The hosted profile's bind carries the peer IP (RX "The masked relay domain");
	// a single-tenant bind never does.
	routedAccept := len(args) == 6 && args[0] == "accept" && receivingMultiEnv() == nil
	hostedBind := len(args) == 5 && args[0] == "bind" && receivingMultiEnv() == nil
	if len(args) == 0 || (args[0] != "init" && args[0] != "bind" && args[0] != "accept") ||
		(args[0] == "init" && len(args) != 1) || (args[0] == "bind" && len(args) != 4 && !hostedBind) || (args[0] == "accept" && len(args) != 3 && len(args) != 5 && !routedAccept) {
		return errors.New("usage: receiving init | receiving bind <receiver-id> <sender> <recipient> | receiving accept <receiver-id> <sender> [<peer-ip> <helo>]")
	}
	if len(args) > 1 {
		if args[1] == "" || len(args[1]) > 256 || strings.ContainsAny(args[1], "\x00\r\n") {
			return errors.New("invalid receiver transaction identifier")
		}
		if args[2] != "" {
			a, err := mail.ParseAddress(args[2])
			if err != nil || a.Name != "" || a.Address != args[2] {
				code := 1
				if args[0] == "bind" {
					code = 7
				}
				return &receivingCommandError{err: errInvalidSender, code: code}
			}
		}
		if args[0] == "bind" {
			a, err := mail.ParseAddress(args[3])
			if err != nil || a.Name != "" || a.Address != args[3] {
				return &receivingCommandError{err: ingress.ErrRoute, code: 3}
			}
		}
		if hostedBind {
			if ip, err := netip.ParseAddr(args[4]); err != nil || ip.Zone() != "" {
				return errors.New("invalid receiving source IP")
			}
		}
	}
	if routedAccept {
		if !validReceivingRecipients(args[5]) {
			return errors.New("invalid accepted recipient list")
		}
		if hasMailbox, hasFeedback := classifyReceivingRecipients(args[5]); hasFeedback || !hasMailbox {
			return &receivingCommandError{err: errors.New("mailbox recipients cannot mix with feedback recipients"), code: 4}
		}
	}
	return nil
}

func validReceivingRecipients(list string) bool {
	if len(list) > 321*100 || strings.Count(list, "\n") >= 100 || strings.ContainsAny(list, "\x00\r") {
		return false
	}
	for addr := range strings.SplitSeq(list, "\n") {
		parsed, err := mail.ParseAddress(addr)
		if err != nil || parsed.Name != "" || parsed.Address != addr || len(addr) > 320 {
			return false
		}
	}
	return true
}

// run executes a checked command on an open runtime: in this process, or in
// the receiving server for a forwarded one.
func (r *receivingRuntime) run(ctx context.Context, args []string, input io.Reader) error {
	if args[0] == "feedback" {
		return r.receiveFeedback(ctx, args[1], args[2], input)
	}
	var err error
	replayed := false
	// Archived is terminal, so checking first cannot mislabel new mail.
	if args[0] != "init" && (args[0] != "bind" || !directfeedback.InNamespace(sso.AddressDomain(args[3]))) {
		d, errGet := r.holding.GetMetadata(ctx, r.gatewayID(), args[1])
		replayed = errGet == nil && d.State == "archived"
	}
	switch args[0] {
	case "bind":
		err = r.bindFrom(ctx, args[1], args[2], args[3], strings.Join(args[4:], ""))
	case "accept":
		if len(args) == 6 {
			err = r.acceptWithRecipients(ctx, args[1], args[2], input, args[5], args[3:5]...)
		} else {
			err = r.accept(ctx, args[1], args[2], input, args[3:]...)
		}
	}
	r.logOperation(args, replayed, err)
	if err != nil {
		return &receivingCommandError{err: err, code: receivingExit(err)}
	}
	return nil
}

func (r *receivingRuntime) logOperation(args []string, replayed bool, err error) {
	actor := receivingGateway // single-tenant log lines stay as they were
	if tenancy.ValidGatewayID(r.gateway) {
		actor = r.gateway
	}
	logReceiving(actor, args, replayed, err)
}

func logReceiving(gateway string, args []string, replayed bool, err error) {
	result := "committed"
	if err != nil {
		result = "refused"
	} else if replayed {
		result = "replayed"
	}
	correlation := "initialization"
	if len(args) > 1 {
		correlation = args[1]
	}
	slog.Info("receiving operation", "actor", gateway, "task_id", "native-receiving", "action", args[0], "target", "holding-store", "result", result, "correlation_id", correlation)
}

// receivingExit is the helper's exit code for a refusal; receiving_config.go
// maps each to an SMTP reply.
func receivingExit(err error) int {
	var commandError *receivingCommandError
	switch {
	case errors.Is(err, ingress.ErrRoute):
		return 3
	case errors.Is(err, fsutil.ErrDriveReserve):
		return 10
	case errors.As(err, &commandError):
		return commandError.code
	}
	return 1
}

var receivingImportInterval = 5 * time.Second

// startReceivingImport uses the daemon's cancellation/drain ownership. Missing
// state refuses startup; accepted mail is never replaced with an empty spool.
func startReceivingImport(ctx context.Context, d runDeps) (holding *ingress.Store, ended <-chan struct{}, err error) {
	done := make(chan struct{})
	if !d.nativeReceiving {
		close(done)
		return nil, done, nil
	}
	r, err := openReceivingRuntime(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	// Multi mode imports on every daemon process (startLeasedImport); the elected
	// daemon runs only the backstop Completion sweep (RX R8).
	if r.tenancy != nil {
		go func() {
			defer close(done)
			defer r.close()
			for {
				r.pruneBlockCounts(ctx, d.logger)
				r.sweepCompletions(ctx, d.logger)
				select {
				case <-ctx.Done():
					return
				case <-time.After(importSweep):
				}
			}
		}()
		return r.holding, done, nil
	}
	go func() {
		defer close(done)
		defer r.close()
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			ticker := time.NewTicker(receivingImportInterval)
			defer ticker.Stop()
			for ctx.Err() == nil {
				if err := r.holding.PruneForwardJobs(ctx); err != nil && ctx.Err() == nil {
					d.logger.Warn("forwarding queue cleanup deferred")
				}
				if err := r.dispatchForwards(ctx); err != nil && ctx.Err() == nil {
					d.logger.Warn("forwarding dispatch deferred; local receipt retained")
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		defer func() { <-workerDone }()
		ticker := time.NewTicker(receivingImportInterval)
		defer ticker.Stop()
		for {
			r.pruneBlockCounts(ctx, d.logger)
			for _, gateway := range []string{receivingGateway, cloudflareGateway} {
				scoped := *r
				scoped.gateway = gateway
				var after int64
				for ctx.Err() == nil {
					rows, err := r.holding.List(ctx, gateway, after, 100)
					if err != nil {
						d.logger.Error("receiving buffer unavailable; preserve storage and repair", "error", err.Error())
						break
					}
					if len(rows) == 0 {
						break
					}
					for _, row := range rows {
						after = row.Sequence
						if row.State != "pending" || ctx.Err() != nil {
							continue
						}
						if err := scoped.importDelivery(ctx, row.ID); err != nil {
							d.logger.Error("receiving import deferred; holding bytes retained", "error", err.Error(), "correlation_id", row.ID)
						}
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil, done, nil
}

// errReceivingUninitialised refuses a start before the receiving buffer exists.
var errReceivingUninitialised = errors.New("receiving storage is not initialised; run `kypost-server receiving init` once")

// newNativeDomains is the receiving runtime's domain store; tests stub its DNS.
var newNativeDomains = sso.NewNativeDomainStore

func openReceivingRuntime(ctx context.Context, initialize bool) (*receivingRuntime, error) {
	native, err := config.NativeMailEnabled()
	if err != nil {
		return nil, err
	}
	receiving, err := config.NativeReceivingEnabled()
	if err != nil {
		return nil, err
	}
	if !native || !receiving {
		return nil, errors.New("receiving requires explicit KYPOST_NATIVE_MAIL=true and KYPOST_NATIVE_RECEIVING=true")
	}
	cell, err := tenancy.CellFeedback()
	if err != nil {
		return nil, err
	}
	r := &receivingRuntime{configDir: config.ConfigDir(), stateDir: config.StateDir(), feedbackDomain: cell.Domain}
	for _, path := range []string{r.configDir, r.stateDir} {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("receiving requires existing owner-only configuration and state directories")
		}
	}
	if err := sso.RequireNativeRestoreReleased(r.stateDir); err != nil {
		return nil, err
	}
	r.accounts, err = users.OpenExisting(ctx, r.configDir)
	if err != nil {
		return nil, err
	}
	r.life = sso.NewLifecycleStore(r.configDir)
	r.domains = newNativeDomains(r.configDir)
	settings := sso.NewStore(r.configDir).Load()
	domains, err := r.domains.ReadSet()
	established := []string{}
	for name, d := range domains.Domains {
		if d.Established {
			established = append(established, name)
		}
	}
	if err != nil || !settings.Enabled || domains.Issuer != settings.IssuerURL || len(established) == 0 {
		return nil, sso.ErrNativeDomain
	}
	path := filepath.Join(r.stateDir, "receiving")
	mode, _, modeErr := config.Tenancy()
	// The multi buffer is PostgreSQL-held and its local directory holds no mail, so
	// every replica, whose state is ephemeral, recreates it owner-only once init ran.
	pgMulti := modeErr == nil && mode == config.TenancyMulti && dbbackend.Postgres()
	if pgMulti {
		held, err := dbbackend.Exists(filepath.Join(path, "ingress.db"))
		if err != nil {
			return nil, err
		}
		if !held && !initialize {
			return nil, errReceivingUninitialised
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			return nil, err
		}
	}
	if initialize {
		// One currently proven domain suffices; a lapsed one never blocks others.
		proven := false
		for _, name := range established {
			if _, err := r.domains.VerifyDomain(ctx, name); err == nil {
				proven = true
				break
			}
		}
		if !proven {
			return nil, sso.ErrNativeDomain
		}
		// Explicit initialization never repairs a lost acknowledged holding root. In
		// multi mode Open reuses an existing buffer, so init may run again, also after
		// a crash halfway.
		if _, err := os.Lstat(path); !pgMulti && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("receiving directory already exists; open or reconcile it instead of initializing")
		}
		r.holding, err = ingress.Open(path, receivingLimits)
	} else {
		r.holding, err = ingress.OpenExisting(path, receivingLimits)
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w: %w", errReceivingUninitialised, err)
		}
	}
	if err != nil {
		return nil, err
	}
	r.senders = ingress.FileSenders(path)
	// Multi mode never reads or writes the block files; a replica without its multi
	// record or tenancy.db refuses rather than fall back to them.
	if mode, _, err := config.Tenancy(); err != nil || mode == config.TenancyMulti {
		if err == nil {
			r.tenancy, err = receivingMultiStore()
		}
		if err == nil {
			r.state, err = state.New(r.stateDir)
		}
		if err == nil {
			err = r.placeBodies()
		}
		if err == nil {
			// Per-org shares of the cell's buffer, and its expiry (KyPost H8).
			tdb := r.tenancy
			err = r.holding.SetTenancy(ctx, func(ctx context.Context, issuer, subject string) (string, error) {
				return tenancy.SubjectOrg(ctx, tdb, issuer, subject)
			})
		}
		if err != nil {
			_ = r.close()
			return nil, err
		}
		r.senders = ingress.TableSenders(r.tenancy)
		if r.customDomains, err = openCustomDomains(r.configDir, r.tenancy); err != nil {
			_ = r.close()
			return nil, err
		}
		r.life.Custom = processor.LedgerDomains(r.tenancy, sso.NewStore(r.configDir))
	}
	if st, err := state.OpenReadOnly(r.stateDir); err == nil {
		r.policy = st
	}
	// Every import below seals mail for owners with a usable key before it is stored.
	r.unseal = mailbox.InstallSeal(processor.IncomingSeal(r.accounts, r.stateDir, r.policy, mailboxMembers(r.tenancy)))
	r.openForwarding()
	return r, nil
}

// mailboxMembers is the seal's member lookup: multi mode's mailbox_members, none in single
// mode, whose mailboxes have one member (shared-mailbox fan-out design).
func mailboxMembers(db *sql.DB) func(context.Context, string) ([]string, error) {
	if db == nil {
		return nil
	}
	return func(ctx context.Context, mailbox string) ([]string, error) {
		return tenancy.MailboxMembers(ctx, db, mailbox)
	}
}

// verifyDomains freshly proves each distinct recipient domain. A delivery to
// several domains is all-or-nothing, so one lapsed domain delays only it.
// A domain outside the set (or retired) is no route at all. An organisation's own domain has
// no proof here: KyIdentity proves it, and customDomainReceives answers from its bindings.
func (r *receivingRuntime) verifyDomains(ctx context.Context, addresses []string) ([]sso.NativeDomain, error) {
	domains, err := r.domains.ReadSet()
	if err != nil {
		return nil, err
	}
	proofs := []sso.NativeDomain{}
	seen := map[string]bool{}
	for _, address := range addresses {
		visible := sso.VisibleAddress(address)
		if visible != address {
			if r.customDomains == nil { // bound before they were turned off: nothing knows whose the domain is
				return nil, errDomainCopyOld
			}
			custom, err := r.customDomains.keyDomain(ctx, address)
			if err != nil {
				return nil, err
			}
			if err := r.customDomainReceives(ctx, custom); err != nil {
				return nil, err
			}
			if sso.HolderScope(address) == "" {
				continue
			}
			// The account holder's own address is on a platform domain, proven as ever.
		}
		domain := sso.AddressDomain(visible)
		if seen[domain] {
			continue
		}
		seen[domain] = true
		if _, configured := domains.Domains[domain]; !configured || directfeedback.InNamespace(domain) {
			return nil, ingress.ErrRoute
		}
		proof, err := r.domains.VerifyDomain(ctx, domain)
		if err != nil {
			return nil, err
		}
		proofs = append(proofs, proof)
	}
	return proofs, nil
}

// withAuthority fences only the recipients' domains: each must still be an
// established member of the set, and every supplied proof still current.
// Import supplies none, since accepted bytes are owed without fresh DNS.
// shared says the action writes neither authority nor users, so the directory
// fence is shared (sso.WithNativeSharedAccess).
func (r *receivingRuntime) withAuthority(ctx context.Context, shared bool, ids, addresses []string, proofs []sso.NativeDomain, action func(context.Context, map[string]sso.NativeAssignment) error) error {
	// Match allocator lock order. DNS and stdin work happen before this fence.
	// It only reads the domain set, so deliveries share it and exclude writers.
	ctx, release, err := vol.Lock(ctx, filepath.Join(r.configDir, sso.NativeDomainsFile), vol.FenceNativeDomains, vol.Shared)
	if err != nil {
		return err
	}
	defer release()
	read, end := sso.HeldRead(ctx)
	domains, err := r.domains.ReadSetContext(read)
	settings, settingsErr := sso.NewStore(r.configDir).LoadStrict(read)
	end()
	if err = cmp.Or(err, settingsErr); sso.Temporary(err) {
		return err
	}
	if err != nil || !settings.Enabled || domains.Issuer != settings.IssuerURL {
		return sso.ErrNativeDomain
	}
	for _, address := range addresses {
		// An address on an organisation's own domain is active only while its binding stands.
		visible := sso.VisibleAddress(address)
		if (visible == address || sso.HolderScope(address) != "") && !domains.Domains[sso.AddressDomain(visible)].Established {
			return sso.ErrNativeDomain
		}
	}
	for _, proof := range proofs {
		if !domains.CurrentProof(proof) {
			return sso.ErrNativeDomain
		}
	}
	access := r.life.WithNativeMailAccess
	if shared {
		access = r.life.WithNativeSharedAccess
	}
	return access(ctx, r.stateDir, settings.IssuerURL, r.accounts, ids, action)
}

// errInvalidSender is a sender shape neither profile accepts.
var errInvalidSender = errors.New("invalid envelope sender")

// bindFrom is the Maddy RCPT check. In multi mode the relay domain's probe budget comes
// first, on source, the hosted profile's peer IP, so an IP past it learns nothing about
// any address (exit 13); single mode has no source and no budget.
func (r *receivingRuntime) bindFrom(ctx context.Context, id, sender, recipient, source string) error {
	if directfeedback.InNamespace(sso.AddressDomain(recipient)) {
		_, err := r.feedbackRoute(recipient)
		return err
	}
	budget, err := r.probeBudget(ctx, recipient, source)
	if err != nil {
		return err
	}
	err = r.bindChecked(ctx, id, sender, recipient)
	if budget != nil && receivingExit(err) == 3 {
		err = cmp.Or(budget(ctx), err)
	}
	return err
}

// bindChecked runs before any DNS proof or storage: a sender the Worker would refuse
// exits 7 (550), so every accepted sender can be blocked in both profiles; an unreadable
// block list exits 8 (451, mail retried); a blocked sender exits 6 (550). Hosted pickup
// binds mail the gateway already accepted and never checks either.
func (r *receivingRuntime) bindChecked(ctx context.Context, id, sender, recipient string) error {
	if !cfreceiving.ValidSender(sender) {
		return &receivingCommandError{err: errInvalidSender, code: 7}
	}
	blocked, err := r.senders.Blocked(ctx, sender, time.Now())
	if err != nil {
		return &receivingCommandError{err: fmt.Errorf("sender blocks unreadable: %w", err), code: 8}
	}
	if blocked {
		return &receivingCommandError{err: ingress.ErrSenderBlock, code: 6}
	}
	return r.bindExpected(ctx, id, sender, recipient, nil)
}

// bindExpected is bind for a hosted gateway that froze its routing earlier:
// expected must accept the current admitted assignment and address.
func (r *receivingRuntime) bindExpected(ctx context.Context, id, sender, recipient string, expected func(sso.NativeAssignment, sso.NativeAddress) bool) error {
	parsed, err := mail.ParseAddress(recipient)
	if err != nil || parsed.Name != "" || parsed.Address != recipient || directfeedback.InNamespace(sso.AddressDomain(recipient)) {
		return ingress.ErrRoute
	}
	// Plus addressing: an active full address wins; otherwise the part before
	// + decides, and mail binds to that address, so routes, bindings and
	// import never see the tag. The domain is the same either way.
	recipient, err = r.asciiDomain(strings.ToLower(recipient))
	if err != nil {
		return err
	}
	if err := r.customDomainReceives(ctx, sso.AddressDomain(recipient)); err != nil {
		return err
	}
	x, tagged, err := r.life.NativeAddressFor(recipient)
	if err != nil {
		return err
	}
	// From here on it is the ledger's key, as routes and bindings hold it.
	asked := recipient
	if x.Address != "" {
		recipient = x.Key()
	}
	proofs, err := r.verifyDomains(ctx, []string{recipient})
	if err != nil {
		return err
	}
	domains, err := r.domains.ReadSet()
	if err != nil {
		return err
	}
	a, found, err := r.life.NativeAssignmentForAddress(domains.Issuer, recipient)
	if err != nil {
		return err
	}
	if !found {
		return ingress.ErrRoute
	}
	// A customer's domain only ever routes to its own organisation, postmaster@ and abuse@
	// included.
	if _, platform := domains.Domains[sso.AddressDomain(asked)]; !platform && r.customDomains != nil {
		if owns, err := r.life.OwnsCustomDomain(ctx, asked, a.Owner.Issuer, a.Owner.Subject); err != nil || !owns {
			return cmp.Or(err, ingress.ErrRoute)
		}
	}
	ctx, err = r.orgReceives(ctx, a)
	if err != nil {
		return err
	}
	// A disabled or reserved address is an unknown recipient (550), decided
	// before admission: a disabled extra mailbox otherwise fails admission as
	// an unavailable mailbox, a temporary error senders retry for days.
	if _, err := r.activeAddress(ctx, recipient); err != nil {
		return err
	}
	// A paused person's mail waits at its sender like a suspended organisation's, and so does
	// a shared mailbox's while its owner has no access and every member is paused. Mail a
	// hosted gateway accepted before (expected is set) is stored.
	if expected == nil && a.Kept == sso.MembersPaused {
		return errOrgUnavailable
	}
	if expected == nil && a.Kept == "" {
		if u, err := r.accounts.Get(a.UserID()); err != nil && !errors.Is(err, users.ErrNotFound) {
			return err
		} else if err == nil && u.Active && u.Paused {
			return errOrgUnavailable
		}
	}
	// So is a refused plus tag or a paused or expired masked address: the
	// sender learns nothing an unknown address would not tell them.
	if refused, err := r.refusesAddress(a.UserID(), x.Address, tagged); err != nil || refused {
		return cmp.Or(err, ingress.ErrRoute)
	}
	return r.withAuthority(ctx, true, []string{a.Owner.Mailbox}, []string{recipient}, proofs, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
		admitted := current[a.Owner.Mailbox]
		read, end := sso.HeldRead(ctx)
		x, err := r.activeAddress(read, recipient)
		end()
		if err != nil {
			return err
		}
		if admitted.Owner != a.Owner || x.Mailbox != a.Owner.Mailbox {
			return ingress.ErrRoute
		}
		if expected != nil && !expected(admitted, x) {
			return ingress.ErrRoute
		}
		// RCPT carries no size, and a DATA refusal refuses every recipient:
		// a mailbox without room for one more largest message refuses here,
		// alone, so a retry delivers to the others.
		if err := r.mailboxRoom(ctx, admitted, admitted.Limits.MessageBytes, 1); err != nil {
			return err
		}
		if err := r.refreshRoute(ctx, admitted, x, false); err != nil {
			return err
		}
		if r.tenancy == nil && r.gatewayID() == receivingGateway && expected == nil && admitted.UserID() == admitted.Owner.Mailbox {
			return r.holding.BindNativeSMTP(ctx, id, sender, recipient, admitted.UserID())
		}
		return r.holding.Bind(ctx, r.gatewayID(), id, sender, recipient)
	})
}

// refusesAddress reads the owner's address settings (config.UserSettings
// RefusesAddress). An unreadable file is an error, a temporary refusal.
func (r *receivingRuntime) refusesAddress(userID, address string, tagged bool) (bool, error) {
	settings, err := config.LoadUserSettings(config.UserSettingsPath(r.configDir, userID))
	if err != nil {
		return true, err
	}
	return settings.RefusesAddress(address, tagged, time.Now()), nil
}

// activeAddress reads the current ledger record under the caller's directory
// fence; only an active address routes.
func (r *receivingRuntime) activeAddress(ctx context.Context, address string) (sso.NativeAddress, error) {
	x, err := r.life.NativeAddressContext(ctx, address)
	if err != nil {
		return sso.NativeAddress{}, err
	}
	if x.State != "active" {
		return x, ingress.ErrRoute
	}
	return x, nil
}

// Routes carry the address generation, which changes only on reassign,
// disable, re-enable and release, so ordinary directory edits never fence
// staged or accepted bindings.
func (r *receivingRuntime) refreshRoute(ctx context.Context, a sso.NativeAssignment, x sso.NativeAddress, recovery bool) error {
	route := ingress.Route{Address: x.Key(), Issuer: a.Owner.Issuer, Subject: a.Owner.Subject, Mailbox: a.Owner.Mailbox, Generation: x.Generation, Active: true, ValidUntil: time.Now().Add(time.Minute)}
	if recovery {
		return r.holding.RefreshRoute(ctx, route)
	}
	return r.holding.SetRoute(ctx, route)
}

func (r *receivingRuntime) frozenAuthority(ctx context.Context, shared bool, d ingress.Delivery, proofs []sso.NativeDomain, action func(context.Context, map[string]sso.NativeAssignment) error) error {
	ids := make([]string, 0, len(d.Bindings))
	for _, b := range d.Bindings {
		ids = append(ids, b.Mailbox)
	}
	return r.withAuthority(ctx, shared, ids, bindingAddresses(d), proofs, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
		quarantine := func() error {
			if d.State == "pending" {
				if err := r.holding.QuarantinePending(ctx, r.gatewayID(), d.ID); err != nil {
					return err
				}
			}
			return ingress.ErrRoute
		}
		// Keyed reads, all before any route refresh: the fence holds writers.
		addresses := make(map[string]sso.NativeAddress, len(d.Bindings))
		for _, b := range d.Bindings {
			read, end := sso.HeldRead(ctx)
			x, err := r.life.NativeAddressContext(read, b.Address)
			if err != nil {
				end()
				return err
			}
			addresses[b.Address] = x
			// The domain can have passed to another organisation since RCPT TO.
			stands, err := r.life.CustomKeyStands(read, b.Address, b.Issuer, b.Subject)
			end()
			if err != nil {
				return err
			} else if !stands {
				return quarantine()
			}
		}
		for _, b := range d.Bindings {
			a, x := current[b.Mailbox], addresses[b.Address]
			if a.Owner != (mailbox.Owner{Issuer: b.Issuer, Subject: b.Subject, Mailbox: b.Mailbox}) || x.Mailbox != b.Mailbox || x.State != "active" || x.Generation != b.Generation {
				return quarantine()
			}
			if err := r.refreshRoute(ctx, a, x, proofs == nil); err != nil {
				return err
			}
		}
		return action(ctx, current)
	})
}

// readReceivingMessage reads accept's message, bounded by ctx and the message
// limit. A pipe from the SMTP engine gets a kernel-backed read deadline.
func readReceivingMessage(ctx context.Context, input io.Reader) ([]byte, error) {
	return readReceivingMessageLimit(ctx, input, receivingLimits.MessageBytes)
}

func readReceivingMessageLimit(ctx context.Context, input io.Reader, limit int64) ([]byte, error) {
	if file, ok := input.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return nil, err
		}
		// Regular files have bounded reads but retain the filesystem-stall
		// ceiling. SMTP helper stdin is a pipe and must support a real deadline.
		if !info.Mode().IsRegular() {
			deadline, _ := ctx.Deadline()
			// Inherited blocking stdin is not registered with Go's poller.
			// Reopen the Linux pipe through its descriptor so os.Open supplies
			// the pollable handle needed for a kernel-backed read deadline.
			if info.Mode()&os.ModeNamedPipe == 0 {
				return nil, errors.New("receiving stdin must be a pipe or regular file")
			}
			pipe, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
			if err != nil {
				return nil, err
			}
			defer pipe.Close()
			if err := pipe.SetReadDeadline(deadline); err != nil {
				return nil, errors.New("receiving stdin cannot enforce its deadline; configure a supported pipe")
			}
			input = pipe
		}
	}
	var raw []byte
	if m, ok := input.(*receivedMessage); ok {
		raw = m.raw // not a second time
	} else {
		var err error
		if raw, err = io.ReadAll(io.LimitReader(input, limit+1)); err != nil {
			return nil, err
		}
	}
	if int64(len(raw)) > limit {
		return nil, ingress.ErrCapacity
	}
	if len(raw) == 0 {
		return nil, errors.New("missing message body")
	}
	return raw, nil
}

func (r *receivingRuntime) accept(ctx context.Context, id, sender string, input io.Reader, peer ...string) error {
	return r.acceptWithRecipients(ctx, id, sender, input, "", peer...)
}

func (r *receivingRuntime) acceptWithRecipients(ctx context.Context, id, sender string, input io.Reader, recipients string, peer ...string) error {
	if recipients != "" {
		if hasMailbox, hasFeedback := classifyReceivingRecipients(recipients); hasFeedback || !hasMailbox {
			return &receivingCommandError{err: errors.New("mailbox recipients cannot mix with feedback recipients"), code: 4}
		}
	}
	enabled, err := receivingRspamdEnabled()
	if err != nil {
		return err
	}
	if r.gatewayID() == cloudflareGateway && !enabled {
		return errors.New("cloudflare pickup requires KYPOST_RECEIVING_RSPAMD=true")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := readReceivingMessage(ctx, input)
	if err != nil {
		return err
	}
	d, err := r.holding.GetMetadata(ctx, r.gatewayID(), id)
	if err != nil {
		return err
	}
	if recipients != "" {
		if d.State != "staged" {
			if d.MatchesReplay(sender, raw) {
				return nil
			}
			return ingress.ErrConflict
		}
		if err := r.checkAcceptedRecipients(ctx, d, recipients); err != nil {
			return err
		}
	}
	if d.State == "archived" {
		// Completed delivery: only an exact replay succeeds; nothing is written.
		return r.holding.Accept(ctx, r.gatewayID(), id, sender, bytes.NewReader(raw))
	}
	proofs, err := r.verifyDomains(ctx, bindingAddresses(d))
	if err != nil {
		return err
	}
	// Only a direct scan fills auth (receivingAuthentication); hosted
	// gateways and an absent scanner leave it empty, so they feed nothing.
	var scan receivingScan
	if enabled && d.State == "staged" {
		if d.Sender != sender || r.gatewayID() != cloudflareGateway && len(peer) != 2 || r.gatewayID() == cloudflareGateway && len(peer) != 0 {
			return &receivingCommandError{err: errors.New("rspamd requires the bound sender and receiver-supplied IP/HELO"), code: 5}
		}
		ip, helo := "", ""
		if len(peer) == 2 {
			ip, helo = peer[0], peer[1]
		}
		var err error
		if scan, err = scanReceivingSpam(ctx, raw, d, ip, helo, receivingRspamdURL); errors.Is(err, errSpamReject) {
			r.senderEvidence(ctx, d.ID, scan.Authentication, true)
		}
		if err != nil {
			return err
		}
	}
	if r.tenancy == nil && r.gatewayID() != receivingGateway {
		scan.verdict = ingress.ScanUnknown
	}
	observed := ""
	if len(peer) == 2 && r.gatewayID() != cloudflareGateway {
		observed = peer[0]
	}
	provenance := r.receiptProvenance(ctx, raw, scan.Authentication, observed)
	if err := r.commitAccept(ctx, d, sender, recipients, raw, proofs, scan.verdict, provenance); err != nil {
		return err
	}
	r.senderEvidence(ctx, d.ID, scan.Authentication, false)
	return nil
}

// The MX envelope is a routing hint, never permission to replace a frozen binding.
func (r *receivingRuntime) checkAcceptedRecipients(ctx context.Context, d ingress.Delivery, list string) error {
	want := make(map[string]struct{})
	domains := sso.NativeDomainSet{}
	if r.customDomains != nil {
		var err error
		read, end := sso.HeldRead(ctx) // accept asks once more under the fences
		domains, err = r.domains.ReadSetContext(read)
		end()
		if err != nil {
			return err
		}
	}
	for addr := range strings.SplitSeq(list, "\n") {
		addr, err := r.asciiDomain(strings.ToLower(addr))
		if err != nil {
			return err
		}
		tagged := addr != sso.PlusBase(addr)
		_, platform := domains.Domains[sso.AddressDomain(addr)]
		// On a customer's domain the binding holds the ledger's key. An address that ended
		// since RCPT goes on: the import quarantines it, as on the platform's domains.
		if tagged || r.customDomains != nil && !platform {
			read, end := sso.HeldRead(ctx)
			x, _, err := r.life.NativeAddressForContext(read, addr)
			end()
			if err != nil {
				return err
			}
			if x.Address == "" || tagged && x.State != "active" {
				return ingress.ErrRoute
			}
			addr = x.Key()
		}
		want[addr] = struct{}{}
	}
	for _, b := range d.Bindings {
		if _, ok := want[b.Address]; !ok {
			return ingress.ErrRoute
		}
		delete(want, b.Address)
	}
	if len(want) != 0 {
		return ingress.ErrRoute
	}
	return nil
}

// forwardPrepareFor bounds the preparing of an arrival's forwards; a variable for the tests.
var forwardPrepareFor = 2 * time.Second

// commitAccept stores scanned bytes for a staged delivery under its frozen
// owners' current authority and their per-message limits. recipients is the envelope's, "" where
// the gateway does not name them again.
func (r *receivingRuntime) commitAccept(ctx context.Context, d ingress.Delivery, sender, recipients string, raw []byte, proofs []sso.NativeDomain, scan ingress.ScanVerdict, provenance receipt.Payload) error {
	// Optional classification has its own short deadline. It must not use the
	// time reserved for acknowledging the ordinary receiving transaction.
	forwardCtx, cancel := context.WithTimeout(ctx, forwardPrepareFor)
	clean := receipt.Strip(raw)
	var spill copySpill
	defer spill.close()
	prepared, err := r.prepareForwards(forwardCtx, d, clean, scan, &spill)
	cancel()
	if err != nil {
		return err
	}
	var forwards []ingress.ForwardJob
	calendar := r.calendarParts(ctx, d, clean, scan)
	verdicts, err := r.hostedVerdicts(ctx, d, clean, scan)
	if err != nil {
		return err
	}
	return r.frozenAuthority(ctx, true, d, proofs, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
		// Under the fence once more: the organisation can have made postmaster@ an address of
		// its own since.
		if r.customDomains != nil && recipients != "" {
			if err := r.checkAcceptedRecipients(ctx, d, recipients); err != nil {
				return err
			}
		}
		return r.quotaFence(ctx, current, func(ctx context.Context) error {
			// Another accept may have completed since d was read. Replays never reserve again.
			read, end := sso.HeldRead(ctx)
			latest, err := r.holding.GetMetadata(read, r.gatewayID(), d.ID)
			end()
			if err != nil {
				return err
			}
			if latest.State != "staged" {
				if latest.MatchesReplay(sender, raw) {
					return nil
				}
				return ingress.ErrConflict
			}
			var drops map[string]ingress.MailBlockScope
			if r.gatewayID() != cloudflareGateway {
				scopes, err := sso.MailBlockScopes(ctx, current, tenancy.MailBlockOwner(r.tenancy))
				if err != nil {
					return err
				}
				read, end := sso.HeldRead(ctx)
				drops, err = r.holding.BlockedMailboxes(read, scopes, sender, raw)
				end()
				if err != nil {
					return err
				}
				for id := range drops {
					delete(current, id)
				}
			}
			if len(current) == 0 {
				return r.holding.AcceptSettling(ctx, r.gatewayID(), d.ID, sender, raw, nil, d.Bindings, drops, ingress.ScanUnknown)
			}
			copies, err := r.sameOrgCopies(ctx, current)
			if err != nil {
				return err
			}
			for _, a := range current {
				if int64(len(raw)) > a.Limits.MessageBytes {
					return errMailboxMessageLimit
				}
				if mailbox.ImportValid(clean, a.Limits.MessageBytes) != nil {
					return errUnimportable
				}
			}
			// Multi mode seals at the edge: only sealed copies reach the buffer, and each
			// mailbox's room is checked for what the importer stores from its copy.
			junk := map[string]bool{}
			for id, a := range current {
				match, err := r.junkAtArrival(ctx, a, provenance.Sender)
				if err != nil {
					return err
				}
				junk[id] = match
			}
			if len(prepared) > 0 {
				forwards = nil
				for _, f := range prepared {
					if !junk[f.Scope.Mailbox] {
						forwards = append(forwards, f.job)
					}
				}
			}
			stamps, err := r.stampCopies(ctx, d, clean, current, provenance)
			if err != nil {
				return err
			}
			var sealed map[string]ingress.Copy
			if r.tenancy != nil {
				if sealed, err = r.sealCopies(ctx, d.ID, clean, current, stamps, &spill); err != nil {
					return err
				}
				for id, c := range sealed {
					if scan == ingress.ScanSuspect {
						c.Verdict = &mailbox.Verdict{Hosted: true, Folder: "Junk", Detail: "receiving scanner filed in Junk"}
					} else if junk[id] {
						c.Verdict = &mailbox.Verdict{Hosted: true, Folder: "Junk", Detail: "authenticated sender on personal Junk list"}
					} else if v, ok := verdicts[current[id].Owner]; ok {
						if c.Kind != ingress.CopyOwner {
							v.AutoReplyPeriod = ""
						}
						c.Verdict = &v
					}
					if c.Verdict == nil || c.Verdict.Folder != "Junk" {
						c.Calendar = calendar[id]
					}
					sealed[id] = c
				}
				scan = ingress.ScanUnknown // never grants forwarding authority in hosted mode
			} else if len(current) == 1 && len(prepared) == 1 && len(forwards) == 1 && !prepared[0].KeepCopy {
				f := prepared[0]
				if a, ok := current[f.Scope.Mailbox]; ok {
					if c, ok := r.forwardLocalCopy(ctx, a, receipt.Prepend(clean, stamps[a.Owner.Mailbox]), f.verdict); ok {
						sealed = map[string]ingress.Copy{a.Owner.Mailbox: c}
					}
				}
			}
			size := func(id string) int64 {
				if sealed != nil {
					return ingress.CopySize(sealed[id])
				}
				return int64(len(clean) + len(stamps[id]) + 2)
			}
			largest := int64(0)
			for id, a := range current {
				if err := r.mailboxRoom(ctx, a, size(id), copies[id]); err != nil {
					return err
				}
				largest = max(largest, size(id))
			}
			// ponytail: each org is charged its largest copy per mailbox; the next pool
			// report corrects the overcount, as for any failed reservation.
			reservedOrgs, err := r.reservePoolMail(ctx, current, largest)
			if err != nil {
				return err
			}
			err = r.holding.AcceptStamped(ctx, r.gatewayID(), d.ID, sender, raw, clean, sealed, d.Bindings, drops, scan, stamps, junk, forwards...)
			if r.tenancy == nil && sealed != nil && errors.Is(err, ingress.ErrCapacity) {
				return r.holding.AcceptStamped(ctx, r.gatewayID(), d.ID, sender, raw, clean, nil, d.Bindings, drops, scan, stamps, junk, forwards...)
			}
			if err == nil && len(reservedOrgs) > 0 {
				dirtyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_ = tenancy.MarkStorageDirty(dirtyCtx, r.tenancy, reservedOrgs...)
				cancel()
			}
			return err
		})
	})
}

// sealOrg and openOrg hold a keyless owner's edge copy under its org data key. Tests
// substitute a fixed key: the documents table holding org keys is PostgreSQL only.
var sealOrg, openOrg = vol.SealOrg, vol.OpenOrg

// sealCopies is the multi-mode edge seal (edge-seal design): each bound mailbox's copy of
// raw, encrypted to its owner's key, or, for an owner without a usable key, under the
// owner's org data key. Each key hold ends once its copy is sealed, so a delivery holds at
// most one (a hold is a database session in table mode); the copy is pinned from then on.
// The copies of one delivery, at most 100 and refused past the buffer's payload budget, stay in
// memory up to spillAbove; the others wait in spill until they are stored.
func (r *receivingRuntime) sealCopies(ctx context.Context, id string, raw []byte, current map[string]sso.NativeAssignment, stamps map[string]string, spill *copySpill) (map[string]ingress.Copy, error) {
	ctx = mailbox.SealAtArrival(ctx)
	copies := map[string]ingress.Copy{}
	var size, kept int64
	for m, a := range current {
		stamped := receipt.Prepend(raw, stamps[m])
		encrypted, sealed, members, release, err := mailbox.SealFor(ctx, a.Owner, stamped)
		release()
		if err != nil {
			return nil, err
		}
		c := ingress.Copy{Raw: sealed, Kind: ingress.CopyOwner, Members: members}
		if !encrypted {
			org, err := tenancy.SubjectOrg(ctx, r.tenancy, a.Owner.Issuer, a.Owner.Subject)
			if err != nil {
				return nil, err
			}
			if c.Raw, err = sealOrg(ctx, r.stateDir, a.Owner.Issuer, a.Owner.Subject, org, ingress.CopyAAD(r.gatewayID(), id, m), stamped); err != nil {
				return nil, err
			}
			c.Kind = ingress.CopyOrg
		}
		// What the importer stores and admits: an owner copy over the mailbox's limit is
		// refused here, never accepted and stranded.
		if ingress.CopySize(c) > mailbox.StampedCopyLimit(a.Limits.MessageBytes) {
			return nil, errMailboxMessageLimit
		}
		if size += int64(len(c.Raw)); size > receivingLimits.PayloadBytes {
			return nil, ingress.ErrCapacity
		}
		if n := int64(len(c.Raw)); len(current) == 1 || kept+n <= spillAbove {
			kept += n
		} else if err := spill.take(&c, n); err != nil {
			return nil, err
		}
		copies[m] = c
	}
	return copies, nil
}

// spillAbove is how much the sealed copies of one delivery may hold in memory together. A test
// lowers it.
var spillAbove int64 = 4 << 20

// unspilledMax is what the copies of all deliveries that found no room in a file may hold together.
const unspilledMax = 64 << 20

var unspilled = semaphore.NewWeighted(unspilledMax)

// copySpill is a file without a name for sealed copies and forwards: ciphertext only, gone when it is closed
// or the process ends.
type copySpill struct {
	file *os.File
	full bool
	held int64 // of unspilled
}

// take moves c, n bytes, to the file. Without room there c stays as it is, as long as unspilled has some:
// else the delivery is refused for now.
func (s *copySpill) take(c interface{ Spill(*os.File) error }, n int64) error {
	if s.file == nil && !s.full {
		file, err := os.CreateTemp("", "kypost-sealed-")
		if err == nil {
			s.file = file
			err = os.Remove(file.Name())
		}
		s.full = err != nil
	}
	s.full = s.full || c.Spill(s.file) != nil
	if !s.full {
		return nil
	}
	if !unspilled.TryAcquire(n) {
		return imapadapter.ErrOpenBusy
	}
	s.held += n
	return nil
}

func (s *copySpill) close() {
	unspilled.Release(s.held)
	if s.file != nil {
		_ = s.file.Close()
	}
}

// reservePoolMail spends each org's copies once, across every mailbox and replica.
// The byte reservation commits before holding storage: a failure overcounts until the
// next report, and can never let another DATA transaction spend the same headroom.
func (r *receivingRuntime) reservePoolMail(ctx context.Context, current map[string]sso.NativeAssignment, size int64) ([]string, error) {
	if r.tenancy == nil {
		return nil, nil
	}
	_, staff, err := config.Tenancy()
	if err != nil {
		return nil, err
	}
	byOrg := map[string]tenancy.MailReservation{}
	for _, a := range current {
		org, err := tenancy.SubjectOrg(ctx, r.tenancy, a.Owner.Issuer, a.Owner.Subject)
		if err != nil {
			return nil, err
		}
		if org == staff {
			continue
		}
		v := byOrg[org]
		v.Org, v.Bytes = org, v.Bytes+size
		byOrg[org] = v
	}
	var reservations []tenancy.MailReservation
	var orgs []string
	for _, org := range slices.Sorted(maps.Keys(byOrg)) {
		v := byOrg[org]
		o, err := tenancy.LookupOrg(ctx, r.tenancy, org)
		if err != nil {
			return nil, err
		}
		v.Limit = o.Quotas.StorageBytes
		reservations = append(reservations, v)
		orgs = append(orgs, org)
	}
	if len(reservations) == 0 {
		return nil, nil
	}
	answer, err := tenancy.ReserveMail(ctx, r.tenancy, reservations, time.Now())
	if err != nil {
		return nil, err
	}
	if answer == tenancy.PoolMailTemporary {
		return nil, &receivingCommandError{err: errMailboxFull, code: 9}
	}
	if answer == tenancy.PoolMailRefuse {
		return nil, &receivingCommandError{err: errPoolRefused, code: 14}
	}
	return orgs, nil
}

func bindingAddresses(d ingress.Delivery) []string {
	addresses := make([]string, 0, len(d.Bindings))
	for _, b := range d.Bindings {
		addresses = append(addresses, b.Address)
	}
	return addresses
}

func (r *receivingRuntime) importDelivery(ctx context.Context, id string) error {
	return r.importDeliveryTo(ctx, id, "INBOX")
}

func (r *receivingRuntime) importDeliveryTo(ctx context.Context, id, folder string) error {
	d, err := r.holding.Get(ctx, r.gatewayID(), id)
	if err != nil {
		return err
	}
	// A lost pickup response may repeat a completed local obligation.
	if d.State == "archived" {
		return nil
	}
	// Accepted before acceptance checked importability: it can never import,
	// so quarantine it (before any claim) where an administrator can discard it.
	if d.State == "pending" && d.Copies == nil && mailbox.ImportValid(d.Raw, receivingLimits.MessageBytes) != nil {
		if err := r.holding.QuarantinePending(ctx, r.gatewayID(), d.ID); err != nil {
			return err
		}
		return ingress.ErrRoute
	}
	err = r.importFrozen(ctx, d, folder)
	// Too large to store encrypted: keep it in the buffer, quarantined, never store it in
	// plaintext. An administrator discards it, or releases it once the limit allows.
	if errors.Is(err, mailbox.ErrSealTooLarge) && d.State == "pending" {
		if err := r.holding.QuarantinePending(ctx, r.gatewayID(), d.ID); err != nil {
			return err
		}
		return ingress.ErrRoute
	}
	if err != nil && d.State == "pending" && !errors.Is(err, ingress.ErrRoute) && !errors.Is(err, sso.ErrNativeRestoreHold) {
		if stale := r.quarantineRetired(ctx, d); stale != nil {
			return stale
		}
	}
	return err
}

// quarantineRetired runs after import was refused, usually by admission
// before the generation check could run. It quarantines the delivery when the
// ledger durably records a frozen address as moved, inactive or at a newer
// generation: an administrator disabled the mailbox or released the address,
// or the directory offboarded or promoted the owner. Such a binding can never
// import again, and would otherwise hold receiving capacity forever. Directory
// lag, storage or lock failures and missing sign-on settings change no
// address, so that mail stays pending and retries. Returns nil when nothing
// is proven stale.
func (r *receivingRuntime) quarantineRetired(ctx context.Context, d ingress.Delivery) error {
	ctx, release, err := r.life.LockDirectoryContext(ctx)
	if err != nil {
		return nil
	}
	defer release()
	addresses, err := r.life.NativeAddresses()
	if err != nil {
		return nil
	}
	if retiredBinding(addresses, d.Bindings) {
		if err := r.holding.QuarantinePending(ctx, r.gatewayID(), d.ID); err != nil {
			return err
		}
		return ingress.ErrRoute
	}
	return nil
}

func (r *receivingRuntime) importFrozen(ctx context.Context, d ingress.Delivery, folder string) error {
	id := d.ID
	stores := map[mailbox.Owner]*mailbox.Store{}
	sources := map[mailbox.Owner]string{}
	defer func() {
		for _, store := range stores {
			_ = store.Close()
		}
	}()
	for _, b := range d.Bindings {
		owner := mailbox.Owner{Issuer: b.Issuer, Subject: b.Subject, Mailbox: b.Mailbox}
		if !fsutil.SafePathComponent(owner.Mailbox) {
			return sso.ErrNativeProvisioning
		}
		if stores[owner] != nil {
			continue
		}
		a, found, err := r.life.NativeMailboxAssignment(owner.Mailbox)
		if err != nil || !found || a.Owner != owner || int64(len(d.Raw)) > a.Limits.MessageBytes {
			return sso.ErrNativeProvisioning
		}
		store, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), owner, a.Limits, a.Source)
		if err != nil {
			return err
		}
		stores[owner] = store
		client, err := mailbox.NewClient(store, a.Address)
		if err != nil {
			return err
		}
		sources[owner] = client.MailSourceIdentity()
	}
	// Rules and the classifier read the plaintext here, in memory: before the seal
	// (owner decision 3) and outside the fence below, which allows no network I/O.
	if folder == "INBOX" {
		verdicts := map[mailbox.Owner]mailbox.Verdict{}
		for owner, store := range stores {
			if d.JunkAtArrival(owner.Mailbox) {
				verdicts[owner] = mailbox.Verdict{Folder: "Junk", Detail: "authenticated sender on personal Junk list"}
				continue
			}
			if v := d.Copies[owner.Mailbox].Verdict; v != nil {
				verdicts[owner] = *v
				continue
			}
			// A retried import already applied its verdict, or left the mail to the poller.
			if done, err := store.HasReceipt(ctx, d.Gateway, d.ID); err != nil || done {
				continue
			}
			if v, ok := mailbox.Sort(ctx, owner, d.Raw); ok {
				v.ForwardClean = r.forwardPreSealClean(d, v)
				verdicts[owner] = v
			}
		}
		ctx = mailbox.WithVerdicts(ctx, verdicts)
	}
	// Import authority does not require fresh DNS: already accepted bytes are
	// owed to the frozen owner. Refresh authorized TTLs before Claim sees them.
	return r.frozenAuthority(ctx, true, d, nil, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
		for _, a := range current {
			if sources[a.Owner] != a.Source {
				return sso.ErrNativeProvisioning
			}
		}
		return r.quotaFence(ctx, current, func(ctx context.Context) error {
			resolve := func(owner mailbox.Owner) (*mailbox.Store, error) {
				store := stores[owner]
				if store == nil {
					return nil, ingress.ErrRoute
				}
				return store, nil
			}
			if r.forwarding != nil && r.gatewayID() == receivingGateway && folder == "INBOX" {
				return r.holding.ImportForwarding(ctx, id, folder, resolve)
			}
			return r.holding.ImportTo(ctx, r.gatewayID(), id, folder, resolve)
		})
	})
}

func (r *receivingRuntime) forwardPreSealClean(d ingress.Delivery, sorted mailbox.Verdict) bool {
	return sorted.ForwardClean && d.Gateway == receivingGateway && d.State == "pending" &&
		r.tenancy == nil && d.Scan == ingress.ScanClean && d.Sender != ""
}

// sender comes only from receiptProvenance's Authentication.Identity.
// Freeze one decision per mailbox before sealing, including local imports.
func (r *receivingRuntime) junkAtArrival(ctx context.Context, a sso.NativeAssignment, sender string) (bool, error) {
	if sender == "" {
		return false, nil
	}
	ctx, end := sso.HeldRead(ctx) // its caller holds the receiving fences
	defer end()
	st := r.policy
	if r.tenancy != nil {
		members, err := tenancy.MailboxMembers(ctx, r.tenancy, a.Owner.Mailbox)
		if err != nil || len(members) > 0 {
			return false, err
		}
		st = r.state
	}
	if st == nil {
		return false, nil
	}
	return st.JunkSenderMatches(ctx, a.UserID(), sender)
}
