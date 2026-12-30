package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type forwardProfile struct {
	Relay, From, ReturnDomain, Username, Password, Key, FeedbackToken string
	Qualified                                                         bool
	host                                                              string
	master                                                            []byte
	roots                                                             *x509.CertPool
}

// A missing or unqualified profile leaves both egress and confirmation off.
func readForwardProfile() *forwardProfile {
	mode, _, err := config.Tenancy()
	if err != nil || mode == config.TenancyMulti || config.HostedBuild || users.TableMode(config.ConfigDir()) {
		return nil
	}
	if scan, err := receivingRspamdEnabled(); err != nil || !scan {
		return nil
	}
	origin, err := url.Parse(os.Getenv("SERVER_BASE_URL"))
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" {
		return nil
	}
	path := filepath.Join(config.SecretDir(), "forwarding.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 4096 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var p forwardProfile
	dec := json.NewDecoder(io.LimitReader(f, 4097))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || !p.Qualified {
		return nil
	}
	host, port, err := net.SplitHostPort(p.Relay)
	if err != nil || host == "" || (p.Username == "") != (p.Password == "") {
		return nil
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil
	}
	if addr, err := ingress.CanonicalForwardAddress(p.From); err != nil || addr != p.From {
		return nil
	}
	if addr, err := ingress.CanonicalForwardAddress("return@" + p.ReturnDomain); err != nil || addr != "return@"+p.ReturnDomain {
		return nil
	}
	p.master, err = hex.DecodeString(p.Key)
	if err != nil || len(p.master) != 32 {
		return nil
	}
	feedback, err := hex.DecodeString(p.FeedbackToken)
	if err != nil || len(feedback) != 32 || hmac.Equal(feedback, p.master) {
		return nil
	}
	clear(feedback)
	p.host, p.Key = host, ""
	return &p
}

func (p *forwardProfile) key(purpose string) [32]byte {
	mac := hmac.New(sha256.New, p.master)
	_, _ = io.WriteString(mac, "kypost-forwarding-v1/"+purpose)
	return [32]byte(mac.Sum(nil))
}

func (p *forwardProfile) send(ctx context.Context, from, to string, raw []byte) mailmsg.ForwardSMTPResult {
	var auth smtp.Auth
	if p.Username != "" {
		auth = smtp.PlainAuth("", p.Username, p.Password, p.host)
	}
	return mailmsg.SendForwardSMTP(ctx, p.Relay, p.host, p.roots, auth, from, to, raw)
}

func (p *forwardProfile) confirm(store *state.Store) func(context.Context, string, string, string, []byte) error {
	return func(ctx context.Context, owner, from, to string, raw []byte) error {
		if err := store.SendRefusal(ctx, owner, "", []string{to}, time.Now().Unix()); err != nil {
			return err
		}
		if p.send(ctx, from, to, raw) != mailmsg.ForwardSMTPAccepted {
			return ingress.ErrForwardAttempt
		}
		return nil
	}
}

func (p *forwardProfile) feedback(d runDeps) func(context.Context, *ingress.Store, string, string, string, []byte) error {
	return func(ctx context.Context, holding *ingress.Store, from, to, recipient string, raw []byte) error {
		now, key := time.Now(), p.key("srs")
		if !mailmsg.ValidForwardSRS(to, p.ReturnDomain, key[:], now) {
			return nil
		}
		payloadKey := p.key("payload")
		owner, err := holding.ForwardFeedbackAttempt(ctx, to, recipient, payloadKey[:])
		if errors.Is(err, ingress.ErrForwardAttempt) {
			return nil
		}
		if err != nil {
			return err
		}
		scope := mailmsg.ForwardFeedbackScope{ReturnPath: to, Recipient: recipient}
		var kind string
		switch mailmsg.ForwardFeedback(scope, from, to, p.ReturnDomain, key[:], now, raw) {
		case "bounce":
			kind = state.SESHard
		case "complaint":
			kind = state.SESComplaint
		default:
			return nil
		}
		id := ingress.ForwardFeedbackID(to)
		store := d.store
		err = sso.NewLifecycleStore(d.configDir).WithNativeForwardingAccess(ctx, d.stateDir, d.configDir,
			sso.NewStore(d.configDir), sso.NewNativeDomainStore(d.configDir), d.users, owner, "", func(ctx context.Context, _ string) error {
				if err := store.RecordSESMessage(ctx, id, owner, "", 1, now.Unix()); err != nil {
					return err
				}
				if _, err := store.RecordSESEvent(ctx, id+":"+kind, owner, id, kind, recipient, now.Unix()); err != nil {
					return err
				}
				if _, _, err := store.EvaluateSESPause(ctx, owner, "", now.Unix()); err != nil {
					return err
				}
				return holding.RecordForwardFeedbackOutcome(ctx, owner, to)
			})
		if !sso.Temporary(err) && (errors.Is(err, sso.ErrNativeProvisioning) || errors.Is(err, ingress.ErrForwardDestination)) {
			return nil
		}
		return err
	}
}

type stagedForward struct {
	ingress.ForwardArrival
	job     ingress.ForwardJob
	verdict mailbox.Verdict
}

func (r *receivingRuntime) forwardLocalCopy(ctx context.Context, a sso.NativeAssignment, raw []byte, v mailbox.Verdict) (ingress.Copy, bool) {
	sealed, wire, members, release, err := mailbox.SealFor(ctx, a.Owner, raw)
	defer release()
	copy := ingress.Copy{Raw: wire, Kind: ingress.CopyOwner, Verdict: &v}
	if err != nil || !sealed || len(members) != 0 || ingress.CopySize(copy) > a.Limits.MessageBytes ||
		int64(len(wire)) > receivingLimits.PayloadBytes || r.mailboxRoom(ctx, a, ingress.CopySize(copy), 0) != nil {
		return ingress.Copy{}, false
	}
	return copy, true
}

// prepareForwards makes the forwards of an arriving message. What several hold together over
// spillAbove goes to spill. An error is that there is no room for them: the arrival waits, since
// a forward left out now would never be sent.
func (r *receivingRuntime) prepareForwards(ctx context.Context, d ingress.Delivery, raw []byte, scan ingress.ScanVerdict, spill *copySpill) ([]stagedForward, error) {
	p := r.forwarding
	if p == nil || r.forwardSort == nil || r.tenancy != nil || d.Gateway != receivingGateway || d.State != "staged" || d.Sender == "" || scan != ingress.ScanClean {
		return nil, nil
	}
	possible, err := r.holding.ForwardArrivals(ctx, d.ID)
	if err != nil || len(possible) == 0 {
		return nil, nil
	}
	payloadKey, traceKey, srsKey := p.key("payload"), p.key("trace"), p.key("srs")
	if _, err := mailmsg.ForwardSRS(d.Sender, p.ReturnDomain, srsKey[:], time.Now()); err != nil {
		return nil, nil
	}
	byOwner := map[string][]ingress.ForwardArrival{}
	for _, arrival := range possible {
		byOwner[arrival.Scope.Owner] = append(byOwner[arrival.Scope.Owner], arrival)
	}
	var jobs []stagedForward
	var kept int64
	var full error
	for owner, arrivals := range byOwner {
		a, found, err := r.life.NativeMailboxAssignment(owner)
		if err != nil || !found || !forwardSource(d, a) {
			continue
		}
		var verdict mailbox.Verdict
		unlock, err := fsutil.LockFileContext(ctx, config.UserSettingsPath(r.configDir, owner))
		if err != nil {
			continue
		}
		_ = r.withForwardRules(ctx, owner, func() bool {
			var clean bool
			verdict, clean = r.forwardSort(ctx, a.Owner, raw)
			return clean
		}, func(policy, rulesHash string) error {
			for _, arrival := range arrivals {
				k := arrival.Scope
				if k.Revision < 0 && (k.Destination != verdict.ForwardRedirect || k.RulesHash != rulesHash) {
					continue
				}
				// A matching redirect wins keep-copy, including the shared target.
				arrival.KeepCopy = arrival.KeepCopy || verdict.ForwardRedirect != ""
				if k.Revision < 0 && len(jobs) > 0 {
					last := jobs[len(jobs)-1].Scope
					if last.Owner == k.Owner && last.Destination == k.Destination {
						continue
					}
				}
				to, err := r.holding.ForwardDestination(ctx, k.Owner, k.Destination)
				if err != nil || r.forwardRefusal(ctx, k, a, d.Sender, raw, to) != nil {
					continue
				}
				wire, err := mailmsg.PrepareForwardMIME(raw, k.Mailbox, a.Address, to, traceKey[:])
				if err != nil {
					continue
				}
				k.Policy = policy
				job, err := ingress.SealForwardJob(k, payloadKey[:], wire)
				clear(wire)
				if err != nil {
					continue
				}
				if n := job.Size(); kept+n <= spillAbove {
					kept += n
				} else if full = spill.take(&job, n); full != nil {
					return full
				}
				jobs = append(jobs, stagedForward{ForwardArrival: arrival, job: job, verdict: verdict})
			}
			return nil
		})
		unlock()
		if full != nil {
			return nil, full
		}
	}
	return jobs, nil
}

func (r *receivingRuntime) withForwardRules(ctx context.Context, owner string, prepare func() bool, run func(string, string) error) error {
	rulesPath := filepath.Join(config.UserDir(r.stateDir, owner), "rules.json")
	release, err := fsutil.LockFileContext(ctx, rulesPath)
	if err != nil {
		return err
	}
	defer release()
	settingsPath := config.UserSettingsPath(r.configDir, owner)
	if prepare != nil && !prepare() {
		return nil
	}
	// The sorter may initialize a missing rules file. Bind the resulting
	// snapshot under the same locks used by the writers.
	stamp := sha256.New()
	var rulesHash string
	for _, path := range []string{rulesPath, settingsPath} {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if path == rulesPath {
			rulesHash, err = rules.ForwardRoutingFileHash(b)
			if err != nil {
				return err
			}
		}
		hash := sha256.Sum256(b)
		_, _ = stamp.Write(hash[:])
	}
	return run(hex.EncodeToString(stamp.Sum(nil)), rulesHash)
}

func forwardSource(d ingress.Delivery, a sso.NativeAssignment) bool {
	if a.Source == "" || a.Owner.Mailbox != a.UserID() {
		return false
	}
	for _, b := range d.Bindings {
		if b.Mailbox == a.Owner.Mailbox && b.Issuer == a.Owner.Issuer && b.Subject == a.Owner.Subject {
			return true
		}
	}
	return false
}

func (r *receivingRuntime) forwardRefusal(ctx context.Context, k ingress.ForwardScope, a sso.NativeAssignment, from string, raw []byte, to string) error {
	if r.forwardState == nil {
		return ingress.ErrForwardAttempt
	}
	blocked, err := r.holding.BlockedMailboxes(ctx, map[string]ingress.MailBlockScope{a.Owner.Mailbox: {Account: k.Owner}}, from, raw)
	if err != nil {
		return err
	}
	if len(blocked) != 0 {
		return ingress.ErrForwardAttempt
	}
	return r.forwardState.SendRefusal(ctx, k.Owner, "", []string{to}, time.Now().Unix())
}

func (r *receivingRuntime) dispatchForwards(ctx context.Context) error {
	if r.forwarding == nil || r.tenancy != nil {
		return nil
	}
	jobs, err := r.holding.ReadyForwardAttempts(ctx)
	if err != nil {
		return err
	}
	// One without memory now doesn't keep the others waiting; the first of them waits at the end.
	var waiting []ingress.ForwardScope
	for _, k := range jobs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := r.dispatchForward(mailbox.SendingNow(ctx), k)
		if errors.Is(err, imapadapter.ErrOpenBusy) {
			waiting = append(waiting, k)
		} else if err != nil {
			return err
		}
	}
	if len(waiting) > 0 {
		return r.dispatchForward(ctx, waiting[0])
	}
	return nil
}

// errForwardPaused leaves a forward's job as it is: its owner is paused.
var errForwardPaused = errors.New("the forward's owner is paused")

// forwardBeginHook runs under the locks of a forward's start, after the pause was ruled out
// (tests).
var forwardBeginHook func()

func (r *receivingRuntime) dispatchForward(ctx context.Context, k ingress.ForwardScope) error {
	p := r.forwarding
	size, err := r.holding.SizeFor(ctx, k.Gateway, k.Delivery, k.Mailbox)
	if err != nil {
		return err
	}
	ctx, done := mailbox.Sending(ctx)
	defer done()
	if err := mailbox.SendingRoom(ctx, size); err != nil {
		return err
	}
	d, err := r.holding.GetFor(ctx, k.Gateway, k.Delivery, k.Mailbox)
	if err != nil {
		return err
	}
	to, err := r.holding.ForwardDestination(ctx, k.Owner, k.Destination)
	if errors.Is(err, ingress.ErrForwardDestination) {
		return r.holding.CancelForwardJob(ctx, k)
	}
	if err != nil {
		return err
	}
	srsKey, payloadKey := p.key("srs"), p.key("payload")
	from, err := mailmsg.ForwardSRS(d.Sender, p.ReturnDomain, srsKey[:], time.Now())
	if err != nil {
		return r.holding.CancelForwardJob(ctx, k)
	}
	attemptCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	var raw []byte
	begun := false
	defer func() { clear(raw) }()
	unlock, err := fsutil.LockFileContext(attemptCtx, config.UserSettingsPath(r.configDir, k.Owner))
	if err != nil {
		return err
	}
	err = r.withForwardRules(attemptCtx, k.Owner, nil, func(policy, rulesHash string) error {
		return r.life.WithNativeForwardingAccess(attemptCtx, r.stateDir, r.configDir, sso.NewStore(r.configDir), r.domains, r.accounts, k.Owner, to, func(ctx context.Context, stamp string) error {
			// Every pause holds the directory lock this runs under, so an attempt began before
			// it or doesn't begin. The job waits, no attempt used, until they are back or it
			// expires.
			u, ok := users.MailboxOwner(ctx, k.Mailbox)
			if !ok {
				return sso.ErrNativeProvisioning
			}
			if u.Paused {
				return errForwardPaused
			}
			if forwardBeginHook != nil {
				forwardBeginHook()
			}
			read, end := sso.HeldRead(ctx)
			a, found, err := r.life.NativeMailboxAssignmentContext(read, k.Mailbox)
			end()
			if err != nil {
				return err
			}
			if !found || !forwardSource(d, a) {
				return ingress.ErrForwardAttempt
			}
			for _, b := range d.Bindings {
				if b.Mailbox != k.Mailbox {
					continue
				}
				read, end := sso.HeldRead(ctx)
				x, err := r.life.NativeAddressContext(read, b.Address)
				end()
				if err != nil {
					return err
				}
				if x.Mailbox != k.Mailbox || x.Generation != b.Generation || x.State != "active" {
					return ingress.ErrForwardAttempt
				}
			}
			original := d.Raw
			if copy := d.Copies[k.Mailbox]; copy.Kind == ingress.CopyOwner {
				original = copy.Raw
			}
			if err := r.forwardRefusal(ctx, k, a, d.Sender, original, to); err != nil {
				return err
			}
			k.Policy = policy
			if k.Revision < 0 {
				k.RulesHash = rulesHash
			}
			raw, err = r.holding.BeginForwardAttempt(ctx, k, stamp, from, payloadKey[:])
			begun = !errors.Is(err, ingress.ErrForwardAttempt) && !errors.Is(err, ingress.ErrCapacity)
			return err
		})
	})
	unlock()
	if errors.Is(err, errForwardPaused) {
		return nil
	}
	if err != nil && begun {
		// The attempt is stored, or may be, and then its answer or the authority around it was
		// lost. Nothing was sent: it waits for its next attempt, which checks the authority again.
		dbbackend.Owe(func(ctx context.Context) error { return r.holding.ReleaseForwardAttempt(ctx, from) })
		return err
	}
	if sso.Temporary(err) { // whatever it refused: nobody could check it now, so the job waits
		return err
	}
	var suppressed *state.SuppressedError
	if errors.Is(err, ingress.ErrForwardAttempt) || errors.Is(err, ingress.ErrCapacity) || errors.Is(err, sso.ErrNativeProvisioning) || errors.Is(err, ingress.ErrForwardDestination) || errors.Is(err, state.ErrSendPaused) || errors.As(err, &suppressed) {
		return r.holding.CancelForwardJob(ctx, k)
	}
	if err != nil {
		return err
	}
	outcome := p.send(attemptCtx, from, to, raw)
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.holding.FinishForwardAttempt(finish, k, from, string(outcome)); err != nil {
		return err
	}
	if outcome == mailmsg.ForwardSMTPAccepted {
		return r.forwardState.RecordSESMessage(finish, ingress.ForwardFeedbackID(from), k.Owner, "", 1, time.Now().Unix())
	}
	return nil
}

func (r *receivingRuntime) openForwarding() {
	if r.tenancy != nil || r.policy == nil {
		return
	}
	p := readForwardProfile()
	if p == nil {
		return
	}
	cfg, err := config.Load(filepath.Join(r.configDir, "config.yaml"))
	if err != nil {
		return
	}
	log, err := logging.New()
	if err != nil {
		return
	}
	noAI, err := config.AISortingDisabled()
	if err != nil {
		return
	}
	// In the receiver no model runs. Only decisions not requiring a model can
	// make a forwarding grant; deferred classification stays on the local path.
	sorter, err := processor.New(cfg, log, r.policy, r.accounts, r.stateDir, r.configDir, nil, nil, nil)
	if err != nil {
		return
	}
	if noAI {
		sorter.DisableAISorting()
	}
	st, err := state.New(r.stateDir)
	if err != nil {
		sorter.Stop()
		return
	}
	r.forwarding, r.forwardState, r.forwardSort, r.closeForwardSort = p, st, sorter.SortForwardCandidate, sorter.Stop
}
