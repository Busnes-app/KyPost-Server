package sso

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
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
	local = []string{} // /api/me sends [] rather than null when none is established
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

// FilePolicySnapshotPaths lists the config-root documents needed to evaluate
// FilePolicyFromSnapshot with the same format validation as FilePolicy.
var FilePolicySnapshotPaths = []string{
	legacyNativeDomainFile,
	nativeLifecycleFile,
	nativeProvisioningFile,
	NativeDomainsFile,
}

// FilePolicyFromSnapshot evaluates FilePolicy from a pre-read consistent
// snapshot of FilePolicySnapshotPaths plus whether NativeAuthorityFile exists.
// It applies the exact same v3/tombstone format checks and domain decoding as
// FilePolicy(store).
func FilePolicyFromSnapshot(docs map[string][]byte, authorityPresent bool) (local []string, warmup bool, err error) {
	tombstone := false
	if raw, ok := docs[legacyNativeDomainFile]; ok {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil && len(doc) == 1 && doc["migratedTo"] == NativeDomainsFile {
			tombstone = true
		} else {
			return nil, false, outboundscan.ErrPending
		}
	}
	classifyStub := func(name string, want map[string]any) int {
		raw, ok := docs[name]
		if !ok {
			return fileAbsent
		}
		var got map[string]any
		if json.Unmarshal(raw, &got) == nil && reflect.DeepEqual(got, want) {
			return fileStub
		}
		return fileData
	}
	l := classifyStub(nativeLifecycleFile, lifecycleStubV3)
	p := classifyStub(nativeProvisioningFile, ledgerStubV3)
	format := authorityV2
	switch {
	case authorityPresent && l == fileStub && p == fileStub:
		format = authorityV3
	case authorityPresent && l != fileData && p == fileAbsent:
		format = authorityFreshCrash
	case !authorityPresent && l == fileAbsent && p == fileAbsent:
		format = authorityFresh
	case authorityPresent || l == fileStub || p == fileStub:
		return nil, false, outboundscan.ErrPending
	}
	if format == authorityV2 {
		return nil, false, outboundscan.ErrPending
	}
	if tombstone {
		if _, ok := docs[NativeDomainsFile]; !ok {
			return nil, false, outboundscan.ErrPending
		}
		if _, ok := docs[nativeProvisioningFile]; !ok {
			return nil, false, outboundscan.ErrPending
		}
	}
	domains, err := decodeNativeDomainSetBytes(docs[NativeDomainsFile])
	if err != nil {
		return nil, false, outboundscan.ErrPending
	}
	local = []string{}
	for domain, d := range domains.Domains {
		if d.Established {
			local = append(local, domain)
		}
	}
	return local, config.HostedBuild, nil
}

// CheckSafety checks a whole message before scheduling or queue admission,
// after the payment gate, so unpaid outside mail never reaches the scanner.
// Scanner network I/O precedes authority fences; queue/claim recheck authority afterward.
func (s NativeOutbound) CheckSafety(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob) error {
	var recipients []string
	for _, d := range job.Deliveries {
		recipients = append(recipients, d.Recipients...)
	}
	return s.checkSafety(ctx, mailboxID, id, job, recipients, false)
}

// checkSafety scans the whole job but applies suppression only to recipients: a
// retry of one delivery isn't refused because another delivery's recipient bounced.
func (s NativeOutbound) checkSafety(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob, recipients []string, retry bool) error {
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
	// Pay gate first: unpaid outside mail never reaches the scanner. Authority rechecks it.
	if err := s.payGate(ctx, u.OrgID, recipients, retry); err != nil {
		return err
	}
	local, warmup, err := FilePolicy(s.Domains)
	if err != nil {
		return err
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
	sum := jobSum(id, job, warmup)
	if cleanRecently(sum) {
		return nil
	}
	verdict, err := outboundscan.Check(ctx, c, job.Deliveries, local, warmup)
	if err == nil {
		rememberClean(sum)
	}
	if s.Logger != nil {
		if errors.Is(err, outboundscan.ErrPending) {
			s.Logger.Error("outbound safety scanner unavailable; queued mail must not be sent; restore scanner service", "user_id", u.ID, "correlation_id", id, "result", "unavailable")
		} else {
			result := "allowed"
			if err != nil {
				result = "refused"
			}
			s.Logger.Info("outbound safety verdict", "user_id", u.ID, "correlation_id", id, "result", result, "reason", verdict)
		}
	}
	// Malicious links score as spam in Rspamd, so one strike path covers both.
	if errors.Is(err, outboundscan.ErrSpam) && !job.AutoReply {
		if recordErr := s.Safety.RecordSpamStrike(ctx, u.ID, id, c.Strikes, time.Now()); recordErr != nil && s.Logger != nil {
			s.Logger.Error("outbound spam strike could not be recorded; message remains refused; restore account safety storage", "user_id", u.ID, "correlation_id", id)
		}
	}
	return err
}

// Refused reports a definite safety refusal, as opposed to a retryable outage.
func Refused(err error) bool {
	for _, target := range []error{outboundscan.ErrSpam, outboundscan.ErrMetadata, outboundscan.ErrFiles, outboundscan.ErrWarmupFiles, outboundscan.ErrOpaqueSize} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// Send, Submit and Recover each check the whole job; a clean verdict for the same
// bytes is reused briefly so N deliveries cost one scan, not N+1. Memory only.
var clean = struct {
	sync.Mutex
	until map[[32]byte]time.Time
}{until: map[[32]byte]time.Time{}}

const cleanFor = time.Minute

func jobSum(id string, job mailbox.OutboundJob, warmup bool) [32]byte {
	h := sha256.New()
	part := func(b []byte) {
		_ = binary.Write(h, binary.BigEndian, uint64(len(b)))
		h.Write(b)
	}
	part([]byte(id))
	part([]byte(strconv.FormatBool(warmup)))
	for _, d := range job.Deliveries {
		part([]byte(strings.Join(d.Recipients, "\x00")))
		part(d.Raw)
	}
	return [32]byte(h.Sum(nil))
}

func cleanRecently(sum [32]byte) bool {
	clean.Lock()
	defer clean.Unlock()
	return time.Now().Before(clean.until[sum])
}

func rememberClean(sum [32]byte) {
	clean.Lock()
	defer clean.Unlock()
	now := time.Now()
	for k, t := range clean.until {
		if now.After(t) {
			delete(clean.until, k)
		}
	}
	clean.until[sum] = now.Add(cleanFor)
}
