package app

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func runReceivingConfig(args []string, output io.Writer) (result error) {
	defer func() {
		status := "generated"
		if result != nil {
			status = "refused"
		}
		slog.Info("receiving configuration", "actor", "operator", "task_id", "native-receiving", "action", "config", "target", "receiver-profile", "result", status, "correlation_id", "configuration")
	}()
	if len(args) != 4 {
		return errors.New("usage: receiving config <IP:port> <hostname> <certificate-file> <private-key-file>")
	}
	if _, err := receivingRspamdEnabled(); err != nil {
		return err
	}
	spamArgs := ` "{source_ip}" "{source_host}"`
	address, err := netip.ParseAddrPort(args[0])
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" {
		return errors.New("receiving config requires an explicit literal IP and nonzero port")
	}
	host := args[1]
	if err := checkReceivingHost(host); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// An MX host renders the hosted profile around the domains a replica sends (RX "MX host").
	remote, err := loadReceivingRemote()
	if err != nil {
		return err
	}
	if remote != nil {
		return writeReceivingConfig(ctx, executable, config.StateDir(), address.String(), host, args[2], args[3], ` "{source_ip}" "{source_host}"`, hostedBindCodes, hostedAcceptCodes, len(remote.Cells) != 0, mxFeedbackGate(remote.config), output)
	}
	r, err := openReceivingRuntime(ctx, false)
	if err != nil {
		return err
	}
	defer r.close()
	return r.writeConfig(ctx, executable, address.String(), host, args[2], args[3], spamArgs, output)
}

// hostedBindCodes and hostedAcceptCodes are the hosted profile's extra answers (RX "Exit
// codes"; 14 is the org storage pool's permanent refusal, K open question 16). A
// single-tenant profile never has them.
const (
	hostedBindCodes = `
            code 12 reject 451 4.2.1 "Mailbox temporarily unavailable"
            code 13 reject 450 4.7.1 "Try again later"` + poolRefusedCode + dnsblListedCode + customDomainCodes
	hostedAcceptCodes = poolRefusedCode + dnsblListedCode
	poolRefusedCode   = `
            code 14 reject 552 5.2.2 "Mailbox full"`
	// The MX helper's DNS blocklist refusal, both lists agreeing (receiving_dnsbl.go).
	dnsblListedCode = `
            code 16 reject 554 5.7.0 "Listed by Barracuda BRBL; Listed by SpamCop SCBL"`
)

// mxFeedbackListenEnv is set only on the MX host that runs the proxy's --feedback listener
// (docker-compose.mx-feedback.yml, docker-compose.mx-host-feedback.yml); start-receiving.sh
// passes it to the proxy.
const mxFeedbackListenEnv = "KYPOST_RECEIVING_FEEDBACK_LISTEN"

// mxFeedbackGate drops the cell's feedback domain on an MX host without the feedback
// listener: that host renders no feedback socket and keeps its whole session budget for
// mailbox mail (shared MX design, "Feedback listener": the second MX has no fb address).
func mxFeedbackGate(load func(context.Context) (receivingConfigReply, error)) func(context.Context) (receivingConfigReply, error) {
	if os.Getenv(mxFeedbackListenEnv) != "" {
		return load
	}
	return func(ctx context.Context) (receivingConfigReply, error) {
		reply, err := load(ctx)
		reply.refusedDomain, reply.FeedbackDomain = reply.FeedbackDomain, ""
		return reply, err
	}
}

// checkReceivingHost accepts a fully qualified lowercase ASCII DNS name.
func checkReceivingHost(host string) error {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return errors.New("receiving hostname must be a fully qualified ASCII DNS name")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid receiving hostname")
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return errors.New("receiving hostname must use lowercase ASCII DNS labels")
			}
		}
	}
	return nil
}

// writeConfig renders the profile after the runtime's storage, TLS and fresh
// domain checks. Every configured domain is a Maddy destination.
func (r *receivingRuntime) writeConfig(ctx context.Context, executable, address, host, certPath, keyPath, spamArgs string, output io.Writer) error {
	return writeReceivingConfig(ctx, executable, r.stateDir, address, host, certPath, keyPath, spamArgs, "", "", false, r.receivingConfig, output)
}

// mxProfileEnv picks the hosted MX host's qualified profile by container memory. A hosted MX
// refuses to render without it: a missing value must never fall back to 64 sessions in a 6 GiB container.
const mxProfileEnv = "KYPOST_RECEIVING_PROFILE"

// hostedMX maps each profile to its default for each limit (KyPost H7): one MX host answers
// for every org in its cells, so the home server's 4 sessions and 30 messages a minute would
// let a few slow senders defer mail for all of them. Per-org fairness is at bind (ingress, an
// org's share of the buffer). A profile's values are also its ceiling: the profile's memory
// limit holds only that many sessions. 8gib scales 16gib to the smaller host;
// sizing is in docs/RECEIVING_SETUP.md, "Hosted MX sizing".
var hostedMX = map[string]map[string]int{
	"16gib": {
		config.ReceivingConcurrency.Key:     64,
		config.ReceivingIPConcurrency.Key:   8,
		config.ReceivingRatePerMinute.Key:   6000,
		config.ReceivingIPRatePerMinute.Key: 600,
	},
	"8gib": {
		config.ReceivingConcurrency.Key:     24,
		config.ReceivingIPConcurrency.Key:   4,
		config.ReceivingRatePerMinute.Key:   2250,
		config.ReceivingIPRatePerMinute.Key: 225,
	},
}

func mxProfile() (string, error) {
	switch p := strings.TrimSpace(os.Getenv(mxProfileEnv)); p {
	case "16gib", "8gib":
		return p, nil
	default:
		return "", fmt.Errorf("%s must be set to 16gib or 8gib on a hosted MX", mxProfileEnv)
	}
}

func mxLimit(e config.IntEnv, hosted bool) (int, error) {
	if !hosted {
		return e.Get()
	}
	profile, err := mxProfile()
	if err != nil {
		return 0, err
	}
	want := hostedMX[profile][e.Key]
	if strings.TrimSpace(os.Getenv(e.Key)) == "" {
		return want, nil
	}
	v, err := e.Get()
	if err != nil {
		return v, err
	}
	if v < want {
		return v, fmt.Errorf("%s must be at least %d on a hosted MX with the %s profile", e.Key, want, profile)
	}
	if v > want {
		return v, fmt.Errorf("%s must be at most %d on a hosted MX with the %s profile", e.Key, want, profile)
	}
	return v, nil
}

func mxConcurrency(hosted bool) (int, int, error) {
	global, err := mxLimit(config.ReceivingConcurrency, hosted)
	if err != nil {
		return 0, 0, err
	}
	peer, err := mxLimit(config.ReceivingIPConcurrency, hosted)
	if err == nil && hosted && peer > global/2 {
		err = fmt.Errorf("%s cannot exceed half the hosted MX session limit", config.ReceivingIPConcurrency.Key)
	}
	return global, peer, err
}

func mxLimits(hosted bool) (concurrency, ipConcurrency, rate, ipRate int, err error) {
	concurrency, ipConcurrency, err = mxConcurrency(hosted)
	if err != nil {
		return
	}
	rate, err = mxLimit(config.ReceivingRatePerMinute, hosted)
	if err != nil {
		return
	}
	ipRate, err = mxLimit(config.ReceivingIPRatePerMinute, hosted)
	return
}

// writeReceivingConfig checks the local settings and TLS files, then renders the profile
// around destinations' domains.
func writeReceivingConfig(ctx context.Context, executable, stateDir, address, host, certPath, keyPath, spamArgs, bindCodes, acceptCodes string, routed bool, loadConfig func(context.Context) (receivingConfigReply, error), output io.Writer) error {
	// The hosted profile (an MX host, bindCodes set) serves every org in its cells.
	hosted := bindCodes != ""
	concurrency, ipConcurrency, rate, ipRate, err := mxLimits(hosted)
	if err != nil {
		return err
	}
	for _, path := range []string{executable, stateDir, certPath, keyPath} {
		// Maddy expands {env:...} even inside quotes and only escapes quotes.
		if !filepath.IsAbs(path) || len(path) > 4096 || strings.ContainsAny(path, "\\\"{}$") || strings.ContainsFunc(path, unicode.IsControl) {
			return errors.New("receiving configuration paths must be absolute, without controls, quotes, backslashes or braces")
		}
	}
	certificate, err := receivingTLSFile(certPath, false)
	if err != nil {
		return err
	}
	key, err := receivingTLSFile(keyPath, true)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		return errors.New("receiving certificate and private key must form a valid TLS pair")
	}
	if err := cryptutil.RequireStrongCertificateKey(pair); err != nil {
		return fmt.Errorf("receiving %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(host) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("receiving certificate must currently be valid for the explicit hostname")
	}
	serverUsage := len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0
	for _, usage := range leaf.ExtKeyUsage {
		serverUsage = serverUsage || usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth
	}
	if !serverUsage {
		return errors.New("receiving certificate must permit TLS server authentication")
	}
	profile, err := loadConfig(ctx)
	if err != nil {
		return err
	}
	if !hosted && profile.FeedbackDomain != "" {
		return errors.New("hosted cell feedback requires the hosted MX profile")
	}
	// The hosted profile's bind carries the peer IP for the relay domain's probe budget.
	bindSource, proxy := "", ""
	endpoint := "tcp://" + address
	if hosted {
		if err := checkMXSocketDir(stateDir); err != nil {
			return err
		}
		bindSource = ` "{source_ip}"`
		endpoint = `"unix://` + mxSocket(stateDir) + `"`
		proxy = "\n    proxy_protocol { trust 127.0.0.1 }"
	}
	if routed {
		spamArgs += ` "{rcpts}"`
	}
	bodyCheck := fmt.Sprintf(`        command "%s" receiving accept "{msg_id}" "{sender}"%s {
            run_on body
            code 1 reject 451 4.3.0 "Receiving storage unavailable"
            code 3 reject 451 4.3.0 "Routing unavailable"
            code 4 reject 550 5.7.1 "Message rejected by spam policy"
            code 5 reject 451 4.7.0 "Spam check temporarily deferred; retry later"
            code 9 reject 452 4.2.2 "Mailbox full"
            code 11 reject 554 5.6.0 "Message headers cannot be stored"
            code 10 reject 452 4.3.1 "Insufficient system storage"%s
        }
`, executable, spamArgs, acceptCodes)
	bindCheck := fmt.Sprintf(`        command "%s" receiving bind "{msg_id}" "{sender}" "{address}"%s {
            run_on rcpt
            code 1 reject 451 4.3.0 "Receiving storage unavailable"
            code 3 reject 550 5.1.1 "Recipient unavailable"
            code 6 reject 550 5.7.1 "Sender blocked"
            code 7 reject 550 5.1.7 "Sender address not accepted"
            code 8 reject 451 4.3.0 "Sender blocks unreadable"
            code 9 reject 452 4.2.2 "Mailbox full"
            code 10 reject 452 4.3.1 "Insufficient system storage"%s
        }
`, executable, bindSource, bindCodes)
	domainsArg := strings.Join(profile.Destinations, " ")
	destination, feedbackListener, pipeline := "    destination "+domainsArg+" { deliver_to dummy }\n", "", ""
	unknown := "reject"
	if profile.CustomDomains {
		// The cell knows its customers' domains and answers for every other one.
		unknown = "deliver_to dummy"
	}
	mbConcurrency, mbRate, mbIPRate := concurrency, rate, ipRate
	if routed || profile.FeedbackDomain != "" {
		// A destination check can replay earlier RCPTs; a delivery target sees only its own.
		destination = "    destination " + domainsArg + " { deliver_to &kypost_bind }\n"
		if profile.CustomDomains {
			unknown = "deliver_to &kypost_bind"
		}
		pipeline = "\nmsgpipeline kypost_bind {\n    check {\n" + bindCheck + "    }\n    deliver_to &kypost_data\n}\n" +
			"\nmsgpipeline kypost_data {\n    check {\n" + bodyCheck + "    }\n    deliver_to dummy\n}\n"
		if profile.FeedbackDomain != "" {
			var fbConcurrency, fbRate, fbIPRate int
			mbConcurrency, fbConcurrency = partitionLimit(concurrency, 4)
			mbRate, fbRate = partitionLimit(rate, 10)
			mbIPRate, fbIPRate = partitionLimit(ipRate, 10)
			// Isolate feedback on its own bounded SMTP listener so a single SMTP
			// transaction can never span mailbox and feedback recipients and
			// unauthenticated feedback clients cannot force 25 MiB RAM buffering.
			// 320K leaves 64 KiB of headroom above directfeedback.MaxReport (256 KiB)
			// so slightly oversized reports still reach receiving feedback (552 5.3.4,
			// exit 15) while larger omitted/understated-SIZE floods stop at 320 KiB.
			// Concurrency and rate ceilings are partitioned out of the host budget
			// so primary + feedback never exceed the qualified host envelope.
			// Hosted listeners omit Maddy's ip concurrency because receiving mx-proxy
			// limits concurrent client TCP sessions per address in front of Maddy.
			feedbackListener = fmt.Sprintf(`
smtp "unix://%s" {
    proxy_protocol { trust 127.0.0.1 }
    defer_sender_reject false
    max_message_size 320K
    max_header_size 32K
    max_recipients 100
    buffer ram
    read_timeout 30s
    write_timeout 30s
    shutdown_timeout 30s
    max_logged_rcpt_errors 0
    limits {
        all concurrency %d
        all rate %d 1m
        ip rate %d 1m
    }
    check {
        require_tls
    }
    destination %s { deliver_to &kypost_feedback_bind }
    default_destination { reject }
}
`, mxFeedbackSocket(stateDir), fbConcurrency, fbRate, fbIPRate, profile.FeedbackDomain)
			pipeline += "\nmsgpipeline kypost_feedback_bind {\n    check {\n" + bindCheck + "    }\n    deliver_to &kypost_feedback_data\n}\n"
			pipeline += fmt.Sprintf(`
msgpipeline kypost_feedback_data {
    check {
        command "%s" receiving feedback "{msg_id}" "{rcpts}" {
            run_on body
            code 1 reject 451 4.3.0 "Feedback temporarily unavailable"
            code 4 reject 550 5.7.1 "Invalid or unauthorized delivery report"
            code %d reject 552 5.3.4 "Feedback report exceeds 256 KiB"
        }
    }
    deliver_to dummy
}
`, executable, receivingFeedbackTooLarge)
		}
		bindCheck, bodyCheck = "", ""
	}
	// The cell would accept its feedback domain on this listener too, which never takes reports.
	if fb := cmp.Or(profile.FeedbackDomain, profile.refusedDomain); profile.CustomDomains && fb != "" {
		destination += "    destination " + fb + " { reject }\n"
	}
	// Hosted sessions enter through receiving mx-proxy, which limits concurrent client TCP
	// sessions per address in front of Maddy; self-hosted installs have no proxy and keep
	// Maddy's ip concurrency limit.
	ipConcurrencyLine := ""
	if !hosted {
		ipConcurrencyLine = fmt.Sprintf("\n        ip concurrency %d", ipConcurrency)
	}
	config := fmt.Sprintf(`hostname %s
state_dir "%s"
runtime_dir "%s"
tls file "%s" "%s" {
    protocols tls1.2 tls1.3
}
log stderr
smtp %s {%s
    defer_sender_reject false
    max_message_size 25M
    max_header_size 128K
    max_recipients 100
    buffer ram
    read_timeout 30s
    write_timeout 30s
    shutdown_timeout 30s
    max_logged_rcpt_errors 0
    limits {
        all concurrency %d%s
        all rate %d 1m
        ip rate %d 1m
    }
    check {
        require_tls
%s%s    }
%s    default_destination { %s }
}
%s%s`, host, stateDir, stateDir, certPath, keyPath, endpoint, proxy, mbConcurrency, ipConcurrencyLine, mbRate, mbIPRate, bindCheck, bodyCheck, destination, unknown, feedbackListener, pipeline)
	_, err = io.WriteString(output, config)
	return err
}

// partitionLimit carves a dedicated share (1/divisor, minimum 1) out of a host
// budget for the feedback listener so primary + feedback never exceed total.
func partitionLimit(total, divisor int) (primary, feedback int) {
	if total <= 1 {
		return 1, 1
	}
	feedback = total / divisor
	if feedback < 1 {
		feedback = 1
	}
	if feedback >= total {
		feedback = total - 1
	}
	return total - feedback, feedback
}

func (r *receivingRuntime) receivingConfig(ctx context.Context) (receivingConfigReply, error) {
	domains, err := r.destinations(ctx)
	return receivingConfigReply{Destinations: domains, FeedbackDomain: r.feedbackDomain, CustomDomains: r.customDomains != nil}, err
}

// destinations is every configured domain, after the fresh proof, fence and restore
// checks: binds still refuse a domain whose proof has lapsed, so one lapsed domain never
// blocks the others. Output is a historical configuration, not continuing authority, so
// the domain fence is never held across an operator's output pipe or a TLS reply.
func (r *receivingRuntime) destinations(ctx context.Context) ([]string, error) {
	domains, err := r.domains.ReadSet()
	if err != nil {
		return nil, err
	}
	destinations := slices.Sorted(maps.Keys(domains.Domains))
	proofs := []sso.NativeDomain{}
	for _, domain := range destinations {
		if proof, err := r.domains.VerifyDomain(ctx, domain); err == nil {
			proofs = append(proofs, proof)
		}
	}
	ctx, release, err := vol.Lock(ctx, filepath.Join(r.configDir, sso.NativeDomainsFile), vol.FenceNativeDomains, vol.Gated)
	if err != nil {
		return nil, err
	}
	defer release()
	current, err := r.domains.ReadSet()
	settings := sso.NewStore(r.configDir).Load()
	if err != nil || len(proofs) == 0 || !slices.Equal(slices.Sorted(maps.Keys(current.Domains)), destinations) || !settings.Enabled || settings.IssuerURL != current.Issuer {
		return nil, sso.ErrNativeDomain
	}
	for _, proof := range proofs {
		if !current.CurrentProof(proof) {
			return nil, sso.ErrNativeDomain
		}
	}
	if err := sso.RequireNativeRestoreReleased(r.stateDir); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(destinations, directfeedback.InNamespace), nil
}

func receivingTLSFile(path string, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("receiving TLS files must be existing regular files, without symlinks")
	}
	// A replacement between Lstat and open must not follow another private
	// file or block on a substituted FIFO. Read only the inspected inode.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("receiving TLS file unavailable; provide readable certificate and key files")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > 1<<20 || private && opened.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("receiving TLS files must be regular and at most 1 MiB; private key requires owner-only permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("receiving TLS file could not be read within its size limit")
	}
	return data, nil
}
