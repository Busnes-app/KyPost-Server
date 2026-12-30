//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func TestForwardRuntimeDelivery(t *testing.T) {
	defer func(d time.Duration) { forwardPrepareFor = d }(forwardPrepareFor)
	forwardPrepareFor = time.Minute // a slow machine must not leave a forward out
	const sender, source, target = "one@origin.test", "one@example.test", "dest@recipient.test"
	const subject = "private forward runtime marker"
	const busyForward = "busy-pool-keeps-the-forward"
	const largeForward = "large-waits-for-memory"
	raw := []byte("From: " + sender + "\r\nTo: " + source + "\r\nSubject: " + subject + "\r\n\r\nbody\r\n")
	for _, tc := range []struct {
		name       string
		cuts       int32 // commits without an answer from the attempt's on (PostgreSQL)
		scan       ingress.ScanVerdict
		keep, send bool
		changeRule bool
		result     int
		wantLocal  bool
		redirect   string
	}{
		{"keep-copy", 0, ingress.ScanClean, true, true, false, 250, true, ""},
		{"no-copy-only-on-acceptance", 0, ingress.ScanClean, false, true, false, 250, false, ""},
		{"no-copy-uncertain-falls-back", 0, ingress.ScanClean, false, true, false, 0, true, ""},
		{"unknown-scanner-verdict", 0, ingress.ScanUnknown, false, false, false, 0, true, ""},
		{"mutated-rules-before-dispatch", 0, ingress.ScanClean, false, false, true, 0, true, ""},
		{"redirect-only-keeps-copy", 0, ingress.ScanClean, false, true, false, 250, true, "only"},
		{"global-duplicate-redirect-keeps-copy", 0, ingress.ScanClean, false, true, false, 250, true, "dedupe"},
		{"preceding-stop-prevents-redirect", 0, ingress.ScanClean, false, false, false, 0, true, "stop"},
		{"first-rcpt-before-grant-keeps-local", 0, ingress.ScanClean, false, false, false, 0, true, "late"},
		{"redirect-edit-cancels-before-dispatch", 0, ingress.ScanClean, false, false, true, 0, true, "only"},
		{"final-junk-prevents-redirect", 0, ingress.ScanClean, false, false, false, 0, true, "junk"},
		{"attempt-without-an-answer-is-sent", 1, ingress.ScanClean, true, true, false, 250, true, ""},
		{busyForward, 0, ingress.ScanClean, true, true, false, 250, true, ""},
		{largeForward, 0, ingress.ScanClean, true, true, false, 250, true, ""},
		{"unsettled-attempt-is-given-back", 2, ingress.ScanClean, true, false, false, 0, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var after func(string, int32)
			var cut func() int32
			var fail func(int32)
			var failed func() bool
			if tc.name == busyForward {
				fail, failed = dbbackend.FailBorrowForTest(t)
			}
			if tc.cuts > 0 {
				after, cut = dbbackend.CutAfterForTest(t)
			}
			r, owners := receivingFixture(t)
			u := owners[0]
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			key, err := pgpmailtest.GenerateIdentity("One", source)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.accounts.SetPGPIdentityClientProtected(u.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "test", time.Now().Format(time.RFC3339), nil); err != nil {
				t.Fatal(err)
			}
			st, err := state.New(r.stateDir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			log, err := logging.New()
			if err != nil {
				t.Fatal(err)
			}
			p, err := processor.New(config.Default(), log, st, r.accounts, r.stateDir, r.configDir, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Stop()
			p.DisableAISorting()
			settingsPath := config.UserSettingsPath(r.configDir, u.ID)
			if settings, err := config.LoadUserSettings(settingsPath); err != nil || settings.Labels.Seeded {
				t.Fatal("test requires an unseeded account", err)
			}
			r.forwardSort, r.forwardState = p.SortForwardCandidate, st
			remove := mailbox.InstallSeal(processor.IncomingSeal(r.accounts, r.stateDir, st, nil))
			defer remove()
			profile, observed := forwardRuntimeRelay(t, tc.result)
			r.forwarding = profile
			tagKey := profile.key("confirmation")
			if tc.redirect == "late" {
				if err := r.bind(ctx, "runtime-forward", sender, source); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.life.WithNativeForwardingAccess(ctx, r.stateDir, r.configDir, sso.NewStore(r.configDir), r.domains, r.accounts, u.ID, target, func(ctx context.Context, stamp string) error {
				c, err := r.holding.RequestForwardConfirmation(ctx, u.ID, "", target, stamp, tagKey[:])
				if err != nil {
					return err
				}
				challenge, err := r.holding.ForwardChallenge(ctx, c.Token)
				if err != nil {
					return err
				}
				if err := r.holding.ConfirmForwardDestination(ctx, c.Token, challenge, stamp); err != nil {
					return err
				}
				if tc.redirect != "" {
					store, err := rules.New(config.UserDir(r.stateDir, u.ID))
					if err != nil {
						return err
					}
					match := rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: subject}}}
					if tc.redirect == "stop" {
						if _, err := store.Upsert(rules.Rule{Name: "Stop first", Enabled: true, Match: match, Actions: []rules.Action{{Type: "stop"}}}); err != nil {
							return err
						}
					}
					if _, err := store.Upsert(rules.Rule{Name: "Redirect", Enabled: true, Match: match, Actions: []rules.Action{{Type: "redirect", Value: c.DestinationID}}}); err != nil {
						return err
					}
					if tc.redirect == "junk" {
						if _, err := store.Upsert(rules.Rule{Name: "Final junk", Enabled: true, Match: match, Actions: []rules.Action{{Type: "spam"}}}); err != nil {
							return err
						}
					}
					list, rev, err := store.Snapshot()
					if err != nil {
						return err
					}
					if err := r.holding.SetForwardRedirects(ctx, u.ID, rev, rules.ForwardRoutingHash(list), map[string]ingress.ForwardRedirectProof{c.DestinationID: {Authority: stamp, Required: true}}, nil); err != nil || tc.redirect != "dedupe" {
						return err
					}
				}
				return r.holding.UpdateForwardConsent(ctx, u.ID, c.DestinationID, stamp, true, tc.keep, 0)
			}); err != nil {
				t.Fatal(err)
			}
			if err := r.bind(ctx, "runtime-forward", sender, source); err != nil {
				t.Fatal(err)
			}
			d, err := r.holding.Get(ctx, receivingGateway, "runtime-forward")
			if err != nil {
				t.Fatal(err)
			}
			proofs, err := r.verifyDomains(ctx, []string{source})
			if err != nil {
				t.Fatal(err)
			}
			raw := raw
			if tc.name == largeForward {
				raw = append(slices.Clone(raw), bytes.Repeat([]byte("a line of a large message\r\n"), 100<<10)...)
				defer func(n int64) { spillAbove = n }(spillAbove)
				spillAbove = 1 << 20
				temp := t.TempDir()
				t.Setenv("TMPDIR", filepath.Join(temp, "none"))
				if !unspilled.TryAcquire(unspilledMax) {
					t.Fatal("something is in memory already")
				}
				err := r.commitAccept(ctx, d, sender, "", raw, proofs, tc.scan, r.receiptProvenance(ctx, raw, ingress.Authentication{}, ""))
				unspilled.Release(unspilledMax)
				t.Setenv("TMPDIR", temp)
				if now, getErr := r.holding.Get(ctx, receivingGateway, d.ID); !errors.Is(err, imapadapter.ErrOpenBusy) || getErr != nil || now.State != "staged" {
					t.Fatalf("no room for the forward: %v, delivery %s (%v)", err, now.State, getErr)
				}
			}
			if err := r.commitAccept(ctx, d, sender, "", raw, proofs, tc.scan, r.receiptProvenance(ctx, raw, ingress.Authentication{}, "")); err != nil {
				t.Fatal(err)
			}
			jobs, err := r.holding.ReadyForwardAttempts(ctx)
			if err != nil || (len(jobs) == 1) != (tc.send || tc.changeRule || tc.cuts > 0) {
				t.Fatalf("first accept staged %d jobs for verdict %d: %v", len(jobs), tc.scan, err)
			}
			if d, err = r.holding.Get(ctx, receivingGateway, d.ID); err != nil {
				t.Fatal(err)
			}
			if tc.redirect == "" && !tc.keep && tc.scan == ingress.ScanClean && (len(d.Raw) != 0 || d.Copies[u.ID].Kind != ingress.CopyOwner || bytes.Contains(d.Copies[u.ID].Raw, []byte(subject))) {
				t.Fatal("no-copy did not retain an owner-key-sealed original")
			}
			if tc.changeRule {
				store, err := rules.New(config.UserDir(r.stateDir, u.ID))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.Upsert(rules.Rule{Name: "New rule", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: subject}}}, Actions: []rules.Action{{Type: "spam"}}}); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.importDelivery(ctx, d.ID); err != nil {
				t.Fatal(err)
			}
			a, found, err := r.life.NativeMailboxAssignment(u.ID)
			if err != nil || !found {
				t.Fatal("missing source assignment", err)
			}
			box, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
			if err != nil {
				t.Fatal(err)
			}
			defer box.Close()
			checkLocal := func(want bool) {
				t.Helper()
				if got, err := box.HasReceipt(ctx, d.Gateway, d.ID); err != nil || got != want {
					t.Fatalf("local copy = %t, want %t: %v", got, want, err)
				}
			}
			checkLocal(tc.keep || tc.scan != ingress.ScanClean || tc.redirect != "")
			if tc.send { // while its owner is paused nothing goes out, and the job stays
				if _, err := r.accounts.SetPaused(u.ID, true); err != nil {
					t.Fatal(err)
				}
				for range 5 { // more often than a job has attempts
					if err := r.dispatchForwards(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if jobs, err := r.holding.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 1 || len(observed) != 0 {
					t.Fatalf("paused owner: %d jobs left, %d sent (%v)", len(jobs), len(observed), err)
				}
				if _, err := r.accounts.SetPaused(u.ID, false); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "keep-copy" { // a pause can't come between the check and the attempt
				tried := 0
				forwardBeginHook = func() {
					tried++
					short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
					defer stop()
					if _, release, err := r.life.LockDirectorySubjectContext(short, u.SSOIssuer, u.SSOSub); err == nil {
						release()
						t.Error("a directory update got its lock while a forward began")
					}
				}
				t.Cleanup(func() {
					forwardBeginHook = nil
					if tried == 0 {
						t.Error("the forward's start was not reached")
					}
				})
			}
			if tc.name == busyForward { // without a connection nobody can check the forward: it waits, none is lost
				checked := false
				t.Cleanup(func() { forwardBeginHook = nil })
				forwardBeginHook = func() {
					checked = !failed()
					fail(1) // the next read; so no try gets as far as the relay
				}
				tries := int32(0)
				for !checked {
					tries++
					fail(tries)
					if err := r.dispatchForwards(ctx); err == nil || len(observed) != 0 {
						t.Fatalf("read %d failed: sent %d, %v", tries, len(observed), err)
					}
					fail(0)
					if jobs, err := r.holding.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 1 {
						t.Fatalf("read %d failed: %d jobs left, %v", tries, len(jobs), err)
					}
				}
				forwardBeginHook = nil
				if tries < 3 {
					t.Fatal("too few reads failed", tries)
				}
			}
			if tc.name == largeForward { // the small one behind it goes out meanwhile
				if err := r.bind(ctx, "small", sender, source); err != nil {
					t.Fatal(err)
				}
				small, err := r.holding.Get(ctx, receivingGateway, "small")
				if err != nil {
					t.Fatal(err)
				}
				text := []byte("From: " + sender + "\r\nTo: " + source + "\r\nSubject: small\r\n\r\nbody\r\n")
				if err := r.commitAccept(ctx, small, sender, "", text, proofs, tc.scan, r.receiptProvenance(ctx, text, ingress.Authentication{}, "")); err != nil {
					t.Fatal(err)
				}
				free := sync.OnceFunc(mailbox.SendBusyForTest())
				defer free()
				for range 5 { // more often than a job has attempts
					if err := r.dispatchForwards(ctx); !errors.Is(err, imapadapter.ErrOpenBusy) {
						t.Fatal(err)
					}
				}
				free()
				if jobs, err := r.holding.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 1 || jobs[0].Delivery != d.ID {
					t.Fatalf("without memory: %+v left (%v)", jobs, err)
				}
				select {
				case got := <-observed:
					if !bytes.Contains(got.raw, []byte("Subject: small")) {
						t.Fatal("not the small one")
					}
				case <-ctx.Done():
					t.Fatal("the small one didn't go out")
				}
				r.forwarding, observed = forwardRuntimeRelay(t, tc.result)
			}
			if tc.cuts > 0 {
				after("INSERT INTO forward_attempts", tc.cuts)
			}
			if tc.cuts > 1 {
				// Nobody can say in time whether the attempt is stored. It is, and nothing was sent:
				// it is given back, doesn't count, and is due again. Its own answer may get lost too.
				defer pgdialect.SettleWaitForTest(time.Nanosecond)()
				defer dbbackend.OweEveryForTest(20 * time.Millisecond)()
				if err := r.dispatchForwards(ctx); err == nil || cut() != tc.cuts || len(observed) != 0 {
					t.Fatal(err, cut(), len(observed))
				}
				got, err := r.holding.ForwardOutcomes(ctx, u.ID)
				if err != nil || got.Relayed != 0 || got.Uncertain != 0 || got.Pending != 1 {
					t.Fatalf("%+v %v", got, err)
				}
				if jobs, err := r.holding.ReadyForwardAttempts(ctx); err != nil || len(jobs) != 1 {
					t.Fatal("not due again", jobs, err)
				}
				return
			}
			if err := r.dispatchForwards(ctx); err != nil || tc.cuts > 0 && cut() != tc.cuts {
				t.Fatal(err)
			}
			var delivered forwardWireReceipt
			if tc.send {
				select {
				case got := <-observed:
					delivered = got
					srs := profile.key("srs")
					if got.err != nil || !mailmsg.ValidForwardSRS(got.sender, profile.ReturnDomain, srs[:], time.Now()) || len(got.recipients) != 1 || got.recipients[0] != target || !bytes.Contains(got.raw, []byte(subject)) {
						t.Fatal("recipient did not observe scoped SRS and forward MIME", got.err)
					}
				case <-ctx.Done():
					t.Fatal("worker did not submit to TLS relay", ctx.Err())
				}
			} else {
				select {
				case <-observed:
					t.Fatal("refused forward reached the relay")
				default:
				}
			}
			if err := r.importDelivery(ctx, d.ID); err != nil {
				t.Fatal(err)
			}
			checkLocal(tc.wantLocal)
			if err := config.UpdateUserSettings(settingsPath, func(settings *config.UserSettings) error {
				config.SeedUserLabels(settings, config.Default())
				return nil
			}); err != nil {
				t.Fatal("settings remained locked after receiving", err)
			}
			if d, err = r.holding.Get(ctx, d.Gateway, d.ID); err != nil || d.State != "archived" {
				t.Fatalf("receipt was not settled: %s, %v", d.State, err)
			}
			outcomes, err := r.holding.ForwardOutcomes(ctx, u.ID)
			if err != nil || outcomes.Relayed != boolCount(tc.send && tc.result == 250)+boolCount(tc.name == largeForward) || outcomes.Uncertain != boolCount(tc.send && tc.result == 0) || outcomes.NoScan != boolCount(tc.scan == ingress.ScanUnknown) {
				t.Fatal("unexpected forwarding totals", outcomes, err)
			}
			if other, err := r.holding.ForwardOutcomes(ctx, owners[1].ID); err != nil || other != (ingress.ForwardOutcomes{}) {
				t.Fatal("another owner saw the forwarding totals", other, err)
			}
			if tc.name == busyForward { // a bounce report nobody could check is asked for again too
				feedback := profile.feedback(runDeps{store: st, users: r.accounts, configDir: r.configDir, stateDir: r.stateDir})
				for n, again := int32(1), true; again; n++ {
					fail(n)
					err := feedback(ctx, r.holding, "", delivered.sender, target, bounceReport(target))
					if again = failed(); again == (err == nil) {
						t.Fatalf("read %d failed: %t, %v", n, again, err)
					}
				}
				if got, err := r.holding.ForwardOutcomes(ctx, u.ID); err != nil || got.Failed != 1 {
					t.Fatal("the bounce was not recorded once", got, err)
				}
			}
			if tc.name == "no-copy-only-on-acceptance" {
				if err := r.holding.RemoveForwardDestination(ctx, u.ID, jobs[0].Destination); err != nil {
					t.Fatal(err)
				}
				feedback := profile.feedback(runDeps{store: st, users: r.accounts, configDir: r.configDir, stateDir: r.stateDir})
				for _, recipient := range []string{"other@recipient.test", target, target} {
					report := bounceReport(recipient)
					if err := feedback(ctx, r.holding, "", delivered.sender, recipient, report); err != nil {
						t.Fatal(err)
					}
					suppressed, err := st.Suppressions(ctx, u.ID, time.Now().Unix())
					if err != nil || (recipient == target && (len(suppressed) != 1 || suppressed[0].Address != target)) || (recipient != target && len(suppressed) != 0) {
						t.Fatalf("feedback mapped outside its attempt or lost its consent-independent scope: %v", err)
					}
				}
				if got, err := r.holding.ForwardOutcomes(ctx, u.ID); err != nil || got.Relayed != 0 || got.Failed != 1 {
					t.Fatal("late authenticated bounce did not update exactly one outcome", got, err)
				}
				if other, err := st.Suppressions(ctx, owners[1].ID, time.Now().Unix()); err != nil || len(other) != 0 {
					t.Fatal("feedback changed a different owner", err)
				}
			}
		})
	}
}

func bounceReport(recipient string) []byte {
	return []byte(fmt.Sprintf("From: feedback@recipient.test\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=proof\r\n\r\n--proof\r\nContent-Type: text/plain\r\n\r\nSynthetic local report\r\n--proof\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; recipient.test\r\n\r\nFinal-Recipient: rfc822; %s\r\nAction: failed\r\nStatus: 5.1.1\r\n--proof--\r\n", recipient))
}

func boolCount(v bool) int64 {
	if v {
		return 1
	}
	return 0
}

func forwardRuntimeRelay(t *testing.T, result int) (*forwardProfile, <-chan forwardWireReceipt) {
	t.Helper()
	cert, key, leaf := receivingTestCertificate(t, t.TempDir())
	certification, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	observed, done := make(chan forwardWireReceipt, 1), make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		p := textproto.NewConn(conn)
		if p.PrintfLine("220 relay.test") != nil {
			return
		}
		if _, err := p.ReadLine(); err != nil || p.PrintfLine("250-relay.test\r\n250 STARTTLS") != nil {
			return
		}
		if _, err := p.ReadLine(); err != nil || p.PrintfLine("220 TLS ready") != nil {
			return
		}
		p = textproto.NewConn(tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certification}, MinVersion: tls.VersionTLS12}))
		var got forwardWireReceipt
		for {
			line, err := p.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "MAIL FROM:<"):
				got.sender = strings.SplitN(strings.TrimPrefix(line, "MAIL FROM:<"), ">", 2)[0]
			case strings.HasPrefix(line, "RCPT TO:<"):
				got.recipients = append(got.recipients, strings.SplitN(strings.TrimPrefix(line, "RCPT TO:<"), ">", 2)[0])
			case line == "DATA":
				if p.PrintfLine("354 fixture") != nil {
					return
				}
				got.raw, got.err = p.ReadDotBytes()
				if result != 0 {
					_ = p.PrintfLine("%d fixture", result)
				}
				observed <- got
				return
			}
			if p.PrintfLine("250 fixture") != nil {
				return
			}
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &forwardProfile{Relay: ln.Addr().String(), ReturnDomain: "return.example.test", From: "verify@example.test", host: leaf.DNSNames[0], roots: pool, master: bytes.Repeat([]byte{31}, 32)}, observed
}
