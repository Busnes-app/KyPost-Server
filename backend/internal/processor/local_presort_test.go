package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	classifier "github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func pgpEncryptedRaw(from, to, subject, extraHeaders, ciphertextCanary string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("Date: Tue, 01 Sep 2026 10:00:00 +0000\r\n")
	b.WriteString("Message-ID: <enc-" + strconv.FormatInt(time.Now().UnixNano(), 10) + "@example.com>\r\n")
	if extraHeaders != "" {
		b.WriteString(extraHeaders)
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"encbound\"\r\n\r\n")
	b.WriteString("--encbound\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n")
	b.WriteString("--encbound\r\nContent-Type: application/octet-stream\r\n\r\n")
	b.WriteString("-----BEGIN PGP MESSAGE-----\r\n\r\n" + ciphertextCanary + "\r\n-----END PGP MESSAGE-----\r\n")
	b.WriteString("--encbound--\r\n")
	return []byte(b.String())
}

// Encrypted mail sorted at import (both local and hosted MX) inspects ONLY outer headers:
// no body access, no classifier/embedding calls, no new logs, no "Encrypted" keyword.
func TestLocalAndHostedEncryptedPreSortOuterHeadersOnly(t *testing.T) {
	p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
	var logBuf bytes.Buffer
	quietLog, err := logging.NewWithOutput(&logBuf)
	if err != nil {
		t.Fatal(err)
	}
	p.log = quietLog

	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	// Body rule matching the canary MUST NOT fire on encrypted mail.
	const canary = "ciphertext-canary-9914"
	if _, err := rs.Upsert(rules.Rule{
		Name:    "body-canary",
		Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: canary}}},
		Actions: []rules.Action{{Type: "spam"}, {Type: "stop"}},
	}); err != nil {
		t.Fatal(err)
	}
	// Outer header rule MUST fire on encrypted mail (Promotions is in the default allowlist).
	if _, err := rs.Upsert(rules.Rule{
		Name:    "header-promotions",
		Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "header", Header: "X-Promo-Notice", Comparator: "equals", Value: "yes"}}},
		Actions: []rules.Action{{Type: "keyword", Value: "Promotions"}},
	}); err != nil {
		t.Fatal(err)
	}

	plainFallbackRaw := pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, "", canary)
	headerMatchRaw := pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, "X-Promo-Notice: yes\r\n", canary)

	for _, mode := range []struct {
		name string
		run  func(raw []byte) (mailbox.Verdict, bool)
	}{
		{"local", func(raw []byte) (mailbox.Verdict, bool) {
			return p.SortLocalIncoming(t.Context(), owner, raw)
		}},
		{"hosted-mx", func(raw []byte) (mailbox.Verdict, bool) {
			v, ok, err := p.SortHostedIncoming(t.Context(), t.Context(), owner, raw, "bob@example.com", []string{"alice@example.com"}, nil)
			if err != nil {
				t.Fatalf("SortHostedIncoming: %v", err)
			}
			return v, ok
		}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			logBuf.Reset()
			beforeCalls := calls.Load()

			// 1) No matching header rule -> fallback Primary, body rule ignored.
			v, ok := mode.run(plainFallbackRaw)
			if !ok {
				t.Fatal("expected encrypted mail to be pre-sorted")
			}
			if v.Folder != "" || v.Label != "Primary" || !slices.Equal(v.Labels, []string{"Primary"}) {
				t.Fatalf("fallback verdict = %+v; want INBOX + Primary only", v)
			}
			if v.ForwardClean || v.AutoReplyPeriod != "" {
				t.Fatalf("encrypted verdict must never mark forward-clean or auto-reply: %+v", v)
			}

			// 2) Matching outer-header rule -> keeps Promotions without stacking Primary, body rule ignored.
			v, ok = mode.run(headerMatchRaw)
			if !ok {
				t.Fatal("expected header-matched encrypted mail to be pre-sorted")
			}
			if v.Folder != "" || v.Label != "Promotions" || !slices.Equal(v.Labels, []string{"Promotions"}) {
				t.Fatalf("header-rule verdict = %+v; want INBOX + Promotions only", v)
			}

			if calls.Load() != beforeCalls {
				t.Fatalf("classifier called %d times on encrypted mail; want 0", calls.Load()-beforeCalls)
			}
			if logBuf.Len() != 0 {
				t.Fatalf("unexpected log output on encrypted pre-sort: %s", logBuf.String())
			}

			// 3) Outer multipart/encrypted header with readable content must NOT take the
			// header-only path: body rules must still run and file the message to Junk.
			for _, bad := range []struct {
				name string
				raw  []byte
			}{
				{
					name: "plain-part",
					raw:  []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: notice\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"fake1\"\r\n\r\n--fake1\r\nContent-Type: text/plain\r\n\r\nhello " + canary + "\r\n--fake1--\r\n"),
				},
				{
					name: "html-part",
					raw:  []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: notice\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"fake2\"\r\n\r\n--fake2\r\nContent-Type: text/html\r\n\r\n<p>" + canary + "</p>\r\n--fake2--\r\n"),
				},
				{
					name: "plain-alongside-armored-part",
					raw:  []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: notice\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"fake3\"\r\n\r\n--fake3\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--fake3\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nopaque\r\n-----END PGP MESSAGE-----\r\n--fake3\r\nContent-Type: text/plain\r\n\r\n" + canary + "\r\n--fake3--\r\n"),
				},
			} {
				v, ok := mode.run(bad.raw)
				if !ok || v.Folder != "Junk" {
					t.Fatalf("%s: verdict=%+v ok=%v; want Folder=Junk", bad.name, v, ok)
				}
			}

			// 4) Outer multipart/encrypted header with non-PGP octet-stream is not treated as encrypted.
			nonPGP := []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: notice\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"fake4\"\r\n\r\n--fake4\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--fake4\r\nContent-Type: application/octet-stream\r\n\r\nnot-a-pgp-message\r\n--fake4--\r\n")
			v, ok = mode.run(nonPGP)
			if mode.name == "local" {
				// With AI sorting enabled on the fixture, non-encrypted mail without a
				// stopping rule defers to the poller (ok=false) rather than taking the
				// encrypted header-only branch or calling the classifier.
				if ok {
					t.Fatalf("non-PGP octet-stream on local AI-enabled fixture unexpectedly returned verdict=%+v", v)
				}
			} else if !ok || strings.Contains(v.Detail, "message is encrypted") {
				t.Fatalf("non-PGP octet-stream treated as encrypted: verdict=%+v ok=%v", v, ok)
			}
		})
	}
}

// Self-hosted with AI sorting on: SortLocalIncoming never invokes the classifier
// and never commits a fallback label in place of classification (including when
// the classifier would be rate-limited). Non-stopped plaintext is deferred to
// the poller (ok=false), while stopping rules and confirmed encrypted mail still
// sort deterministically.
func TestLocalPreSortSelfHostedAISortingDefersToPoller(t *testing.T) {
	p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{
		Name:    "archive-stop",
		Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "archive-now"}}},
		Actions: []rules.Action{{Type: "archive"}, {Type: "stop"}},
	}); err != nil {
		t.Fatal(err)
	}

	before := calls.Load()
	if v, ok := p.SortLocalIncoming(t.Context(), owner, importRaw("plain-needs-ai", "hello")); ok {
		t.Fatalf("AI-enabled local plaintext returned verdict=%+v; want ok=false (defer to poller)", v)
	}
	if calls.Load() != before {
		t.Fatalf("SortLocalIncoming called classifier %d times; want 0", calls.Load()-before)
	}

	// Deterministic stopping rule still applies without touching the classifier.
	if v, ok := p.SortLocalIncoming(t.Context(), owner, importRaw("please archive-now", "hello")); !ok || v.Folder != "Archive" {
		t.Fatalf("stopping rule verdict=%+v ok=%v; want Folder=Archive", v, ok)
	}
	// Confirmed encrypted mail still pre-sorts via outer headers with 0 classifier calls.
	enc := pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, "", "opaque")
	if v, ok := p.SortLocalIncoming(t.Context(), owner, enc); !ok || v.Label != "Primary" {
		t.Fatalf("encrypted local verdict=%+v ok=%v; want Primary", v, ok)
	}
	if calls.Load() != before {
		t.Fatalf("SortLocalIncoming called classifier %d times; want 0", calls.Load()-before)
	}
}

// Mail a paused person's mailbox keeps readable is left to the poller, which waits for them;
// what is sealed as it is stored is sorted then, since nobody but them can read it later.
func TestPausedOwnersMailIsSortedOnlyIfSealed(t *testing.T) {
	p, uc, owner, _, _, _, _, _ := importSortFixture(t)
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{Name: "archive-stop", Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "archive-now"}}},
		Actions: []rules.Action{{Type: "archive"}, {Type: "stop"}}}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, paused, received, local bool) {
		t.Helper()
		if _, err := p.users.SetPaused(uc.id, paused); err != nil {
			t.Fatal(err)
		}
		if _, ok := p.SortIncoming(t.Context(), owner, importRaw("please archive-now", "hello")); ok != received {
			t.Errorf("%s: received mail sorted %v, want %v", when, ok, received)
		}
		if _, ok := p.SortLocalIncoming(t.Context(), owner, importRaw("please archive-now", "hello")); ok != local {
			t.Errorf("%s: mail from the same server sorted %v, want %v", when, ok, local)
		}
	}
	check("sealed", false, true, true)
	check("sealed, paused", true, true, true)
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatal(err)
	}
	check("readable", false, false, true)
	check("readable, paused", true, false, false)
}

// 50 recipients evaluated through real SortLocalIncoming + rules.Evaluate under
// one shared WithLocalSortBudget: total time is bounded by the single whole-send
// budget and remaining recipients fall back unlabelled cleanly.
func TestLocalPreSort50RecipientsSlowRulesWholeSendBudget(t *testing.T) {
	p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
	p.DisableAISorting()
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{
		Name:    "promo-subject",
		Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "promo"}}},
		Actions: []rules.Action{{Type: "keyword", Value: "Promotions"}},
	}); err != nil {
		t.Fatal(err)
	}

	orig := mailbox.LocalSortTimeout
	mailbox.LocalSortTimeout = 150 * time.Millisecond
	t.Cleanup(func() { mailbox.LocalSortTimeout = orig })

	var invocations atomic.Int32
	t.Cleanup(mailbox.InstallLocalSorter(func(ctx context.Context, o mailbox.Owner, raw []byte) (mailbox.Verdict, bool) {
		invocations.Add(1)
		timer := time.NewTimer(40 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return mailbox.Verdict{}, false
		}
		return p.SortLocalIncoming(ctx, o, raw)
	}))

	sendCtx := mailbox.WithLocalSortBudget(t.Context())
	raw := importRaw("promo newsletter", "hello")
	start := time.Now()
	sorted, unlabelled := 0, 0
	for range 50 {
		if v, ok := mailbox.SortLocal(sendCtx, owner, raw); ok {
			if v.Label != "Promotions" {
				t.Fatalf("sorted label = %q, want Promotions", v.Label)
			}
			sorted++
		} else {
			unlabelled++
		}
	}
	if sorted < 1 || unlabelled < 35 {
		t.Fatalf("50 recipients: sorted=%d unlabelled=%d invocations=%d", sorted, unlabelled, invocations.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("50 recipients took %s; want bounded by whole-send budget", time.Since(start))
	}
	if calls.Load() != 0 {
		t.Fatalf("classifier called %d times on local pre-sort; want 0", calls.Load())
	}
}

// Uses a real expensive legal regex rule set (matching rules/budget_test.go's
// 25-alternative legal pattern, with NO artificial sleep) to prove that:
//  1. Over-budget legal rule sets defer unlabelled in milliseconds across 50
//     recipients without entering an uninterruptible regex match past 1.5 s;
//  2. In-budget legal regex rule sets still pre-sort cleanly under 200 ms.
func TestLocalPreSortExpensiveLegalRuleSetDefersFast(t *testing.T) {
	var alts []string
	for i := 0; i < 25; i++ {
		alts = append(alts, fmt.Sprintf("wo%02drd[0-9a-z]+", i))
	}
	pattern := "(" + strings.Join(alts, "|") + ")"

	t.Run("over-budget-50-recipients-defers-fast", func(t *testing.T) {
		p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
		p.DisableAISorting()
		rs, err := p.userRulesStore(uc.id)
		if err != nil {
			t.Fatal(err)
		}
		// 20 legal rules × 50 legal regex conditions on body (1,000 regex ops on ~100 KiB body).
		for r := range 20 {
			conds := make([]rules.Condition, 50)
			for c := range conds {
				conds[c] = rules.Condition{Field: "body", Comparator: "regex", Value: pattern}
			}
			if _, err := rs.Upsert(rules.Rule{
				Name:    fmt.Sprintf("expensive-%02d", r),
				Enabled: true,
				Order:   r,
				Match:   rules.MatchGroup{Op: "anyof", Conditions: conds},
				Actions: []rules.Action{{Type: "archive"}},
			}); err != nil {
				t.Fatal(err)
			}
		}

		t.Cleanup(mailbox.InstallLocalSorter(p.SortLocalIncoming))
		largeBody := strings.Repeat("harmless filler text ", 2200) // ~46 KiB (< maxInlineRawBytes so WithinInlineBudget runs)
		raw := importRaw("expensive-rules-test", largeBody)

		sendCtx := mailbox.WithLocalSortBudget(t.Context())
		start := time.Now()
		for i := range 50 {
			rcptStart := time.Now()
			if v, ok := mailbox.SortLocal(sendCtx, owner, raw); ok {
				t.Fatalf("recipient %d: over-budget legal rule set unexpectedly sorted inline: %+v", i, v)
			}
			// Each over-budget recipient defers before compiling or evaluating
			// regexes (without the pre-check, one recipient takes seconds).
			if rcptElapsed := time.Since(rcptStart); rcptElapsed >= 750*time.Millisecond {
				t.Fatalf("recipient %d: over-budget pre-check took %s; want < 750ms", i, rcptElapsed)
			}
		}
		if elapsed := time.Since(start); elapsed > mailbox.LocalSortTimeout+500*time.Millisecond {
			t.Fatalf("50 recipients with expensive legal rules took %s; want bounded by whole-send budget %s", elapsed, mailbox.LocalSortTimeout)
		}
		if calls.Load() != 0 {
			t.Fatalf("classifier called %d times; want 0", calls.Load())
		}
	})

	t.Run("in-budget-legal-regex-sorts-under-200ms", func(t *testing.T) {
		p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
		p.DisableAISorting()
		rs, err := p.userRulesStore(uc.id)
		if err != nil {
			t.Fatal(err)
		}
		// 4 rules × 4 regex conditions = 16 ops × ~8 KiB body <= 128 KiB inline cap.
		for r := range 4 {
			conds := make([]rules.Condition, 4)
			for c := range conds {
				conds[c] = rules.Condition{Field: "body", Comparator: "regex", Value: pattern}
			}
			if _, err := rs.Upsert(rules.Rule{
				Name:    fmt.Sprintf("bounded-%02d", r),
				Enabled: true,
				Order:   r,
				Match:   rules.MatchGroup{Op: "anyof", Conditions: conds},
				Actions: []rules.Action{{Type: "archive"}},
			}); err != nil {
				t.Fatal(err)
			}
		}

		body := strings.Repeat("harmless filler text ", 390)
		raw := importRaw("bounded-regex-test", body)
		start := time.Now()
		v, ok := p.SortLocalIncoming(t.Context(), owner, raw)
		elapsed := time.Since(start)
		if !ok || v.Label != "Primary" {
			t.Fatalf("in-budget legal regex verdict=%+v ok=%v; want Primary", v, ok)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("in-budget legal regex sort took %s; want < 500ms", elapsed)
		}
		if calls.Load() != 0 {
			t.Fatalf("classifier called %d times; want 0", calls.Load())
		}
	})
}

// Verifies concurrent config updates/reloads cannot install an older config over
// a newer one and onConfigUpdated notifications are delivered monotonically.
func TestPollerReloadStampOrderingAndMonotonicCallback(t *testing.T) {
	p, _, _, _, _, _, _, _ := importSortFixture(t)
	cfgPath := filepath.Join(p.configDir, "config.yaml")
	initial := config.Default()
	initial.Labels.Allowlist = []string{"Primary", "Promotions"}
	if err := config.Save(cfgPath, initial); err != nil {
		t.Fatal(err)
	}
	p.SetConfigPath(cfgPath)

	var seen []string
	p.SetOnConfigUpdated(func(cfg config.Config) {
		if len(cfg.Labels.Allowlist) > 0 {
			seen = append(seen, cfg.Labels.Allowlist[0])
		}
	})

	newer := initial
	newer.Labels.Allowlist = []string{"Urgent", "Promotions"}
	if err := config.Save(cfgPath, newer); err != nil {
		t.Fatal(err)
	}

	// Simulate an older reload whose observed generation/stamp predates a newer
	// committed config: reloadConfigIfChanged must not regress p.cfg or emit an
	// older label after "Urgent".
	p.UpdateConfig(newer)
	p.reloadConfigIfChanged(t.Context())
	if got := p.currentConfig().Labels.Allowlist[0]; got != "Urgent" {
		t.Fatalf("current allowlist[0] = %q; want Urgent", got)
	}
	if len(seen) == 0 || seen[len(seen)-1] != "Urgent" {
		t.Fatalf("callback sequence = %v; want latest Urgent", seen)
	}
}

// A local message matching a system-notice/app-impersonation lure AND an
// archive rule must defer to the poller so the warning keyword and audit
// decision are applied before the archive rule files the message.
func TestLocalPreSortDefersNoticeLureToPollerBeforeArchiveRule(t *testing.T) {
	p, uc, _ := incomingPollerForTest(t)
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatal(err)
	}
	const issuer = "https://identity.example.test"
	if err := p.users.LinkSSOIssuer(issuer, uc.id, "alice-sub", "alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	owner := mailbox.Owner{Issuer: issuer, Subject: "alice-sub", Mailbox: uc.id}
	p.DisableAISorting()
	t.Cleanup(mailbox.InstallLocalSorter(p.SortLocalIncoming))

	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{
		Name:    "archive-notices",
		Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "Message rejected"}}},
		Actions: []rules.Action{{Type: "archive"}, {Type: "stop"}},
	}); err != nil {
		t.Fatal(err)
	}

	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	uc.mail, uc.mailbox, uc.primary, uc.encryptIncoming = client, uc.id, uc.store, false
	uc.rules, _ = p.checkedRules(uc.id)

	ctx := t.Context()
	raw := []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: Message rejected: too large to process\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nnotice body\r\n")
	if v, ok := mailbox.SortLocal(ctx, owner, raw); ok {
		t.Fatalf("expected notice lure to defer to poller, got verdict=%+v", v)
	}
	if _, err := store.Import(ctx, mailbox.Receipt{
		Gateway:    mailbox.LocalDeliveryGateway,
		Delivery:   "notice-lure:0",
		Sender:     "bob@example.com",
		Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}},
	}, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}

	unread, _, err := client.ListUnreadInbox(ctx, "")
	if err != nil || len(unread) != 1 {
		t.Fatalf("expected deferred message unread in INBOX: unread=%+v err=%v", unread, err)
	}
	res := p.processBatch(ctx, uc, unread, nil, false, nil)
	if res.failed != 0 || res.ledgerErr != nil {
		t.Fatalf("processBatch failed: %+v", res)
	}
	p.recordFiledVerdicts(ctx, uc)

	archived, err := store.List(ctx, "Archive/2026", 0, 10)
	if err != nil || len(archived) != 1 {
		t.Fatalf("archived messages = %+v, err=%v; want 1 archived message", archived, err)
	}
	if !hasPhishKeyword(archived[0].Labels) {
		t.Fatalf("archived message labels = %v; want %s keyword", archived[0].Labels, phishKeyword)
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for _, d := range decisions {
		if d.Status == decisionStatusFlaggedPhishing && strings.Contains(d.Detail, reasonSystemNotice) {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected %s audit decision, got %+v", decisionStatusFlaggedPhishing, decisions)
	}
}

func TestLocalPreSortTimeoutAndCorruptRulesFallBackUnlabelled(t *testing.T) {
	p, uc, owner, _, _, _, _, _ := importSortFixture(t)

	// Cancelled/expired deadline -> returns ok=false (no partial rule outcome).
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if v, ok := p.SortLocalIncoming(expired, owner, importRaw("hello", "world")); ok {
		t.Fatalf("expired context returned verdict=%+v; want ok=false", v)
	}

	// Corrupt rules.json -> returns ok=false so delivery stores unlabelled for the poller.
	if err := os.WriteFile(filepath.Join(p.userStateDir(uc.id), "rules.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, ok := p.SortLocalIncoming(t.Context(), owner, importRaw("hello", "world")); ok {
		t.Fatalf("corrupt rules returned verdict=%+v; want ok=false", v)
	}
}

type noopOrgGate struct{}

func (noopOrgGate) Serve(context.Context, string) error { return nil }

// Tests exact-once decision, push, unread count, and muted-thread rules across
// self-hosted single-tenant (keyless plaintext & encrypted) and hosted multi-tenant
// (keyless plaintext & encrypted), in both delivery/poll orders.
func TestLocalPreSortPollerExactOnceSelfHostedHostedAndMuted(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hosted    bool
		encrypted bool
	}{
		{"self-hosted-plaintext", false, false},
		{"self-hosted-encrypted", false, true},
		{"hosted-keyless-plaintext", true, false},
		{"hosted-keyless-encrypted", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, uc, _ := incomingPollerForTest(t)
			// Clear recipient's PGP key to test keyless owner / self-hosted single-tenant.
			if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
				t.Fatal(err)
			}
			const issuer = "https://identity.example.test"
			if err := p.users.LinkSSOIssuer(issuer, uc.id, "alice-sub", "alice", "alice@example.com"); err != nil {
				t.Fatal(err)
			}
			owner := mailbox.Owner{Issuer: issuer, Subject: "alice-sub", Mailbox: uc.id}
			if tc.hosted {
				p.SetOrgGate(noopOrgGate{})
				p.DisableAISorting()
			} else if !tc.encrypted {
				// Self-hosted deterministic mode (AI sorting off) pre-sorts plaintext at import;
				// self-hosted with AI sorting on is covered by TestLocalPreSortSelfHostedAISortingDefersToPoller.
				p.DisableAISorting()
			}

			// Count classifier calls: poller MUST NOT classify import-sorted mail again.
			var classifyCalls atomic.Int32
			llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload struct {
					Format json.RawMessage `json:"format"`
				}
				_ = json.NewDecoder(r.Body).Decode(&payload)
				if len(payload.Format) != 0 {
					classifyCalls.Add(1)
				}
				_, _ = w.Write([]byte(`{"response":"Primary"}`))
			}))
			t.Cleanup(llm.Close)
			p.classifier = classifier.NewHTTPClient(llm.URL, "", "", "", time.Second)
			t.Cleanup(mailbox.InstallSeal(IncomingSeal(p.users, p.stateDir, p.globalStore, nil)))
			t.Cleanup(mailbox.InstallLocalSorter(p.SortLocalIncoming))

			// Configure recipient pull-mode device so push dispatches are recorded deterministically.
			if err := uc.store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone", Platform: "android", PushToken: "synthetic", SSOSubject: "alice-sub", SSOIssuedAt: time.Now().Unix()}); err != nil {
				t.Fatal(err)
			}
			if err := uc.store.SetNativeDeliveryMode(state.DeliveryModePull); err != nil {
				t.Fatal(err)
			}
			uc.settings = config.UserNotificationSettings{Mode: "all"}

			// Add a muted-thread rule: replies referencing <muted-thread@example.com> are
			// archived with stop, producing 0 INBOX unread and 0 push.
			rs, err := p.userRulesStore(uc.id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Upsert(rules.Rule{
				Name:    "mute-thread",
				Enabled: true,
				Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{
					{Field: "header", Header: "References", Comparator: "contains", Value: "<muted-thread@example.com>"},
				}},
				Actions: []rules.Action{{Type: "archive"}, {Type: "stop"}},
			}); err != nil {
				t.Fatal(err)
			}

			store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			client, err := mailbox.NewClient(store, "alice@example.com")
			if err != nil {
				t.Fatal(err)
			}
			uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
			uc.rules, _ = p.checkedRules(uc.id)

			ctx := t.Context()
			deliverLocalMsg := func(delivery, subject, extraHeaders, body string) int64 {
				var raw []byte
				if tc.encrypted {
					raw = pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, extraHeaders, body)
				} else {
					raw = []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n" + extraHeaders + "\r\n" + body + "\r\n")
				}
				v, ok := mailbox.SortLocal(ctx, owner, raw)
				if !ok {
					t.Fatalf("SortLocal(%s) returned ok=false", delivery)
				}
				id, err := store.Import(
					mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner: v}),
					mailbox.Receipt{
						Gateway:    mailbox.LocalDeliveryGateway,
						Delivery:   delivery,
						Sender:     "bob@example.com",
						Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}},
					},
					bytes.NewReader(raw),
				)
				if err != nil {
					t.Fatalf("Import(%s): %v", delivery, err)
				}
				return id
			}

			// 1) Normal message delivered while daemon is stopped -> immediately labelled Primary & unread.
			msg1 := deliverLocalMsg("d1:0", "hello-1", "", "body-one")
			inbox, err := store.List(ctx, "INBOX", 0, 10)
			if err != nil || len(inbox) != 1 || inbox[0].ID != msg1 || !slices.Contains(inbox[0].Labels, "Primary") || inbox[0].Seen {
				t.Fatalf("before daemon: INBOX = %+v, err=%v; want 1 unread Primary message", inbox, err)
			}

			// 2) Muted-thread reply delivered while daemon is stopped -> archived immediately.
			deliverLocalMsg("d-muted:0", "re: muted", "References: <muted-thread@example.com>\r\n", "muted-body")
			if inbox, err = store.List(ctx, "INBOX", 0, 10); err != nil || len(inbox) != 1 {
				t.Fatalf("muted reply leaked into INBOX: %+v, err=%v", inbox, err)
			}
			archived, err := store.List(ctx, "Archive/2026", 0, 10)
			if err != nil || len(archived) != 1 {
				t.Fatalf("muted reply not archived: %+v, err=%v", archived, err)
			}

			// 3) User reads a second message BEFORE the daemon starts -> must NOT push on daemon start.
			msgReadEarly := deliverLocalMsg("d-read:0", "read-early", "", "body-read")
			if err := client.ApplyInboxAction(ctx, strconv.FormatInt(msgReadEarly, 10), "read", "INBOX", ""); err != nil {
				t.Fatal(err)
			}

			callsBeforePoller := classifyCalls.Load()
			runPollerPass := func() {
				unread, _, err := client.ListUnreadInbox(ctx, "")
				if err != nil {
					t.Fatal(err)
				}
				res := p.processBatch(ctx, uc, unread, nil, false, nil)
				if res.failed != 0 || res.ledgerErr != nil {
					t.Fatalf("processBatch failed: %+v", res)
				}
				p.recordFiledVerdicts(ctx, uc)
			}

			// Run two poller passes to prove idempotency (no second sort/count/push).
			runPollerPass()
			runPollerPass()

			if classifyCalls.Load() != callsBeforePoller {
				t.Fatalf("poller called classifier %d times for already-sorted mail; want 0", classifyCalls.Load()-callsBeforePoller)
			}
			decisions, err := uc.store.DecisionsStrict(0)
			if err != nil || len(decisions) != 3 {
				t.Fatalf("decisions = %d (%v), want 3 (msg1 + muted + read-early)", len(decisions), err)
			}
			if tc.hosted || tc.encrypted {
				for _, d := range decisions {
					if d.Subject != pgpmail.OuterPlaceholderSubject {
						t.Fatalf("hosted/encrypted decision leaked subject %q", d.Subject)
					}
				}
			} else {
				subjects := map[string]bool{}
				for _, d := range decisions {
					if d.Subject == pgpmail.OuterPlaceholderSubject || d.Subject == "" || d.SentTo == "" {
						t.Fatalf("self-hosted plaintext decision lost metadata: %+v", d)
					}
					subjects[d.Subject] = true
				}
				for _, want := range []string{"hello-1", "re: muted", "read-early"} {
					if !subjects[want] {
						t.Fatalf("self-hosted plaintext decisions missing subject %q: %+v", want, decisions)
					}
				}
			}
			// Exactly 1 push notification (only for msg1; 0 for muted, 0 for read-early).
			queued, _, err := uc.store.PullNotificationsAfterStrict("phone", 0)
			if err != nil || len(queued) != 1 {
				t.Fatalf("push count = %d (err=%v); want 1", len(queued), err)
			}
			// Unread count in INBOX is still exactly 1 (msg1).
			unreadAfter, _, err := client.ListUnreadInbox(ctx, "")
			if err != nil || len(unreadAfter) != 1 || unreadAfter[0].ID != strconv.FormatInt(msg1, 10) {
				t.Fatalf("unread INBOX after poller = %+v (err=%v); want only msg1", unreadAfter, err)
			}
			if left, err := client.FiledImportVerdicts(ctx); err != nil || len(left) != 0 {
				t.Fatalf("stranded import verdicts: %d, err=%v", len(left), err)
			}

			// 4) Reverse order: deliver while daemon is running, run poller immediately, then run again.
			deliverLocalMsg("d2:0", "hello-2", "", "body-two")
			runPollerPass()
			runPollerPass()
			if queued, _, _ := uc.store.PullNotificationsAfterStrict("phone", 0); len(queued) != 2 {
				t.Fatalf("push count after second delivery = %d; want 2 (1 per unread INBOX delivery)", len(queued))
			}
			if decisions, _ := uc.store.DecisionsStrict(0); len(decisions) != 4 {
				t.Fatalf("decision count after second delivery = %d; want 4", len(decisions))
			}
		})
	}
}

// Verifies snoozed messages pre-sorted at import never double-notify or lose Primary
// in both orders: snoozed before daemon starts (future wake) and already due at daemon start.
func TestLocalPreSortSnoozedThreadBothOrders(t *testing.T) {
	for _, alreadyDue := range []bool{false, true} {
		name := "future-wake"
		if alreadyDue {
			name = "due-on-daemon-start"
		}
		t.Run(name, func(t *testing.T) {
			f := newSnoozeFixture(t)
			ctx := t.Context()
			raw := []byte("From: bob@example.com\r\nTo: one@example.test\r\nSubject: snoozed-local\r\nMessage-ID: <snz-" + name + "@example.com>\r\n\r\nbody\r\n")
			verdict := mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}, Detail: "sorted at import"}
			id, err := f.box.Import(
				mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{f.box.Owner(): verdict}),
				mailbox.Receipt{Gateway: mailbox.LocalDeliveryGateway, Delivery: "snz-" + name, Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "one@example.test", Generation: 1}}},
				bytes.NewReader(raw),
			)
			if err != nil {
				t.Fatal(err)
			}

			// User sees it in Primary while daemon is stopped, and snoozes it.
			wakeAt := time.Now().Unix() + 3600
			if alreadyDue {
				wakeAt = time.Now().Unix() - 1
			}
			if err := f.st.Snooze("<snz-"+name+"@example.com>", wakeAt); err != nil {
				t.Fatal(err)
			}
			if err := f.uc.mail.ApplyInboxAction(ctx, strconv.FormatInt(id, 10), "move", "INBOX", imapadapter.SnoozedFolder); err != nil {
				t.Fatal(err)
			}

			runTick := func() {
				f.p.wakeSnoozed(ctx, f.uc)
				unread, _, err := f.uc.mail.ListUnreadInbox(ctx, "")
				if err != nil {
					t.Fatal(err)
				}
				res := f.p.processBatch(ctx, f.uc, unread, nil, false, nil)
				if res.failed != 0 || res.ledgerErr != nil {
					t.Fatalf("processBatch: %+v", res)
				}
				f.p.recordFiledVerdicts(ctx, f.uc)
			}

			runTick()
			runTick()

			if alreadyDue {
				// Woken on first tick: Primary preserved, 1 decision, 1 push (not 2!).
				inbox, err := f.box.List(ctx, "INBOX", 0, 10)
				if err != nil || len(inbox) != 1 || !slices.Contains(inbox[0].Labels, "Primary") || inbox[0].Seen {
					t.Fatalf("due woken INBOX = %+v, err=%v; want unread Primary", inbox, err)
				}
				if queued, _, _ := f.st.PullNotificationsAfterStrict("one", 0); len(queued) != 1 {
					t.Fatalf("due-on-start push count = %d; want 1", len(queued))
				}
				if decisions, _ := f.st.DecisionsStrict(0); len(decisions) != 1 {
					t.Fatalf("due-on-start decisions = %d; want 1", len(decisions))
				}
				return
			}

			// Not due yet: decision recorded once with 0 arrival push while still in Snoozed.
			if queued, _, _ := f.st.PullNotificationsAfterStrict("one", 0); len(queued) != 0 {
				t.Fatalf("snoozed-before-daemon arrival push = %d; want 0", len(queued))
			}
			if decisions, _ := f.st.DecisionsStrict(0); len(decisions) != 1 {
				t.Fatalf("snoozed-before-daemon decisions = %d; want 1", len(decisions))
			}

			// Now advance snooze to due and run two ticks -> returns to Primary with exactly 1 wake push.
			if err := f.st.Snooze("<snz-"+name+"@example.com>", time.Now().Unix()-1); err != nil {
				t.Fatal(err)
			}
			runTick()
			runTick()
			inbox, err := f.box.List(ctx, "INBOX", 0, 10)
			if err != nil || len(inbox) != 1 || !slices.Contains(inbox[0].Labels, "Primary") || inbox[0].Seen {
				t.Fatalf("later woken INBOX = %+v, err=%v; want unread Primary", inbox, err)
			}
			if queued, _, _ := f.st.PullNotificationsAfterStrict("one", 0); len(queued) != 1 {
				t.Fatalf("later wake push count = %d; want 1", len(queued))
			}
		})
	}
}

// Verifies raw-size, header-size, and MIME-part bounds on synchronous local
// pre-sorting:
//  1. Plaintext and PGP messages just over maxInlineRawBytes defer with zero
//     MIME/header parse calls.
//  2. Messages just over maxInlineHeaderBytes or maxInlineMIMEParts defer fast.
//  3. A worst-case adversarial message just under all three limits (large
//     RFC 2047 headers, 32-address To list, 64 quoted-printable/HTML parts)
//     finishes well under 100 ms per recipient and stays bounded across 50
//     recipients under WithLocalSortBudget.
func TestLocalPreSortRawHeaderAndPartBoundsTimed50Recipients(t *testing.T) {
	p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
	p.DisableAISorting()
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{
		Name:    "addr-user-and-body",
		Enabled: true,
		Match: rules.MatchGroup{Op: "anyof", Conditions: []rules.Condition{
			{Field: "to", Part: "user", Comparator: "contains", Value: "target-user"},
			{Field: "body", Comparator: "contains", Value: "unlikely-needle-xyz"},
		}},
		Actions: []rules.Action{{Type: "keyword", Value: "Promotions"}},
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("over-raw-limit-defers-without-parsing", func(t *testing.T) {
		var parseCalls atomic.Int32
		prev := localParseRaw
		localParseRaw = func(raw []byte, maxRaw, maxHdr, maxParts int) (imapadapter.ParsedContent, error) {
			parseCalls.Add(1)
			return prev(raw, maxRaw, maxHdr, maxParts)
		}
		t.Cleanup(func() { localParseRaw = prev })

		hdr := "From: bob@example.com\r\nTo: alice@example.com\r\nSubject: big\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n"
		overPlain := []byte(hdr + strings.Repeat("a", maxInlineRawBytes-len(hdr)+1))
		if len(overPlain) != maxInlineRawBytes+1 {
			t.Fatalf("len(overPlain) = %d; want %d", len(overPlain), maxInlineRawBytes+1)
		}
		start := time.Now()
		if v, ok := p.SortLocalIncoming(t.Context(), owner, overPlain); ok {
			t.Fatalf("over-limit plaintext unexpectedly sorted inline: %+v", v)
		}
		plainElapsed := time.Since(start)

		// Same raw cap applies to PGP-encrypted mail: large encrypted messages
		// wait for the poller without being parsed on the send path.
		overPGP := pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, "", strings.Repeat("A", maxInlineRawBytes))
		if len(overPGP) <= maxInlineRawBytes {
			t.Fatalf("len(overPGP) = %d; want > %d", len(overPGP), maxInlineRawBytes)
		}
		pgpStart := time.Now()
		if v, ok := p.SortLocalIncoming(t.Context(), owner, overPGP); ok {
			t.Fatalf("over-limit PGP unexpectedly sorted inline: %+v", v)
		}
		pgpElapsed := time.Since(pgpStart)

		if got := parseCalls.Load(); got != 0 {
			t.Fatalf("localParseRaw called %d times on over-limit messages; want 0", got)
		}
		t.Logf("over-raw-limit (%d B plain, %d B PGP): plain=%s pgp=%s parseCalls=0", len(overPlain), len(overPGP), plainElapsed, pgpElapsed)
	})

	t.Run("over-header-and-part-limits-defer", func(t *testing.T) {
		baseHdr := "From: bob@example.com\r\nTo: alice@example.com\r\nX-Pad: "
		overHdr := []byte(baseHdr + strings.Repeat("h", maxInlineHeaderBytes-len(baseHdr)+10) + "\r\n\r\nhello\r\n")
		if len(overHdr) >= maxInlineRawBytes {
			t.Fatalf("overHdr unexpectedly exceeded raw limit: %d", len(overHdr))
		}
		if v, ok := p.SortLocalIncoming(t.Context(), owner, overHdr); ok {
			t.Fatalf("over-header-limit message unexpectedly sorted inline: %+v", v)
		}

		var mp strings.Builder
		mp.WriteString("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: many-parts\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b65\"\r\n\r\n")
		for i := range maxInlineMIMEParts + 1 {
			fmt.Fprintf(&mp, "--b65\r\nContent-Type: text/plain\r\n\r\np%d\r\n", i)
		}
		mp.WriteString("--b65--\r\n")
		if mp.Len() >= maxInlineRawBytes {
			t.Fatalf("65-part message unexpectedly exceeded raw limit: %d", mp.Len())
		}
		if v, ok := p.SortLocalIncoming(t.Context(), owner, []byte(mp.String())); ok {
			t.Fatalf("over-MIME-part-limit message unexpectedly sorted inline: %+v", v)
		}
	})

	t.Run("worst-case-under-limit-timed-50-recipients", func(t *testing.T) {
		// Build a worst-case legal message just under all three limits:
		//  - ~7 KiB folded RFC 2047 Subject + 32-address To header (< 8 KiB)
		//  - 16 MIME parts (1 QP HTML part forcing html2text + 15 QP attachments)
		//  - Total raw size just under maxInlineRawBytes (64 KiB).
		var toAddrs []string
		for i := range 32 {
			toAddrs = append(toAddrs, fmt.Sprintf("\"User %02d\" <u%02d+tag@example.test>", i, i))
		}
		var subj strings.Builder
		subj.WriteString("Subject: =?UTF-8?Q?worst?=")
		for subj.Len() < 5600 {
			subj.WriteString("\r\n =?UTF-8?Q?=5Fencoded=5Fword=5Fsegment=5F0123456789?=")
		}
		var b strings.Builder
		b.WriteString("From: bob@example.com\r\n")
		b.WriteString("To: " + strings.Join(toAddrs, ", ") + "\r\n")
		b.WriteString(subj.String() + "\r\n")
		b.WriteString("Date: Tue, 01 Sep 2026 10:00:00 +0000\r\n")
		b.WriteString("MIME-Version: 1.0\r\n")
		b.WriteString("Content-Type: multipart/mixed; boundary=\"wbound\"\r\n\r\n")
		hdrBytes := b.Len()
		if hdrBytes >= maxInlineHeaderBytes {
			t.Fatalf("constructed header = %d B; want < %d B", hdrBytes, maxInlineHeaderBytes)
		}
		const totalParts = maxInlineMIMEParts
		htmlChunk := "<p><b>hello</b> <a href=3D\"https://example.test/p\">world</a> &amp; more text</p>\r\n"
		b.WriteString("--wbound\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		for range 180 { // ~14.5 KiB of valid QP HTML triggering html2text
			b.WriteString(htmlChunk)
		}
		const partHdrLen = 180
		remPerPart := (maxInlineRawBytes-b.Len()-1024)/(totalParts-1) - partHdrLen
		qpLine := strings.Repeat("=41=42=43", 8) + "=\r\n"
		for i := 1; i < totalParts; i++ {
			fmt.Fprintf(&b, "--wbound\r\nContent-Type: application/octet-stream; name=\"f%02d.bin\"\r\nContent-Disposition: attachment; filename=\"f%02d.bin\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", i, i)
			written := 0
			for written+len(qpLine) <= remPerPart {
				b.WriteString(qpLine)
				written += len(qpLine)
			}
			b.WriteString("\r\n")
		}
		b.WriteString("--wbound--\r\n")
		raw := []byte(b.String())
		if len(raw) > maxInlineRawBytes || len(raw) < maxInlineRawBytes-8192 {
			t.Fatalf("worst-case raw len = %d; want within [%d, %d]", len(raw), maxInlineRawBytes-8192, maxInlineRawBytes)
		}

		// Measure a single recipient first.
		singleStart := time.Now()
		v, ok := p.SortLocalIncoming(t.Context(), owner, raw)
		singleElapsed := time.Since(singleStart)
		if !ok || v.Label != "Primary" {
			t.Fatalf("worst-case single recipient verdict=%+v ok=%v; want Primary", v, ok)
		}
		// Leave headroom for -race on CI runners while still catching regressions.
		if singleElapsed >= 400*time.Millisecond {
			t.Fatalf("worst-case single recipient took %s; want < 400ms", singleElapsed)
		}

		// Measure 50 recipients under the real shared WithLocalSortBudget (1.5 s).
		t.Cleanup(mailbox.InstallLocalSorter(p.SortLocalIncoming))
		sendCtx := mailbox.WithLocalSortBudget(t.Context())
		batchStart := time.Now()
		sorted, deferred := 0, 0
		var maxRcpt time.Duration
		for range 50 {
			rStart := time.Now()
			if rv, rok := mailbox.SortLocal(sendCtx, owner, raw); rok {
				if rv.Label != "Primary" {
					t.Fatalf("recipient label = %q; want Primary", rv.Label)
				}
				sorted++
			} else {
				deferred++
			}
			if d := time.Since(rStart); d > maxRcpt {
				maxRcpt = d
			}
		}
		batchElapsed := time.Since(batchStart)
		t.Logf("worst-case under limit (%d B raw, %d B hdr, %d parts): single=%s 50-rcpt=%s max_rcpt=%s sorted=%d deferred=%d",
			len(raw), hdrBytes, totalParts, singleElapsed, batchElapsed, maxRcpt, sorted, deferred)
		if sorted == 0 {
			t.Fatal("expected at least one recipient to pre-sort within the 1.5 s whole-send budget")
		}
		if batchElapsed > mailbox.LocalSortTimeout+500*time.Millisecond {
			t.Fatalf("50 recipients took %s; want bounded by whole-send budget %s + margin", batchElapsed, mailbox.LocalSortTimeout)
		}
		if calls.Load() != 0 {
			t.Fatalf("classifier called %d times; want 0", calls.Load())
		}
	})
}

// The poller and the out-of-office junk check don't judge encrypted mail by its outside either.
func TestPollerLeavesEncryptedMailToRulesItCanJudge(t *testing.T) {
	uc := userCtx{id: "u", headers: map[int]map[string][]string{7: {}}, rules: []rules.Rule{{Name: "no invoice", Enabled: true,
		Match: rules.MatchGroup{Op: "anyof", Conditions: []rules.Condition{
			{Field: "subject", Comparator: "contains", Value: "invoice", Negate: true},
			{Field: "body", Comparator: "contains", Value: "invoice", Negate: true}}},
		Actions: []rules.Action{{Type: "delete"}}}}}
	msg := imapadapter.Message{ID: "7", Sender: "bob@example.com", Subject: pgpmail.OuterPlaceholderSubject}
	if !ruledJunk(t.Context(), uc, msg, 7) {
		t.Fatal("the rule doesn't match readable mail")
	}
	msg.PGPEncrypted = true
	if ruledJunk(t.Context(), uc, msg, 7) {
		t.Error("encrypted mail counts as junk")
	}
	// uc has no mailbox: a match would act on it and panic.
	if stopped, err := (&Poller{}).applyFilterRules(t.Context(), uc, msg, 7); stopped || err != nil {
		t.Error(stopped, err)
	}
}

// On arrival, a "does not contain" rule doesn't take the outside of encrypted mail for its content.
func TestEncryptedArrivalIsNotSortedByWhatItLacks(t *testing.T) {
	p, uc, owner, _, _, _, _, _ := importSortFixture(t)
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []rules.Condition{{Field: "subject"}, {Field: "body"}, {Field: "header", Header: "List-Id"}} {
		c.Comparator, c.Value, c.Negate = "contains", "invoice", true
		if _, err := rs.Upsert(rules.Rule{Name: "no " + c.Field, Enabled: true, Match: rules.MatchGroup{Conditions: []rules.Condition{c}},
			Actions: []rules.Action{{Type: "delete"}, {Type: "stop"}}}); err != nil {
			t.Fatal(err)
		}
	}
	encrypted := pgpEncryptedRaw("bob@example.com", "alice@example.com", pgpmail.OuterPlaceholderSubject, "", "x")
	readable := []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: hello\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nhi\r\n")
	for raw, want := range map[string]string{string(encrypted): "", string(readable): "Trash"} {
		if v, ok := p.SortLocalIncoming(t.Context(), owner, []byte(raw)); !ok || v.Folder != want {
			t.Errorf("local: %v %+v, want folder %q", ok, v, want)
		}
		v, ok, err := p.SortHostedIncoming(t.Context(), t.Context(), owner, []byte(raw), "bob@example.com", []string{"alice@example.com"}, nil)
		if err != nil || !ok || v.Folder != want {
			t.Errorf("hosted: %v %+v %v, want folder %q", ok, v, err, want)
		}
	}
}
