package processor

import (
	"context"
	"errors"
	"mime"
	"net/mail"
	"slices"
	"strconv"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// SortIncoming is the import sorter (mailbox.Sorter) for received mail the seal will
// encrypt (owner decision 3; E2E_PGP.md, "Rules and sorting at import"): the owner's
// rules, the contact and embedding presort and the classifier read the plaintext here,
// in memory. The classifier is asked only when it runs on this machine. Only results
// are returned and nothing is stored: no embedding, no snippet. ok is false when the
// mail will stay plaintext or the owner cannot be loaded; the poller sorts it then.
func (p *Poller) SortIncoming(ctx context.Context, owner mailbox.Owner, raw []byte) (mailbox.Verdict, bool) {
	v, ok, _ := p.sortIncoming(ctx, owner, raw, false, false, nil)
	return v, ok
}

// SortLocalIncoming is the import sorter for same-cell native-to-native deliveries
// (both hosted multi-tenant and self-hosted single-tenant, keyed, keyless, and
// already-encrypted). Runs only deterministic rules and the fallback label — never
// a classifier or embedding call; messages that would need AI classification are
// left unlabelled (ok=false) for the poller. Any fault or cancelled context returns
// ok=false so delivery stores the message unlabelled for the poller.
func (p *Poller) SortLocalIncoming(ctx context.Context, owner mailbox.Owner, raw []byte) (mailbox.Verdict, bool) {
	if ctx.Err() != nil {
		return mailbox.Verdict{}, false
	}
	p.reloadConfigIfChanged(ctx)
	v, ok, _ := p.sortIncoming(ctx, owner, raw, false, true, nil)
	return v, ok
}

// SortForwardCandidate runs only a conclusive local rules/labeling decision.
// The SMTP receiver must not start extra classifier requests on the DATA path.
func (p *Poller) SortForwardCandidate(ctx context.Context, owner mailbox.Owner, raw []byte) (mailbox.Verdict, bool) {
	v, ok, _ := p.sortIncoming(ctx, owner, raw, true, false, nil)
	return v, ok && v.ForwardClean
}

type hostedSort struct {
	optional  context.Context
	autoReply func(context.Context, users.User, userCtx, mail.Header) string
}

func (p *Poller) sortIncoming(ctx context.Context, owner mailbox.Owner, raw []byte, forward, local bool, hosted *hostedSort) (mailbox.Verdict, bool, error) {
	if err := ctx.Err(); err != nil {
		return mailbox.Verdict{}, false, err
	}
	if local && len(raw) > maxInlineRawBytes {
		return mailbox.Verdict{}, false, nil
	}
	if hosted == nil && !local && p.globalStore != nil && p.globalStore.IncomingEncryptionOff() {
		return mailbox.Verdict{}, false, nil
	}
	u, err := mailboxOwner(ctx, p.users, p.lifecycleStore(), owner)
	if err != nil {
		return mailbox.Verdict{}, false, err
	}
	if hosted == nil && !local && usableIncomingKey(u) != nil {
		return mailbox.Verdict{}, false, nil
	}
	// Mail a paused person's mailbox keeps readable is the poller's to sort once they are
	// back. What is sealed now can't be read then, so it is sorted here as always.
	if u.Paused && usableIncomingKey(u) != nil {
		return mailbox.Verdict{}, false, nil
	}
	if err := ctx.Err(); err != nil {
		return mailbox.Verdict{}, false, err
	}
	var parsed imapadapter.ParsedContent
	if local {
		parsed, err = localParseRaw(raw, maxInlineRawBytes, maxInlineHeaderBytes, maxInlineMIMEParts)
	} else {
		turn, ended := mailbox.ParseTurn(ctx, len(raw))
		if ended != nil {
			return mailbox.Verdict{}, false, ended
		}
		parsed, err = imapadapter.ParseRawContent(raw)
		turn()
	}
	if err != nil {
		return mailbox.Verdict{}, false, nil // malformed, too large, or exceeds inline parse limits: defer to poller
	}
	// Confirm a valid RFC 3156 PGP/MIME envelope (root header, no readable body,
	// and armored ciphertext payload) before switching to header-only sorting.
	// Confirmed encrypted mail uses only the outer headers the server already sees:
	// no body access, no new logging, and no content-based classification.
	header := parsed.Header
	o := parsed.Overview
	encrypted := parsed.Content.PGPEncrypted
	if encrypted {
		if hosted == nil && !local {
			return mailbox.Verdict{}, false, nil // single-tenant receiving leaves encrypted mail to the poller
		}
		parsed = imapadapter.ParsedContent{}
	}
	msg := imapadapter.Message{ID: "import", Subject: o.Subject, Sender: o.Sender, SentTo: o.SentTo, CC: o.CC, BCC: o.BCC, PGPEncrypted: encrypted}
	if !encrypted {
		msg.Body = parsed.Text
		msg.BodyHTML = parsed.HTML
		msg.HasAttachments = parsed.Content.HasAttachments
	}
	if local && !encrypted {
		// Defer oversized or system-notice/app-impersonation matches to the
		// poller's scan-before-rules path so warning keywords and audit
		// decisions are applied before any archive/move/read rule runs.
		if len(msg.Subject)+len(msg.Body)+len(msg.BodyHTML) > maxInlinePhishScanBytes ||
			scanForAppImpersonation(msg.Subject, msg.Body, msg.BodyHTML).Reason != "" {
			return mailbox.Verdict{}, false, nil
		}
	}
	evalInput := rules.EvalInput{MessageID: msg.ID, From: msg.Sender, To: msg.SentTo, CC: msg.CC, BCC: msg.BCC, Subject: msg.Subject, Body: msg.Body, Folder: "INBOX", Headers: header, Encrypted: encrypted}
	uc, rulesComplete, err := p.importSortContext(ctx, u.ID, forward || hosted != nil || local, local, evalInput)
	if err != nil {
		if errors.Is(err, errInlineRuleBudget) {
			return mailbox.Verdict{}, false, nil
		}
		if hosted == nil && !local {
			p.log.Error("import sorting skipped; the poller files this message", "user_id", u.ID, "error", err.Error())
		}
		return mailbox.Verdict{}, false, err
	}
	uc.receiptOnly = hosted != nil || local
	ctx, cancel := context.WithTimeout(ctx, perMessageTimeout)
	defer cancel()
	uc.headers = map[int]map[string][]string{0: header}
	outcome := rules.Evaluate(ctx, evalInput, uc.rules)
	if err := ctx.Err(); err != nil {
		return mailbox.Verdict{}, false, err
	}
	if (hosted != nil || local) && !rulesComplete {
		return mailbox.Verdict{}, false, errors.New("could not read all mailbox rules")
	}
	importWhat := "sorted at import, then encrypted"
	if encrypted {
		importWhat = "message is encrypted; sorted at import"
	} else if local && usableIncomingKey(u) != nil {
		importWhat = "sorted at import"
	}
	v := mailbox.Verdict{
		Detail:    importWhat,
		Hosted:    hosted != nil || (local && p.orgGate != nil),
		Plaintext: !encrypted && hosted == nil && p.orgGate == nil,
	}
	if forward && !outcome.Stopped && uc.autoLabelEnabled {
		return mailbox.Verdict{}, false, nil
	}
	classified, discard := outcome.Stopped, false
	labels := map[string]string{}
	for _, a := range outcome.Applied {
		value := strings.TrimSpace(a.Value)
		switch strings.ToLower(strings.TrimSpace(a.Type)) {
		case "keyword", "unkeyword":
			if imapadapter.ValidateKeyword(value) != nil {
				continue
			}
			if strings.EqualFold(a.Type, "keyword") {
				labels[strings.ToLower(value)] = value
			} else {
				delete(labels, strings.ToLower(value))
			}
		case "redirect":
			if forward && v.ForwardRedirect == "" {
				v.ForwardRedirect = value
			}
		case "read":
			v.Seen = true
		case "move":
			if imapadapter.ValidateMailboxName(value) == nil {
				v.Folder = value
			}
		case "archive":
			v.Folder = "Archive"
		case "spam":
			v.Folder, discard = "Junk", true
		case "delete":
			v.Folder, discard = "Trash", true
		}
	}
	if len(outcome.Matched) > 0 {
		v.Detail = "rule(s) applied at import: " + strings.Join(outcome.Matched, ", ")
	}
	if !outcome.Stopped {
		if local && !encrypted && uc.autoLabelEnabled {
			// Self-hosted with AI sorting on: never call the classifier on the send path
			// and never commit a fallback label in its place; leave it for the poller.
			return mailbox.Verdict{}, false, nil
		}
		if encrypted || local {
			// Match Poller.handleMessage/tagWithFallbackLabel: keep any allowlisted label
			// a rule already applied, otherwise apply deterministic ruleLabel (plaintext
			// only) or the owner's fallback label without calling the classifier.
			have := make([]string, 0, len(labels))
			for _, l := range labels {
				have = append(have, l)
			}
			label := existingLabel(have, uc.allowlist, uc.keywordMappings)
			if label == "" && !encrypted {
				label = ruleLabel(uc, msg, 0)
			}
			if label == "" {
				label = disabledLabelingFallback(uc.allowlist)
			}
			v.Label = label
			detail := importWhat
			if len(outcome.Matched) > 0 {
				detail = v.Detail + "; " + detail
			}
			v.Detail = detail
			for _, k := range keywordsForSelectedLabel(label, uc.keywordMappings) {
				if imapadapter.ValidateKeyword(k) == nil {
					labels[strings.ToLower(k)] = k
				}
			}
		} else {
			decisionCtx := ctx
			if hosted != nil {
				decisionCtx = hosted.optional
			}
			label, detail, decided := disabledLabelingFallback(uc.allowlist), "sorting time budget reached", false
			var err error
			if hosted == nil || decisionCtx.Err() == nil {
				label, detail, decided, err = p.chooseLabel(decisionCtx, uc, msg, 0, p.classifier.OnMachine(), importWhat)
			}
			switch {
			case errors.Is(err, errIncomingRateLimited):
				label, detail = disabledLabelingFallback(uc.allowlist), "classifier rate limit reached; "+importWhat
			case err != nil:
				if hosted == nil {
					p.log.Error("import classification failed; fallback label applied", "user_id", u.ID, "error", err.Error())
				} else {
					p.log.Error("edge classification failed; fallback label applied", "user_id", u.ID)
				}
				label, detail = disabledLabelingFallback(uc.allowlist), "classifier unavailable; "+importWhat
			}
			classified = decided
			v.Label = label
			if len(outcome.Matched) > 0 {
				detail = v.Detail + "; " + detail
			}
			v.Detail = detail
			for _, k := range keywordsForSelectedLabel(label, uc.keywordMappings) {
				if imapadapter.ValidateKeyword(k) == nil {
					labels[strings.ToLower(k)] = k
				}
			}
		}
	}
	for _, l := range labels {
		v.Labels = append(v.Labels, l)
	}
	slices.Sort(v.Labels)
	if encrypted || local {
		return v, true, nil
	}
	clean := rulesComplete && ctx.Err() == nil && !parsed.MIMEWarnings &&
		!forbiddenForwardMIME(header, parsed) && !unsafeForwardLabel(v.Folder) && !unsafeForwardLabel(v.Label) &&
		scanForAppImpersonation(msg.Subject, msg.Body, msg.BodyHTML).Reason == ""
	for _, label := range v.Labels {
		clean = clean && !unsafeForwardLabel(label)
	}
	if hosted != nil {
		if clean && !discard && hosted.optional.Err() == nil {
			v.AutoReplyPeriod = hosted.autoReply(hosted.optional, u, uc, header)
		}
	} else if !local {
		v.ForwardClean = clean && classified
	}
	return v, true, nil
}

func unsafeForwardLabel(label string) bool {
	switch strings.ToLower(strings.TrimPrefix(strings.TrimSpace(label), "$")) {
	case "junk", "spam", "trash", "phishing":
		return true
	}
	return false
}

func forbiddenForwardMIME(header mail.Header, parsed imapadapter.ParsedContent) bool {
	from, err := header.AddressList("From")
	if err != nil || len(from) != 1 || len(header["From"]) != 1 || len(header["Content-Type"]) > 1 {
		return true
	}
	if value := header.Get("Content-Type"); value != "" {
		media, _, err := mime.ParseMediaType(value)
		if err != nil || unsafeForwardMediaType(media) {
			return true
		}
	}
	for _, attachment := range parsed.Attachments {
		if unsafeForwardMediaType(attachment.MimeType) {
			return true
		}
	}
	return strings.Contains(parsed.Text, "-----BEGIN PGP MESSAGE-----") || strings.Contains(parsed.HTML, "-----BEGIN PGP MESSAGE-----")
}

func unsafeForwardMediaType(media string) bool {
	switch strings.ToLower(media) {
	case "application/pkcs7-mime", "application/x-pkcs7-mime", "application/pgp-encrypted", "multipart/encrypted":
		return true
	}
	return false
}

const (
	// Raw-byte, header-block, and MIME-part limits enforced BEFORE or early
	// during MIME parsing on the synchronous local pre-sort path. Applies
	// identically to plaintext and PGP-encrypted messages so large or
	// structurally expensive messages defer immediately to the poller without
	// outliving the 1.5 s whole-send budget. Calibrated from CI worst-case
	// adversarial HTML + quoted-printable + RFC 2047 timings (256 KiB / 32 KiB
	// header / 64 parts took 629 ms under -race; 64 KiB / 8 KiB / 16 parts
	// keeps worst-case single-recipient work well under 100 ms non-race).
	maxInlineRawBytes       = 64 << 10
	maxInlineHeaderBytes    = 8 << 10
	maxInlineMIMEParts      = 16
	maxInlinePhishScanBytes = 2 << 20
)

// localParseRaw is the bounded MIME parser used by synchronous local pre-sorting;
// overridden in tests to assert zero parse calls on oversized messages.
var localParseRaw = imapadapter.ParseRawContentBounded

var errInlineRuleBudget = errors.New("inline rule budget exceeded")

// importSortContext loads what sorting one message needs, and nothing that touches the
// mailbox: settings, runnable rules, known senders and (for non-local paths that may
// classify) the per-user state store, tuning text and embedding head.
func (p *Poller) importSortContext(ctx context.Context, userID string, readOnly, local bool, evalInput rules.EvalInput) (userCtx, bool, error) {
	if err := ctx.Err(); err != nil {
		return userCtx{}, false, err
	}
	var primary *state.Store
	if !local {
		var err error
		primary, err = p.userStore(userID)
		if err != nil {
			return userCtx{}, false, err
		}
	}
	var settings config.UserSettings
	var err error
	if readOnly {
		settings, err = config.LoadUserSettings(p.userSettingsPath(userID))
		config.SeedUserLabels(&settings, p.currentConfig())
		config.SeedDefaultLabels(&settings)
	} else {
		settings, err = config.LoadUserLabelSettings(p.userSettingsPath(userID), p.currentConfig())
	}
	if err != nil {
		return userCtx{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return userCtx{}, false, err
	}
	var (
		activeRules   []rules.Rule
		rulesComplete bool
	)
	if local {
		// Check WithinInlineBudget BEFORE FilterRunnable so over-budget legal
		// regex rule sets defer immediately without compiling hundreds/thousands
		// of patterns on the synchronous send path.
		rulesStore, rerr := p.userRulesStore(userID)
		if rerr != nil {
			return userCtx{}, false, rerr
		}
		rawRules, rerr := rulesStore.List()
		if rerr != nil {
			return userCtx{}, false, rerr
		}
		if !rules.WithinInlineBudget(evalInput, rawRules) {
			return userCtx{}, false, errInlineRuleBudget
		}
		var rejected []string
		activeRules, rejected = rules.FilterRunnable(rawRules)
		rulesComplete = len(rejected) == 0
	} else {
		activeRules, rulesComplete = p.checkedRules(userID)
	}
	uc := userCtx{id: userID, store: primary, primary: primary, autoLabelEnabled: settings.Labels.AutoApplyEnabled && !p.aiSortingDisabled, ruleSort: settings.Labels.AutoApplyEnabled && p.aiSortingDisabled,
		allowlist: settings.Labels.Allowlist, keywordMappings: settings.Labels.KeywordMappings, rules: activeRules, guesses: map[string]sortGuess{}}
	if !local {
		if b, err := vol.OpenDocument(p.userTuningPath(userID)).Read(); err == nil {
			uc.tuning = strings.TrimSpace(string(b))
		}
	}
	if ctx.Err() == nil && (!local || uc.ruleSort) {
		if cs, err := p.userContactsStore(userID); err == nil {
			uc.knownSenders, _ = knownSenders(cs)
		}
	}
	if !local {
		uc.head = p.userHead(userID, primary, settings.Labels)
	}
	return uc, rulesComplete, nil
}

// recordImportVerdict records the decision for a message sorted at import (its rules,
// folder, flags and labels were applied in its storing transaction) and drops the row.
// Encrypted and hosted messages always record the placeholder subject and PGPEncrypted=true
// so cleartext subjects never leak into state or push payloads; self-hosted plaintext mail
// preserves the original envelope subject and encryption flag.
func (p *Poller) recordImportVerdict(ctx context.Context, uc userCtx, mail importVerdicts, v mailbox.ImportVerdict, orig *imapadapter.Message, notify bool) error {
	subject := pgpmail.OuterPlaceholderSubject
	sentTo := ""
	pgpEncrypted := true
	if p.orgGate == nil {
		if orig != nil {
			if !orig.PGPEncrypted {
				subject = orig.Subject
				sentTo = orig.SentTo
				pgpEncrypted = false
			}
		} else if !v.PGPEncrypted {
			subject = v.Subject
			sentTo = v.SentTo
			pgpEncrypted = false
		}
	}
	msg := imapadapter.Message{ID: strconv.FormatInt(v.ID, 10), Sender: v.Sender, SentTo: sentTo, Subject: subject, PGPEncrypted: pgpEncrypted, Keywords: v.Labels}
	d := state.Decision{MessageID: msg.ID, Sender: v.Sender, SentTo: sentTo, Subject: subject, Label: v.Label, Status: "applied", Detail: v.Detail}
	record := uc.record
	if notify { // the decision and its pending notification commit together, then it is sent
		record = func(d state.Decision) error { return p.recordNotifying(uc, d, msg, v.Label, v.Labels) }
	}
	if err := record(d); err != nil {
		return &retryableErr{err: err}
	}
	// Recorded and notified: failing the message now would record it as failed and
	// notify again. A row left behind goes once the message is read or filed
	// (recordFiledVerdicts finds it already recorded).
	if err := mail.ClearImportVerdict(ctx, v.ID); err != nil {
		p.log.Error("cannot clear a recorded import verdict", "user_id", uc.id, "message_id", msg.ID, "error", err.Error())
	}
	return nil
}

// importVerdicts is the native mailbox surface for verdicts recorded at import.
type importVerdicts interface {
	ImportVerdict(context.Context, int64) (mailbox.ImportVerdict, bool, error)
	FiledImportVerdicts(context.Context) ([]mailbox.ImportVerdict, error)
	ClearImportVerdict(context.Context, int64) error
}

// recordFiledVerdicts records verdicts for mail filed out of INBOX or marked read at
// import, which the unread INBOX fetch never reaches. A failure is logged and returned:
// the shared layout's pass then ends unclean (passEnd), so the mailbox stays unsettled
// and is passed again; today's layout retries it next tick.
func (p *Poller) recordFiledVerdicts(ctx context.Context, uc userCtx) error {
	mail, ok := uc.mail.(importVerdicts)
	if !ok {
		return nil
	}
	filed, err := mail.FiledImportVerdicts(ctx)
	if err != nil {
		p.log.Error("cannot list import verdicts", "user_id", uc.id, "error", err.Error())
		return err
	}
	for _, v := range filed {
		if seen, err := uc.store.Seen(strconv.FormatInt(v.ID, 10)); err == nil && seen {
			_ = mail.ClearImportVerdict(ctx, v.ID) // recorded before a crash
			continue
		}
		if err := p.recordImportVerdict(ctx, uc, mail, v, nil, false); err != nil {
			p.log.Error("cannot record import verdict", "user_id", uc.id, "error", err.Error())
			return err
		}
	}
	return nil
}
