package processor

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net/mail"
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
	v, ok, _ := p.sortIncoming(ctx, owner, raw, false, nil)
	return v, ok
}

// SortForwardCandidate runs only a conclusive local rules/labeling decision.
// The SMTP receiver must not start extra classifier requests on the DATA path.
func (p *Poller) SortForwardCandidate(ctx context.Context, owner mailbox.Owner, raw []byte) (mailbox.Verdict, bool) {
	v, ok, _ := p.sortIncoming(ctx, owner, raw, true, nil)
	return v, ok && v.ForwardClean
}

type hostedSort struct {
	optional  context.Context
	autoReply func(context.Context, users.User, userCtx, mail.Header) string
}

func (p *Poller) sortIncoming(ctx context.Context, owner mailbox.Owner, raw []byte, forward bool, hosted *hostedSort) (mailbox.Verdict, bool, error) {
	if hosted == nil && p.globalStore != nil && p.globalStore.IncomingEncryptionOff() {
		return mailbox.Verdict{}, false, nil
	}
	u, err := p.users.GetBySSOSubIssuer(owner.Issuer, owner.Subject)
	if err != nil {
		return mailbox.Verdict{}, false, err
	}
	if hosted == nil && usableIncomingKey(u) != nil {
		return mailbox.Verdict{}, false, nil
	}
	parsed, err := imapadapter.ParseRawContent(raw)
	if err != nil || parsed.Content.PGPEncrypted {
		return mailbox.Verdict{}, false, nil // malformed, too large or already encrypted: as today
	}
	head, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return mailbox.Verdict{}, false, nil
	}
	uc, rulesComplete, err := p.importSortContext(u.ID, forward || hosted != nil)
	if err != nil {
		if hosted == nil {
			p.log.Error("import sorting skipped; the poller files this message", "user_id", u.ID, "error", err.Error())
		}
		return mailbox.Verdict{}, false, err
	}
	uc.receiptOnly = hosted != nil
	ctx, cancel := context.WithTimeout(ctx, perMessageTimeout)
	defer cancel()
	o := imapadapter.OverviewFromHeaders(0, head.Header)
	msg := imapadapter.Message{ID: "import", Subject: o.Subject, Sender: o.Sender, SentTo: o.SentTo, CC: o.CC, BCC: o.BCC, Body: parsed.Text, BodyHTML: parsed.HTML, HasAttachments: parsed.Content.HasAttachments}
	uc.headers = map[int]map[string][]string{0: head.Header}
	outcome := rules.Evaluate(ctx, rules.EvalInput{MessageID: msg.ID, From: msg.Sender, To: msg.SentTo, CC: msg.CC, BCC: msg.BCC, Subject: msg.Subject, Body: msg.Body, Folder: "INBOX", Headers: uc.headers[0]}, uc.rules)
	if hosted != nil {
		if err := ctx.Err(); err != nil {
			return mailbox.Verdict{}, false, err
		}
		if !rulesComplete {
			return mailbox.Verdict{}, false, errors.New("hosted receive could not read all mailbox rules")
		}
	}
	v := mailbox.Verdict{Detail: "sorted at import, then encrypted", Hosted: hosted != nil}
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
		decisionCtx := ctx
		if hosted != nil {
			decisionCtx = hosted.optional
		}
		label, detail, decided := disabledLabelingFallback(uc.allowlist), "sorting time budget reached", false
		var err error
		if hosted == nil || decisionCtx.Err() == nil {
			label, detail, decided, err = p.chooseLabel(decisionCtx, uc, msg, 0, p.classifier.OnMachine(), "sorted at import, then encrypted")
		}
		switch {
		case errors.Is(err, errIncomingRateLimited):
			label, detail = disabledLabelingFallback(uc.allowlist), "classifier rate limit reached; sorted at import, then encrypted"
		case err != nil:
			if hosted == nil {
				p.log.Error("import classification failed; fallback label applied", "user_id", u.ID, "error", err.Error())
			} else {
				p.log.Error("edge classification failed; fallback label applied", "user_id", u.ID)
			}
			label, detail = disabledLabelingFallback(uc.allowlist), "classifier unavailable; sorted at import, then encrypted"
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
	for _, l := range labels {
		v.Labels = append(v.Labels, l)
	}
	clean := rulesComplete && ctx.Err() == nil && !parsed.MIMEWarnings &&
		!forbiddenForwardMIME(head.Header, parsed) && !unsafeForwardLabel(v.Folder) && !unsafeForwardLabel(v.Label) &&
		scanForAppImpersonation(msg.Subject, msg.Body, msg.BodyHTML).Reason == ""
	for _, label := range v.Labels {
		clean = clean && !unsafeForwardLabel(label)
	}
	if hosted != nil {
		if clean && !discard && hosted.optional.Err() == nil {
			v.AutoReplyPeriod = hosted.autoReply(hosted.optional, u, uc, head.Header)
		}
	} else {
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

// importSortContext loads what sorting one message needs, and nothing that touches the
// mailbox: settings, runnable rules, known senders and the embedding head.
func (p *Poller) importSortContext(userID string, readOnly bool) (userCtx, bool, error) {
	primary, err := p.userStore(userID)
	if err != nil {
		return userCtx{}, false, err
	}
	var settings config.UserSettings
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
	activeRules, rulesComplete := p.checkedRules(userID)
	uc := userCtx{id: userID, store: primary, primary: primary, autoLabelEnabled: settings.Labels.AutoApplyEnabled && !p.aiSortingDisabled, ruleSort: settings.Labels.AutoApplyEnabled && p.aiSortingDisabled,
		allowlist: settings.Labels.Allowlist, keywordMappings: settings.Labels.KeywordMappings, rules: activeRules, guesses: map[string]sortGuess{}}
	if b, err := vol.OpenDocument(p.userTuningPath(userID)).Read(); err == nil {
		uc.tuning = strings.TrimSpace(string(b))
	}
	if cs, err := p.userContactsStore(userID); err == nil {
		uc.knownSenders, _ = knownSenders(cs)
	}
	uc.head = p.userHead(userID, primary, settings.Labels)
	return uc, rulesComplete, nil
}

// recordImportVerdict records the decision for a message sorted at import (its rules,
// folder, flags and labels were applied in its storing transaction) and drops the row.
func (p *Poller) recordImportVerdict(ctx context.Context, uc userCtx, mail importVerdicts, v mailbox.ImportVerdict, notify bool) error {
	msg := imapadapter.Message{ID: strconv.FormatInt(v.ID, 10), Sender: v.Sender, Subject: pgpmail.OuterPlaceholderSubject, PGPEncrypted: true, Keywords: v.Labels}
	d := state.Decision{MessageID: msg.ID, Sender: v.Sender, Subject: pgpmail.OuterPlaceholderSubject, Label: v.Label, Status: "applied", Detail: v.Detail}
	record := uc.record
	if notify { // the decision and its pending notification commit together, then it is sent
		record = func(d state.Decision) error { return p.recordNotifying(uc, d, msg, v.Label, v.Labels) }
	}
	if err := record(d); err != nil {
		return &retryableErr{err: err}
	}
	return mail.ClearImportVerdict(ctx, v.ID)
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
		if err := p.recordImportVerdict(ctx, uc, mail, v, false); err != nil {
			p.log.Error("cannot record import verdict", "user_id", uc.id, "error", err.Error())
			return err
		}
	}
	return nil
}
