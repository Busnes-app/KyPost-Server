package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
)

// maxRulesPerUser bounds how many filter rules one account may accumulate.
// Unlike send-as aliases (each Create sends an unsolicited email to a third
// party), a rule's only cost is the poller's own per-message evaluation
// time, so this is set well above maxSendAsAliasesPerUser (20) — closer to
// a Gmail-style filter allowance — purely as a hygiene backstop against
// unbounded accumulation, not a tight abuse-resistance limit.
const maxRulesPerUser = 100

type rulePayload struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Enabled        bool                `json:"enabled"`
	Order          int                 `json:"order"`
	Scope          rules.RuleScope     `json:"scope"`
	Match          rules.MatchGroup    `json:"match"`
	Actions        []rules.Action      `json:"actions"`
	Rev            int64               `json:"rev"`
	CreatedAt      string              `json:"createdAt"`
	UpdatedAt      string              `json:"updatedAt"`
	GUIEditable    bool                `json:"guiEditable"`
	ForwardConsent *ruleForwardConsent `json:"forwardConsent,omitempty"`
}

// ruleIsGUIEditable reports whether r's Match tree is flat enough for the
// GUI builder: depth 1, i.e. no Condition.Group anywhere. Rules produced by
// hand-edited Sieve can nest arbitrarily deep and are reported as
// script-only.
func ruleIsGUIEditable(r rules.Rule) bool {
	for _, c := range r.Match.Conditions {
		if c.Group != nil {
			return false
		}
	}
	return true
}

func ruleToPayload(r rules.Rule) rulePayload {
	return rulePayload{
		ID:          r.ID,
		Name:        r.Name,
		Enabled:     r.Enabled,
		Order:       r.Order,
		Scope:       r.Scope,
		Match:       r.Match,
		Actions:     r.Actions,
		Rev:         r.Rev,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
		GUIEditable: ruleIsGUIEditable(r),
	}
}

func ruleFromPayload(p rulePayload) rules.Rule {
	return rules.Rule{
		ID:      p.ID,
		Name:    p.Name,
		Enabled: p.Enabled,
		Order:   p.Order,
		Scope:   p.Scope,
		Match:   p.Match,
		Actions: p.Actions,
	}
}

// handleRules serves the caller's rule list and creates new rules.
func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	store, err := s.rulesFor(r)
	if err != nil {
		http.Error(w, "failed to open rules store", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, revision, err := store.Snapshot()
		if err != nil {
			http.Error(w, "failed to read rules", documentStatus(w, err, http.StatusInternalServerError))
			return
		}
		out := make([]rulePayload, 0, len(list))
		for _, rl := range list {
			out = append(out, ruleToPayload(rl))
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": out, "revision": revision})
	case http.MethodPost:
		var payload rulePayload
		if !readRulesChange(r.Body, &payload, func() bool {
			return payload.ForwardConsent != nil || len(rules.RedirectDestinations([]rules.Rule{ruleFromPayload(payload)}, false)) != 0
		}) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(payload.Name)
		if name == "" {
			http.Error(w, "name is required", http.StatusBadRequest)
			return
		}
		existing, err := store.List()
		if err != nil {
			http.Error(w, "failed to read rules", documentStatus(w, err, http.StatusInternalServerError))
			return
		}
		if len(existing) >= maxRulesPerUser {
			http.Error(w, "too many rules for this account", http.StatusBadRequest)
			return
		}
		payload.ID = ""
		payload.Name = name
		if err := rules.ValidateRule(ruleFromPayload(payload)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		created, err := store.Upsert(ruleFromPayload(payload), s.ruleForwardGuard(w, r, payload.ForwardConsent))
		if err != nil {
			writeRuleEditError(w, err, "failed to create rule")
			return
		}
		writeJSON(w, http.StatusOK, ruleToPayload(created))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleRuleByID updates or deletes a single rule.
func (s *Server) handleRuleByID(w http.ResponseWriter, r *http.Request) {
	store, err := s.rulesFor(r)
	if err != nil {
		http.Error(w, "failed to open rules store", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "id is required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut:
		existing, ok, err := store.Get(id)
		if err != nil {
			http.Error(w, "failed to read rules", documentStatus(w, err, http.StatusInternalServerError))
			return
		}
		if !ok {
			http.Error(w, "rule not found", http.StatusNotFound)
			return
		}
		var payload rulePayload
		if !readRulesChange(r.Body, &payload, func() bool {
			return payload.ForwardConsent != nil || len(rules.RedirectDestinations([]rules.Rule{ruleFromPayload(payload)}, false)) != 0
		}) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(payload.Name)
		if name == "" {
			http.Error(w, "name is required", http.StatusBadRequest)
			return
		}
		payload.ID = existing.ID
		payload.Name = name
		// Order and Scope aren't part of the editable payload for this
		// endpoint (Order is managed by /reorder; Scope isn't settable via
		// the GUI editor) — base on existing so a partial update (e.g. a
		// client that only sends name/match/actions) doesn't silently zero
		// them out via Go's int/struct zero values.
		payload.Order = existing.Order
		payload.Scope = existing.Scope
		if err := rules.ValidateRule(ruleFromPayload(payload)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		updated, err := store.Upsert(ruleFromPayload(payload), s.ruleForwardGuard(w, r, payload.ForwardConsent))
		if err != nil {
			writeRuleEditError(w, err, "failed to update rule")
			return
		}
		writeJSON(w, http.StatusOK, ruleToPayload(updated))
	case http.MethodDelete:
		var req struct {
			ForwardConsent *ruleForwardConsent `json:"forwardConsent"`
		}
		if r.ContentLength != 0 && !readRulesChange(r.Body, &req, func() bool { return req.ForwardConsent != nil }) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		removed, err := store.Delete(id, s.ruleForwardGuard(w, r, req.ForwardConsent))
		if err != nil {
			writeRuleEditError(w, err, "failed to delete rule")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleRulesReorder persists a new Order for each named rule ID, in the
// order given.
func (s *Server) handleRulesReorder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	store, err := s.rulesFor(r)
	if err != nil {
		http.Error(w, "failed to open rules store", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	var req struct {
		IDs            []string            `json:"ids"`
		ForwardConsent *ruleForwardConsent `json:"forwardConsent"`
	}
	if !readRulesChange(r.Body, &req, func() bool { return req.ForwardConsent != nil }) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if len(req.IDs) == 0 {
		http.Error(w, "ids is required", http.StatusBadRequest)
		return
	}
	if err := store.Reorder(req.IDs, s.ruleForwardGuard(w, r, req.ForwardConsent)); err != nil {
		writeRuleEditError(w, err, "failed to reorder rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleRuleSieve serves (GET) and accepts (PUT) the Sieve-subset text view
// of one rule. GET compiles Match/Actions to script text; PUT parses script
// text back into Match/Actions, leaving every other field on the rule
// untouched. A parse error is reported as 400 with the parser's message (it
// already includes a line number) so the frontend can show it inline
// without discarding the user's edit.
func (s *Server) handleRuleSieve(w http.ResponseWriter, r *http.Request) {
	store, err := s.rulesFor(r)
	if err != nil {
		http.Error(w, "failed to open rules store", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, ok, err := store.Get(id)
	if err != nil {
		http.Error(w, "failed to read rules", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	if !ok {
		http.Error(w, "rule not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Cache-Control", "no-store")
		if err := s.resolveSieveRedirects(r, &existing, false); err != nil {
			writeRuleEditError(w, err, "failed to read rule destinations")
			return
		}
		script, err := rules.CompileRule(existing)
		if err != nil {
			http.Error(w, "failed to compile rule", documentStatus(w, err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"script": script})
	case http.MethodPut:
		var req struct {
			Script         string              `json:"script"`
			ForwardConsent *ruleForwardConsent `json:"forwardConsent"`
		}
		if !readRulesChange(r.Body, &req, func() bool { return req.ForwardConsent != nil }) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		parsed, err := rules.ParseRuleText(req.Script, existing)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		// The same contract the two JSON write paths enforce. ParseRuleText
		// caps nesting depth but neither leaf count nor action count, and a
		// script well inside the 1 MiB body limit above parses into hundreds of
		// thousands of conditions — each of which recompiles its regex on every
		// message — or into an action list that is one IMAP round trip per
		// entry, inside an evaluation the poller cannot interrupt and holds a
		// single instance-wide semaphore across. Skipping this check here made
		// the caps the other two paths enforce trivially bypassable. The
		// parser's own action grammar covers action TYPES, but not their count,
		// their sizes, or the visibility ordering ValidateRule requires.
		if err := s.resolveSieveRedirects(r, &parsed, true); err != nil {
			writeRuleEditError(w, err, "failed to check rule destinations")
			return
		}
		if err := rules.ValidateRule(parsed); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		updated, err := store.Upsert(parsed, s.ruleForwardGuard(w, r, req.ForwardConsent))
		if err != nil {
			writeRuleEditError(w, err, "failed to save rule")
			return
		}
		writeJSON(w, http.StatusOK, ruleToPayload(updated))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// A rules run keeps the headers its rules ask for until it has applied them: this much of one
// message and of all. A message with more is left unjudged by the rules about headers.
const (
	maxRuleHeader  = 256 << 10
	maxRuleHeaders = 8 << 20
)

// rulesRunResult is the wire response of POST /api/rules/run.
type rulesRunResult struct {
	Scanned     int `json:"scanned"`
	Matched     int `json:"matched"`
	Applied     int `json:"applied"`
	Failed      int `json:"failed"`
	ArrivalOnly int `json:"arrivalOnly,omitempty"`
	// Unjudged counts messages a rule could not be judged on, because they are encrypted, can't
	// be read or have more header than a run keeps. A message that no rule would have matched
	// either way is not read, and is counted only when its subject shows that KyPost encrypted it.
	Unjudged int `json:"unjudged,omitempty"`
}

// handleRulesRun is the manual "run rules now" backfill: it lists the
// target folder's messages live (independent of the poller's
// checkpoint/processed-state machinery — a deliberate re-apply regardless
// of AI-processed status), evaluates every enabled rule against each, and
// applies matched actions. Bodies are fetched only when at least one
// enabled rule has a body-field condition, or for the messages where it makes
// a difference whether they are encrypted.
func (s *Server) handleRulesRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mailClient, err := s.mailFor(r)
	if err != nil {
		if writeMailSourceConflict(w, err) {
			return
		}
		if errors.Is(err, errIMAPNotConfigured) {
			http.Error(w, "imap configuration is required", http.StatusBadRequest)
			return
		}
		http.Error(w, "imap client is not configured", http.StatusServiceUnavailable)
		return
	}
	store, err := s.rulesFor(r)
	if err != nil {
		http.Error(w, "failed to open rules store", documentStatus(w, err, http.StatusInternalServerError))
		return
	}

	var req struct {
		Mailbox string `json:"mailbox"`
		Limit   int    `json:"limit"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && err != io.EOF {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	mailbox := strings.TrimSpace(req.Mailbox)
	if mailbox == "" {
		mailbox = "INBOX"
	}
	limit := req.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}

	all, err := store.List()
	if err != nil {
		// This is the manual "run rules now" backfill, which moves and deletes
		// real messages — it does not run against a list we could not re-read.
		http.Error(w, "failed to read rules", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	// rules.json predates ValidateRule and is a plain file in the user's state
	// directory, so the write boundaries above cannot be the only gate — see
	// FilterRunnable. A rejected rule is skipped, not fatal: one unexecutable
	// rule must not stop the user's other rules from running.
	runnable, rejected := rules.FilterRunnable(all)
	for _, why := range rejected {
		s.logger.Error("skipping unexecutable rule in manual run", "reason", why)
	}
	var activeRules []rules.Rule
	needsBody := false
	for _, rl := range runnable {
		if !rl.Enabled {
			continue
		}
		activeRules = append(activeRules, rl)
		needsBody = needsBody || conditionsUseBody(rl.Match)
	}

	overviews, err := mailClient.ListOverviews(r.Context(), mailbox, limit)
	if err != nil {
		http.Error(w, "failed to list messages", http.StatusBadGateway)
		return
	}

	headers := map[int]map[string][]string{}
	leftOut := map[int]bool{} // messages with more header than a run keeps
	if names := rules.HeaderNames(activeRules); len(names) > 0 && len(overviews) > 0 {
		uids := make([]int, 0, len(overviews))
		for _, ov := range overviews {
			uids = append(uids, ov.UID)
		}
		var kept int
		err = imapadapter.EachHeader(r.Context(), mailClient, mailbox, uids, func(uid int, lines []string) {
			size := 0
			for _, l := range lines {
				size += len(l) + 32
			}
			if size > maxRuleHeader || kept+size > maxRuleHeaders {
				leftOut[uid] = true
				return
			}
			kept += size
			headers[uid] = imapadapter.HeaderMap(lines)
		}, names...)
		if writeOpenBusy(w, err) {
			return
		}
		if err != nil {
			http.Error(w, "failed to fetch message headers", http.StatusBadGateway)
			return
		}
		mailOpened(r.Context(), 0)
	}

	input := func(ov imapadapter.Overview) rules.EvalInput {
		in := rules.EvalInput{
			UID:       ov.UID,
			MessageID: ov.MessageID,
			From:      ov.Sender,
			To:        ov.SentTo,
			CC:        ov.CC,
			BCC:       ov.BCC,
			Subject:   ov.Subject,
			Keywords:  imapadapter.ShownKeywords(ov.Keywords),
			Folder:    mailbox,
			// A UID missing from headers was not fetched (oversized, or past a
			// byte budget): nil keeps its header conditions unevaluable instead
			// of letting "NOT exists" match mail nobody read.
			Headers: headers[ov.UID],
		}
		return in
	}

	// The list doesn't say which messages are encrypted. Each is judged as a readable and as an
	// encrypted one, and only those where that differs are read, in one call and before
	// anything is applied. A rule about the body needs them all. Only what the rules said of a
	// message is kept, so its text is in memory no longer than its turn.
	// ponytail: what doesn't fit into that call's byte limit stays unjudged; read in batches
	// if that turns out to matter.
	var uids []int
	toRead := map[int]imapadapter.Overview{}
	for _, ov := range overviews {
		if r.Context().Err() != nil {
			break // the reading below fails, or the run stops at its first message
		}
		if _, notice := imapadapter.SentMailNotice(mailClient, ov.Keywords); notice {
			continue
		}
		if !needsBody {
			in := input(ov)
			readable := rules.Evaluate(r.Context(), in, activeRules)
			in.Encrypted = true
			encrypted := rules.Evaluate(r.Context(), in, activeRules)
			if slices.Equal(readable.Matched, encrypted.Matched) && slices.Equal(readable.Applied, encrypted.Applied) {
				continue
			}
		}
		uids = append(uids, ov.UID)
		toRead[ov.UID] = ov
	}
	judged := map[int]rules.Outcome{}
	if len(uids) > 0 {
		reader := mailClient
		if imapadapter.MailSourceIdentity(mailClient) == "imap" {
			// Its own way of reading one after the other keeps the connection, which the
			// poller waits for, until the last one is judged. Without that method: all at once.
			reader = struct{ imapadapter.Client }{mailClient}
		}
		unread := false // a rule must not judge a body nobody read
		err := imapadapter.EachBody(r.Context(), reader, mailbox, uids, func(uid int, content imapadapter.MessageContent) bool {
			if unread = content.Unavailable && !content.Lost; unread || r.Context().Err() != nil {
				return false
			}
			in := input(toRead[uid])
			in.Body = content.Body
			in.Encrypted = content.Lost || content.TooLarge || content.ParseError || content.PGPEncrypted || content.PGPEncryptedPayload != ""
			judged[uid] = rules.Evaluate(r.Context(), in, activeRules)
			mailOpened(r.Context(), 0)
			return true
		})
		if writeOpenBusy(w, err) {
			return
		}
		if err != nil || unread {
			http.Error(w, "failed to fetch message bodies", http.StatusBadGateway)
			return
		}
	}

	result := rulesRunResult{Scanned: len(overviews)}
	for _, ov := range overviews {
		// Stop when the caller is gone. Rule evaluation is unbounded CPU the
		// caller sizes — 100 rules of 300 regex conditions against a 100 KiB
		// body measured at 95 s per message, and limit goes to 500, i.e. 11.5
		// minutes of work per request that nothing was watching for. Four
		// concurrent requests hold the whole `cpus 4.0` quota, and the poller
		// shares it: tickSem has capacity 1 instance-wide, so every account's
		// polling stretches behind it.
		if err := r.Context().Err(); err != nil {
			result.Scanned = result.Applied + result.Failed
			break
		}
		if _, notice := imapadapter.SentMailNotice(mailClient, ov.Keywords); notice {
			continue // no rule sorts it on arrival either
		}
		in := input(ov)
		outcome, read := judged[ov.UID]
		if !read {
			// Only what was read is judged by its content. For what nobody asked to read, both
			// answers were the same.
			in.Encrypted = true
			outcome = rules.Evaluate(r.Context(), in, activeRules)
		}
		if _, asked := toRead[ov.UID]; outcome.Unjudged && (asked || leftOut[ov.UID] || ov.Subject == pgpmail.OuterPlaceholderSubject) {
			result.Unjudged++
		}
		if len(outcome.Matched) == 0 {
			continue
		}
		result.Matched++
		var skippedRedirect bool
		for _, a := range outcome.Applied {
			if a.Type == "redirect" {
				skippedRedirect = true
				result.ArrivalOnly++
				break
			}
		}
		actionResults := rules.ApplyOutcome(r.Context(), mailClient, mailbox, in, outcome)
		failed, ranLocal := false, false
		for _, ar := range actionResults {
			ranLocal = ranLocal || ar.Action.Type != "stop" && ar.Action.Type != "redirect"
			if ar.Err != nil {
				failed = true
				break
			}
		}
		if failed {
			result.Failed++
		} else if ranLocal || !skippedRedirect {
			result.Applied++
		}
	}

	writeJSON(w, http.StatusOK, result)
}

// conditionsUseBody reports whether g (or any nested Condition.Group)
// contains a body-field condition, so handleRulesRun reads every message only
// when an active rule needs it.
func conditionsUseBody(g rules.MatchGroup) bool {
	return slices.ContainsFunc(g.Conditions, func(c rules.Condition) bool {
		if c.Group != nil {
			return conditionsUseBody(*c.Group)
		}
		return strings.EqualFold(strings.TrimSpace(c.Field), "body")
	})
}
