// Instance and per-user settings: config, notification preferences, label
// preferences and allowlist, the classifier tuning prompt, and the decision
// audit feed.
package api

import (
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"time"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/redaction"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.cfgMu.RLock()
		cfg := s.cfg
		s.cfgMu.RUnlock()
		// GET is withAuth while PUT is withAdmin, and that asymmetry is
		// load-bearing: non-admin settings surfaces consume this. But the whole
		// document goes out, so a non-admin would learn the exact
		// redaction.patterns regexes stripped from mail before it reaches the
		// model — which tells them precisely which PII shapes SURVIVE
		// redaction. No non-admin surface needs them.
		if ac, ok := authFromContext(r); !ok || ac.Role != users.RoleAdmin {
			cfg.Redaction.Patterns = nil
		}
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		if s.shared != nil {
			s.followConfig() // another replica may have saved since: start from the file
		}
		var next config.Config
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&next); err != nil {
			http.Error(w, "invalid config payload", http.StatusBadRequest)
			return
		}
		s.cfgMu.RLock()
		// VAPID key material is server-owned and json:"-" on the wire;
		// carry it across the round-trip.
		next.Notifications = s.cfg.Notifications
		s.cfgMu.RUnlock()
		// Validate here, not only at process start. Values that fail a boot
		// check were accepted, persisted and echoed back as live, and then took
		// effect as a crash loop or a silently disabled control at the next
		// restart — with the only interface for fixing config.yaml being this
		// same API.
		if _, err := time.LoadLocation(next.Timezone); next.Timezone != "" && err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid timezone: " + err.Error()})
			return
		}
		if _, err := redaction.New(next.Redaction.Patterns); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid redaction pattern: " + err.Error()})
			return
		}
		// Allowlist labels become IMAP keywords verbatim. Mailbox names may
		// contain spaces and keywords may not, and the UI populates this list
		// from discovered mailbox names — so an unvalidated entry here is a
		// per-message stall in the shared poller later.
		for _, label := range next.Labels.Allowlist {
			if err := imapadapter.ValidateKeyword(label); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "label cannot be used as an IMAP keyword: " + err.Error()})
				return
			}
		}
		if next.RateLimits.PerMinute <= 0 || next.RateLimits.PerHour <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "rate limits must be greater than zero"})
			return
		}
		if !next.SendQuota.Valid() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "sending quota limits must be greater than zero"})
			return
		}
		if err := config.Save(s.configPath, next); err != nil {
			http.Error(w, "failed to save config", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.cfgMu.Lock()
		revoked := s.cfg.OutOfOfficeRemote && !next.OutOfOfficeRemote
		s.cfg, s.cfgStamp = next, fileIdentityOf(s.configPath)
		s.cfgMu.Unlock()
		if revoked {
			go s.resyncOOOCalendars()
		}
		if s.onConfigUpdated != nil {
			s.onConfigUpdated(next)
		}
		s.logger.Info("config updated via api")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

// handleNotificationPreferences reads/writes the calling user's delivery
// preferences (mode/keywords), which moved out of the global config.
func (s *Server) handleNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	switch r.Method {
	case http.MethodGet:
		settings, err := config.LoadUserSettings(path)
		if err != nil {
			http.Error(w, "failed to read notification preferences", documentStatus(err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, settings.Notifications)
	case http.MethodPut:
		var prefs config.UserNotificationSettings
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&prefs); err != nil {
			http.Error(w, "invalid preferences payload", http.StatusBadRequest)
			return
		}
		if prefs.Keywords == nil {
			prefs.Keywords = []string{}
		}
		// One locked read-modify-write, not Load+Save: the label handler below
		// writes the same file, and interleaving the two lost whichever section
		// landed first — including the contentPreview privacy opt-out.
		if err := config.UpdateUserSettings(path, func(settings *config.UserSettings) error {
			settings.Notifications = prefs
			return nil
		}); err != nil {
			http.Error(w, "failed to save notification preferences", documentStatus(err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

// handleLabelPreferences reads/writes the calling user's OWN label set: the
// allowlist the classifier may choose from, the keyword expansions, and whether
// it runs at all.
//
// withAuth, not withAdmin, and that is the point — these are this account's
// labels, seeded once from the instance house list and independent of it
// afterwards. The house list itself is still admin-only, on PUT /api/config.
func (s *Server) handleLabelPreferences(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	switch r.Method {
	case http.MethodGet:
		// Seeding read: an account that has never had a list gets the house
		// list here, so the form opens on what its mail is actually being
		// classified against rather than on nothing. AISortingDisabled is the
		// instance-wide override, read-only here and ignored on PUT.
		writeJSON(w, http.StatusOK, struct {
			config.UserLabelSettings
			AISortingDisabled bool `json:"aiSortingDisabled,omitempty"`
		}{s.userLabels(ac.UserID), s.aiDisabled})
	case http.MethodPut:
		var prefs config.UserLabelSettings
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&prefs); err != nil {
			http.Error(w, "invalid preferences payload", http.StatusBadRequest)
			return
		}
		// Allowlist labels become IMAP keywords verbatim. Mailbox names may
		// contain spaces and keywords may not, and the UI populates this list
		// from discovered mailbox names — so an unvalidated entry here is a
		// per-message stall in the shared poller later. This is the same check
		// PUT /api/config applied when the list was global; it has to travel
		// with the field, not stay behind on the admin endpoint.
		for _, label := range prefs.Allowlist {
			if err := imapadapter.ValidateKeyword(label); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "label cannot be used as an IMAP keyword: " + err.Error()})
				return
			}
		}
		for _, keywords := range prefs.KeywordMappings {
			for _, keyword := range keywords {
				if err := imapadapter.ValidateKeyword(keyword); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mapped keyword cannot be used as an IMAP keyword: " + err.Error()})
					return
				}
			}
		}
		// Descriptions only ever reach the local embedding model, but they are
		// stored per account and shown back in the form, so they are bounded and
		// must name a label that exists.
		if prefs.Descriptions == nil {
			prefs.Descriptions = map[string]string{}
		}
		for label, desc := range prefs.Descriptions {
			desc = strings.TrimSpace(desc)
			switch {
			case !slices.Contains(prefs.Allowlist, label):
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "description given for a label that is not in the list"})
				return
			case utf8.RuneCountInString(desc) > config.MaxLabelDescriptionRunes:
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("label description longer than %d characters", config.MaxLabelDescriptionRunes)})
				return
			case strings.ContainsFunc(desc, unicode.IsControl):
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "label description contains control characters"})
				return
			case desc == "":
				delete(prefs.Descriptions, label)
			default:
				prefs.Descriptions[label] = desc
			}
		}
		// A caller that saved a list has one, whatever it contains — including
		// an empty one. Without this an account that deliberately cleared every
		// label would be re-seeded from the house list on the next read.
		prefs.Seeded, prefs.DefaultsSeeded = true, true
		if err := config.UpdateUserSettings(path, func(settings *config.UserSettings) error {
			settings.Labels = prefs
			return nil
		}); err != nil {
			http.Error(w, "failed to save label preferences", documentStatus(err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Server) handleDecisions(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if ok && s.users != nil {
		if _, _, err := s.nativeMailAssignment(r.Context(), ac.UserID); err != nil {
			if s.refuseNativeAdministrator(w, r, ac.UserID, err) {
				return
			}
			http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	store, err := s.storeFor(r)
	if ac.Mailbox != "" {
		store, err = s.mailboxStore(r.Context(), ac.UserID, ac.Mailbox)
	}
	if err != nil {
		http.Error(w, "failed to open user state", documentStatus(err, http.StatusInternalServerError))
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}
	decisions, err := store.DecisionsStrict(limit)
	if err != nil {
		http.Error(w, "failed to read decisions", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, decisions)
}

func (s *Server) handleLabels(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	configured := append([]string{}, s.cfg.Labels.Allowlist...)
	s.cfgMu.RUnlock()

	imapLabels := []string{}
	if mailClient, err := s.mailFor(r); err == nil {
		found, err := mailClient.ListLabels(r.Context())
		if err == nil {
			imapLabels = found
		}
	}
	sort.Strings(imapLabels)
	writeJSON(w, http.StatusOK, map[string]any{"configured": configured, "imap": imapLabels})
}

func (s *Server) handleTuning(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	tuningPath := s.userTuningPath(ac.UserID)
	switch r.Method {
	case http.MethodGet:
		b, err := vol.OpenDocument(tuningPath).Read()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// New users start from the install's default tuning prompt.
				fallback := strings.TrimSpace(classifier.LoadTuningText())
				if fallback != "" {
					writeJSON(w, http.StatusOK, map[string]any{"content": fallback, "path": tuningPath})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"content": ""})
				return
			}
			http.Error(w, "failed to read tuning file", documentStatus(err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"content": string(b), "path": tuningPath})
	case http.MethodPut:
		var req struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		// No MkdirAll here: AtomicWriteFile already creates the parent, at 0700.
		// Creating it first at 0755 made the per-user directory world-readable.
		//
		// AtomicWriteFile, like every other persisted file here: os.WriteFile
		// truncates in place, so a full disk or a mid-write kill leaves a
		// half-written prompt.
		if err := vol.OpenDocument(tuningPath).Replace([]byte(req.Content)); err != nil {
			http.Error(w, "failed to save tuning file", documentStatus(err, http.StatusInternalServerError))
			return
		}
		// Tuning is now passed to the model per classify call, so no classifier
		// process restart is needed for edits to take effect.
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": tuningPath, "restartOk": true, "restartError": ""})
	default:
		// Unreachable today, and that is the point: a third method added to
		// the mux would otherwise fall out of this switch as a silent 200.
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSignatures reads/writes the CALLING account's email signatures, the
// one copy every client (web, Android, Mac, Linux) inserts from. GET is on
// withMailAuth so a paired device reads the same set; PUT is on withAuth and
// withSettingStepUp, replaces the whole document, and a change is noticed to
// the user's inbox.
//
// Signatures are plain text (see config.Signature): nothing here stores or
// returns markup, so there is no HTML to sanitize on either side.
func (s *Server) handleSignatures(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	switch r.Method {
	case http.MethodGet:
		settings, err := config.LoadUserSettings(path)
		if err != nil {
			http.Error(w, "failed to read signatures", documentStatus(err, http.StatusInternalServerError))
			return
		}
		writeJSON(w, http.StatusOK, settings.Signatures)
	case http.MethodPut:
		var prefs config.UserSignatureSettings
		dec := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&prefs); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid signatures payload"})
			return
		}
		prefs, err := config.NormalizeSignatureSettings(prefs)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		changed := false
		if err := config.UpdateUserSettings(path, func(settings *config.UserSettings) error {
			changed = !reflect.DeepEqual(settings.Signatures, prefs)
			settings.Signatures = prefs
			return nil
		}); err != nil {
			http.Error(w, "failed to save signatures", documentStatus(err, http.StatusInternalServerError))
			return
		}
		if changed {
			s.noticeSettingChanged(r.Context(), ac.UserID, "email signatures")
		}
		writeJSON(w, http.StatusOK, prefs)
	}
}

// handleMailSettings reads and sets the caller's mail view settings:
// {"conversations": bool}, on until they turn it off. Clients that group call
// GET /api/inbox/conversations; /api/inbox does not change either way.
func (s *Server) handleMailSettings(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	if r.Method == http.MethodPut {
		var req struct {
			Conversations *bool `json:"conversations"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || req.Conversations == nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
			st.Conversations = req.Conversations
			return nil
		}); err != nil {
			http.Error(w, "failed to save settings", documentStatus(err, http.StatusInternalServerError))
			return
		}
	}
	settings, err := config.LoadUserSettings(path)
	if err != nil {
		http.Error(w, "failed to read settings", documentStatus(err, http.StatusInternalServerError))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversations": settings.Conversations == nil || *settings.Conversations})
}
