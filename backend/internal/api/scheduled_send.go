// Scheduled send: a message built and frozen now, sent later by the sweeper.
// The frozen job carries the sender's authority snapshot; if any of it changed
// by send time the message is not sent and goes back to Drafts with a reason.
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const (
	maxScheduledPending  = 50
	scheduledMinLead     = time.Minute
	scheduledMaxLead     = 366 * 24 * time.Hour
	scheduledRetryWindow = time.Hour
	// While an out-of-date organisation cache is the only thing in the way, a
	// due message waits this long instead: an outage of the org service is
	// waited out, but mail half a day late often no longer fits.
	scheduledStaleWindow = 6 * time.Hour
	scheduledRetryDelay  = 5 * time.Minute
	// Short enough that a Send delay ends close to its countdown.
	scheduledSweepInterval = 5 * time.Second
	scheduledRetention     = 30 * 24 * time.Hour
	// One user's pending sealed total, so scheduled mail cannot become
	// unbounded storage outside every quota.
	scheduledMaxUserBytes = 256 << 20
	// Rows are worked by a small pool, at most one per user at a time, each
	// under its own deadline, so one account's unreachable server cannot hold
	// up everyone else's mail.
	scheduledWorkers    = 4
	scheduledRowTimeout = 3 * time.Minute
	// Large rows are worked one after the other, and a sweep begins with no more of them after
	// this long.
	scheduledLargeFor = 30 * time.Second
	// A draft that cannot be saved for this long is given up as failed.
	scheduledReturnFor = 7 * 24 * time.Hour
)

// scheduledMaxRowBytes caps one sealed job at the native outbox's job limit.
// A var only so a test can lower it.
var scheduledMaxRowBytes int64 = 128 << 20

// Reasons shown with a message that was not sent.
const (
	reasonCanceled = "canceled"
	reasonAccount  = "account security changed (password, two-factor, role or sign-in); review it and send again"
	reasonKeys     = "your PGP keys changed; review it and send again"
	reasonDevice   = "the device that scheduled it was removed or paired again"
	reasonFrom     = "the From address is no longer one you may send as"
	reasonSender   = "sending authority for this address changed (address, domain or relay); review it and send again"
	reasonDomain   = "your organisation's own domain could not send at the time; it was not sent"
	reasonMail     = "the mail account settings changed"
	reasonFull     = "the mailbox is full"
	reasonPoolFull = "your organisation's storage is full"
	reasonLate     = "it could not be sent within an hour of its send time"
	reasonStale    = "waiting: sending is temporarily unavailable; it returns to Drafts if it cannot be sent within six hours of its send time"
	reasonLateOrg  = "it could not be sent on time: sending was temporarily unavailable for six hours after its send time"
	reasonLost     = "the scheduled message could not be opened; nothing was sent"
	reasonGone     = "the account was removed; nothing was sent"
	reasonNoDraft  = "it could not be saved to Drafts for a week; nothing was sent"
	reasonNoKey    = "An address on this server has no encryption key any more, or doesn't exist, so nothing was sent."
	reasonEncrypt  = "A recipient can now receive encrypted mail. Open the draft and send it again."
	reasonName     = "the name beside your address is no longer allowed; review it and send again"
)

// scheduledJob is the frozen send, sealed at rest. Job holds the deliveries,
// the native Sent copy and the authority snapshot rechecked at send time.
type scheduledJob struct {
	ID, UserID, Mailbox string
	Native              bool
	Job                 mailbox.OutboundJob
	// IMAP only: the account and requested From it was authorized under.
	Username, RequestedFrom string
	Sent                    *imapadapter.DraftMessage
	Draft                   imapadapter.DraftMessage
	// Delayed marks a Send delay hold rather than a chosen send time.
	Delayed bool
}

// scheduledSummary is what the owner sees in the list: no more than the
// composer already showed them.
type scheduledSummary struct {
	Subject string   `json:"subject"`
	To      []string `json:"to"`
	Delayed bool     `json:"delayed,omitempty"`
}

// sendDelayChoices are the Send delay settings in seconds; 0 is Off.
var sendDelayChoices = []int{0, 10, 20, 30, 60, 90}

// sendDelay reads the user's Send delay. An unreadable setting is an error,
// never Off: someone who chose a delay must not get an immediate send.
func (s *Server) sendDelay(userID string) (time.Duration, error) {
	settings, err := config.LoadUserSettings(s.userSettingsPath(userID))
	if err != nil {
		return 0, err
	}
	if !slices.Contains(sendDelayChoices, settings.SendDelay) {
		return 0, errors.New("send delay setting is not one of the choices")
	}
	return time.Duration(settings.SendDelay) * time.Second, nil
}

// handleSendDelay reads (any mail client) or sets (web session) the caller's
// Send delay, {"seconds": 0|10|20|30|60|90}.
func (s *Server) handleSendDelay(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if r.Method == http.MethodPut {
		var req struct {
			Seconds int `json:"seconds"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || !slices.Contains(sendDelayChoices, req.Seconds) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "send delay must be off, or 10, 20, 30, 60 or 90 seconds"})
			return
		}
		if err := config.UpdateUserSettings(s.userSettingsPath(ac.UserID), func(settings *config.UserSettings) error {
			settings.SendDelay = req.Seconds
			return nil
		}); err != nil {
			http.Error(w, "failed to save the send delay", failed(w, err))
			return
		}
	}
	delay, err := s.sendDelay(ac.UserID)
	if err != nil {
		http.Error(w, "failed to read the send delay", failed(w, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"seconds": int(delay / time.Second)})
}

// parseSendAt reads an optional RFC 3339 sendAt; empty means send now.
func parseSendAt(raw string, now time.Time) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, errors.New("sendAt must be an RFC 3339 time")
	}
	if at.Before(now.Add(scheduledMinLead)) || at.After(now.Add(scheduledMaxLead)) {
		return time.Time{}, errors.New("sendAt must be between one minute and 366 days from now")
	}
	return at, nil
}

func (s *Server) scheduledSendKey() ([]byte, error) {
	return cryptutil.LoadOrCreateKey(filepath.Join(config.SecretDir(), "scheduled-send.key"))
}

func sealJSON(key []byte, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	env, err := cryptutil.Seal(raw, key)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func openJSON(key, blob []byte, v any) error {
	var env cryptutil.EncryptedPayload
	if err := json.Unmarshal(blob, &env); err != nil {
		return err
	}
	raw, err := cryptutil.Open(env, key)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// large is j's JSON, whose messages stay where they are.
func (j scheduledJob) large() (mailbox.LargeJSON, error) {
	return mailbox.NewLargeJSON(func(lift func([]byte) []byte) any {
		lifted := func(m imapadapter.DraftMessage) imapadapter.DraftMessage {
			m.Attachments = slices.Clone(m.Attachments)
			for i := range m.Attachments {
				m.Attachments[i].Content = lift(m.Attachments[i].Content)
			}
			m.Raw = lift(m.Raw)
			return m
		}
		j.Job = j.Job.Lift(lift)
		if j.Sent != nil {
			sent := lifted(*j.Sent)
			j.Sent = &sent
		}
		j.Draft = lifted(j.Draft)
		return j
	})
}

func (j *scheduledJob) put(put func(*[]byte)) {
	j.Job.Put(put)
	for _, m := range []*imapadapter.DraftMessage{j.Sent, &j.Draft} {
		if m == nil {
			continue
		}
		for i := range m.Attachments {
			put(&m.Attachments[i].Content)
		}
		put(&m.Raw)
	}
}

// errScheduledLost is a stored job that can't be opened, now or later.
var errScheduledLost = errors.New("the scheduled job can't be opened")

// readScheduled waits for the memory of a row's job, which is held as long as ctx's
// mailbox.Sending, and reads and opens it. It refuses one sealed for another row, so a blob
// copied between rows or users cannot be sent as theirs.
func (s *Server) readScheduled(ctx context.Context, key []byte, r state.ScheduledSend) (j scheduledJob, err error) {
	if err := mailbox.SendingRoom(ctx, r.Size); err != nil {
		return j, err
	}
	plain, err := mailbox.OpenLargeJSON(key, r.Size, func(yield func([]byte) error) error {
		_, found, err := s.globalStore.GetScheduledSend(ctx, r.ID, yield)
		if err == nil && !found {
			return errScheduledLost
		}
		return err
	})
	if errors.Is(err, mailbox.ErrOutbound) {
		return j, errScheduledLost
	}
	if err != nil {
		return j, err
	}
	if mailbox.ParseLargeJSON(plain, &j, []string{"Raw", "Sent", "Content"}, j.put) != nil || j.ID != r.ID || j.UserID != r.UserID || j.Mailbox != r.Mailbox {
		return scheduledJob{}, errScheduledLost
	}
	return j, nil
}

// writeEncryptedDraftRequired refuses to keep a message marked Encrypt in
// Drafts as readable text. Clients act on the code.
func writeEncryptedDraftRequired(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "code": "encrypted_draft_required"})
}

// scheduledDraft is what returns to Drafts if the send cannot go out. An
// account whose drafts are encrypted, or an encrypted send, never gets a
// plaintext one: the browser's pgpDraft, else the self-encrypted Sent copy.
// from is the authorised address the client chose, which a readable draft keeps, or "".
func (s *Server) scheduledDraft(w http.ResponseWriter, req mailRequest, u users.User, from string, encryptedCopy []byte) (imapadapter.DraftMessage, bool) {
	if req.PGPDraft != "" {
		raw, ok := s.encryptedDraft(w, "send", req.PGPDraft, savedCopyReadableMessage)
		return imapadapter.DraftMessage{To: req.To, Subject: pgpmail.OuterPlaceholderSubject, Raw: raw}, ok
	}
	if u.PGPProtection() == users.PGPProtectionClient {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "scheduling needs an encrypted copy of the draft; reload this client", "clientSideNeeded": true})
		return imapadapter.DraftMessage{}, false
	}
	if req.Encrypt {
		if len(encryptedCopy) == 0 {
			writeEncryptedDraftRequired(w, "scheduling an encrypted message needs a PGP key of your own, so it can return to Drafts encrypted")
			return imapadapter.DraftMessage{}, false
		}
		return imapadapter.DraftMessage{To: req.To, Subject: pgpmail.OuterPlaceholderSubject, Raw: encryptedCopy}, true
	}
	return readableDraft(req, from), true
}

// scheduleClientPGP freezes a browser-encrypted send, or holds it for the
// Send delay; its draft is the browser's draftCopy.
func (s *Server) scheduleClientPGP(w http.ResponseWriter, r *http.Request, ac AuthContext, u users.User, req clientEncryptedSendRequest, native bool, from, username string, deliveries []mailbox.OutboundDelivery, nativeSent []byte, sent *imapadapter.DraftMessage) {
	job, ok := outboundJob(w, ac, u, from, deliveries, nativeSent, true, req.MaterialGeneration, 0)
	if !ok {
		return
	}
	draft := imapadapter.DraftMessage{To: req.To, Subject: pgpmail.OuterPlaceholderSubject, Raw: []byte(strings.TrimSpace(req.DraftCopy))}
	s.scheduleSend(w, r, ac, u, req.sendAt, scheduledJob{Native: native, Job: job, Username: username, RequestedFrom: req.From, Sent: sent, Draft: draft, Delayed: req.delayed}, pgpmail.OuterPlaceholderSubject, req.To)
}

// scheduleSend seals j and stores it to go out at sendAt.
func (s *Server) scheduleSend(w http.ResponseWriter, r *http.Request, ac AuthContext, u users.User, sendAt time.Time, j scheduledJob, subject string, to []string) {
	if s.globalStore == nil {
		http.Error(w, "scheduled send unavailable; send now or retry later", http.StatusServiceUnavailable)
		return
	}
	key, err := s.scheduledSendKey()
	id, idErr := fsutil.NewUUIDv4()
	if err != nil || idErr != nil {
		http.Error(w, "scheduled send unavailable; send now or retry later", http.StatusServiceUnavailable)
		return
	}
	j.ID, j.UserID, j.Mailbox = id, ac.UserID, cmp.Or(ac.Mailbox, ac.UserID)
	j.Job.PGPFingerprint = u.PGPFingerprint
	if j.Native {
		if err := s.nativeOutbound().CheckSafety(r.Context(), j.Mailbox, id, j.Job); sso.Refused(err) {
			writeSafetyRefusal(w, err)
			return
		}
		// Frozen so a released and re-added alias cannot inherit the job.
		fromAddress, _, err := s.ssoLifecycle.NativeAddressFor(j.Job.From)
		if err != nil {
			http.Error(w, "native mailbox unavailable; preserve mail and repair account authority", http.StatusServiceUnavailable)
			return
		}
		j.Job.FromGeneration = fromAddress.Generation
	}
	job, err := j.large()
	summary, summaryErr := sealJSON(key, scheduledSummary{Subject: subject, To: to, Delayed: j.Delayed})
	if err != nil || summaryErr != nil {
		http.Error(w, "scheduled send unavailable; send now or retry later", http.StatusServiceUnavailable)
		return
	}
	if job.Size() > scheduledMaxRowBytes {
		http.Error(w, "this message is too large to schedule; send it now instead", http.StatusRequestEntityTooLarge)
		return
	}
	ctx, done := mailbox.Sending(r.Context())
	defer done()
	if err := mailbox.SendingRoom(ctx, job.Size()); err != nil {
		writeSendBusy(w, err) // else the client is gone
		return
	}
	if j.Native {
		if err := s.nativeOutbound().CheckSize(ctx, j.Job); err != nil {
			writeTooLarge(w, err)
			return
		}
	}
	if !dbbackend.Postgres() {
		if err := fsutil.CheckDriveReserve(s.stateDir, job.Size()); err != nil {
			http.Error(w, "the server is low on disk space; send now or retry later", http.StatusInsufficientStorage)
			return
		}
	}
	sealed, err := job.Seal(key)
	if err != nil {
		http.Error(w, "scheduled send unavailable; send now or retry later", http.StatusServiceUnavailable)
		return
	}
	err = s.globalStore.AddScheduledSend(ctx, state.ScheduledSend{ID: id, UserID: j.UserID, Mailbox: j.Mailbox, SendAt: sendAt.Unix(), CreatedAt: time.Now().Unix(), Sealed: sealed, Summary: summary}, maxScheduledPending, scheduledMaxUserBytes)
	if errors.Is(err, state.ErrScheduledFull) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "scheduled send unavailable; send now or retry later", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"scheduled": true, "id": id, "sendAt": sendAt.UTC().Format(time.RFC3339), "delayed": j.Delayed})
}

// handleScheduledList lists the selected mailbox's scheduled mail.
func (s *Server) handleScheduledList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if s.globalStore == nil {
		http.Error(w, "scheduled send unavailable", http.StatusServiceUnavailable)
		return
	}
	rows, err := s.globalStore.ListScheduledSends(r.Context(), ac.UserID, cmp.Or(ac.Mailbox, ac.UserID))
	key, keyErr := s.scheduledSendKey()
	if err != nil || keyErr != nil {
		http.Error(w, "scheduled send unavailable", http.StatusServiceUnavailable)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		var sum scheduledSummary
		_ = openJSON(key, row.Summary, &sum)
		out = append(out, map[string]any{"id": row.ID, "status": row.Status, "reason": row.Reason, "sendAt": time.Unix(row.SendAt, 0).UTC().Format(time.RFC3339), "subject": sum.Subject, "to": sum.To, "delayed": sum.Delayed})
	}
	writeJSON(w, http.StatusOK, map[string]any{"scheduled": out})
}

// handleScheduledCancel returns waiting mail to Drafts. Once the sweeper has
// claimed it, it may already be on the wire, so cancel answers 409.
func (s *Server) handleScheduledCancel(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if s.globalStore == nil {
		http.Error(w, "scheduled send unavailable", http.StatusServiceUnavailable)
		return
	}
	row, found, err := s.globalStore.GetScheduledSend(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, "scheduled send unavailable", http.StatusServiceUnavailable)
		return
	}
	if !found || row.UserID != ac.UserID || row.Mailbox != cmp.Or(ac.Mailbox, ac.UserID) {
		http.Error(w, "scheduled message not found", http.StatusNotFound)
		return
	}
	// The delay keeps the sweeper off this row while it is saved here.
	moved, err := s.globalStore.DelayScheduledSend(r.Context(), row.ID, state.ScheduledWaiting, state.ScheduledReturning, reasonCanceled, 2*time.Minute, time.Now())
	if err != nil {
		http.Error(w, "scheduled send unavailable", http.StatusServiceUnavailable)
		return
	}
	if !moved {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "this message is no longer waiting and cannot be canceled", "status": currentScheduledStatus(r.Context(), s.globalStore, row)})
		return
	}
	key, err := s.scheduledSendKey()
	row.Reason = reasonCanceled
	if err != nil || !s.saveScheduledDraft(r.Context(), key, row, time.Now) {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": state.ScheduledReturning, "warning": "canceled; it will be saved to Drafts shortly"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "returned"})
}

func currentScheduledStatus(ctx context.Context, store *state.Store, row state.ScheduledSend) string {
	if now, found, err := store.GetScheduledSend(ctx, row.ID); err == nil && found {
		return now.Status
	}
	return row.Status
}

// StartScheduledSendSweeper sends due scheduled mail on the owner of the api-sweepers role.
// The claim is atomic, so a second runner could not double-send. At its start, and on
// PostgreSQL at every sweep, rows a stopped process left mid-work are interrupted: only
// those whose claimant is no longer a live replica, so a restart of one replica never marks
// another's in-flight send uncertain.
func (s *Server) StartScheduledSendSweeper(ctx context.Context) {
	if s.globalStore == nil {
		return
	}
	if s.multiTenant() {
		s.runHostedScheduledSends(ctx)
		return
	}
	s.interruptScheduled(ctx)
	ticker := time.NewTicker(scheduledSweepInterval)
	defer ticker.Stop()
	for {
		s.sweepScheduledSends(ctx, time.Now)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runHostedScheduledSends never claims or decrypts future jobs. The five-second
// read catches inserts on other replicas and interrupted claims without relying
// on a session-bound notification or changing the owner election.
func (s *Server) runHostedScheduledSends(ctx context.Context) {
	var pruneAt int64
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		started := time.Now()
		delay := s.hostedScheduledSweep(ctx, &pruneAt)
		timer.Reset(max(time.Millisecond, delay-time.Since(started)))
	}
}

func (s *Server) hostedScheduledSweep(ctx context.Context, pruneAt *int64) time.Duration {
	now, due, inFlight, err := s.globalStore.ScheduledWake(ctx, time.Now())
	if err == nil && inFlight {
		s.interruptScheduled(ctx)
		// Recovery can make an interrupted draft due now.
		now, due, _, err = s.globalStore.ScheduledWake(ctx, time.Now())
	}
	if err != nil {
		return scheduledSweepInterval
	}
	if now >= *pruneAt {
		if err := s.globalStore.PruneScheduledSends(ctx, now-int64(scheduledRetention/time.Second)); err == nil {
			*pruneAt = now + int64(time.Minute/time.Second)
		}
	}
	if due.Valid {
		if due.Int64 <= now {
			s.workScheduledSends(ctx, time.Now)
		} else if seconds := due.Int64 - now; seconds < int64(scheduledSweepInterval/time.Second) {
			return time.Duration(seconds) * time.Second
		}
	}
	return scheduledSweepInterval
}

// sweepScheduledSends sends every due row, then saves returning drafts. Times
// are read when each row is worked, never from the sweep's start, so a long
// sweep cannot send past a row's deadline.
func (s *Server) sweepScheduledSends(ctx context.Context, now func() time.Time) {
	if s.instanceLive != nil {
		s.interruptScheduled(ctx)
	}
	// An idle server never touches the key: only scheduling creates it.
	if pending, err := s.globalStore.HasScheduledWork(ctx); err != nil || !pending {
		if current, err := s.globalStore.ScheduledNow(ctx, now()); err == nil {
			_ = s.globalStore.PruneScheduledSends(ctx, current.Add(-scheduledRetention).Unix())
		}
		return
	}
	if !s.workScheduledSends(ctx, now) {
		return
	}
	if current, err := s.globalStore.ScheduledNow(ctx, now()); err == nil {
		_ = s.globalStore.PruneScheduledSends(ctx, current.Add(-scheduledRetention).Unix())
	}
}

// workScheduledSends works what is due. Large rows wait for memory, one after the other, and
// small ones that become due meanwhile don't wait for them.
func (s *Server) workScheduledSends(ctx context.Context, now func() time.Time) bool {
	key, err := s.scheduledSendKey()
	if err != nil {
		s.logger.Error("scheduled send key unavailable", "error", err.Error())
		return false
	}
	large := make(chan struct{})
	go func() {
		defer close(large)
		s.workLargeScheduled(ctx, key, now)
	}()
	for {
		s.workSmallScheduled(ctx, key, now)
		select {
		case <-large:
			return true
		case <-time.After(scheduledSweepInterval):
		}
	}
}

func (s *Server) workSmallScheduled(ctx context.Context, key []byte, now func() time.Time) {
	var wg sync.WaitGroup
	for range scheduledWorkers {
		wg.Go(func() {
			for ctx.Err() == nil {
				if _, worked, _ := s.workScheduledSend(ctx, key, now, 0, mailbox.SmallMessage); !worked {
					return
				}
			}
		})
	}
	wg.Wait()
	returns, err := s.globalStore.ScheduledReturns(ctx, now().Unix(), 0, mailbox.SmallMessage)
	if err != nil {
		return
	}
	work := make(chan state.ScheduledSend)
	for range scheduledWorkers {
		wg.Go(func() {
			for row := range work {
				rowCtx, cancel := context.WithTimeout(ctx, scheduledRowTimeout)
				s.saveScheduledDraft(rowCtx, key, row, now)
				cancel()
			}
		})
	}
	for _, row := range returns {
		work <- row
	}
	close(work)
	wg.Wait()
}

// workLargeScheduled works the large rows, one after the other. Only the first one there is no
// memory for waits for it, up to a bound; after that the smaller ones go on with what is free, and
// the next sweep starts with the one that waited again.
func (s *Server) workLargeScheduled(ctx context.Context, key []byte, now func() time.Time) {
	free := mailbox.SendingNow(ctx)
	sends, to, until := ctx, int64(math.MaxInt64), time.Now().Add(scheduledLargeFor)
	for ctx.Err() == nil && time.Now().Before(until) {
		size, worked, busy := s.workScheduledSend(sends, key, now, mailbox.SmallMessage+1, to)
		if !worked {
			break
		}
		if busy {
			if sends == ctx { // its wait isn't at the expense of the others
				sends, until = free, time.Now().Add(scheduledLargeFor)
			}
			to = size - 1
		}
	}
	returns, to, until := ctx, int64(math.MaxInt64), time.Now().Add(scheduledLargeFor)
	for {
		rows, err := s.globalStore.ScheduledReturns(ctx, now().Unix(), mailbox.SmallMessage+1, to)
		if err != nil {
			return
		}
		below := to
		for _, row := range rows {
			if ctx.Err() != nil || time.Now().After(until) {
				return
			}
			rowCtx, cancel := context.WithTimeout(returns, scheduledRowTimeout)
			saved := s.saveScheduledDraft(rowCtx, key, row, now)
			cancel()
			if !saved {
				if returns == ctx {
					returns, until = free, time.Now().Add(scheduledLargeFor)
				}
				below = min(below, row.Size-1)
			}
		}
		if below == to {
			return
		}
		to = below // a person's first one may be in the way of their smaller ones
	}
}

// workScheduledSend claims and works one due row of from..to bytes. busy: there was no memory
// for it, and it waits.
func (s *Server) workScheduledSend(ctx context.Context, key []byte, now func() time.Time, from, to int64) (size int64, worked, busy bool) {
	row, ok, err := s.globalStore.ClaimScheduledSend(ctx, now().Unix(), s.instanceID, from, to)
	if err != nil || !ok {
		return 0, false, false
	}
	// Shutdown stops new claims; a claimed row finishes under its own
	// deadline, so a restart does not leave it uncertain.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scheduledRowTimeout)
	defer cancel()
	return row.Size, true, !s.runScheduled(ctx, key, row, now)
}

// runScheduled finishes one claimed row; it never leaves it in sending. It returns false for one
// that waits because there is no memory for it.
func (s *Server) runScheduled(ctx context.Context, key []byte, row state.ScheduledSend, now func() time.Time) bool {
	move := func(to, reason string, delay time.Duration) {
		if _, err := s.globalStore.DelayScheduledSend(context.WithoutCancel(ctx), row.ID, state.ScheduledSending, to, reason, delay, now()); err != nil {
			s.logger.Error("scheduled send state update failed", "correlation_id", row.ID, "error", err.Error())
		}
	}
	// The waiting reason sets the window: six hours only while the last attempt
	// found an out-of-date org cache and nothing else in the way.
	deadline := func(reason string) time.Time {
		if reason == reasonStale {
			return time.Unix(row.SendAt, 0).Add(scheduledStaleWindow)
		}
		return time.Unix(row.SendAt, 0).Add(scheduledRetryWindow)
	}
	// A row held for quota keeps saying so, through to its return.
	late := func(reason string) string {
		switch reason {
		case reasonQuota, reasonHeld, reasonDomain:
			return reason
		case reasonStale:
			return reasonLateOrg
		}
		return reasonLate
	}
	next, reason := state.ScheduledReturning, late(row.Reason)
	current, err := s.globalStore.ScheduledNow(ctx, now())
	if err != nil {
		move(state.ScheduledWaiting, row.Reason, scheduledRetryDelay)
		return true
	}
	deliver := false
	if !current.After(deadline(row.Reason)) {
		next, reason, deliver, err = s.sendScheduled(ctx, key, row, now)
		if errors.Is(err, imapadapter.ErrOpenBusy) {
			delay := time.Duration(0) // stays the first in line, and without a failed attempt
			if row.NextAttempt > row.SendAt {
				delay = time.Second
			}
			move(state.ScheduledWaiting, row.Reason, delay)
			return false
		}
		if err != nil {
			next, reason = state.ScheduledWaiting, ""
		}
	}
	if next == state.ScheduledWaiting {
		// Another failure keeps an earlier quota or paused reason, never the
		// stale one, so its longer window ends with the stale cache. A stale cache
		// opens that window only for a send nothing else ever held up: not after a
		// quota or paused reason, nor a retry without one (next_attempt past the
		// send time).
		staleOnly := row.Reason == reasonStale || row.Reason == "" && row.NextAttempt <= row.SendAt
		if reason == "" && row.Reason != reasonStale || reason == reasonStale && !staleOnly {
			reason = row.Reason
		}
		current, err := s.globalStore.ScheduledNow(ctx, now())
		if err != nil {
			move(state.ScheduledWaiting, reason, scheduledRetryDelay)
			return true
		}
		if retry := current.Add(scheduledRetryDelay); retry.Before(deadline(reason)) {
			move(state.ScheduledWaiting, reason, scheduledRetryDelay)
			return true
		}
		next, reason = state.ScheduledReturning, late(reason)
	}
	move(next, reason, 0)
	if next == state.ScheduledReturning {
		row.Reason = reason
		s.saveScheduledDraft(ctx, key, row, now)
	}
	if deliver {
		// A held send is due now, not at the outbox worker's next pass;
		// that pass retries whatever this attempt leaves queued.
		_ = s.nativeOutbound().Recover(ctx, row.Mailbox, row.ID)
	}
	return true
}

// sendScheduled reads a row's job and dispatches it. An error says that it could not be read now.
// deliver: the outbox has it and it is due at once. Its memory is given back before that.
func (s *Server) sendScheduled(ctx context.Context, key []byte, row state.ScheduledSend, now func() time.Time) (next, reason string, deliver bool, err error) {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	j, err := s.readScheduled(ctx, key, row)
	if errors.Is(err, errScheduledLost) {
		return "failed", reasonLost, false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	next, reason = s.dispatchScheduled(ctx, j, now)
	return next, reason, next == "queued" && j.Delayed, nil
}

// dispatchScheduled rechecks authority and sends, naming the row's next
// status: a final one, returning with a reason, or scheduled to retry.
func (s *Server) dispatchScheduled(ctx context.Context, j scheduledJob, now func() time.Time) (string, string) {
	retry := state.ScheduledWaiting
	current, err := s.globalStore.ScheduledNow(ctx, now())
	if err != nil {
		return retry, ""
	}
	reason, err := s.scheduledAuthority(ctx, j, current)
	switch {
	case errors.Is(err, users.ErrNotFound):
		return "failed", reasonGone
	case err != nil:
		return retry, ""
	case reason != "":
		return state.ScheduledReturning, reason
	}
	var recipients []string
	for _, d := range j.Job.Deliveries {
		recipients = append(recipients, d.Recipients...)
	}
	switch _, err := s.chargeSend(ctx, j.ID, j.UserID, recipients, current, j.Native); {
	case errors.Is(err, state.ErrSendQuota):
		s.logger.Warn("sending quota reached", "user_id", j.UserID, "correlation_id", j.ID)
		return retry, reasonQuota
	case errors.Is(err, state.ErrSendTooLarge), errors.Is(err, state.ErrSendPaused), errors.As(err, new(*state.SuppressedError)):
		return state.ScheduledReturning, err.Error()
	case errors.Is(err, tenancy.ErrStale):
		return retry, reasonStale
	case errors.Is(err, tenancy.ErrNotServed):
		return retry, reasonHeld
	case err != nil:
		return retry, ""
	}
	if j.Native {
		// The outbox worker delivers it and files Sent; the job ID is the row's.
		err := s.nativeOutbound().Queue(ctx, j.Mailbox, j.ID, j.Job)
		var unencrypted *encryptionRequired
		var tooLarge *sso.TooLargeError
		switch {
		case err == nil:
			return "queued", "handed to the outbox for delivery"
		case errors.Is(err, state.ErrSendQuota):
			return retry, reasonQuota
		case errors.Is(err, tenancy.ErrStale): // the outbox rechecks the org on its own clock
			return retry, reasonStale
		case errors.Is(err, tenancy.ErrNotServed):
			return retry, reasonHeld
		case errors.Is(err, sso.ErrCustomerDomainWaits):
			return retry, reasonDomain
		case sso.Refused(err), errors.Is(err, state.ErrSendTooLarge), errors.Is(err, state.ErrSendPaused), errors.As(err, new(*state.SuppressedError)):
			return state.ScheduledReturning, err.Error()
		case errors.As(err, &unencrypted):
			if len(unencrypted.noKey) > 0 {
				return state.ScheduledReturning, reasonNoKey
			}
			return state.ScheduledReturning, reasonEncrypt
		case errors.As(err, &tooLarge):
			return state.ScheduledReturning, tooLarge.Error()
		case errors.Is(err, mailmsg.ErrMessageTooLarge):
			return state.ScheduledReturning, tooLargeText
		case errors.Is(err, sso.ErrNativeOutboundStale):
			return state.ScheduledReturning, reasonSender
		case errors.Is(err, state.ErrNativeSendDevice):
			return state.ScheduledReturning, reasonDevice
		case errors.Is(err, mailbox.ErrPoolFull):
			return state.ScheduledReturning, reasonPoolFull
		case errors.Is(err, mailbox.ErrCapacity):
			return state.ScheduledReturning, reasonFull
		}
		return retry, ""
	}
	account, reason, err := s.scheduledSMTPAccount(j)
	if err != nil {
		return retry, ""
	}
	if reason != "" {
		return state.ScheduledReturning, reason
	}
	groups := make([]smtpGroup, 0, len(j.Job.Deliveries))
	for _, d := range j.Job.Deliveries {
		msg, err := mailmsg.PrepareSMTPMessage(d.Raw)
		if err != nil {
			return state.ScheduledReturning, reasonLost
		}
		groups = append(groups, smtpGroup{recipients: d.Recipients, msg: msg})
	}
	failed, saved, err := s.deliverIMAP(ctx, j.UserID, account, j.Job.From, groups, j.Sent)
	switch {
	case err == nil:
		warning := unconfirmedCopiesWarning(failed, len(groups)-1)
		if j.Sent != nil && !saved {
			warning = joinWarnings(warning, "the Sent copy could not be saved")
		}
		return "sent", warning
	case errors.Is(err, mailmsg.ErrSMTPAcceptanceUncertain):
		return "uncertain", "delivery could not be confirmed; check with your recipients before sending again"
	}
	s.logger.Error("scheduled send attempt failed", "correlation_id", j.ID, "error_kind", mailmsg.SMTPErrorKind(err))
	return retry, ""
}

// scheduledAuthority compares the account, keys and sending device with the
// snapshot frozen at schedule time; a reason means do not send.
func (s *Server) scheduledAuthority(ctx context.Context, j scheduledJob, now time.Time) (string, error) {
	u, err := s.users.Get(j.UserID)
	if err != nil {
		return "", err
	}
	if !u.Active || u.MustChangePassword || u.NativeSendEpoch != j.Job.NativeSendEpoch || (s.multiTenant() && u.OrgID == "") {
		return reasonAccount, nil
	}
	if u.Paused {
		return reasonHeld, nil
	}
	if sso.SenderAuthorityCurrent(u, j.Job) != nil {
		return reasonKeys, nil
	}
	switch refused, err := s.queuedNameRefused(j.UserID, j.Job.Deliveries); {
	case err != nil:
		return "", err
	case refused:
		return reasonName, nil
	}
	if j.Job.DeviceID == "" {
		return "", nil
	}
	store, err := s.userStore(j.UserID)
	if err != nil {
		return "", err
	}
	err = store.WithNativeSendDevice(ctx, j.Job.DeviceID, func(d state.NativeDevice) error {
		return sso.DeviceAuthorityCurrent(u, j.Job, d, now)
	})
	if errors.Is(err, state.ErrNativeSendDevice) || errors.Is(err, sso.ErrNativeOutboundStale) {
		return reasonDevice, nil
	}
	return "", err
}

// scheduledSMTPAccount reads the IMAP account's SMTP target, refusing when the
// account or the From it was scheduled under is no longer the same.
func (s *Server) scheduledSMTPAccount(j scheduledJob) (smtpAccount, string, error) {
	payload, exists, err := s.outboundMailConfig(j.UserID)
	if err != nil {
		return smtpAccount{}, "", err
	}
	if !exists || sanitizeHeaderValue(payload.Username) != j.Username {
		return smtpAccount{}, reasonMail, nil
	}
	host, port, addr, err := mailmsg.ResolveSMTPTarget(payload)
	if err != nil {
		return smtpAccount{}, reasonMail, nil
	}
	_, envelopeFrom, status, _ := s.resolveSendFrom(j.Username, j.RequestedFrom, func() (*sendas.Store, error) {
		return s.userSendAsStore(j.UserID)
	})
	if status == http.StatusInternalServerError {
		return smtpAccount{}, "", errors.New("send-as aliases unavailable")
	}
	if status != 0 || envelopeFrom != j.Job.From {
		return smtpAccount{}, reasonFrom, nil
	}
	return smtpAccount{host: host, port: port, addr: addr, username: payload.Username, password: payload.Password}, "", nil
}

// saveScheduledDraft files a returning row's draft and marks it returned. A
// failed save keeps it returning for a later sweep, as does a lack of memory; it reports success.
func (s *Server) saveScheduledDraft(ctx context.Context, key []byte, row state.ScheduledSend, now func() time.Time) bool {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	if mailbox.SendingRoom(ctx, row.Size) != nil {
		return false
	}
	// Claim before saving: of two sweepers racing this row, one saves the draft.
	if claimed, err := s.globalStore.ClaimScheduledReturn(ctx, row.ID, s.instanceID); err != nil || !claimed {
		return false
	}
	move := func(to, reason string, delay time.Duration) {
		if _, err := s.globalStore.DelayScheduledSend(context.WithoutCancel(ctx), row.ID, state.ScheduledDrafting, to, reason, delay, now()); err != nil {
			s.logger.Error("scheduled send state update failed", "correlation_id", row.ID, "error", err.Error())
		}
	}
	j, err := s.readScheduled(ctx, key, row)
	if errors.Is(err, errScheduledLost) {
		move("failed", reasonLost, 0)
		return false
	}
	if err != nil {
		move(state.ScheduledReturning, row.Reason, scheduledRetryDelay)
		return false
	}
	if _, err := s.users.Get(j.UserID); errors.Is(err, users.ErrNotFound) {
		move("failed", reasonGone, 0)
		return false
	}
	// A primary mailbox's ID is its user's; the client API names it "".
	mailboxID := j.Mailbox
	if mailboxID == j.UserID {
		mailboxID = ""
	}
	// A shared mailbox may have passed on since: the draft stays in the mailbox.
	owner := j.UserID
	if mailboxID != "" {
		if now, err := s.extraMailboxOwner(mailboxID); err == nil && now != "" {
			owner = now
		}
	}
	client, err := s.mailboxMailClient(owner, mailboxID)
	if err == nil {
		err = client.SaveDraft(ctx, j.Draft)
	}
	if err != nil {
		s.logger.Error("scheduled send draft not saved", "correlation_id", row.ID, "error", err.Error())
		current, clockErr := s.globalStore.ScheduledNow(ctx, now())
		if clockErr == nil && row.ReturningSince > 0 && current.Sub(time.Unix(row.ReturningSince, 0)) > scheduledReturnFor {
			move("failed", reasonNoDraft, 0)
			return false
		}
		move(state.ScheduledReturning, row.Reason, scheduledRetryDelay)
		return false
	}
	move("returned", row.Reason, 0)
	return true
}

// interruptScheduled hands back rows a stopped process left sending or drafting (see
// state.InterruptScheduledSends): every such row on SQLite, only dead claimants' on
// PostgreSQL.
func (s *Server) interruptScheduled(ctx context.Context) {
	if err := s.globalStore.InterruptScheduledSends(context.WithoutCancel(ctx), s.instanceLive); err != nil {
		s.logger.Error("scheduled send recovery failed", "error", err.Error())
	}
}

// SetReplicaInstance names this process's live replica instance and how to ask whether
// another instance is live (PostgreSQL only).
func (s *Server) SetReplicaInstance(id string, live func(ctx context.Context, id string) (bool, error)) {
	s.instanceID, s.instanceLive = id, live
}
