package api

import (
	"archive/zip"
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// Self-service export of a user's own native mailbox as mboxrd or a zip of
// EML files. POST /api/export proves the account (step-up) and mints a
// single-use download grant bound to user, session, mailbox, folder and
// format; GET /api/export/{token} spends it and streams the file, so the
// browser downloads natively and the server holds one message at a time.
//
// The third format, "messages", is for a readable copy. The server can't make one, so the
// page takes the stored messages in parts from GET /api/export/{token}/messages, opens them
// with the person's key and writes the file itself. Its grant serves every part of the run,
// until the page ends it (DELETE), the session that confirmed it ends, or exportRunTTL is over.

const (
	exportGrantTTL = 5 * time.Minute
	// exportRunTTL is for "messages": a whole mailbox in parts. A longer run confirms again.
	exportRunTTL = time.Hour
	// maxExportPart ends one part once it has sent this many message bytes.
	maxExportPart = 256 << 20
	// maxExports bounds streaming downloads server-wide; each user has one.
	maxExports = 2
	// exportSettingsPage is where a failed download sends the browser back.
	exportSettingsPage = "/settings/security?tab=export&export="
	// HTTP/1.0 has no chunking: without a Content-Length an aborted mbox
	// ends like a complete one.
	exportHTTP10 = "mbox export needs HTTP/1.1 between the proxy and KyPost (nginx: proxy_http_version 1.1), where a cut-off download is detectable; or choose EML zip"
)

// exportWriteWindow is the time a reader gets for one message, or one chunk of
// it: 30 seconds plus its size at 64 KiB/s, so a 25 MiB message fits a slow link while a
// stalled reader loses its slot.
func exportWriteWindow(size int) time.Duration {
	return 30*time.Second + time.Duration(size)*time.Second/(64<<10)
}

type exportGrant struct {
	User        string    `json:"user"`
	Session     string    `json:"session"` // sessionHash of the session it was issued to
	Mailbox     string    `json:"mailbox"`
	Folder      string    `json:"folder"`
	Format      string    `json:"format"`
	Correlation string    `json:"correlation"`
	Expires     time.Time `json:"expires"`
}

type mailExporter interface {
	ExportFolders(ctx context.Context, folder string) ([]string, error)
	ExportCount(ctx context.Context, folders []string) (int, error)
	Export(ctx context.Context, folders []string, fn func(mailbox.ExportMessage) error) error
	ExportLeft(ctx context.Context, folder string, after int64) (map[string]int, error)
	ExportAfter(ctx context.Context, folder string, after int64, fn func(mailbox.ExportMessage) error) error
}

type exportRefusal struct {
	status int
	error  string
}

func (e *exportRefusal) write(w http.ResponseWriter) {
	body := map[string]any{"error": e.error}
	if e.status == http.StatusForbidden {
		body["administratorIdentity"] = true
	}
	writeJSON(w, e.status, body)
}

// exporter admits the mailbox again; anything not native is 409.
func (s *Server) exporter(ctx context.Context, userID, mailboxID string) (mailExporter, *exportRefusal) {
	return nativeMail[mailExporter](s, ctx, userID, mailboxID, "export is available for native mailboxes; your provider offers its own export")
}

// nativeMail admits the mailbox again and returns its native client as T;
// anything not native is 409 with notNative.
func nativeMail[T any](s *Server, ctx context.Context, userID, mailboxID, notNative string) (T, *exportRefusal) {
	var none T
	_, native, err := s.nativeMailboxAssignment(ctx, userID, mailboxID)
	switch {
	case errors.Is(err, sso.ErrNativeAdministrator):
		return none, &exportRefusal{http.StatusForbidden, "administrator identities have no mailbox; use your everyday identity"}
	case errors.Is(err, sso.ErrNativeMailboxUnknown):
		return none, &exportRefusal{http.StatusNotFound, "mailbox not found"}
	case err != nil:
		return none, &exportRefusal{http.StatusServiceUnavailable, "mailbox authority is unavailable"}
	case native:
		client, err := s.mailboxMailClient(userID, mailboxID)
		if err != nil {
			return none, &exportRefusal{http.StatusServiceUnavailable, "mailbox is unavailable"}
		}
		if c, ok := client.(T); ok {
			return c, nil
		}
	}
	return none, &exportRefusal{http.StatusConflict, notNative}
}

// exportFolders resolves the folders to export.
func exportFolders(ctx context.Context, ex mailExporter, folder string) ([]string, *exportRefusal) {
	folders, err := ex.ExportFolders(ctx, folder)
	switch {
	case err == nil:
		return folders, nil
	case errors.Is(err, mailbox.ErrNotFound):
		return nil, &exportRefusal{http.StatusNotFound, "folder not found"}
	case errors.Is(err, imapadapter.ErrUnsafeMailbox):
		return nil, &exportRefusal{http.StatusBadRequest, "invalid folder"}
	}
	return nil, &exportRefusal{http.StatusServiceUnavailable, "mailbox is unavailable"}
}

// handleExportFolders lists every folder of the selected mailbox.
func (s *Server) handleExportFolders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	ex, refused := s.exporter(r.Context(), ac.UserID, ac.Mailbox)
	if refused != nil {
		refused.write(w)
		return
	}
	folders, refused := exportFolders(r.Context(), ex, "")
	if refused != nil {
		refused.write(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"folders": folders})
}

// handleExportStart proves the caller and mints the download grant. Only a
// browser session may export: the grant is bound to it.
func (s *Server) handleExportStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, session, ok := s.sessionOf(r)
	if !ok { // a device credential has no session
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "export needs a signed-in browser session"})
		return
	}
	var body struct {
		Mailbox    string `json:"mailbox"`
		Folder     string `json:"folder"`
		Format     string `json:"format"`
		AuthSecret string `json:"authSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Format != "mbox" && body.Format != "eml-zip" && body.Format != "messages" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "choose a format: mbox, eml-zip or messages"})
		return
	}
	if body.Format == "mbox" && !r.ProtoAtLeast(1, 1) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": exportHTTP10})
		return
	}
	r, ok = s.admitMailbox(w, r, body.Mailbox)
	if !ok {
		return
	}
	ac, _ := authFromContext(r)
	ex, refused := s.exporter(r.Context(), ac.UserID, ac.Mailbox)
	if refused != nil {
		refused.write(w)
		return
	}
	folders, refused := exportFolders(r.Context(), ex, body.Folder)
	if refused != nil {
		refused.write(w)
		return
	}
	if !s.confirmActor(w, r, ac.UserID, body.AuthSecret) {
		return
	}
	count, err := ex.ExportCount(r.Context(), folders)
	if err != nil {
		http.Error(w, "mailbox is unavailable", http.StatusServiceUnavailable)
		return
	}
	token, err := sso.RandomToken(32)
	if err != nil {
		http.Error(w, "export unavailable", http.StatusInternalServerError)
		return
	}
	correlation, err := sso.RandomToken(8)
	if err != nil {
		http.Error(w, "export unavailable", http.StatusInternalServerError)
		return
	}
	ttl, answer := exportGrantTTL, map[string]any{"url": "/api/export/" + token, "messages": count}
	if body.Format == "messages" {
		ttl = exportRunTTL
		// An export-only session reads no other key route, and needs the key's sealed copy.
		if ac.ExportOnly {
			u, err := s.users.Get(ac.UserID)
			if err != nil {
				writeUnavailable(w)
				return
			}
			answer["wrappedKey"] = u.PGPPrivateKeyWrapped
		}
	}
	answer["expiresInSeconds"] = int(ttl.Seconds())
	grant := exportGrant{User: ac.UserID, Session: sessionHash(session), Mailbox: ac.Mailbox, Format: body.Format, Correlation: correlation, Expires: time.Now().Add(ttl)}
	if body.Folder != "" {
		grant.Folder = folders[0]
	}
	if err := s.putExportGrant(token, grant); err != nil {
		writeUnavailable(w)
		return
	}
	s.auditExport(grant, "authorized", count, 0)
	writeJSON(w, http.StatusOK, answer)
}

// handleExportDownload spends a grant and streams the export. The browser
// navigated here, so a refusal sends it back to the export page with a code:
// expired (unknown, expired, spent, other session or user), busy (slot taken;
// the grant is kept and retry names it), proxy (mbox over HTTP/1.0; kept too)
// or unavailable.
func (s *Server) handleExportDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	back := func(code string) { http.Redirect(w, r, exportSettingsPage+code, http.StatusSeeOther) }
	ac, _ := authFromContext(r)
	_, session, ok := s.sessionOf(r)
	token := r.PathValue("token")
	// Taken before the grant is spent, so a busy org keeps its link for a retry.
	release, status, _ := s.takeOrgTransfer(ac.UserID)
	switch {
	case status == http.StatusConflict:
		back("busy&retry=" + url.QueryEscape(token))
		return
	case status != 0:
		back("unavailable")
		return
	}
	defer release()
	g, refusal := s.claimExportGrant(token, ac.UserID, ok, sessionHash(session), r.ProtoAtLeast(1, 1), false)
	if refusal != "" {
		back(refusal)
		return
	}
	defer s.endExport(g.User)

	ex, refused := s.exporter(r.Context(), g.User, g.Mailbox)
	var folders []string
	if refused == nil {
		folders, refused = exportFolders(r.Context(), ex, g.Folder)
	}
	if refused != nil {
		s.auditExport(g, "refused", 0, 0)
		back("unavailable")
		return
	}
	name, contentType := "kypost-mail-"+time.Now().UTC().Format("20060102T150405Z"), "application/mbox"
	if g.Format == "eml-zip" {
		name, contentType = name+".zip", "application/zip"
	} else {
		name += ".mbox"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	s.auditExport(g, "started", 0, 0)
	counted := s.newExportWriter(w, r, http.NewResponseController(w).SetWriteDeadline)
	buffered := bufio.NewWriterSize(counted, exportChunk)
	var archive *zip.Writer
	if g.Format == "eml-zip" {
		archive = zip.NewWriter(buffered)
	}
	messages := 0
	err := ex.Export(r.Context(), folders, func(m mailbox.ExportMessage) error {
		counted.until = time.Now().Add(exportWriteWindow(len(m.Raw)))
		messages++
		if archive != nil {
			return mailbox.WriteEML(archive, m)
		}
		return mailbox.WriteMboxrd(buffered, m)
	})
	if err == nil && archive != nil {
		err = archive.Close()
	}
	if err == nil {
		err = buffered.Flush()
	}
	if err != nil {
		s.auditExport(g, "failed", messages, counted.n)
		// Abort the connection: the client sees an unterminated chunked body.
		panic(http.ErrAbortHandler)
	}
	s.auditExport(g, "finished", messages, counted.n)
}

var errExportPartFull = errors.New("export part is full")

// handleExportMessages streams one part of a "messages" export: the messages with an ID above
// after, in the order of their IDs, each as mailbox.WriteFramed, until there are no more or
// limit message bytes are sent. A first line {"left":{folder: count}} counts the messages from
// here on, so a page whose access ends can name what is missing. A last line {"end":true,"more":bool} tells a whole part from
// one that was cut off; the last part's also has messages, what the mailbox or folder holds
// now, to compare with what was written. The page reads this itself, so refusals are JSON.
func (s *Server) handleExportMessages(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	after, afterErr := strconv.ParseInt(cmp.Or(q.Get("after"), "0"), 10, 64)
	limit, limitErr := strconv.ParseInt(cmp.Or(q.Get("limit"), strconv.Itoa(maxExportPart)), 10, 64)
	if afterErr != nil || after < 0 || limitErr != nil || limit < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "after and limit must be positive numbers"})
		return
	}
	limit = min(limit, maxExportPart)
	ac, _ := authFromContext(r)
	_, session, ok := s.sessionOf(r)
	release, status, refusal := s.takeOrgTransfer(ac.UserID)
	if status == http.StatusConflict {
		writeJSON(w, status, map[string]any{"error": refusal, "busy": "organization"})
		return
	}
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": refusal})
		return
	}
	defer release()
	g, refusal := s.claimExportGrant(r.PathValue("token"), ac.UserID, ok, sessionHash(session), true, true)
	if refusal == "expired" {
		writeJSON(w, http.StatusGone, map[string]any{"error": "this export ended; confirm it again to go on"})
		return
	}
	if refusal != "" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "another export is running; try again when it finishes", "busy": "server"})
		return
	}
	defer s.endExport(g.User)
	ex, refused := s.exporter(r.Context(), g.User, g.Mailbox)
	var folders []string
	if refused == nil {
		folders, refused = exportFolders(r.Context(), ex, g.Folder)
	}
	if refused != nil {
		refused.write(w)
		return
	}
	left, err := ex.ExportLeft(r.Context(), g.Folder, after)
	if err != nil {
		http.Error(w, "mailbox is unavailable", http.StatusServiceUnavailable)
		return
	}
	first, err := json.Marshal(map[string]any{"left": left})
	if err != nil {
		http.Error(w, "export unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	counted := s.newExportWriter(w, r, http.NewResponseController(w).SetWriteDeadline)
	signedIn := counted.live
	counted.live = func() bool { return time.Now().Before(g.Expires) && signedIn() }
	buffered := bufio.NewWriterSize(counted, exportChunk)
	_, _ = buffered.Write(append(first, '\n')) // its error is the next write's too
	messages, sent := 0, int64(0)
	err = ex.ExportAfter(r.Context(), g.Folder, after, func(m mailbox.ExportMessage) error {
		if sent >= limit {
			return errExportPartFull
		}
		counted.until = time.Now().Add(exportWriteWindow(len(m.Raw)))
		messages++
		sent += int64(len(m.Raw))
		return mailbox.WriteFramed(buffered, m)
	})
	more := errors.Is(err, errExportPartFull)
	end := `{"end":true,"more":true}`
	if err == nil {
		var count int
		count, err = ex.ExportCount(r.Context(), folders)
		end = fmt.Sprintf(`{"end":true,"more":false,"messages":%d}`, count)
	} else if more {
		err = nil
	}
	if err == nil {
		if _, err = buffered.WriteString(end + "\n"); err == nil {
			err = buffered.Flush()
		}
	}
	if err != nil {
		s.auditExport(g, "failed", messages, counted.n)
		panic(http.ErrAbortHandler) // the page sees a part without its last line
	}
	s.auditExport(g, "part", messages, counted.n)
}

// handleExportEnd ends an export's grant, for the page once its run is over. Only the session
// that got the grant can; for any other there is none.
func (s *Server) handleExportEnd(w http.ResponseWriter, r *http.Request) {
	ac, _ := authFromContext(r)
	_, session, ok := s.sessionOf(r)
	token := r.PathValue("token")
	edit := func(v *exportGrant, found bool) (rowEdit, bool) {
		if ok && found && v.User == ac.UserID && v.Session == sessionHash(session) {
			return rowDrop, true
		}
		return rowKeep, false
	}
	var ended bool
	if s.shared != nil {
		ended = editRow(s.shared, "export", token, edit)
	} else {
		s.exportMu.Lock()
		v, found := s.exports[token]
		if _, ended = edit(&v, found); ended {
			delete(s.exports, token)
		}
		s.exportMu.Unlock()
	}
	if !ended {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such export"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// exportSessionRecheck is how often a running export confirms its session.
var exportSessionRecheck = 5 * time.Second

var errExportSessionEnded = errors.New("export stopped: its session ended")

func (s *Server) endExport(user string) {
	s.exportMu.Lock()
	delete(s.exporting, user)
	s.exportMu.Unlock()
}

// auditExport records the export without correspondence: never subjects or
// addresses. The correlation ID is random per grant, never the token.
func (s *Server) auditExport(g exportGrant, result string, messages int, bytes int64) {
	slog.New(s.logger.Handler()).Info("mail export", "actor", g.User, "action", "mail_export", "target", cmp.Or(g.Mailbox, g.User), "format", logging.Escape(g.Format), "messages", int64(messages), "bytes", bytes, "result", result, "correlation_id", g.Correlation)
}

// exportChunk bounds one write to the client.
const exportChunk = 64 << 10

// exportWriter is where an export's bytes leave. Before a chunk, at most every
// exportSessionRecheck, it confirms the session, so a sign-out, role change or
// deactivation stops the export within a message too. A chunk that stalls ends the
// export after its own window, and never later than until, the whole message's.
type exportWriter struct {
	w        io.Writer
	deadline func(time.Time) error // the connection's, from the handler, whose route is a long one
	live     func() bool
	checked  time.Time
	until    time.Time
	n        int64
}

func (s *Server) newExportWriter(w http.ResponseWriter, r *http.Request, deadline func(time.Time) error) *exportWriter {
	now := time.Now()
	return &exportWriter{w: w, deadline: deadline, checked: now, until: now.Add(exportWriteWindow(0)), live: func() bool {
		_, live, err := s.currentUser(r)
		return err == nil && live
	}}
}

func (e *exportWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if time.Since(e.checked) > exportSessionRecheck {
			if !e.live() {
				return written, errExportSessionEnded
			}
			e.checked = time.Now()
		}
		chunk := p[:min(len(p), exportChunk)]
		end := time.Now().Add(exportWriteWindow(len(chunk)))
		if e.until.Before(end) {
			end = e.until
		}
		// Unsupported only on test writers; the server-wide timeout then applies.
		_ = e.deadline(end)
		n, err := e.w.Write(chunk)
		written += n
		e.n += int64(n)
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

// putExportGrant records the one unspent export grant of its user, dropping expired ones.
func (s *Server) putExportGrant(token string, g exportGrant) error {
	if s.shared != nil {
		return putRow(s.shared, "export", token, g.User, g, g.Expires, true)
	}
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	if s.exports == nil {
		s.exports = map[string]exportGrant{}
	}
	for k, old := range s.exports {
		if old.User == g.User || !time.Now().Before(old.Expires) {
			delete(s.exports, k)
		}
	}
	s.exports[token] = g
	return nil
}

// claimExportGrant spends token's grant for user's session and takes this process's export
// slot, or names the refusal: expired, proxy (mbox needs HTTP/1.1), busy (the grant is kept
// for a retry). On PostgreSQL the spend is a compare-and-delete, so a grant downloads once
// across replicas; the slots stay per process. part claims one part of a "messages" export,
// whose grant stays for the next; neither kind of grant serves the other's route.
func (s *Server) claimExportGrant(token, user string, signedIn bool, session string, http11, part bool) (exportGrant, string) {
	now := time.Now()
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	var g exportGrant
	refusal := "expired"
	edit := func(v *exportGrant, found bool) (rowEdit, bool) {
		switch {
		case found && !now.Before(v.Expires):
			return rowDrop, false
		case !signedIn || !found || v.User != user || v.Session != session || part != (v.Format == "messages"):
			return rowKeep, false
		case v.Format == "mbox" && !http11:
			refusal = "proxy"
			return rowKeep, false
		case s.exporting[v.User] || len(s.exporting) >= maxExports:
			refusal = "busy&retry=" + url.QueryEscape(token)
			return rowKeep, false
		}
		g = *v
		if part {
			return rowKeep, true
		}
		return rowDrop, true
	}
	var spent bool
	if s.shared != nil {
		spent = editRow(s.shared, "export", token, edit)
	} else {
		v, found := s.exports[token]
		action, ok := edit(&v, found)
		if action == rowDrop {
			delete(s.exports, token)
		}
		spent = ok
	}
	if !spent {
		return exportGrant{}, refusal
	}
	if s.exporting == nil {
		s.exporting = map[string]bool{}
	}
	s.exporting[g.User] = true
	return g, ""
}
