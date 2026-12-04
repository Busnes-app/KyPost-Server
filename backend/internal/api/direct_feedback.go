package api

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// verifyDirectReporter authenticates the outer report, including its entire body,
// From, Date and MIME interpretation. Authentication-Results is never evidence.
func (s *Server) verifyDirectReporter(ctx context.Context, raw []byte, report directfeedback.Report, reporters []directfeedback.Reporter) (bool, error) {
	signer := ""
	for _, p := range reporters {
		if p.From == report.From && p.Kind == report.Kind {
			signer = p.Signer
			break
		}
	}
	if signer == "" {
		return false, nil
	}
	var unavailable atomic.Bool
	lookup := func(name string) ([]string, error) {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if !strings.HasSuffix(name, "._domainkey."+signer) {
			return nil, directfeedback.ErrReport
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var records []string
		var err error
		if s.dnsResolver != nil {
			records, err = s.dnsResolver.LookupTXT(ctx, name+".")
		} else {
			records, err = net.DefaultResolver.LookupTXT(ctx, name+".")
		}
		var dns *net.DNSError
		if err != nil && (!errors.As(err, &dns) || !dns.IsNotFound) {
			unavailable.Store(true)
		}
		return records, err
	}
	signed := imapadapter.DKIMSignedHeadersWithLookup(raw, signer, lookup)
	from, err := mail.ParseAddress(signed["from"])
	if err == nil && strings.ToLower(from.Address) == report.From && signed["date"] != "" && signed["content-type"] != "" {
		return true, nil
	}
	if unavailable.Load() {
		return false, errors.New("report signing key unavailable")
	}
	return false, nil
}

func (s *Server) handleDirectFeedback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	reporters, err := config.DirectReporters()
	if err != nil {
		http.Error(w, "feedback policy unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(reporters) == 0 {
		http.NotFound(w, r)
		return
	}
	if s.feedbackOff(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(r.Body, directfeedback.MaxReport+1))
	if err != nil || len(raw) > directfeedback.MaxReport {
		http.Error(w, "invalid delivery report", http.StatusBadRequest)
		return
	}
	report, err := directfeedback.Parse(raw)
	if err != nil {
		http.Error(w, "invalid delivery report", http.StatusBadRequest)
		return
	}
	verified, err := s.verifyDirectReporter(ctx, raw, report, reporters)
	if err != nil {
		http.Error(w, "report signing key unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if !verified {
		http.Error(w, "reporter not authenticated", http.StatusForbidden)
		return
	}
	if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
		http.Error(w, "feedback held during native restore", http.StatusServiceUnavailable)
		return
	}
	d, err := s.globalStore.DirectDelivery(ctx, report.ID)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		http.Error(w, "feedback attribution unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	now, err := s.globalStore.SendNow(ctx, time.Now())
	if err != nil {
		http.Error(w, "feedback clock unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if !directfeedback.Allows(reporters, report.From, d.Recipient, report.Kind) || report.Date.After(now.Add(5*time.Minute)) || report.Date.Before(time.Unix(d.At, 0).Add(-5*time.Minute)) {
		http.Error(w, "report outside enrollment or delivery window", http.StatusForbidden)
		return
	}
	d, err = s.globalStore.ApplyDirectFeedback(ctx, report.ID, report.Recipient, report.Kind, now.Unix())
	if err == nil && d.UserID != "" {
		_, _, err = s.globalStore.EvaluateSESPause(ctx, d.UserID, d.OrgID, now.Unix())
	}
	if err != nil {
		http.Error(w, "feedback not recorded; retry", http.StatusServiceUnavailable)
		return
	}
	if d.UserID != "" {
		s.logger.Info("direct delivery feedback recorded", "task_id", "direct-feedback", "actor", "direct-reporter", "user_id", d.UserID, "target", d.UserID, "correlation_id", d.Job, "action", "record_feedback", "result", report.Kind)
	}
	w.WriteHeader(http.StatusNoContent)
}
