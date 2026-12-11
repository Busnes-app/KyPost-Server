package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

const receivingFeedbackTooLarge = 15

// classifyReceivingRecipients reports whether a newline-separated recipient
// list contains ordinary mailbox recipients, feedback-namespace recipients, or both.
func classifyReceivingRecipients(list string) (hasMailbox, hasFeedback bool) {
	for addr := range strings.SplitSeq(list, "\n") {
		if directfeedback.InNamespace(sso.AddressDomain(addr)) {
			hasFeedback = true
		} else {
			hasMailbox = true
		}
	}
	return hasMailbox, hasFeedback
}

func oversizedFeedback(actor, id string) error {
	slog.Warn("oversized direct delivery report rejected", "actor", actor, "task_id", "direct-feedback", "action", "reject_report", "target", "smtp", "result", "report_too_large", "correlation_id", id)
	return &receivingCommandError{err: errors.New("feedback report exceeds 256 KiB"), code: receivingFeedbackTooLarge}
}

func (r *receivingRuntime) feedbackRoute(recipient string) (string, error) {
	local, domain, ok := strings.Cut(recipient, "@")
	id, bounce := strings.CutPrefix(local, "b+")
	validLocal := local == "fbl" || bounce && directfeedback.ValidID(id)
	if !ok || r.feedbackDomain == "" || !strings.EqualFold(domain, r.feedbackDomain) || !validLocal {
		return "", ingress.ErrRoute
	}
	return local, nil
}

func (r *receivingRuntime) receiveFeedback(ctx context.Context, id, recipients string, input io.Reader) error {
	var routes []string
	for recipient := range strings.SplitSeq(recipients, "\n") {
		route, err := r.feedbackRoute(recipient)
		if err != nil {
			return &receivingCommandError{err: errors.New("invalid feedback recipient"), code: 4}
		}
		routes = append(routes, route)
	}
	raw, err := readReceivingMessageLimit(ctx, input, directfeedback.MaxReport)
	if errors.Is(err, ingress.ErrCapacity) {
		return oversizedFeedback(r.gatewayID(), id)
	}
	if err != nil {
		return err
	}
	reporters, err := config.DirectReporters()
	if err != nil || len(reporters) == 0 {
		return errors.New("feedback policy unavailable")
	}
	lookup := net.DefaultResolver.LookupTXT
	if r.hostedLookupTXT != nil {
		lookup = r.hostedLookupTXT
	}
	d, kind, err := sso.ProcessDirectFeedback(ctx, r.state, r.stateDir, raw, reporters, routes, lookup)
	var denied sso.DirectReportDenied
	switch {
	case errors.Is(err, directfeedback.ErrReport), errors.As(err, &denied):
		return &receivingCommandError{err: err, code: 4}
	case err != nil:
		return err
	}
	if d.UserID != "" {
		slog.Info("direct delivery feedback recorded", "actor", r.gatewayID(), "task_id", "direct-feedback", "action", "record_feedback", "target", "smtp", "result", kind, "correlation_id", id)
	}
	return nil
}
