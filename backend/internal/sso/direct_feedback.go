package sso

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// DirectReportDenied reports a permanent authentication or enrollment refusal.
type DirectReportDenied string

func (e DirectReportDenied) Error() string { return string(e) }

// verifyDirectReporter authenticates the outer report, including its entire body,
// From, Date and MIME interpretation. Authentication-Results is never evidence.
func verifyDirectReporter(ctx context.Context, raw []byte, report directfeedback.Report, reporters []directfeedback.Reporter, lookupTXT func(context.Context, string) ([]string, error)) (bool, error) {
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
		records, err := lookupTXT(ctx, name+".")
		var dns *net.DNSError
		if err != nil && (!errors.As(err, &dns) || !dns.IsNotFound) {
			unavailable.Store(true)
		}
		return records, err
	}
	signed := imapadapter.DKIMSignedHeadersWithLookup(raw, signer, lookup, "from", "date", "content-type")
	from, err := mail.ParseAddress(signed["from"])
	if err == nil && strings.ToLower(from.Address) == report.From && signed["date"] != "" && signed["content-type"] != "" {
		return true, nil
	}
	if unavailable.Load() {
		return false, errors.New("report signing key unavailable")
	}
	return false, nil
}

// ProcessDirectFeedback is the common HTTP and receiving-tier trust boundary.
// routes contains the admitted SMTP feedback local parts, or nil for a collector.
// The signed report determines its kind; each bounce tag must bind to its ID.
func ProcessDirectFeedback(ctx context.Context, ledger *state.Store, stateDir string, raw []byte, reporters []directfeedback.Reporter, routes []string, lookupTXT func(context.Context, string) ([]string, error)) (state.DirectDelivery, string, error) {
	var empty state.DirectDelivery
	report, err := directfeedback.Parse(raw)
	if err != nil {
		return empty, "", err
	}
	for _, route := range routes {
		if route != "fbl" && route != "b+"+report.ID {
			return empty, "", DirectReportDenied("report does not match its feedback address")
		}
	}
	verified, err := verifyDirectReporter(ctx, raw, report, reporters, lookupTXT)
	if err != nil {
		return empty, "", errors.New("report signing key unavailable; retry")
	}
	if !verified {
		return empty, "", DirectReportDenied("reporter not authenticated")
	}
	if err := RequireNativeRestoreReleased(stateDir); err != nil {
		return empty, "", errors.New("feedback held during native restore")
	}
	d, err := ledger.DirectDelivery(ctx, report.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, "", nil
	}
	if err != nil {
		return empty, "", errors.New("feedback attribution unavailable; retry")
	}
	now, err := ledger.SendNow(ctx, time.Now())
	if err != nil {
		return empty, "", errors.New("feedback clock unavailable; retry")
	}
	if !directfeedback.Allows(reporters, report.From, d.Recipient, report.Kind) || report.Date.After(now.Add(5*time.Minute)) || report.Date.Before(time.Unix(d.At, 0).Add(-5*time.Minute)) {
		return empty, "", DirectReportDenied("report outside enrollment or delivery window")
	}
	d, err = ledger.ApplyDirectFeedback(ctx, report.ID, report.Recipient, report.Kind, now.Unix())
	if err == nil && d.UserID != "" {
		_, _, err = ledger.EvaluateSESPause(ctx, d.UserID, d.OrgID, now.Unix())
	}
	if err != nil {
		return empty, "", errors.New("feedback not recorded; retry")
	}
	return d, report.Kind, nil
}
