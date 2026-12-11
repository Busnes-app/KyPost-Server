package tenancy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

const FeedbackDKIMSelectorEnv = "KYPOST_FEEDBACK_DKIM_SELECTOR"
const FeedbackDKIMKeyFile = "feedback-dkim.pem"

var feedbackSelector = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidFeedbackDomain checks the exact per-cell DNS name on the MX config wire.
func ValidFeedbackDomain(domain string) bool {
	code, ok := strings.CutSuffix(domain, "."+directfeedback.BaseDomain)
	_, known := RelayCell(code)
	return ok && known
}

type FeedbackCell struct {
	Code, Domain, Selector string
}

// CellFeedback derives this deployment's only feedback domain from the
// already allocated prefix-free code. The MX receives the domain over pinned
// TLS and the receiver needs no access to the signing key.
func CellFeedback() (FeedbackCell, error) {
	selector := strings.TrimSpace(os.Getenv(FeedbackDKIMSelectorEnv))
	if selector == "" {
		return FeedbackCell{}, nil
	}
	if !feedbackSelector.MatchString(selector) {
		return FeedbackCell{}, errors.New(FeedbackDKIMSelectorEnv + " must be a lowercase DNS label")
	}
	mode, _, err := config.Tenancy()
	cells, cellsErr := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil || cellsErr != nil || mode != config.TenancyMulti || len(cells) != 1 {
		return FeedbackCell{}, errors.New(FeedbackDKIMSelectorEnv + " requires multi tenancy and exactly one KY_CELLS region")
	}
	code, ok := RelayCode(cells[0])
	if !ok {
		return FeedbackCell{}, ErrNoRelayCode
	}
	return FeedbackCell{Code: code, Domain: code + "." + directfeedback.BaseDomain, Selector: selector}, nil
}

// LoadFeedbackSigner reads the operator-provisioned key from the private root.
func LoadFeedbackSigner(secretDir string) (mailmsg.FeedbackSigner, error) {
	cell, err := CellFeedback()
	if err != nil || cell.Domain == "" {
		return mailmsg.FeedbackSigner{}, err
	}
	return mailmsg.LoadFeedbackSigner(filepath.Join(secretDir, FeedbackDKIMKeyFile), cell.Domain, cell.Code, cell.Selector)
}
