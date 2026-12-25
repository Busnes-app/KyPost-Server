package tenancy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

const (
	NameUnavailableMessage = "This name isn’t available. Choose another or contact support."
	NameUncheckedMessage   = "We couldn’t check this name just now. Try again in a minute." // ErrNameCheck
)

var (
	ErrNameUnavailable = errors.New("name unavailable")
	ErrNameCheck       = errors.New("reserved name check unavailable")
	ErrInvalidName     = errors.New("invalid name claim")
)

type NameClaim struct {
	Field   string `json:"field"`
	Value   string `json:"value"`
	Address string `json:"address,omitempty"`
}

func SendAsNameClaims(email, label string) []NameClaim {
	claims := []NameClaim{{Field: "send_as_address", Value: email}}
	if label != "" {
		claims = append(claims, NameClaim{Field: "sender_label", Value: label, Address: email})
	}
	return claims
}

const nameCheckTimeout = 3 * time.Second

// CheckReservedNames authorizes only the immediate write for this target. The
// org must come from an admitted account or staff target, not the request body.
func CheckReservedNames(ctx context.Context, db *sql.DB, cells []string, dir suitedir.Client, org, target string, claims []NameClaim) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, nameCheckTimeout)
	defer cancel()
	o, err := LookupOrg(ctx, db, org)
	if err != nil || !o.Served(time.Now()) || !slices.Contains(cells, o.HomeRegion) ||
		dir.ClientID != "kypost" || dir.ClientSecret == "" || !config.ValidOrgID(target) {
		return "", ErrNameCheck
	}
	base, err := url.Parse(dir.Issuer)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" ||
		base.Scheme != "https" && (base.Scheme != "http" || !net.ParseIP(base.Hostname()).IsLoopback()) {
		return "", ErrNameCheck
	}
	for _, claim := range claims {
		if len(claim.Value) == 0 || len(claim.Value) > 512 || len(claim.Address) > 512 {
			return "", ErrInvalidName
		}
	}
	body, err := json.Marshal(struct {
		Org    string      `json:"org_id"`
		Region string      `json:"home_region"`
		Target string      `json:"target"`
		Claims []NameClaim `json:"claims"`
	}{org, o.HomeRegion, target, claims})
	if err != nil {
		return "", ErrNameCheck
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.JoinPath("api/suite/v1/reserved-names/check").String(), bytes.NewReader(body))
	if err != nil {
		return "", ErrNameCheck
	}
	req.SetBasicAuth(dir.ClientID, dir.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{}
	if dir.HTTP != nil {
		client = *dir.HTTP
	}
	client.Timeout = nameCheckTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", ErrNameCheck
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return "", ErrNameUnavailable
	case http.StatusBadRequest:
		return "", ErrInvalidName
	case http.StatusNotFound:
		// Trying again won't help: this is for staff, who find it nowhere else.
		slog.Error("KyIdentity doesn't know this server for the cell, or the organisation there; names can't be checked",
			"actor", "system", "task_id", "reserved-names", "action", "check_name", "target", o.HomeRegion, "result", "not_found",
			"remediation", "register the cell for the client kypost in KyIdentity")
		return "", ErrNameCheck
	default:
		return "", ErrNameCheck
	}
	var result struct {
		Revision string `json:"policy_revision"`
		Decision string `json:"decision_id"`
	}
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &result) != nil ||
		strings.TrimSpace(result.Revision) == "" || !config.ValidOrgID(result.Decision) {
		return "", ErrNameCheck
	}
	return result.Decision, nil
}
