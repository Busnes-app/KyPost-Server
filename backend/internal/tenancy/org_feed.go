package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// ListedOrg extends the shared decoder locally until suitedir carries KyPost's
// payment fields. The same authenticated response supplies every entitlement.
type ListedOrg struct {
	suitedir.Org
	ExternalSend
}

// ListOrgs preserves suitedir.Orgs' bounded pagination and safe revision replay.
// No transport interception, second authority feed or editable quota is involved.
func ListOrgs(ctx context.Context, dir suitedir.Client, since int64) ([]ListedOrg, int64, error) {
	if since < 0 {
		return nil, since, errors.New("tenancy: negative org cursor")
	}
	base, err := url.Parse(strings.TrimRight(dir.Issuer, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		base.Scheme != "https" && (base.Scheme != "http" || !loopbackHost(base.Hostname())) {
		return nil, since, suitedir.ErrInsecureIssuer
	}
	client := http.Client{Timeout: 10 * time.Second}
	if dir.HTTP != nil {
		client = *dir.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are refused") }
	q := url.Values{"since": {strconv.FormatInt(since, 10)}, "limit": {"500"}}
	orgs, last := []ListedOrg{}, since
	for page := 0; ; page++ {
		if page == 100 {
			if last-1 <= since {
				return nil, since, errors.New("tenancy: one revision fills every org page")
			}
			return orgs, last - 1, nil
		}
		u := base.JoinPath("api", "suite", "orgs")
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, since, err
		}
		req.SetBasicAuth(dir.ClientID, dir.ClientSecret)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			var uerr *url.Error
			if errors.As(err, &uerr) {
				err = uerr.Err
			}
			return nil, since, fmt.Errorf("tenancy: org feed: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, since, suitedir.ErrUnauthorized
		}
		if readErr != nil || resp.StatusCode != http.StatusOK || len(raw) > 4<<20 {
			return nil, since, errors.New("tenancy: org feed unavailable or oversized")
		}
		var body struct {
			Orgs []ListedOrg `json:"orgs"`
			Next string      `json:"next"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Orgs == nil {
			return nil, since, errors.New("tenancy: malformed org feed")
		}
		for _, o := range body.Orgs {
			if ValidOrg(o.Org) != nil || len(o.Quotas) == 0 || o.Revision < last || o.Revision <= since {
				return nil, since, errors.New("tenancy: malformed org entry")
			}
			if o.HomeRegion != "" {
				if cells, err := config.Cells(o.HomeRegion); err != nil || len(cells) != 1 || cells[0] != o.HomeRegion {
					return nil, since, errors.New("tenancy: malformed org cell")
				}
			}
			last = o.Revision
		}
		orgs = append(orgs, body.Orgs...)
		if body.Next == "" || len(body.Orgs) == 0 {
			return orgs, last, nil
		}
		if body.Next == q.Get("cursor") {
			return nil, since, errors.New("tenancy: org cursor did not advance")
		}
		q = url.Values{"cursor": {body.Next}, "limit": {"500"}}
	}
}
