package tenancy

import (
	"bytes"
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
	// AccountHolder is the subject of the organisation's account holder, who gets the mail for
	// postmaster@ and abuse@ on its own domains and assigns addresses there.
	AccountHolder string `json:"account_holder"`
}

// feedOrg is an entry as the feed writes it: its two limits tell 0 from a missing field, and
// hide ExternalSend's own.
type feedOrg struct {
	ListedOrg
	PerHour          *int `json:"externalSendPerHour"`
	RecipientsPerDay *int `json:"externalRecipientsPerDay"`
}

// listed is o with its limits in ExternalSend.
func (o feedOrg) listed() ListedOrg {
	limit := func(n *int) int {
		switch {
		case n == nil:
			return 0
		case *n == 0 && o.State == externalGranted:
			return -1
		}
		return *n
	}
	o.ExternalSend.PerHour, o.ExternalSend.RecipientsPerDay = limit(o.PerHour), limit(o.RecipientsPerDay)
	return o.ListedOrg
}

// ListOrgs preserves suitedir.Orgs' bounded pagination and safe revision replay.
// No transport interception, second authority feed or editable quota is involved.
func ListOrgs(ctx context.Context, dir suitedir.Client, since int64) ([]ListedOrg, int64, error) {
	if since < 0 {
		return nil, since, errors.New("tenancy: negative org cursor")
	}
	client, err := newSuiteFeed(dir)
	if err != nil {
		return nil, since, err
	}
	q := url.Values{"since": {strconv.FormatInt(since, 10)}, "limit": {"500"}}
	orgs, last := []ListedOrg{}, since
	for page := 0; ; page++ {
		if page == 100 {
			if last-1 <= since {
				return nil, since, errors.New("tenancy: one revision fills every org page")
			}
			return orgs, last - 1, nil
		}
		var body struct {
			Orgs []feedOrg `json:"orgs"`
			Next string    `json:"next"`
		}
		raw, err := client.get(ctx, "org feed", q, "api", "suite", "orgs")
		if err != nil {
			return nil, since, err
		}
		if json.Unmarshal(raw, &body) != nil || body.Orgs == nil {
			return nil, since, errors.New("tenancy: malformed org feed")
		}
		for _, o := range body.Orgs {
			if ValidOrg(o.Org) != nil || len(o.Quotas) == 0 || o.Revision < last || o.Revision <= since {
				return nil, since, errors.New("tenancy: malformed org entry")
			}
			if o.HomeRegion != "" && !validCell(o.HomeRegion) {
				return nil, since, errors.New("tenancy: malformed org cell")
			}
			last = o.Revision
			orgs = append(orgs, o.listed())
		}
		if body.Next == "" || len(body.Orgs) == 0 {
			return orgs, last, nil
		}
		if body.Next == q.Get("cursor") {
			return nil, since, errors.New("tenancy: org cursor did not advance")
		}
		q = url.Values{"cursor": {body.Next}, "limit": {"500"}}
	}
}

// suiteFeed reads a KyIdentity feed as this confidential client.
type suiteFeed struct {
	dir  suitedir.Client
	base *url.URL
	http http.Client
}

func newSuiteFeed(dir suitedir.Client) (suiteFeed, error) {
	base, err := url.Parse(strings.TrimRight(dir.Issuer, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		base.Scheme != "https" && (base.Scheme != "http" || !loopbackHost(base.Hostname())) {
		return suiteFeed{}, suitedir.ErrInsecureIssuer
	}
	client := http.Client{Timeout: 10 * time.Second}
	if dir.HTTP != nil {
		client = *dir.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are refused") }
	return suiteFeed{dir: dir, base: base, http: client}, nil
}

// get returns one page, at most 4 MiB. Its errors name the feed, never a URL.
func (f suiteFeed) get(ctx context.Context, feed string, q url.Values, path ...string) ([]byte, error) {
	status, raw, err := f.do(ctx, http.MethodGet, feed, q, nil, path...)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("tenancy: %s unavailable or oversized", feed)
	}
	return raw, nil
}

// send writes body (nil: none). It returns the status and, for a refusal, KyIdentity's code.
func (f suiteFeed) send(ctx context.Context, method, feed string, body any, path ...string) (status int, code string, err error) {
	var in []byte
	if body != nil {
		if in, err = json.Marshal(body); err != nil {
			return 0, "", err
		}
	}
	status, raw, err := f.do(ctx, method, feed, nil, in, path...)
	if err != nil || status < 300 {
		return status, "", err
	}
	var refusal struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &refusal) // a proxy's page has no code
	return status, refusal.Error, nil
}

func (f suiteFeed) do(ctx context.Context, method, feed string, q url.Values, body []byte, path ...string) (int, []byte, error) {
	u := f.base.JoinPath(path...)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.SetBasicAuth(f.dir.ClientID, f.dir.ClientSecret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.http.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return 0, nil, fmt.Errorf("tenancy: %s: %w", feed, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return 0, nil, suitedir.ErrUnauthorized
	}
	if readErr != nil || len(raw) > 4<<20 {
		return 0, nil, fmt.Errorf("tenancy: %s unavailable or oversized", feed)
	}
	return resp.StatusCode, raw, nil
}

// validCell reports whether cell is one home region slug.
func validCell(cell string) bool {
	cells, err := config.Cells(cell)
	return err == nil && len(cells) == 1 && cells[0] == cell
}
