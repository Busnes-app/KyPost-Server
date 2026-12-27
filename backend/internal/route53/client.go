// Package route53 writes and removes the TXT records of one Amazon Route 53 hosted zone. It
// uses two API calls, ListResourceRecordSets and ChangeResourceRecordSets with CREATE and
// DELETE, so its credential needs no other permission.
package route53

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	apiEndpoint = "https://route53.amazonaws.com"
	apiVersion  = "2013-04-01"
	xmlns       = "https://route53.amazonaws.com/doc/" + apiVersion + "/"
	maxAnswer   = 1 << 20
	// requestGap keeps one process below the five requests a second an AWS account has.
	requestGap     = 250 * time.Millisecond
	requestTimeout = 10 * time.Second
	stringLimit    = 255 // of one string in a TXT record
)

var (
	zoneID    = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)
	accessKey = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	secretKey = regexp.MustCompile(`^[A-Za-z0-9/+=]{16,128}$`)
	dnsName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	txtValue  = regexp.MustCompile(`^"[^"\\]*"([ \t]+"[^"\\]*")*$`)
	errorCode = regexp.MustCompile(`^[A-Za-z]{1,64}$`)
)

var errUnreadable = errors.New("the Route 53 API gave no readable answer")

// Client works on the one zone whose name is suffix. It sends one request at a time, because
// Route 53 refuses a second one to a zone that still works on the first.
type Client struct {
	endpoint, zone, suffix, accessKey, secretKey string

	http   *http.Client
	now    func() time.Time
	gap    time.Duration
	turn   chan struct{} // holds the one turn; its owner may use the two fields below
	next   time.Time     // when the next request may start
	zoneOK bool          // the zone was seen to be suffix's
}

func (*Client) String() string   { return "route53.Client" }
func (*Client) GoString() string { return "route53.Client" }

// New checks the form of its values and sends nothing. No error repeats a value.
func New(zone, suffix, accessKeyID, secretAccessKey string) (*Client, error) {
	switch {
	case !zoneID.MatchString(zone):
		return nil, errors.New("the hosted zone ID must be 1 to 32 capital letters and digits")
	case !dnsName.MatchString(suffix):
		return nil, errors.New("the zone's name must be a lowercase domain")
	case !accessKey.MatchString(accessKeyID) || !secretKey.MatchString(secretAccessKey):
		return nil, errors.New("the access key is malformed")
	}
	return &Client{endpoint: apiEndpoint, zone: zone, suffix: suffix, accessKey: accessKeyID, secretKey: secretAccessKey,
		http: &http.Client{Timeout: requestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:  time.Now, gap: requestGap, turn: make(chan struct{}, 1)}, nil
}

type record struct {
	Value string `xml:"Value"`
}

type recordSet struct {
	Name    string   `xml:"Name"`
	Type    string   `xml:"Type"`
	Routing string   `xml:"SetIdentifier,omitempty"` // one of several at the name, by a routing policy
	TTL     int64    `xml:"TTL"`
	Records []record `xml:"ResourceRecords>ResourceRecord"`
}

// listAnswer is asked for one record set. Every answer has List, Truncated and Max, and one
// with more to come names the next record set.
type listAnswer struct {
	XMLName xml.Name `xml:"ListResourceRecordSetsResponse"`
	List    *struct {
		Sets []recordSet `xml:"ResourceRecordSet"`
	} `xml:"ResourceRecordSets"`
	Truncated string `xml:"IsTruncated"`
	NextName  string `xml:"NextRecordName"`
	NextType  string `xml:"NextRecordType"`
	Max       string `xml:"MaxItems"`
}

// set is the one record set of the answer, nil at the end of the zone. An answer that is not
// whole is an error, as "no record" lets a caller destroy keys.
func (a listAnswer) set() (*recordSet, error) {
	switch {
	case a.List == nil || a.Max != "1" || len(a.List.Sets) > 1:
		return nil, errUnreadable
	case a.Truncated == "true" && (len(a.List.Sets) == 0 || a.NextName == "" || a.NextType == ""):
		return nil, errUnreadable
	case a.Truncated != "true" && (a.Truncated != "false" || a.NextName != "" || a.NextType != ""):
		return nil, errUnreadable
	case len(a.List.Sets) == 0:
		return nil, nil
	case a.List.Sets[0].Type == "":
		return nil, errUnreadable
	}
	return &a.List.Sets[0], nil
}

// order compares two record sets as a zone's list does: by name, its last label first, then
// by type.
func order(name, kind, name2, kind2 string) int {
	reversed := func(n string) []string {
		l := strings.Split(strings.TrimSuffix(n, "."), ".")
		slices.Reverse(l)
		return l
	}
	return cmp.Or(slices.Compare(reversed(name), reversed(name2)), strings.Compare(kind, kind2))
}

type changeRequest struct {
	XMLName xml.Name  `xml:"ChangeResourceRecordSetsRequest"`
	Xmlns   string    `xml:"xmlns,attr"`
	Action  string    `xml:"ChangeBatch>Changes>Change>Action"`
	Set     recordSet `xml:"ChangeBatch>Changes>Change>ResourceRecordSet"`
}

// Get returns the TXT values at name, each with its strings joined, and none without a record.
func (c *Client) Get(ctx context.Context, name string) ([]string, error) {
	set, err := c.find(ctx, name)
	if err != nil || set == nil {
		return nil, err
	}
	values := make([]string, len(set.Records))
	for i, r := range set.Records {
		values[i] = joined(r.Value)
	}
	return values, nil
}

// Put creates the TXT record at name. Route 53 refuses it where a record is there already.
func (c *Client) Put(ctx context.Context, name, value string, ttl time.Duration) error {
	if strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' }) || value == "" {
		return errors.New("a TXT value must be printable ASCII without quotes and backslashes")
	}
	if err := c.inZone(name); err != nil {
		return err
	}
	return c.change(ctx, "CREATE", recordSet{Name: name + ".", Type: "TXT", TTL: int64(ttl / time.Second), Records: []record{{quoted(value)}}})
}

// Delete removes the TXT record at name if it has one value and ours is true of it; one that
// is not there is no error. Route 53 wants the stored value and TTL, so a record that changes
// in between is refused and stays.
func (c *Client) Delete(ctx context.Context, name string, ours func(value string) bool) error {
	set, err := c.find(ctx, name)
	if err != nil || set == nil {
		return err
	}
	if len(set.Records) != 1 || !ours(joined(set.Records[0].Value)) {
		return errors.New("the zone holds a TXT record that is not KyPost's")
	}
	return c.change(ctx, "DELETE", *set)
}

// find returns the TXT record set at name, nil when there is none.
func (c *Client) find(ctx context.Context, name string) (*recordSet, error) {
	if err := c.inZone(name); err != nil {
		return nil, err
	}
	set, err := c.first(ctx, name, "TXT")
	if err != nil || set == nil {
		return nil, err
	}
	if len(set.Records) == 0 || set.Routing != "" {
		return nil, errors.New("the zone holds a TXT record that is an alias or has a routing policy")
	}
	return set, nil
}

func (c *Client) inZone(name string) error {
	if !dnsName.MatchString(name) || !strings.HasSuffix(name, "."+c.suffix) {
		return errors.New("the name is not below the zone's")
	}
	return nil
}

// first asks for the record set at exactly name and type. Route 53 answers with the first one
// from there on, which may be another.
func (c *Client) first(ctx context.Context, name, kind string) (*recordSet, error) {
	var list listAnswer
	q := url.Values{"name": {name}, "type": {kind}, "maxitems": {"1"}}
	if err := c.send(ctx, http.MethodGet, "/rrset?"+q.Encode(), nil, &list); err != nil {
		return nil, err
	}
	set, err := list.set()
	if err != nil || set == nil {
		return nil, err
	}
	switch at := order(set.Name, set.Type, name, kind); {
	case at < 0: // not the answer to this question, so it doesn't say that the record is absent
		return nil, errUnreadable
	case at > 0:
		return nil, nil
	}
	return set, nil
}

func (c *Client) change(ctx context.Context, action string, set recordSet) error {
	body, err := xml.Marshal(changeRequest{Xmlns: xmlns, Action: action, Set: set})
	if err != nil {
		return err
	}
	var done struct {
		XMLName xml.Name `xml:"ChangeResourceRecordSetsResponse"`
		ID      string   `xml:"ChangeInfo>Id"`
		Status  string   `xml:"ChangeInfo>Status"`
	}
	if err := c.send(ctx, http.MethodPost, "/rrset/", append([]byte(xml.Header), body...), &done); err != nil {
		return err
	}
	if done.ID == "" || done.Status != "PENDING" && done.Status != "INSYNC" {
		return errUnreadable
	}
	return nil
}

// send waits for its turn and sends one request. The first one of a process is preceded by a
// look at the zone: in another zone every record looks deleted.
func (c *Client) send(ctx context.Context, method, path string, body []byte, answer any) error {
	select {
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.turn }()
	if !c.zoneOK {
		// A zone's list begins with the records of its own name, of which it always has two.
		// Asking for the suffix by name would find a record of a zone above it too.
		var list listAnswer
		if err := c.roundTrip(ctx, http.MethodGet, "/rrset?maxitems=1", nil, &list); err != nil {
			return err
		}
		top, err := list.set()
		if err != nil {
			return err
		}
		if top == nil || top.Name != c.suffix+"." {
			return errors.New("the hosted zone is not the DKIM suffix's")
		}
		c.zoneOK = true
	}
	return c.roundTrip(ctx, method, path, body, answer)
}

func (c *Client) roundTrip(ctx context.Context, method, path string, body []byte, answer any) error {
	if wait := time.Until(c.next); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() { c.next = time.Now().Add(c.gap) }()
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+"/"+apiVersion+"/hostedzone/"+c.zone+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("the Route 53 request is malformed")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	sign(req, body, "route53", c.accessKey, c.secretKey, c.now())
	resp, err := c.http.Do(req)
	if err != nil {
		// The error itself holds the URL.
		return cmp.Or(ctx.Err(), errors.New("the Route 53 API could not be reached"))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if resp.StatusCode != http.StatusOK {
		return refusal(resp.StatusCode, raw)
	}
	if err != nil || len(raw) > maxAnswer || xml.Unmarshal(raw, answer) != nil {
		return cmp.Or(ctx.Err(), errUnreadable)
	}
	return nil
}

// refusal names the status and AWS's error code. Its message is left out: it can name the
// account and the user.
func refusal(status int, raw []byte) error {
	var answer struct {
		XMLName xml.Name
		Code    string `xml:"Error>Code"`
	}
	_ = xml.Unmarshal(raw, &answer)
	code := cmp.Or(answer.Code, answer.XMLName.Local)
	if !errorCode.MatchString(code) {
		code = "without a code"
	}
	return fmt.Errorf("the Route 53 answer was %d %s", status, code)
}

// quoted splits a value into the strings of one TXT record.
func quoted(value string) string {
	var b strings.Builder
	for len(value) > stringLimit {
		b.WriteString(`"` + value[:stringLimit] + `" `)
		value = value[stringLimit:]
	}
	return b.String() + `"` + value + `"`
}

// joined undoes quoted. A value in another form, such as one with escapes, stays as it is
// and equals none that Put takes.
func joined(stored string) string {
	if !txtValue.MatchString(stored) {
		return stored
	}
	var b strings.Builder
	for i, part := range strings.Split(stored, `"`) {
		if i%2 == 1 {
			b.WriteString(part)
		}
	}
	return b.String()
}
