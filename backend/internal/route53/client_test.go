package route53

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testZone   = "Z0123456789TEST"
	testSuffix = "dkim.example.test"
	testKeyID  = "AKIDEXAMPLEEXAMPLE"
	testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

var testName = "k1." + strings.Repeat("a", 52) + "." + testSuffix

// fakeAWS answers like Route 53 and refuses what the credential's policy does not allow: any
// call but the two, a type but TXT, an action but CREATE and DELETE.
type fakeAWS struct {
	mu      sync.Mutex
	apex    string // the zone's name
	sets    []recordSet
	calls   []string
	busy    atomic.Int32
	overlap atomic.Bool
	answer  func(w http.ResponseWriter, r *http.Request) bool // true when it answered
}

func (f *fakeAWS) refuse(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	if code == "InvalidChangeBatch" {
		fmt.Fprintf(w, `<?xml version="1.0"?><InvalidChangeBatch xmlns=%q><Messages><Message>secret detail</Message></Messages></InvalidChangeBatch>`, xmlns)
		return
	}
	fmt.Fprintf(w, `<?xml version="1.0"?><ErrorResponse xmlns=%q><Error><Type>Sender</Type><Code>%s</Code><Message>secret detail</Message></Error><RequestId>r</RequestId></ErrorResponse>`, xmlns, code)
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.busy.Add(1) > 1 {
		f.overlap.Store(true)
	}
	defer f.busy.Add(-1)
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Query().Get("type"))
	if f.answer != nil && f.answer(w, r) {
		return
	}
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	again, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), nil)
	if t := r.Header.Get("Content-Type"); t != "" {
		again.Header.Set("Content-Type", t)
	}
	if sign(again, body, "route53", testKeyID, testSecret, at); r.Header.Get("Authorization") != again.Header.Get("Authorization") || time.Since(at).Abs() > time.Minute {
		f.refuse(w, 403, "SignatureDoesNotMatch")
		return
	}
	base := "/2013-04-01/hostedzone/" + testZone + "/rrset"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		f.list(w, r.URL.Query().Get("name")+".", r.URL.Query().Get("type"))
	case r.Method == http.MethodPost && r.URL.Path == base+"/":
		f.change(w, body)
	default:
		f.refuse(w, 403, "AccessDenied")
	}
}

func (f *fakeAWS) list(w http.ResponseWriter, name, kind string) {
	reversed := func(n string) string {
		l := strings.Split(n, ".")
		slices.Reverse(l)
		return strings.Join(l, ".")
	}
	key := func(s recordSet) string { return reversed(s.Name) + " " + s.Type }
	from := reversed(name) + " " + kind
	if kind == "" { // from the start of the zone
		from = ""
	}
	left, next := 0, ""
	all := append([]recordSet{{Name: f.apex + ".", Type: "NS", TTL: 9, Records: []record{{"ns."}}}, {Name: f.apex + ".", Type: "SOA", TTL: 9, Records: []record{{"soa"}}}}, f.sets...)
	slices.SortFunc(all, func(a, b recordSet) int { return strings.Compare(key(a), key(b)) })
	fmt.Fprintf(w, `<?xml version="1.0"?><ListResourceRecordSetsResponse xmlns=%q><ResourceRecordSets>`, xmlns)
	for _, s := range all {
		if key(s) < from {
			continue
		}
		if left++; left == 1 {
			raw, _ := xml.Marshal(struct {
				XMLName xml.Name `xml:"ResourceRecordSet"`
				recordSet
			}{recordSet: s})
			_, _ = w.Write(raw)
		} else if left == 2 {
			next = "<NextRecordName>" + s.Name + "</NextRecordName><NextRecordType>" + s.Type + "</NextRecordType>"
		}
	}
	fmt.Fprintf(w, `</ResourceRecordSets><IsTruncated>%v</IsTruncated>%s<MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`, left > 1, next)
}

func (f *fakeAWS) change(w http.ResponseWriter, body []byte) {
	var c changeRequest
	if err := xml.Unmarshal(body, &c); err != nil || c.XMLName.Space != xmlns {
		f.refuse(w, 400, "InvalidInput")
		return
	}
	if c.Set.Type != "TXT" || c.Action != "CREATE" && c.Action != "DELETE" {
		f.refuse(w, 403, "AccessDenied")
		return
	}
	i := slices.IndexFunc(f.sets, func(s recordSet) bool { return s.Name == c.Set.Name })
	switch {
	case c.Action == "CREATE" && i < 0:
		f.sets = append(f.sets, c.Set)
	case c.Action == "DELETE" && i >= 0 && f.sets[i].TTL == c.Set.TTL && slices.Equal(f.sets[i].Records, c.Set.Records):
		f.sets = slices.Delete(f.sets, i, i+1)
	default:
		f.refuse(w, 400, "InvalidChangeBatch")
		return
	}
	fmt.Fprintf(w, `<?xml version="1.0"?><ChangeResourceRecordSetsResponse xmlns=%q><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`, xmlns)
}

func newFake(t *testing.T) (*Client, *fakeAWS) {
	t.Helper()
	f := &fakeAWS{apex: testSuffix}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c, err := New(testZone, testSuffix, testKeyID, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	c.endpoint, c.http.Transport, c.gap = srv.URL, srv.Client().Transport, 0
	return c, f
}

func every(string) bool { return true }

// The published example of AWS's Signature Version 4 documentation.
func TestSignMatchesTheAWSExample(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sign(req, nil, "iam", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestPutGetDelete(t *testing.T) {
	c, f := newFake(t)
	ctx := t.Context()
	value := "v=DKIM1; k=rsa; p=" + strings.Repeat("Ab+/", 98) + "=="
	if got, err := c.Get(ctx, testName); err != nil || got != nil {
		t.Fatal("empty zone:", got, err)
	}
	if err := c.Put(ctx, testName, value, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if s := f.sets[0]; s.Name != testName+"." || s.TTL != 300 || len(s.Records) != 1 || s.Records[0].Value != `"`+value[:255]+`" "`+value[255:]+`"` {
		t.Errorf("stored %+v", s)
	}
	if got, err := c.Get(ctx, testName); err != nil || !slices.Equal(got, []string{value}) {
		t.Error("read back:", got, err)
	}
	// A name before it in the zone's order is answered with this record, and is not it.
	if got, err := c.Get(ctx, "k0"+testName[2:]); err != nil || got != nil {
		t.Error("a neighbour counts:", got, err)
	}
	if err := c.Put(ctx, testName, "other", time.Minute); err == nil || !strings.Contains(err.Error(), "400 InvalidChangeBatch") || strings.Contains(err.Error(), "secret detail") {
		t.Error("wrote over a record:", err)
	}
	if err := c.Delete(ctx, testName, func(v string) bool { return v != value }); err == nil || len(f.sets) != 1 {
		t.Error("deleted a record that is not ours:", err)
	}
	if err := c.Delete(ctx, "k0"+testName[2:], every); err != nil || len(f.sets) != 1 {
		t.Error("deleted a neighbour:", err)
	}
	if err := c.Delete(ctx, testName, every); err != nil || len(f.sets) != 0 {
		t.Error("not deleted:", err, f.sets)
	}
	if err := c.Delete(ctx, testName, every); err != nil {
		t.Error("a second deletion:", err)
	}
}

// What somebody else left at the name is shown as it is, and stays.
func TestForeignRecords(t *testing.T) {
	c, f := newFake(t)
	f.sets = []recordSet{{Name: testName + ".", Type: "TXT", TTL: 7, Records: []record{{`"a" "b"`}, {`"c\"d"`}}}}
	if got, err := c.Get(t.Context(), testName); err != nil || !slices.Equal(got, []string{"ab", `"c\"d"`}) {
		t.Error(got, err)
	}
	if err := c.Delete(t.Context(), testName, every); err == nil || len(f.sets) != 1 {
		t.Error("deleted two values:", err, f.sets)
	}
	for what, set := range map[string]recordSet{
		"an alias record":           {Name: testName + ".", Type: "TXT"},
		"one of a routing policy's": {Name: testName + ".", Type: "TXT", Routing: "a", Records: []record{{`"a"`}}},
	} {
		f.sets = []recordSet{set}
		if got, err := c.Get(t.Context(), testName); err == nil {
			t.Error(what, "counts:", got)
		}
		if err := c.Delete(t.Context(), testName, every); err == nil || len(f.sets) != 1 {
			t.Error(what, "is deleted:", err)
		}
	}
}

// Only the record set asked for counts, whatever comes first in the answer.
func TestAnotherRecordSetIsNotIt(t *testing.T) {
	c, f := newFake(t)
	list := func(name, kind string) {
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprintf(w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>%s.</Name><Type>%s</Type><TTL>1</TTL><ResourceRecords><ResourceRecord><Value>"a"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`, name, kind)
			return true
		}
	}
	list("other.test", "SOA")
	if _, err := c.Get(t.Context(), testName); err == nil {
		t.Error("the SOA record of another zone counts")
	}
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets/><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`)
		return true
	}
	if _, err := c.Get(t.Context(), testName); err == nil {
		t.Error("a zone without records counts")
	}
	c.zoneOK = true
	list(testName, "URI")
	if got, err := c.Get(t.Context(), testName); err != nil || got != nil {
		t.Error("another type counts:", got, err)
	}
	list("k1."+strings.Repeat("b", 52)+"."+testSuffix, "A")
	if got, err := c.Get(t.Context(), testName); err != nil || got != nil {
		t.Error("a later name counts:", got, err)
	}
	// Route 53 answers from the name and type asked for on. A record set before them is no
	// answer to the question, so it doesn't say "no record".
	for name, kind := range map[string]string{
		testName:            "NS",
		"k0" + testName[2:]: "TXT",
		testName[3:]:        "TXT",
		"k1." + strings.Repeat("2", 52) + "." + testSuffix: "TXT",
		testSuffix: "SOA",
		"z.a.test": "TXT",
	} {
		list(name, kind)
		if got, err := c.Get(t.Context(), testName); err == nil {
			t.Errorf("%s %s says there is no record: %v", name, kind, got)
		}
		if c.Delete(t.Context(), testName, every) == nil {
			t.Errorf("%s %s says it is deleted", name, kind)
		}
	}
}

// "No record" lets a purge destroy keys, so only a whole answer says it.
func TestOddAnswersAreErrors(t *testing.T) {
	c, f := newFake(t)
	c.zoneOK = true
	const set = `<ResourceRecordSet><Name>z.test.</Name><Type>TXT</Type></ResourceRecordSet>`
	const more = `<IsTruncated>true</IsTruncated><MaxItems>1</MaxItems>`
	const next = `<NextRecordName>zz.test.</NextRecordName><NextRecordType>A</NextRecordType>`
	odd := map[string]string{
		"nothing in it":         ``,
		"no list":               `<IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
		"no MaxItems":           `<ResourceRecordSets/><IsTruncated>false</IsTruncated>`,
		"another MaxItems":      `<ResourceRecordSets/><IsTruncated>false</IsTruncated><MaxItems>2</MaxItems>`,
		"no IsTruncated":        `<ResourceRecordSets/><MaxItems>1</MaxItems>`,
		"another IsTruncated":   `<ResourceRecordSets/><IsTruncated>no</IsTruncated><MaxItems>1</MaxItems>`,
		"more, but none here":   `<ResourceRecordSets/>` + next + more,
		"more, but not what":    `<ResourceRecordSets>` + set + `</ResourceRecordSets>` + more,
		"more, without a type":  `<ResourceRecordSets>` + set + `</ResourceRecordSets><NextRecordName>zz.test.</NextRecordName>` + more,
		"more, without a name":  `<ResourceRecordSets>` + set + `</ResourceRecordSets><NextRecordType>A</NextRecordType>` + more,
		"an end with a next":    `<ResourceRecordSets/><NextRecordName>zz.test.</NextRecordName><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
		"an end with a type":    `<ResourceRecordSets/><NextRecordType>A</NextRecordType><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
		"two of at most one":    `<ResourceRecordSets>` + set + set + `</ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
		"a record without name": `<ResourceRecordSets><ResourceRecordSet><Type>TXT</Type></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
		"a record without type": `<ResourceRecordSets><ResourceRecordSet><Name>z.test.</Name></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>`,
	}
	var body string
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { fmt.Fprint(w, body); return true }
	for what, inner := range odd {
		body = `<ListResourceRecordSetsResponse>` + inner + `</ListResourceRecordSetsResponse>`
		if got, err := c.Get(t.Context(), testName); err == nil {
			t.Errorf("%s: %v, no error", what, got)
		}
		if c.Delete(t.Context(), testName, every) == nil {
			t.Errorf("%s: counts as deleted", what)
		}
	}
	for _, list := range []string{`<ResourceRecordSets/>`, `<ResourceRecordSets></ResourceRecordSets>`, "<ResourceRecordSets>\n</ResourceRecordSets>"} {
		body = `<ListResourceRecordSetsResponse>` + list + `<IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`
		if got, err := c.Get(t.Context(), testName); err != nil || got != nil {
			t.Error("the end of the zone:", got, err)
		}
	}
	body = `<ListResourceRecordSetsResponse><ResourceRecordSets>` + set + `</ResourceRecordSets>` + next + more + `</ListResourceRecordSetsResponse>`
	if got, err := c.Get(t.Context(), testName); err != nil || got != nil {
		t.Error("a later record with more to come:", got, err)
	}
	for _, inner := range []string{``, `<ChangeInfo><Id>/change/C1</Id></ChangeInfo>`, `<ChangeInfo><Status>PENDING</Status></ChangeInfo>`, `<ChangeInfo><Id>/change/C1</Id><Status>FAILED</Status></ChangeInfo>`} {
		body = `<ChangeResourceRecordSetsResponse>` + inner + `</ChangeResourceRecordSetsResponse>`
		if c.Put(t.Context(), testName, "v", time.Minute) == nil {
			t.Errorf("a change answered with %q counts", inner)
		}
	}
	body = `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`
	if err := c.Put(t.Context(), testName, "v", time.Minute); err != nil {
		t.Error(err)
	}
}

func TestOnlyNamesBelowTheSuffix(t *testing.T) {
	c, f := newFake(t)
	for _, name := range []string{"", testSuffix, "x" + testSuffix, "k1.example.test", "*." + testSuffix, "K1." + testSuffix, "a b." + testSuffix, testName + "."} {
		_, get := c.Get(t.Context(), name)
		if get == nil || c.Put(t.Context(), name, "v", time.Minute) == nil || c.Delete(t.Context(), name, every) == nil {
			t.Errorf("%q is accepted", name)
		}
	}
	for _, value := range []string{"", `a"b`, `a\b`, "a\nb", "ä"} {
		if c.Put(t.Context(), testName, value, time.Minute) == nil {
			t.Errorf("value %q is accepted", value)
		}
	}
	if len(f.calls) != 0 {
		t.Error("asked Route 53:", f.calls)
	}
}

// In a zone of another name every record looks deleted, and a purge would believe it.
func TestAnotherZoneIsRefused(t *testing.T) {
	c, f := newFake(t)
	// The zone above holds an SOA record of the suffix's name too.
	f.apex = strings.TrimPrefix(testSuffix, "dkim.")
	f.sets = []recordSet{{Name: testSuffix + ".", Type: "SOA", Records: []record{{"soa"}}}}
	for range 2 {
		if _, err := c.Get(t.Context(), testName); err == nil {
			t.Error("reads another zone")
		}
		if c.Delete(t.Context(), testName, every) == nil {
			t.Error("deletes in another zone")
		}
	}
	f.apex, f.sets, f.calls = testSuffix, nil, nil
	for range 2 {
		if _, err := c.Get(t.Context(), testName); err != nil {
			t.Error(err)
		}
	}
	if !slices.Equal(f.calls, []string{"GET ", "GET TXT", "GET TXT"}) {
		t.Error("the zone is looked at once:", f.calls)
	}
}

func TestOneRequestAtATimeWithAPause(t *testing.T) {
	c, f := newFake(t)
	c.gap = 20 * time.Millisecond
	start := time.Now()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := c.Get(context.Background(), testName); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if f.overlap.Load() || time.Since(start) < 8*c.gap {
		t.Error("overlap", f.overlap.Load(), "after", time.Since(start))
	}
}

func TestCallsEndWithTheirContext(t *testing.T) {
	c, f := newFake(t)
	ended := func(what string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := c.Get(ctx, testName); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v after %v", what, err, time.Since(start))
		}
	}
	c.turn <- struct{}{}
	ended("another call's turn")
	<-c.turn
	c.next = time.Now().Add(time.Hour)
	ended("the pause")
	c.next = time.Time{}
	f.answer = func(_ http.ResponseWriter, r *http.Request) bool { <-r.Context().Done(); return true }
	ended("no answer")
}

func TestErrorsHoldNoSecretAndNoDetail(t *testing.T) {
	c, f := newFake(t)
	check := func(what, want string) {
		t.Helper()
		_, err := c.Get(t.Context(), testName)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
			return
		}
		for _, bad := range []string{testKeyID, testSecret, testZone, testName, "secret detail", "127.0.0.1"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s names %q: %v", what, bad, err)
			}
		}
	}
	answers := func(write func(http.ResponseWriter)) {
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool { write(w); return true }
	}
	answers(func(w http.ResponseWriter) { f.refuse(w, 400, "Throttling") })
	check("throttled", "400 Throttling")
	answers(func(w http.ResponseWriter) { f.refuse(w, 403, "secret detail") })
	check("odd code", "403 without a code")
	answers(func(w http.ResponseWriter) {
		w.Header().Set("Location", "https://other.test/")
		w.WriteHeader(302)
	})
	check("redirect", "302")
	answers(func(w http.ResponseWriter) { fmt.Fprint(w, "<html></html>") })
	check("another document", "no readable answer")
	answers(func(w http.ResponseWriter) {
		fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets/><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`+strings.Repeat(" ", maxAnswer))
	})
	check("too long", "no readable answer")
	c.endpoint = "https://127.0.0.1:1"
	check("no connection", "could not be reached")
	if s := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(s, testSecret) {
		t.Error("prints its secret:", s)
	}
}

func TestNewRefusesMalformedValues(t *testing.T) {
	for _, v := range [][4]string{
		{"", testSuffix, testKeyID, testSecret}, {"/hostedzone/Z1", testSuffix, testKeyID, testSecret}, {strings.Repeat("Z", 33), testSuffix, testKeyID, testSecret},
		{testZone, "", testKeyID, testSecret}, {testZone, "Dkim.test", testKeyID, testSecret},
		{testZone, testSuffix, "", testSecret}, {testZone, testSuffix, "bad key id value", testSecret},
		{testZone, testSuffix, testKeyID, ""}, {testZone, testSuffix, testKeyID, testSecret + "\n"},
	} {
		c, err := New(v[0], v[1], v[2], v[3])
		if err == nil || c != nil {
			t.Errorf("%q is accepted", v)
		} else if v[3] != "" && strings.Contains(err.Error(), v[3]) {
			t.Error("the error repeats the secret")
		}
	}
}
