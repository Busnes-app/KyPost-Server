package tenancy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

const testSuffix = "dkim.mail.example"

// fakeZone is the provider's zone and, through TXT, the public DNS: names below a customer's
// domain answer from public, and a CNAME there ends at what the zone holds.
type fakeZone struct {
	mu       sync.Mutex
	records  map[string][]string
	public   map[string]dnscheck.Answer // "<name>": given answers
	cname    map[string]string
	puts     int
	ttl      time.Duration
	getErr   error
	putErr   error
	delErr   error
	keeps    bool // a deletion is accepted and does nothing
	onPut    func()
	until    time.Time // the deadline of the last write
	onDelete func()
	onTXT    func() // before the answer comes
}

func (z *fakeZone) Get(_ context.Context, name string) ([]string, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	return slices.Clone(z.records[name]), z.getErr
}

func (z *fakeZone) Put(ctx context.Context, name, value string, ttl time.Duration) error {
	z.mu.Lock()
	z.until, _ = ctx.Deadline()
	z.mu.Unlock()
	if z.onPut != nil {
		z.onPut()
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	z.puts++
	if z.putErr != nil {
		return z.putErr
	}
	z.records[name], z.ttl = []string{value}, ttl
	return nil
}

var errNotOurs = errors.New("not ours")

func (z *fakeZone) Delete(ctx context.Context, name string, ours func(string) bool) error {
	z.mu.Lock()
	z.until, _ = ctx.Deadline()
	z.mu.Unlock()
	if z.onDelete != nil {
		z.onDelete()
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if v := z.records[name]; z.delErr == nil && len(v) != 0 && (len(v) != 1 || !ours(v[0])) {
		return errNotOurs
	}
	if z.delErr == nil && !z.keeps {
		delete(z.records, name)
	}
	return z.delErr
}

func (z *fakeZone) TXT(_ context.Context, name string) dnscheck.Answer {
	if z.onTXT != nil {
		z.onTXT()
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if a, ok := z.public[name]; ok {
		return a
	}
	if v := z.records[name]; len(v) != 0 {
		return dnscheck.Answer{Result: dnscheck.Found, TXT: v}
	}
	target, ok := z.cname[name]
	if !ok {
		return dnscheck.Answer{Result: dnscheck.Absent, TTL: time.Hour}
	}
	a := dnscheck.Answer{Result: dnscheck.Absent, Aliases: []string{target}, TTL: 10 * time.Minute}
	if v := z.records[target]; len(v) != 0 {
		a.Result, a.TXT = dnscheck.Found, v
	}
	return a
}

type keeperFixture struct {
	*testing.T
	g    *Gate
	k    DomainKeeper
	zone *fakeZone
	now  time.Time

	mu     sync.Mutex
	labels map[string]string // KyIdentity's, by binding
	misses int
	answer func(w http.ResponseWriter) bool // true: it answered the label PUT

	reports   map[string]mailStatus // the last one KyIdentity took, by binding
	reportErr func(w http.ResponseWriter) bool
	requests  []rotationRequest
	outcomes  map[string]string
}

func newKeeper(t *testing.T) *keeperFixture {
	t.Helper()
	f := &keeperFixture{T: t, g: openCache(t), now: time.Unix(1790000000, 0), labels: map[string]string{},
		reports: map[string]mailStatus{}, outcomes: map[string]string{},
		zone: &fakeZone{records: map[string][]string{}, public: map[string]dnscheck.Answer{}, cname: map[string]string{}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); !ok || id != "kypost" || secret != "suite-secret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/suite/v1/org-domains/"), "/")
		switch {
		case len(parts) == 2 && parts[1] == "miss" && r.Method == http.MethodPost:
			f.misses++
			w.WriteHeader(http.StatusNoContent)
		case len(parts) == 2 && parts[1] == "dkim-label" && r.Method == http.MethodPut:
			if f.answer != nil && f.answer(w) {
				return
			}
			var in struct {
				Revision int64  `json:"binding_revision"`
				Label    string `json:"label"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Revision == 0 {
				t.Errorf("label request %+v, %v", in, err)
			}
			f.labels[parts[0]] = in.Label
			w.WriteHeader(http.StatusNoContent)
		case len(parts) == 2 && parts[1] == "mail-status" && r.Method == http.MethodPut:
			f.takeReport(w, r, parts[0])
		case len(parts) == 1 && parts[0] == "rotations" && r.Method == http.MethodGet && r.URL.RawQuery == "cell="+oneCell:
			_ = json.NewEncoder(w).Encode(map[string]any{"rotations": append([]rotationRequest{}, f.requests...)})
		case r.URL.Path == "/api/suite/v1/org-domains/rotations" && r.URL.RawQuery == "cell=down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/api/suite/v1/org-domains/rotations" && r.URL.RawQuery == "cell=malformed":
			_, _ = w.Write([]byte(`{}`))
		case len(parts) == 2 && parts[1] == "rotation" && r.Method == http.MethodPost:
			var in struct {
				ID      string `json:"request_id"`
				Outcome string `json:"outcome"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			f.outcomes[in.ID] = in.Outcome
			f.requests = slices.DeleteFunc(f.requests, func(q rotationRequest) bool { return q.ID == in.ID })
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	f.k = DomainKeeper{DB: f.g.DB, Dir: suitedir.Client{Issuer: srv.URL, ClientID: "kypost", ClientSecret: "suite-secret"},
		Wrap: bytes.Repeat([]byte{7}, 32), Suffix: testSuffix, DNS: f.zone, Publisher: f.zone, now: func() time.Time { return f.now }}
	f.org("active", 1, true)
	return f
}

func (f *keeperFixture) org(status string, rev int64, enabled bool) {
	f.Helper()
	if err := ApplyOrg(context.Background(), f.g.DB, suitedir.Org{ID: orgOne, Status: status, Revision: rev, Enabled: enabled, Quotas: json.RawMessage(`{}`), HomeRegion: oneCell}, f.now); err != nil {
		f.Fatal(err)
	}
}

// domain lists binding 1 in state, with its label as KyIdentity has it, and shows its proof.
func (f *keeperFixture) domain(state string, rev int64) MailDomain {
	f.Helper()
	d := binding(1, orgOne, "acme.example", state, rev)
	f.mu.Lock()
	d.Label = f.labels[d.ID]
	f.mu.Unlock()
	if d.Proof != "" {
		f.zone.public[d.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{d.Proof}, TTL: time.Minute}
	}
	applyDomains(f.T, f.g, f.now, d)
	return d
}

func (f *keeperFixture) run() error { return f.k.Run(context.Background()) }

// pass moves the clock past the check interval and runs once without an error.
func (f *keeperFixture) pass() {
	f.Helper()
	f.now = f.now.Add(domainCheckEvery)
	if err := f.run(); err != nil {
		f.Fatal(err)
	}
}

func (f *keeperFixture) one(query string, args ...any) (v string) {
	f.Helper()
	if err := f.g.DB.QueryRow(query, args...).Scan(&v); err != nil {
		f.Fatalf("%s: %v", query, err)
	}
	return v
}

func (f *keeperFixture) label() string {
	f.Helper()
	return f.one(`SELECT label FROM mail_domain_labels WHERE binding_id = ?`, bindID(1))
}

func (f *keeperFixture) point() {
	for _, s := range domainSelectors {
		f.zone.cname[s+"._domainkey.acme.example"] = s + "." + f.label() + "." + testSuffix
	}
}

// slot is "<delegation> <key_check>" of one selector.
func (f *keeperFixture) slot(selector string) string {
	f.Helper()
	return f.one(`SELECT delegation || ' ' || key_check FROM mail_domain_keys WHERE selector = ?`, selector)
}

func (f *keeperFixture) num(column string) (n int64) {
	f.Helper()
	if err := f.g.DB.QueryRow(`SELECT ` + column + ` FROM mail_domain_labels l JOIN mail_domain_keys k ON k.binding_id = l.binding_id WHERE k.selector = 'k1'`).Scan(&n); err != nil {
		f.Fatal(err)
	}
	return n
}

func TestDomainKeeperFirstKey(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainPending, 1)
	f.pass()
	if n := f.one(`SELECT count(*) FROM mail_domain_labels`); n != "0" {
		t.Fatal("a pending domain got a label")
	}
	f.domain(DomainVerified, 2)
	f.pass()
	label := f.label()
	if !dkimLabel.MatchString(label) || f.labels[bindID(1)] != label {
		t.Fatalf("label %q, KyIdentity has %q", label, f.labels[bindID(1)])
	}
	target := "k1." + label + "." + testSuffix
	if got := slices.Collect(maps.Keys(f.zone.records)); !slices.Equal(got, []string{target}) {
		t.Fatalf("records at %q, want only %s", got, target)
	}
	if f.zone.ttl != dkimRecordTTL {
		t.Error("TTL", f.zone.ttl)
	}
	if f.num("k.published_at") == 0 || f.num("l.proof_ok_at") != f.now.Unix() || f.slot("k1") != "missing not_checked" {
		t.Errorf("published %d, proof %d, k1 %s", f.num("k.published_at"), f.num("l.proof_ok_at"), f.slot("k1"))
	}
	// Later passes change neither the key nor the label nor the record.
	sealed := f.one(`SELECT sealed FROM mail_domain_keys WHERE selector = 'k1'`)
	f.domain(DomainVerified, 2)
	f.point()
	f.pass()
	if f.label() != label || f.one(`SELECT sealed FROM mail_domain_keys WHERE selector = 'k1'`) != sealed || f.zone.puts != 1 {
		t.Error("a later pass changed the key, the label or the record")
	}
	for s, want := range map[string]string{"k1": "ok ok", "k2": "ok standby", "k3": "ok standby"} {
		if got := f.slot(s); got != want {
			t.Errorf("%s is %q, want %q", s, got, want)
		}
	}
	// Not due again before the interval is over.
	checked := f.num("l.checked_at")
	f.now = f.now.Add(domainCheckEvery - time.Second)
	if err := f.run(); err != nil || f.num("l.checked_at") != checked {
		t.Error("checked again too early", err)
	}
}

func TestDomainKeeperOnlyServedOrgs(t *testing.T) {
	for name, set := range map[string]func(*keeperFixture){
		"suspended": func(f *keeperFixture) { f.org("suspended", 2, true) },
		"app off":   func(f *keeperFixture) { f.org("active", 2, false) },
		"lapsed":    func(f *keeperFixture) { f.domain(DomainLapsed, 2) },
		"releasing": func(f *keeperFixture) { f.domain(DomainReleasing, 2) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			set(f)
			f.pass()
			if n := f.one(`SELECT count(*) FROM mail_domain_labels`); n != "0" || f.zone.puts != 0 {
				t.Error("it got a key")
			}
		})
	}
}

// Whatever ends the binding between the read and the write, nothing is stored or published.
func TestDomainKeeperFence(t *testing.T) {
	ends := map[string]func(*keeperFixture){
		"revision": func(f *keeperFixture) { f.domain(DomainVerified, 9) },
		"removed":  func(f *keeperFixture) { f.domain(DomainRemoved, 9) },
		"org off":  func(f *keeperFixture) { f.org("active", 9, false) },
	}
	for name, end := range ends {
		t.Run("start/"+name, func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			fresh, err := f.k.unlabelled(t.Context())
			if err != nil || len(fresh) != 1 {
				t.Fatal(fresh, err)
			}
			end(f)
			if err := f.k.start(t.Context(), fresh[0]); !errors.Is(err, errBindingMoved) {
				t.Error(err)
			}
			if n := f.one(`SELECT (SELECT count(*) FROM mail_domain_labels) + (SELECT count(*) FROM mail_domain_keys)`); n != "0" {
				t.Error("rows stored:", n)
			}
		})
		t.Run("publish/"+name, func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			f.k.Publisher = nil
			f.pass()
			f.k.Publisher = f.zone
			f.now = f.now.Add(domainCheckEvery)
			due, err := f.k.labels(t.Context(), ``)
			if err != nil || len(due) != 1 {
				t.Fatal(due, err)
			}
			end(f)
			_ = f.k.check(t.Context(), due[0])
			if f.zone.puts != 0 || f.num("l.put_at") != 0 {
				t.Error("a record was written")
			}
		})
	}
	ends["held"] = func(f *keeperFixture) {
		if _, err := f.g.DB.Exec(`UPDATE mail_domain_labels SET held = 'conflict'`); err != nil {
			f.Fatal(err)
		}
	}
	for name, end := range ends {
		t.Run("what was seen/"+name, func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			f.pass()
			f.point()
			due, err := f.k.labels(t.Context(), ``)
			if err != nil || len(due) != 1 {
				t.Fatal(due, err)
			}
			keys, err := f.k.keys(t.Context(), due[0])
			if err != nil {
				t.Fatal(err)
			}
			private, err := mailmsg.OpenHostedDKIM(keys[0].sealed, f.k.owner(due[0], "k1", 1, mailmsg.DKIMActive), f.k.Wrap)
			if err != nil {
				t.Fatal(err)
			}
			keys[0].published = f.now.Unix()
			end(f)
			f.now = f.now.Add(time.Second)
			if err := f.k.observe(t.Context(), due[0], keys[0], private); !errors.Is(err, errBindingMoved) || f.num("k.ok_at")+f.num("k.ready_at") != 0 {
				t.Error("a key counts as right:", err)
			}
			if err := f.k.checkProof(t.Context(), due[0]); name != "held" && (!errors.Is(err, errBindingMoved) || f.num("l.proof_ok_at") == f.now.Unix()) {
				t.Error("a proof counts:", err)
			}
		})
	}
}

func TestDomainKeeperTwoAtOnce(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainVerified, 1)
	fresh, err := f.k.unlabelled(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = f.k.start(context.Background(), fresh[0]) })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, errBindingMoved) {
			t.Error(err)
		}
	}
	if n := f.one(`SELECT count(*) FROM mail_domain_keys`); won != 1 || n != "3" {
		t.Errorf("%d keepers won, %s key rows", won, n)
	}
}

// Nothing is published before KyIdentity has the label, and another label there stops all.
func TestDomainKeeperLabelRefused(t *testing.T) {
	refuse := func(status int, code string) func(http.ResponseWriter) bool {
		return func(w http.ResponseWriter) bool {
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"error":%q}`, code)
			return true
		}
	}
	for _, c := range []struct {
		status     int
		code, held string
		quiet      bool
	}{{status: 503}, {status: 404}, {status: 409, code: "stale_binding", quiet: true}, {status: 409, code: "label_conflict", held: holdConflict}} {
		t.Run(fmt.Sprint(c.status, c.code), func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			f.answer = refuse(c.status, c.code)
			f.now = f.now.Add(domainCheckEvery)
			if err := f.run(); (err == nil) != c.quiet || err != nil && strings.Contains(err.Error(), "acme") {
				t.Error("error:", err)
			}
			if f.zone.puts != 0 || f.num("l.told") != 0 || f.one(`SELECT held FROM mail_domain_labels`) != c.held {
				t.Error("published, told or held wrongly")
			}
			f.answer = nil
			f.now = f.now.Add(domainCheckEvery)
			if err := f.run(); (err != nil) != (c.held != "") || (f.zone.puts == 0) != (c.held != "") {
				t.Errorf("next pass: %v, %d puts", err, f.zone.puts)
			}
		})
	}
}

func TestDomainKeeperLabelsFollowTheFeed(t *testing.T) {
	t.Run("another label holds the keys", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.k.Publisher = nil
		f.pass()
		f.k.Publisher = f.zone
		f.labels[bindID(1)] = strings.Repeat("a", 52)
		f.domain(DomainVerified, 1)
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); !errors.Is(err, errLabelConflict) || f.zone.puts != 0 || f.one(`SELECT held FROM mail_domain_labels`) != holdConflict {
			t.Error(err, f.zone.puts)
		}
	})
	t.Run("a label only KyIdentity knows is taken over, held, and never gets a new key", func(t *testing.T) {
		f := newKeeper(t)
		f.labels[bindID(1)] = strings.Repeat("b", 52)
		f.domain(DomainVerified, 1)
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); err == nil {
			t.Error("no alert")
		}
		if f.label() != strings.Repeat("b", 52) || f.one(`SELECT held FROM mail_domain_labels`) != holdRestored || f.zone.puts != 0 || f.one(`SELECT count(*) FROM mail_domain_keys`) != "0" {
			t.Error("not taken over as held")
		}
	})
	t.Run("a label KyIdentity lost is sent again", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.pass()
		label := f.label()
		delete(f.labels, bindID(1))
		f.domain(DomainVerified, 1)
		f.pass()
		if f.labels[bindID(1)] != label {
			t.Error("KyIdentity has", f.labels[bindID(1)])
		}
	})
}

func TestDomainKeeperProof(t *testing.T) {
	f := newKeeper(t)
	d := f.domain(DomainVerified, 1)
	f.pass()
	okAt := f.num("l.proof_ok_at")
	f.zone.public[d.ProofName] = dnscheck.Answer{}
	f.pass()
	if f.num("l.proof_ok_at") != okAt || f.misses != 0 {
		t.Error("a temporary failure counted")
	}
	for i, a := range []dnscheck.Answer{{Result: dnscheck.Absent}, {Result: dnscheck.Bogus}, {Result: dnscheck.Found, TXT: []string{"kcdx-v1=other", d.Proof + "x"}}} {
		f.zone.public[d.ProofName] = a
		f.pass()
		if f.num("l.proof_ok_at") != 0 || f.num("l.proof_missed_at") != f.now.Unix() || f.misses != i+1 {
			t.Errorf("%+v: ok %d, %d misses", a, f.num("l.proof_ok_at"), f.misses)
		}
	}
	f.zone.public[d.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{"v=spf1 -all", d.Proof}}
	f.pass()
	if f.num("l.proof_ok_at") != f.now.Unix() || f.num("l.proof_missed_at") != 0 {
		t.Error("the proof is back and not counted")
	}
	// An answer about an earlier proof says nothing about the present one.
	due, err := f.k.labels(t.Context(), ``)
	if err != nil {
		t.Fatal(err)
	}
	d.Proof = "kcdx-v1=renewed"
	d.Label = f.labels[d.ID]
	applyDomains(t, f.g, f.now, d)
	f.now = f.now.Add(time.Minute)
	if err := f.k.checkProof(t.Context(), due[0]); !errors.Is(err, errBindingMoved) || f.num("l.proof_ok_at") == f.now.Unix() {
		t.Error("an old proof counted:", err)
	}
}

func TestDomainKeeperChecks(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainVerified, 1)
	f.pass()
	f.point()
	f.pass()
	name, target := "k1._domainkey.acme.example", "k1."+f.label()+"."+testSuffix
	record := f.zone.records[target][0]
	found := func(aliases []string, txt ...string) dnscheck.Answer {
		return dnscheck.Answer{Result: dnscheck.Found, TXT: txt, Aliases: aliases, TTL: time.Minute}
	}
	to := []string{target}
	for _, c := range []struct {
		what string
		a    dnscheck.Answer
		want string
	}{
		{"right", found(to, record), "ok ok"},
		{"temporary", dnscheck.Answer{}, "temporary_failure temporary_failure"},
		{"bogus", dnscheck.Answer{Result: dnscheck.Bogus}, "invalid not_checked"},
		{"no CNAME", dnscheck.Answer{Result: dnscheck.Absent}, "missing not_checked"},
		{"the key without a CNAME", found(nil, record), "wrong not_checked"},
		{"elsewhere", found([]string{"k2." + f.label() + "." + testSuffix}, record), "wrong not_checked"},
		{"one more hop", found([]string{"x.example", target}, record), "wrong not_checked"},
		{"a hop after", found([]string{target, "x.example"}, record), "wrong not_checked"},
		{"nothing there", dnscheck.Answer{Result: dnscheck.Absent, Aliases: to}, "ok missing"},
		{"two records", found(to, record, record), "ok conflict"},
		{"test mode", found(to, record+"; t=y"), "ok wrong"},
	} {
		f.zone.public[name] = c.a
		f.pass()
		if got := f.slot("k1"); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
		if ok := f.num("k.ok_at") == f.now.Unix(); ok != (c.want == "ok ok") {
			t.Errorf("%s: ok_at says %v", c.what, ok)
		}
	}
	// A record at an empty slot, whoever wrote it, is taken away again.
	empty := "k2." + f.label() + "." + testSuffix
	f.zone.records[empty] = []string{record}
	f.zone.keeps = true
	f.now = f.now.Add(domainCheckEvery)
	if err := f.run(); err == nil {
		t.Error("a record that can't be removed is not reported")
	}
	if got := f.slot("k2"); got != "ok wrong" || f.one(`SELECT published_at FROM mail_domain_keys WHERE selector = 'k2'`) == "0" {
		t.Errorf("a record at an empty slot: %q", got)
	}
	f.zone.keeps = false
	f.pass()
	if len(f.zone.records[empty]) != 0 {
		t.Error("the record stayed")
	}
}

// The time a write may take includes the check before it: a process that stood still in
// between writes nothing late.
func TestDomainKeeperPutDeadline(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainVerified, 1)
	var checked time.Time
	f.k.now = func() time.Time { checked = time.Now(); return f.now }
	f.zone.onPut = func() {
		if f.zone.until.IsZero() || f.zone.until.After(checked.Add(publishTimeout)) {
			t.Error("the write's time began after the check", f.zone.until, checked)
		}
	}
	f.pass()
	if f.zone.puts == 0 {
		t.Fatal("no write")
	}
}

// A slow check must not undo the failure another replica stored meanwhile.
func TestDomainKeeperOlderCheck(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	l, name := f.due(), "k1._domainkey.acme.example"
	keys, err := f.k.keys(t.Context(), l)
	if err != nil {
		t.Fatal(err)
	}
	private, err := mailmsg.OpenHostedDKIM(keys[0].sealed, f.k.owner(l, "k1", keys[0].generation, keys[0].state), f.k.Wrap)
	if err != nil {
		t.Fatal(err)
	}
	f.zone.public[name] = dnscheck.Answer{Result: dnscheck.Absent}
	f.pass()
	delete(f.zone.public, name)
	f.now = f.now.Add(-time.Second)
	if err := f.k.observe(t.Context(), l, keys[0], private); !errors.Is(err, errBindingMoved) || f.num("k.ready_at")+f.num("k.ok_at") != 0 {
		t.Error("the older check counted", err, f.slot("k1"))
	}
	f.now = f.now.Add(time.Second)
	// Two checks in one second: a longer cache time stored by the other one stays.
	if keys, err = f.k.keys(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE mail_domain_keys SET cache_seconds = cache_seconds + 1 WHERE selector = 'k1'`)
	longer := f.num("k.cache_seconds")
	if err := f.k.observe(t.Context(), l, keys[0], private); err != nil || f.num("k.cache_seconds") < longer {
		t.Error("the shorter cache time counted", err, f.slot("k1"))
	}
}

// Two replicas that began from the same row and look in the same second both count, whoever
// writes first: a failure is never lost, and the wait starts from the present answer.
func TestDomainKeeperSameSecond(t *testing.T) {
	name := "k1._domainkey.acme.example"
	absent := dnscheck.Answer{Result: dnscheck.Absent, TTL: 40 * time.Hour}
	for what, wrongFirst := range map[string]bool{"wrong first": true, "right first": false} {
		t.Run(what, func(t *testing.T) {
			f := newKeeper(t)
			f.signs()
			l := f.due()
			keys, err := f.k.keys(t.Context(), l)
			if err != nil {
				t.Fatal(err)
			}
			private, err := mailmsg.OpenHostedDKIM(keys[0].sealed, f.k.owner(l, "k1", keys[0].generation, keys[0].state), f.k.Wrap)
			if err != nil {
				t.Fatal(err)
			}
			for _, wrong := range []bool{wrongFirst, !wrongFirst} {
				if wrong {
					f.zone.public[name] = absent
				} else {
					delete(f.zone.public, name)
				}
				if err := f.k.observe(t.Context(), l, keys[0], private); err != nil {
					t.Fatal("wrong", wrong, err)
				}
			}
			now := f.k.now().Unix()
			if wrongFirst {
				if f.num("k.ok_at") != now || f.num("k.seen_at") != now || f.num("k.ready_at") < now+int64(40*time.Hour/time.Second) {
					t.Error("the wait did not start again", f.slot("k1"))
				}
			} else if f.num("k.ok_at")+f.num("k.seen_at")+f.num("k.ready_at") != 0 {
				t.Error("the failure was lost", f.slot("k1"))
			}
		})
	}
}

// A key signs only once no cache can still hold what was there before.
func TestDomainKeeperCacheWait(t *testing.T) {
	name := "k1._domainkey.acme.example"
	begin := func(t *testing.T, before *dnscheck.Answer) *keeperFixture {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		if before == nil {
			fresh, err := f.k.unlabelled(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := f.k.start(t.Context(), fresh[0]); err != nil {
				t.Fatal(err)
			}
			f.point()
		} else {
			f.zone.public[name] = *before
			f.pass()
			delete(f.zone.public, name)
			f.point()
		}
		f.pass()
		return f
	}
	for what, c := range map[string]struct {
		before *dnscheck.Answer
		wait   time.Duration
	}{
		"never seen wrong":     {nil, 24 * time.Hour},
		"absent for two hours": {&dnscheck.Answer{Result: dnscheck.Absent, TTL: 2 * time.Hour}, 3 * time.Hour},
		"absent for five":      {&dnscheck.Answer{Result: dnscheck.Absent, TTL: 5 * time.Hour}, 5 * time.Hour},
		"a record, 1 s left":   {&dnscheck.Answer{Result: dnscheck.Found, TXT: []string{"x"}, TTL: time.Second}, 24 * time.Hour},
		"a record, two days":   {&dnscheck.Answer{Result: dnscheck.Found, TXT: []string{"x"}, TTL: 48 * time.Hour}, 48 * time.Hour},
		"a wrong CNAME":        {&dnscheck.Answer{Result: dnscheck.Absent, Aliases: []string{"x.example"}, TTL: time.Second}, 24 * time.Hour},
		"wrong, time unknown":  {&dnscheck.Answer{Result: dnscheck.Absent}, 24 * time.Hour},
		"wrong for a month":    {&dnscheck.Answer{Result: dnscheck.Absent, TTL: 30 * 24 * time.Hour}, 7 * 24 * time.Hour},
		"absent, 1 s left":     {&dnscheck.Answer{Result: dnscheck.Absent, TTL: time.Second}, 3 * time.Hour},
		"resolver kept a fail": {&dnscheck.Answer{Result: dnscheck.Bogus}, 10 * time.Minute},
	} {
		t.Run(what, func(t *testing.T) {
			f := begin(t, c.before)
			seen, ready := f.num("k.seen_at"), f.num("k.ready_at")
			if seen != f.now.Unix() || ready-seen != int64(c.wait/time.Second) {
				t.Fatalf("seen %d, waits %d s, want %v", seen-f.now.Unix(), ready-seen, c.wait)
			}
			// Right answers and temporary failures do not start it again.
			f.pass()
			f.zone.public[name] = dnscheck.Answer{}
			f.pass()
			if f.num("k.ready_at") != ready {
				t.Error("the wait moved")
			}
			// A wrong answer does.
			f.zone.public[name] = dnscheck.Answer{Result: dnscheck.Absent, TTL: time.Minute}
			f.pass()
			if f.num("k.ready_at") != 0 || f.num("k.ok_at") != 0 || f.num("k.seen_at") != 0 {
				t.Error("still counted as right")
			}
			delete(f.zone.public, name)
			f.pass()
			if got := f.num("k.ready_at") - f.now.Unix(); got != max(int64(c.wait/time.Second), int64(absentCache/time.Second)) {
				t.Errorf("waits %d s after the failure", got)
			}
		})
	}
	t.Run("a later failure waits only for itself", func(t *testing.T) {
		f := begin(t, nil)
		f.now = f.now.Add(25 * time.Hour)
		f.pass()
		f.zone.public[name] = dnscheck.Answer{Result: dnscheck.Absent, TTL: time.Hour}
		f.pass()
		delete(f.zone.public, name)
		f.pass()
		if got := f.num("k.ready_at") - f.now.Unix(); got != int64(absentCache/time.Second) {
			t.Errorf("waits %d s, want three hours", got)
		}
	})
}

// A key that does not open is never replaced: it stops and alerts.
func TestDomainKeeperNeverReplacesAKey(t *testing.T) {
	for what, change := range map[string]string{
		"damaged":            `UPDATE mail_domain_keys SET sealed = 'x' WHERE selector = 'k1'`,
		"another generation": `UPDATE mail_domain_keys SET generation = 2 WHERE selector = 'k1'`,
		"lost":               `DELETE FROM mail_domain_keys`,
	} {
		t.Run(what, func(t *testing.T) {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			f.pass()
			f.point()
			f.pass()
			if _, err := f.g.DB.Exec(change); err != nil {
				t.Fatal(err)
			}
			before := f.one(`SELECT COALESCE(max(sealed), '') FROM mail_domain_keys`)
			f.now = f.now.Add(domainCheckEvery)
			if err := f.run(); !errors.Is(err, mailmsg.ErrHostedDKIM) {
				t.Error("no alert:", err)
			}
			if f.one(`SELECT COALESCE(max(sealed), '') FROM mail_domain_keys`) != before || f.zone.puts != 1 {
				t.Error("it was replaced")
			}
			if what != "lost" && (f.num("k.ok_at") != 0 || f.num("k.ready_at") != 0) {
				t.Error("it still counts as right")
			}
		})
	}
}

func TestDomainKeeperPublishing(t *testing.T) {
	t.Run("an outcome nobody knows is looked at, not repeated", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.zone.onPut = func() { f.zone.getErr = errors.New("gone") }
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); err == nil || f.num("k.published_at") != 0 || f.num("l.put_at") == 0 {
			t.Fatal("counted as published", err)
		}
		f.zone.getErr = nil
		f.pass()
		if f.num("k.published_at") == 0 || f.zone.puts != 1 {
			t.Error("not found again, puts", f.zone.puts)
		}
	})
	t.Run("another record is left alone", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.k.Publisher = nil
		f.pass()
		f.k.Publisher = f.zone
		target := "k1." + f.label() + "." + testSuffix
		f.zone.records[target] = []string{"foreign"}
		f.point()
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); !errors.Is(err, errForeignRecord) || f.zone.puts != 0 || f.zone.records[target][0] != "foreign" {
			t.Error(err, f.zone.puts)
		}
		if f.slot("k1") != "ok wrong" || f.num("k.published_at") != 0 {
			t.Error("taken for a published key:", f.slot("k1"))
		}
	})
	t.Run("another suffix stops", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.pass()
		f.k.Suffix = "dkim.other.example"
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); !errors.Is(err, errSuffix) || f.zone.puts != 1 {
			t.Error(err)
		}
		f.domain(DomainRemoved, 2)
		if err := f.run(); !errors.Is(err, errSuffix) || f.one(`SELECT count(*) FROM mail_domain_keys`) != "3" {
			t.Error("removed under another suffix:", err)
		}
	})
}

func TestDomainKeeperRemoval(t *testing.T) {
	gone := func(f *keeperFixture) bool { return f.one(`SELECT count(*) FROM mail_domain_keys`) == "0" }
	t.Run("the record goes first, the label stays", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.pass()
		label := f.label()
		f.now = f.now.Add(publishSettled)
		f.domain(DomainRemoved, 2)
		f.zone.delErr = errors.New("no")
		if err := f.run(); err == nil || gone(f) {
			t.Fatal("keys destroyed before the record went", err)
		}
		f.zone.delErr, f.zone.keeps = nil, true
		if err := f.run(); err == nil || gone(f) {
			t.Fatal("keys destroyed with the record still there", err)
		}
		f.zone.keeps = false
		if err := f.run(); err != nil || !gone(f) || len(f.zone.records) != 0 {
			t.Error(err, f.zone.records)
		}
		if f.label() != label || f.one(`SELECT cleared_at FROM mail_domain_labels`) == "0" {
			t.Error("the label did not stay as used")
		}
	})
	t.Run("another's record stays, and so do the keys", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.pass()
		target := "k1." + f.label() + "." + testSuffix
		ours := f.zone.records[target]
		f.zone.records[target] = []string{"foreign"}
		f.now = f.now.Add(publishSettled)
		f.domain(DomainRemoved, 2)
		if err := f.run(); !errors.Is(err, errNotOurs) || gone(f) || f.zone.records[target][0] != "foreign" {
			t.Fatal(err, f.zone.records)
		}
		f.zone.records[target] = ours
		if err := f.run(); err != nil || !gone(f) {
			t.Error(err)
		}
	})
	t.Run("a write under way is waited for", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.zone.onPut = func() { // the binding ends and is cleared while the write is under way
			f.domain(DomainRemoved, 2)
			if err := f.run(); err != nil {
				t.Error(err)
			}
			if gone(f) {
				t.Error("keys destroyed with a write under way")
			}
		}
		fresh, err := f.k.unlabelled(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := f.k.start(t.Context(), fresh[0]); err != nil {
			t.Fatal(err)
		}
		due, err := f.k.labels(t.Context(), ``)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.k.check(t.Context(), due[0]) // the other replica's
		f.zone.onPut = nil
		if len(f.zone.records) != 1 {
			t.Fatal("the late write did not arrive")
		}
		f.now = f.now.Add(publishSettled)
		if err := f.run(); err != nil || !gone(f) || len(f.zone.records) != 0 {
			t.Error("the late record stayed", err, f.zone.records)
		}
	})
	t.Run("never published needs no publisher", func(t *testing.T) {
		f := newKeeper(t)
		f.k.Publisher = nil
		f.domain(DomainVerified, 1)
		f.pass()
		f.domain(DomainRemoved, 2)
		if err := f.run(); err != nil || !gone(f) {
			t.Error(err)
		}
	})
	t.Run("without a publisher a record keeps the keys", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.pass()
		f.k.Publisher = nil
		f.now = f.now.Add(publishSettled)
		f.domain(DomainRemoved, 2)
		if err := f.run(); !errors.Is(err, errNoPublisher) || gone(f) {
			t.Error(err)
		}
		// The last of the three names counts as much as the first.
		k1, k3 := "k1."+f.label()+"."+testSuffix, "k3."+f.label()+"."+testSuffix
		f.zone.records[k3] = f.zone.records[k1]
		delete(f.zone.records, k1)
		if err := f.run(); !errors.Is(err, errNoPublisher) || gone(f) {
			t.Error(err)
		}
		delete(f.zone.records, k3)
		for _, unsure := range []dnscheck.Result{dnscheck.Temporary, dnscheck.Bogus} {
			f.zone.public[k1] = dnscheck.Answer{Result: unsure}
			if err := f.run(); !errors.Is(err, errNoPublisher) || gone(f) {
				t.Error(unsure, err)
			}
		}
		delete(f.zone.public, k1)
		if err := f.run(); err != nil || !gone(f) {
			t.Error("DNS shows no record:", err)
		}
	})
}

// A restore marks labels that never had a record too. Without a publisher the erasure of
// their organisation still ends once DNS shows none.
func TestPurgeRestoredWithoutPublisher(t *testing.T) {
	f := newKeeper(t)
	f.k.Publisher = nil
	f.domain(DomainVerified, 1)
	f.pass()
	if f.num("l.put_at") != 0 {
		t.Fatal("published")
	}
	if err := ForgetRestored(t.Context(), f.g.DB); err != nil {
		t.Fatal(err)
	}
	f.now = time.Unix(f.num("l.put_at"), 0)
	f.org("deleted", 9, true)
	target := "k1." + f.label() + "." + testSuffix
	if err := f.k.PurgeOrg(t.Context(), orgOne); !errors.Is(err, errStillPublishing) {
		t.Fatal("purged with a write that may still arrive:", err)
	}
	f.now = f.now.Add(publishSettled)
	f.zone.records[target] = []string{"written after the backup"}
	if err := f.k.PurgeOrg(t.Context(), orgOne); !errors.Is(err, errNoPublisher) {
		t.Fatal("purged with a record in DNS:", err)
	}
	delete(f.zone.records, target)
	// A label taken over from the feed has no suffix of its own, so without the setting the
	// wrong names would be looked up, and be absent.
	if _, err := f.g.DB.Exec(`UPDATE mail_domain_labels SET suffix = ''`); err != nil {
		t.Fatal(err)
	}
	unset := f.k
	unset.Suffix, unset.Settings = "", errors.New("the settings are gone")
	if err := unset.PurgeOrg(t.Context(), orgOne); !errors.Is(err, unset.Settings) {
		t.Fatal("purged without the settings:", err)
	}
	if err := f.k.PurgeOrg(t.Context(), orgOne); err != nil {
		t.Fatal(err)
	}
	if n, err := MailDomainKeyRows(t.Context(), f.g.DB, orgOne); err != nil || n != 0 {
		t.Error(n, err)
	}
}

// Checks that fill their time leave the removals theirs, and what was not reached stays due.
func TestDomainKeeperSharesItsTime(t *testing.T) {
	f := newKeeper(t)
	const n = 40
	all := []MailDomain{}
	for i := range n {
		d := binding(i+1, orgOne, fmt.Sprintf("d%d.example", i), DomainVerified, 1)
		f.zone.public[d.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{d.Proof}, TTL: time.Minute}
		all = append(all, d)
	}
	applyDomains(t, f.g, f.now, all...)
	f.pass()
	if len(f.zone.records) != n {
		t.Fatal("published", len(f.zone.records))
	}
	f.now = f.now.Add(publishSettled)
	all[0].State, all[0].Revision, all[0].Label = DomainRemoved, 2, f.labels[all[0].ID]
	applyDomains(t, f.g, f.now, all[0])
	f.k.DNS, f.k.step = slowDNS{f.zone, 50 * time.Millisecond}, 100*time.Millisecond
	if err := f.run(); !errors.Is(err, errStepOver) || strings.Contains(err.Error(), "deadline") {
		t.Fatal(err)
	}
	due := func() string {
		return f.one(`SELECT count(*) FROM mail_domain_labels WHERE checked_at < ? AND cleared_at = 0`, f.now.Unix())
	}
	if due() == "0" || due() == fmt.Sprint(n-1) {
		t.Error("not checked:", due())
	}
	if len(f.zone.records) != n-1 {
		t.Error("the removal waited for the checks")
	}
	f.k.step = 0
	if err := f.run(); err != nil || due() != "0" {
		t.Error("never checked:", due(), err)
	}
	// Removals that fill their time leave the rest for the next pass.
	all[1].State, all[1].Revision, all[1].Label = DomainRemoved, 2, f.labels[all[1].ID]
	applyDomains(t, f.g, f.now, all[1])
	if err := f.k.Reset(t.Context(), all[2].ID); err != nil {
		t.Fatal(err)
	}
	f.k.step = time.Nanosecond
	if err := f.run(); !errors.Is(err, errStepOver) || len(f.zone.records) != n-1 {
		t.Error("removed after the time was over:", err, len(f.zone.records))
	}
	// An erasure is all or nothing, whatever time it takes.
	f.org("deleted", 9, true)
	if err := f.k.PurgeOrg(t.Context(), orgOne); err != nil || len(f.zone.records) != 0 {
		t.Error("purged with records left:", err, len(f.zone.records))
	}
}

// The deadline of a step also ends what has begun, however slow the provider is, and what it
// cuts off is no failed check. Passes that are cut off still get everything done.
func TestDomainKeeperEndsWhatItBegan(t *testing.T) {
	f := newKeeper(t)
	const n = 8
	all := []MailDomain{}
	for i := range n {
		d := binding(i+1, orgOne, fmt.Sprintf("d%d.example", i), DomainVerified, 1)
		f.zone.public[d.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{d.Proof}, TTL: time.Minute}
		all = append(all, d)
	}
	applyDomains(t, f.g, f.now, all...)
	slow := &slowPublisher{f.k.Publisher, 40 * time.Millisecond, make(chan struct{}, 1)}
	f.k.Publisher, f.k.step = slow, 200*time.Millisecond
	// KyIdentity's fake may still be answering a request that a step gave up on.
	wait := func(d time.Duration) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.now = f.now.Add(d)
	}
	passes := func(what string, done func() bool) {
		t.Helper()
		for range 60 {
			start := time.Now()
			err := f.run()
			if took := time.Since(start); took > 10*time.Second {
				t.Fatal(what, "took", took)
			}
			if done() {
				return
			}
			if !errors.Is(err, errStepOver) || strings.Contains(err.Error(), "deadline") {
				t.Fatal(what, err)
			}
			wait(domainCheckEvery)
		}
		t.Fatal(what, "never done")
	}
	passes("publishing", func() bool {
		return f.one(`SELECT count(*) FROM mail_domain_keys WHERE published_at > 0`) == fmt.Sprint(n)
	})
	wait(publishSettled)
	f.mu.Lock()
	for i := range all {
		all[i].State, all[i].Revision, all[i].Label = DomainRemoved, 2, f.labels[all[i].ID]
	}
	f.mu.Unlock()
	applyDomains(t, f.g, f.now, all...)
	f.k.step = 500 * time.Millisecond
	passes("removal", func() bool { return f.one(`SELECT count(*) FROM mail_domain_labels WHERE cleared_at = 0`) == "0" })
	if len(f.zone.records) != 0 {
		t.Error("records left:", len(f.zone.records))
	}
	// A provider that never answers holds one step, not the pass.
	applyDomains(t, f.g, f.now, binding(n+1, orgOne, "last.example", DomainVerified, 3))
	slow.wait = time.Hour
	start := time.Now()
	if err := f.run(); !errors.Is(err, errStepOver) || time.Since(start) > 10*time.Second {
		t.Error(err, "after", time.Since(start))
	}
}

// slowPublisher takes one call at a time, as Route 53's client does.
type slowPublisher struct {
	DKIMPublisher
	wait time.Duration
	turn chan struct{}
}

func (p *slowPublisher) slow(ctx context.Context) error {
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.turn }()
	select {
	case <-time.After(p.wait):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *slowPublisher) Get(ctx context.Context, name string) ([]string, error) {
	if err := p.slow(ctx); err != nil {
		return nil, err
	}
	return p.DKIMPublisher.Get(ctx, name)
}

func (p *slowPublisher) Put(ctx context.Context, name, value string, ttl time.Duration) error {
	if err := p.slow(ctx); err != nil {
		return err
	}
	return p.DKIMPublisher.Put(ctx, name, value, ttl)
}

func (p *slowPublisher) Delete(ctx context.Context, name string, ours func(string) bool) error {
	if err := p.slow(ctx); err != nil {
		return err
	}
	return p.DKIMPublisher.Delete(ctx, name, ours)
}

type slowDNS struct {
	*fakeZone
	wait time.Duration
}

func (d slowDNS) TXT(ctx context.Context, name string) dnscheck.Answer {
	time.Sleep(d.wait)
	return d.fakeZone.TXT(ctx, name)
}

func TestDomainKeeperPurge(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainVerified, 1)
	f.pass()
	other := binding(2, orgTwo, "two.example", DomainVerified, 2)
	if err := ApplyOrg(t.Context(), f.g.DB, suitedir.Org{ID: orgTwo, Status: "active", Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: oneCell}, f.now); err != nil {
		t.Fatal(err)
	}
	f.zone.public[other.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{other.Proof}}
	applyDomains(t, f.g, f.now, other)
	f.pass()
	rows := func(org string) int {
		n, err := MailDomainKeyRows(t.Context(), f.g.DB, org)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if rows(orgOne) != 4 {
		t.Fatal(rows(orgOne))
	}
	f.org("deleted", 9, true)
	if err := f.k.PurgeOrg(t.Context(), orgOne); !errors.Is(err, errStillPublishing) || rows(orgOne) != 4 {
		t.Fatal("purged with a write that may still arrive:", err)
	}
	f.now = f.now.Add(publishSettled)
	if err := f.k.PurgeOrg(t.Context(), orgOne); err != nil || rows(orgOne) != 0 {
		t.Error(err, rows(orgOne))
	}
	if len(f.zone.records) != 1 || rows(orgTwo) != 4 {
		t.Error("the other organisation lost something", f.zone.records)
	}
	if err := f.k.PurgeOrg(t.Context(), orgOne); err != nil {
		t.Error("again:", err)
	}
}

// After a restore nothing is written or counted until DNS and the backup are compared.
func TestForgetRestoredHoldsDomainKeys(t *testing.T) {
	f := newKeeper(t)
	f.domain(DomainVerified, 1)
	f.pass()
	f.point()
	f.pass()
	f.exec(`UPDATE mail_domain_labels SET send_since = 5, dmarc_at = 5, dmarc_ok_at = 5`)
	if err := ForgetRestored(t.Context(), f.g.DB); err != nil {
		t.Fatal(err)
	}
	if f.one(`SELECT held FROM mail_domain_labels`) != holdRestored || f.num("l.put_at") == 0 || f.num("l.proof_ok_at")+f.num("k.ok_at")+f.num("k.ready_at")+f.num("k.seen_at") != 0 {
		t.Error("not fenced")
	}
	// What staff decided after the backup is unknown, so they release sending again.
	if f.one(`SELECT domain FROM mail_domain_holds`) != "acme.example" || f.num("l.send_since") != 5 || f.num("l.dmarc_at")+f.num("l.dmarc_ok_at") != 0 {
		t.Error("it may still send")
	}
	if f.one(`SELECT count(*) FROM mail_domain_keys WHERE sealed <> ''`) != "1" {
		t.Error("the key is gone")
	}
	f.org("active", 1, true)
	f.domain(DomainVerified, 1)
	f.zone.records = map[string][]string{}
	f.now = f.now.Add(domainCheckEvery)
	if err := f.run(); err == nil || f.zone.puts != 1 || f.num("k.ok_at") != 0 {
		t.Error("a held key was used:", err, f.zone.puts)
	}
	if _, err := f.g.DB.Exec(`UPDATE mail_domain_labels SET held = 'conflict'`); err != nil {
		t.Fatal(err)
	}
	if err := ForgetRestored(t.Context(), f.g.DB); err != nil || f.one(`SELECT held FROM mail_domain_labels`) != holdConflict {
		t.Error("a restore weakened the conflict", err)
	}
}

func TestLoadDomainKey(t *testing.T) {
	dir := t.TempDir()
	if key, err := LoadDomainKey(dir); err != nil || key != nil {
		t.Error("switch off:", key, err)
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", staffA)
	t.Setenv("KY_CELLS", oneCell)
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
	if _, err := LoadDomainKey(dir); err == nil || !strings.Contains(err.Error(), DomainKeyFile) {
		t.Error("no key file:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, DomainKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the key file was created")
	}
}
