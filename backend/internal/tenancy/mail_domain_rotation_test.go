package tenancy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// takeReport is KyIdentity's side of the mail status report, with the rules of its version 2.
func (f *keeperFixture) takeReport(w http.ResponseWriter, r *http.Request, id string) {
	var m mailStatus
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		f.Error(err)
	}
	if f.reportErr != nil && f.reportErr(w) {
		return
	}
	if f.labels[id] == "" {
		w.WriteHeader(http.StatusConflict)
		_, _ = fmt.Fprint(w, `{"error":"label_missing"}`)
		return
	}
	if old := f.reports[id].Seq; m.Seq <= old {
		w.WriteHeader(http.StatusConflict)
		_, _ = fmt.Fprintf(w, `{"error":"stale_report","report_seq":%d}`, old)
		return
	}
	if why := badReport(m, f.labels[id], f.now.Unix()); why != "" {
		f.Errorf("KyIdentity would refuse this report: %s: %+v", why, m)
	}
	f.reports[id] = m
	w.WriteHeader(http.StatusNoContent)
}

func badReport(m mailStatus, label string, now int64) string {
	past := func(t int64) bool { return t > 0 && t <= now }
	checks := []string{checkNone, checkOK, checkMissing, checkWrong, checkConflict, checkInvalid, checkTemporary}
	if m.Version != 2 || m.Revision < 1 || m.Seq < 1 || !past(m.CheckedAt) || len(m.Records) != 3 ||
		!slices.Contains([]string{"preparing", "awaiting_dns", "ready", "key_unavailable", "held"}, m.Signing) {
		return "head"
	}
	states, generations, keys := map[string]bool{}, map[int64]bool{}, map[string]bool{}
	var active int64
	delegated, activeOK := true, false
	for i, r := range m.Records {
		idle, sel := r.State == mailmsg.DKIMRemovable, domainSelectors[i]
		switch {
		case r.Selector != sel || !strings.HasPrefix(r.Name, sel+"._domainkey.") || r.Type != "CNAME" || r.Value != sel+"."+label+"."+testSuffix:
			return sel + " record"
		case !past(r.CheckedAt) || !slices.Contains(checks, r.Delegation) || idle != (r.Key == checkStandby) || !idle && !slices.Contains(checks, r.Key):
			return sel + " checks"
		case idle && r.PublicKey != nil || r.Key == checkOK && r.PublicKey == nil || r.PublicKey != nil && keys[*r.PublicKey]:
			return sel + " key"
		case r.Generation == 0 && !idle || r.Generation > 0 && generations[r.Generation] || !idle && states[r.State]:
			return sel + " state"
		case (r.Generation > 0) != (r.CreatedAt != 0) || r.CreatedAt > now || r.Activated > now:
			return sel + " created"
		case (r.State == "active" || r.State == "retiring") && r.Activated == 0 || (r.State == "next" || r.Generation == 0) && r.Activated != 0:
			return sel + " activated"
		case r.State == "retiring" && r.KeepUntil == 0 || r.KeepUntil != 0 && r.State != "retiring" && (!idle || r.Generation == 0):
			return sel + " keep"
		case r.NotBefore != 0 && r.State != "next":
			return sel + " switch"
		}
		if r.PublicKey != nil {
			keys[*r.PublicKey] = true
		}
		states[r.State], generations[r.Generation] = true, true
		delegated = delegated && r.Delegation == checkOK
		if r.State == "active" {
			active, activeOK = r.Generation, r.Key == checkOK
		}
	}
	if m.Generation != active || m.Signing == "ready" && (!activeOK || !delegated) {
		return "signing"
	}
	return ""
}

// signs brings binding 1 to a key that is ready.
func (f *keeperFixture) signs() {
	f.Helper()
	f.domain(DomainVerified, 1)
	f.pass()
	f.point()
	f.pass()
	f.jump(absentCache)
	if f.states() != "active:1 removable:0 removable:0" || f.reports[bindID(1)].Signing != "ready" {
		f.Fatalf("not ready: %s, %s", f.states(), f.reports[bindID(1)].Signing)
	}
}

// jump lets d go by and then gives the keeper three passes, as checks count for minutes only.
func (f *keeperFixture) jump(d time.Duration) {
	f.Helper()
	f.now = f.now.Add(d)
	for range 3 {
		f.pass()
	}
}

// states is "<state>:<generation>" of the three slots.
func (f *keeperFixture) states() string {
	f.Helper()
	var out []string
	for _, s := range domainSelectors {
		out = append(out, f.one(`SELECT state || ':' || generation FROM mail_domain_keys WHERE selector = ?`, s))
	}
	return strings.Join(out, " ")
}

func (f *keeperFixture) target(selector string) string {
	return selector + "." + f.label() + "." + testSuffix
}

func (f *keeperFixture) published() (out string) {
	for _, s := range domainSelectors {
		if len(f.zone.records[f.target(s)]) != 0 {
			out += s
		}
	}
	return out
}

func (f *keeperFixture) exec(query string, args ...any) {
	f.Helper()
	if _, err := f.g.DB.Exec(query, args...); err != nil {
		f.Fatal(err)
	}
}

func (f *keeperFixture) due() domainLabel {
	f.Helper()
	rows, err := f.k.labels(f.Context(), ``)
	if err != nil || len(rows) != 1 {
		f.Fatal(rows, err)
	}
	return rows[0]
}

// Two rotations and the start of a third: the CNAMEs never change, every key has its own
// wait, an old record stays for seven days and an hour, and slots are used again.
func TestDomainRotationCycles(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	cnames := fmt.Sprint(f.zone.cname)
	records := map[string]bool{}
	check := func(what, states, published string) {
		t.Helper()
		if f.states() != states || f.published() != published {
			t.Fatalf("%s: %s, published %s; want %s, %s", what, f.states(), f.published(), states, published)
		}
	}
	for i, c := range []struct{ from, to, staged, switched, done, both, one string }{
		{"k1", "k2", "active:1 next:2 removable:0", "retiring:1 active:2 removable:0", "removable:1 active:2 removable:0", "k1k2", "k2"},
		{"k2", "k1", "next:3 active:2 removable:0", "active:3 retiring:2 removable:0", "active:3 removable:2 removable:0", "k1k2", "k1"},
		{"k1", "k2", "active:3 next:4 removable:0", "retiring:3 active:4 removable:0", "removable:3 active:4 removable:0", "k1k2", "k2"},
	} {
		began := f.one(`SELECT activated_at FROM mail_domain_keys WHERE state = 'active'`)
		var at int64
		_, _ = fmt.Sscan(began, &at)
		before := f.states()
		f.now = time.Unix(at, 0).Add(180*24*time.Hour - 10*domainCheckEvery)
		f.jump(0)
		if f.states() != before {
			t.Fatalf("cycle %d: rotated too early: %s", i, f.states())
		}
		f.jump(10 * domainCheckEvery)
		check("staged", c.staged, c.both)
		record := f.zone.records[f.target(c.to)][0]
		if records[record] {
			t.Fatal("a key came back")
		}
		records[record] = true
		if s := f.reports[bindID(1)]; s.Signing != "ready" || s.Records[slices.Index(domainSelectors[:], c.to)].NotBefore == 0 {
			t.Fatalf("report while waiting: %+v", s)
		}
		var ready int64
		_, _ = fmt.Sscan(f.one(`SELECT ready_at FROM mail_domain_keys WHERE state = 'next'`), &ready)
		if ready < f.now.Unix()+int64((dkimRecordTTL-3*domainCheckEvery)/time.Second) {
			t.Fatal("no wait for the caches")
		}
		f.now = time.Unix(ready-1, 0).Add(-domainCheckEvery)
		f.pass()
		check("one second early", c.staged, c.both)
		f.pass()
		check("switched", c.switched, c.both)
		switchedAt := f.now
		f.now = switchedAt.Add(7*24*time.Hour + time.Hour - time.Second - domainCheckEvery)
		f.pass()
		check("old mail may still arrive", c.switched, c.both)
		f.pass()
		check("the old record goes", c.done, c.one)
		if f.one(`SELECT sealed FROM mail_domain_keys WHERE selector = ?`, c.from) != "" {
			t.Fatal("the old private key stayed")
		}
	}
	if fmt.Sprint(f.zone.cname) != cnames {
		t.Error("a CNAME changed")
	}
}

// lostRecord is the record of a key that no row knows.
func lostRecord(t *testing.T) string {
	t.Helper()
	key, _, err := mailmsg.NewHostedDKIM(mailmsg.HostedDKIMOwner{Issuer: "https://id.example", Cell: oneCell, Org: orgOne, Binding: bindID(1), Domain: "acme.example",
		Label: strings.Repeat("a", 52), Suffix: testSuffix, Selector: "k3", Generation: 7, State: mailmsg.DKIMActive}, bytes.Repeat([]byte{7}, 32), time.Unix(1790000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	record, err := key.PublicRecord()
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// A slot is used again only when its record is gone, from the caches too.
func TestDomainRotationSlotRests(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	// Only k2 can be the next one: k3 looks wrong.
	f.zone.public["k3._domainkey.acme.example"] = dnscheck.Answer{Result: dnscheck.Absent}
	f.exec(`UPDATE mail_domain_keys SET generation = 9, created_at = 1, published_at = 1 WHERE selector = 'k2'`)
	f.zone.records[f.target("k2")] = []string{lostRecord(t)}
	stage := func() bool {
		t.Helper()
		l := f.due()
		keys, err := f.k.keys(t.Context(), l)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := f.k.stage(t.Context(), l, keys, "")
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	f.zone.delErr = errors.New("no")
	f.now = f.now.Add(domainCheckEvery)
	if err := f.run(); err == nil || stage() {
		t.Fatal("used with its record still there", err)
	}
	f.zone.delErr, f.zone.keeps = nil, true
	f.now = f.now.Add(domainCheckEvery)
	if err := f.run(); err == nil || stage() {
		t.Fatal("a deletion was believed", err)
	}
	f.zone.keeps = false
	f.pass()
	gone := f.now
	for f.now.Sub(gone) < dkimRecordTTL-domainCheckEvery {
		f.pass()
		if stage() {
			t.Fatal("used while caches hold the old record")
		}
	}
	f.pass()
	f.pass()
	if !stage() || f.one(`SELECT generation FROM mail_domain_keys WHERE selector = 'k2'`) != "10" {
		t.Error("never used again", f.states())
	}
	if stage() {
		t.Error("a second next key")
	}
}

// What stops a switch: anything not just seen right, on any of the three names.
func TestDomainRotationSwitchWaits(t *testing.T) {
	next := func(t *testing.T) *keeperFixture {
		f := newKeeper(t)
		f.signs()
		f.jump(rotateAfter)
		if f.states() != "active:1 next:2 removable:0" {
			t.Fatal(f.states())
		}
		f.exec(`UPDATE mail_domain_keys SET ready_at = seen_at + 1, cache_seconds = 1 WHERE state = 'next'`)
		return f
	}
	for what, breakIt := range map[string]func(*keeperFixture){
		"a CNAME missing": func(f *keeperFixture) {
			f.zone.public["k3._domainkey.acme.example"] = dnscheck.Answer{Result: dnscheck.Absent}
		},
		"the key not seen": func(f *keeperFixture) {
			f.zone.public["k2._domainkey.acme.example"] = dnscheck.Answer{}
		},
		"the old one does not open": func(f *keeperFixture) { f.exec(`UPDATE mail_domain_keys SET sealed = 'x' WHERE state = 'active'`) },
		"the new one does not open": func(f *keeperFixture) { f.exec(`UPDATE mail_domain_keys SET sealed = 'x' WHERE state = 'next'`) },
		"lapsed":                    func(f *keeperFixture) { f.domain(DomainLapsed, 2) },
		"suspended":                 func(f *keeperFixture) { f.org("suspended", 2, true) },
	} {
		t.Run(what, func(t *testing.T) {
			f := next(t)
			breakIt(f)
			f.now = f.now.Add(checkCounts)
			_ = f.run()
			if f.states() != "active:1 next:2 removable:0" {
				t.Error("switched:", f.states())
			}
		})
	}
	t.Run("nothing", func(t *testing.T) {
		f := next(t)
		f.pass()
		if f.states() != "retiring:1 active:2 removable:0" {
			t.Error(f.states())
		}
	})
	t.Run("a check fails meanwhile", func(t *testing.T) {
		for what, query := range map[string]string{
			"nothing":        ``,
			"the wait":       `UPDATE mail_domain_keys SET ready_at = ready_at + 1 WHERE state = 'next'`,
			"the record":     `UPDATE mail_domain_keys SET key_check = 'missing' WHERE state = 'next'`,
			"an old look":    `UPDATE mail_domain_keys SET ok_at = 5 WHERE state = 'next'`,
			"another CNAME":  `UPDATE mail_domain_keys SET delegation = 'missing' WHERE selector = 'k3'`,
			"an older CNAME": `UPDATE mail_domain_keys SET checked_at = 5 WHERE selector = 'k3'`,
		} {
			f := next(t)
			f.now = f.now.Add(time.Minute)
			l, opened := f.due(), map[int64]mailmsg.DKIMKey{}
			keys, err := f.k.keys(t.Context(), l)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range keys[:2] {
				if opened[d.generation], err = mailmsg.OpenHostedDKIM(d.sealed, f.k.owner(l, d.selector, d.generation, d.state), f.k.Wrap); err != nil {
					t.Fatal(err)
				}
			}
			before := f.states()
			f.k.now = func() time.Time { // the first look at the clock follows the read of the keys
				if query != "" {
					f.exec(query)
					query = ""
				}
				return f.now
			}
			err = f.k.switchKeys(t.Context(), l, opened)
			if what == "nothing" {
				if err != nil || f.states() != "retiring:1 active:2 removable:0" {
					t.Error("not switched", err, f.states())
				}
			} else if !errors.Is(err, errBindingMoved) || f.states() != before {
				t.Errorf("%s: switched, %v, %s", what, err, f.states())
			}
		}
	})
	t.Run("the binding ends meanwhile", func(t *testing.T) {
		for what, end := range map[string]func(*keeperFixture){
			"revision": func(f *keeperFixture) { f.domain(DomainVerified, 9) },
			"org off":  func(f *keeperFixture) { f.org("active", 9, false) },
			"held":     func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET held = 'restored'`) },
			"reset":    func(f *keeperFixture) { _ = f.k.Reset(f.Context(), bindID(1)) },
		} {
			f := next(t)
			f.now = f.now.Add(time.Minute)
			l, opened := f.due(), map[int64]mailmsg.DKIMKey{}
			keys, err := f.k.keys(t.Context(), l)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range keys[:2] {
				if opened[d.generation], err = mailmsg.OpenHostedDKIM(d.sealed, f.k.owner(l, d.selector, d.generation, d.state), f.k.Wrap); err != nil {
					t.Fatal(err)
				}
			}
			end(f)
			before := f.states()
			if err := f.k.switchKeys(t.Context(), l, opened); err == nil && what != "reset" || f.states() != before {
				t.Errorf("%s: switched, %v, %s", what, err, f.states())
			}
		}
	})
}

// A look counts for five minutes: an older one, or one that is no longer right, moves no key.
func TestDomainRotationNeedsFreshLooks(t *testing.T) {
	loaded := func(f *keeperFixture) (domainLabel, []domainKey) {
		f.Helper()
		l := f.due()
		keys, err := f.k.keys(f.Context(), l)
		if err != nil {
			f.Fatal(err)
		}
		return l, keys
	}
	for what, set := range map[string]string{
		"never ready":      `UPDATE mail_domain_keys SET ready_at = 0, activated_at = 1 WHERE state = 'active'`,
		"not seen lately":  `UPDATE mail_domain_keys SET ok_at = ok_at - 301, activated_at = 1 WHERE state = 'active'`,
		"slots not looked": `UPDATE mail_domain_keys SET checked_at = CASE state WHEN 'active' THEN checked_at ELSE checked_at - 301 END, activated_at = 1`,
	} {
		f := newKeeper(t)
		f.signs()
		f.exec(set)
		l, _ := loaded(f)
		if err := f.k.advance(t.Context(), l); err != nil || f.states() != "active:1 removable:0 removable:0" {
			t.Errorf("%s: a next key was made: %v %s", what, err, f.states())
		}
	}
	for what, set := range map[string]string{
		"":                       ``,
		"key not seen lately":    `UPDATE mail_domain_keys SET ok_at = ok_at - 301 WHERE state = 'next'`,
		"key wrong now":          `UPDATE mail_domain_keys SET key_check = 'temporary' WHERE state = 'next'`,
		"CNAMEs not seen lately": `UPDATE mail_domain_keys SET checked_at = checked_at - 301 WHERE selector = 'k3'`,
	} {
		f := newKeeper(t)
		f.signs()
		f.jump(rotateAfter)
		f.exec(`UPDATE mail_domain_keys SET ready_at = seen_at WHERE state = 'next'`)
		if set != "" {
			f.exec(set)
		}
		l, keys := loaded(f)
		opened := map[int64]mailmsg.DKIMKey{}
		for _, d := range keys[:2] {
			var err error
			if opened[d.generation], err = mailmsg.OpenHostedDKIM(d.sealed, f.k.owner(l, d.selector, d.generation, d.state), f.k.Wrap); err != nil {
				t.Fatal(err)
			}
		}
		want := "active:1 next:2 removable:0"
		if what == "" {
			want = "retiring:1 active:2 removable:0"
		}
		if err := f.k.switchKeys(t.Context(), l, opened); err != nil || f.states() != want {
			t.Errorf("%q: %v %s", what, err, f.states())
		}
	}
	// A write that another keeper began after this one read the label.
	f := newKeeper(t)
	f.signs()
	if err := f.k.Reset(t.Context(), bindID(1)); err != nil {
		t.Fatal(err)
	}
	// Whatever this server's clock says, even 1970, the record is known to be there.
	if got := f.one(`SELECT published_at FROM mail_domain_keys WHERE selector = 'k1'`); got != "1" {
		t.Error("a reset took published_at from a clock:", got)
	}
	l, _ := loaded(f)
	f.now = f.now.Add(publishSettled)
	f.exec(`UPDATE mail_domain_labels SET put_at = ?`, f.now.Unix())
	if err := f.k.withdraw(t.Context(), l); !errors.Is(err, errBindingMoved) || f.one(`SELECT count(*) FROM mail_domain_keys WHERE published_at > 0`) == "0" {
		t.Error("a slot was freed under a write that had just begun", err)
	}
}

func TestDomainRotationTwoAtOnce(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	l := f.due()
	keys, err := f.k.keys(t.Context(), l)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	made := make([]bool, 4)
	for i := range made {
		wg.Go(func() {
			var err error
			if made[i], err = f.k.stage(t.Context(), l, keys, ""); err != nil && !errors.Is(err, errBindingMoved) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(slices.DeleteFunc(made, func(b bool) bool { return !b })); n != 1 || f.one(`SELECT count(*) FROM mail_domain_keys WHERE state = 'next'`) != "1" {
		t.Errorf("%d won, %s", n, f.states())
	}
}

// The stage writes nothing once the binding changed.
// A replica that stood still inside withdraw deletes the record of the slot's new key.
func TestDomainRotationRecordComesBack(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	f.now = f.now.Add(rotateAfter)
	f.pass()
	f.pass()
	record := f.zone.records[f.target("k2")]
	if f.states() != "active:1 next:2 removable:0" || len(record) != 1 {
		t.Fatal(f.states(), record)
	}
	if err := f.k.remove(t.Context(), f.target("k2")); err != nil {
		t.Fatal(err)
	}
	f.pass() // sees that it is gone
	f.pass()
	if got := f.zone.records[f.target("k2")]; !slices.Equal(got, record) {
		t.Fatalf("%q, want %q", got, record)
	}
	f.jump(absentCache)
	if f.states() != "retiring:1 active:2 removable:0" {
		t.Error(f.states())
	}
}

// All deletions of a pass end together, long before a slot read as ended can hold a new key.
func TestDomainWithdrawDeadline(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	f.exec(`UPDATE mail_domain_keys SET published_at = 5 WHERE state = 'removable'`)
	var ends []time.Time
	f.zone.onDelete = func() {
		ends = append(ends, f.zone.until)
		time.Sleep(20 * time.Millisecond)
	}
	began := time.Now()
	_ = f.k.withdraw(t.Context(), f.due())
	if len(ends) != 2 || !ends[0].Equal(ends[1]) || ends[0].After(began.Add(dkimRecordTTL/2)) {
		t.Error("no common end", ends)
	}
}

// A reset waits for a write that is under way, such as an erasure, before it reads.
func TestDomainKeysResetWaitsForErasure(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	tx, err := f.g.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	done := make(chan error, 1)
	go func() { done <- f.k.Reset(context.Background(), bindID(1)) }()
	select {
	case err := <-done:
		t.Fatal("the reset did not wait", err)
	case <-time.After(300 * time.Millisecond):
	}
	for _, q := range []string{`DELETE FROM mail_domains`, `DELETE FROM mail_domain_keys`, `DELETE FROM mail_domain_labels`} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrDomainBinding) || f.one(`SELECT CAST(count(*) AS TEXT) FROM mail_domain_keys`) != "0" {
		t.Error("rows after the erasure", err)
	}
}

func TestDomainRotationStageFence(t *testing.T) {
	for what, end := range map[string]func(*keeperFixture){
		"revision": func(f *keeperFixture) { f.domain(DomainVerified, 9) },
		"org off":  func(f *keeperFixture) { f.org("active", 9, false) },
		"held":     func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET held = 'restored'`) },
		"not told": func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET told = 0`) },
		"record": func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET published_at = 5 WHERE state = 'removable'`)
		},
		"seen again": func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET key_check = 'wrong' WHERE state = 'removable'`)
		},
		"resting": func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET idle_from = ? WHERE state = 'removable'`, f.now.Unix()+1)
		},
		"other next": func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET state = 'next', sealed = 'x' WHERE selector = 'k3'`)
		},
	} {
		f := newKeeper(t)
		f.signs()
		l := f.due()
		keys, err := f.k.keys(t.Context(), l)
		if err != nil {
			t.Fatal(err)
		}
		end(f)
		before := f.states()
		if ok, err := f.k.stage(t.Context(), l, keys, ""); ok || !errors.Is(err, errBindingMoved) || f.states() != before {
			t.Errorf("%s: %v %v %s", what, ok, err, f.states())
		}
	}
}

func TestDomainKeysReset(t *testing.T) {
	reset := func(f *keeperFixture) {
		f.Helper()
		if err := f.k.Reset(f.Context(), bindID(1)); err != nil {
			f.Fatal(err)
		}
	}
	t.Run("a known key", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		old := f.zone.records[f.target("k1")][0]
		reset(f)
		if f.one(`SELECT count(*) FROM mail_domain_keys WHERE sealed <> '' OR ready_at <> 0 OR ok_at <> 0`) != "0" {
			t.Fatal("a private key stayed")
		}
		f.pass()
		if f.published() != "k2" || f.reports[bindID(1)].Signing != "preparing" { // an idle slot was ready
			t.Fatal("the record stayed", f.published(), f.reports[bindID(1)].Signing)
		}
		if f.states() != "removable:1 next:2 removable:0" || f.zone.records[f.target("k2")][0] == old {
			t.Fatal("no new key", f.states())
		}
		f.pass()
		if f.reports[bindID(1)].Signing == "ready" || strings.Contains(f.states(), "active") {
			t.Fatal("the new key did not wait")
		}
		f.jump(absentCache)
		if f.states() != "removable:1 active:2 removable:0" || f.reports[bindID(1)].Signing != "ready" {
			t.Fatal("the new key never signs", f.states())
		}
	})
	// A key that is known to others goes, from the DNS too, although no clock can be trusted.
	t.Run("while the clocks differ", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		var logs bytes.Buffer
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		clocksTold.at = time.Time{}
		f.k.now = nil
		f.k.ask = func(_ context.Context, _ *sql.DB, began time.Time) (time.Time, error) {
			return began.Add(25 * time.Hour), nil
		}
		reset(f)
		if f.one(`SELECT count(*) FROM mail_domain_keys WHERE sealed <> ''`) != "0" {
			t.Fatal("a private key stayed")
		}
		for range 2 {
			if err := f.run(); !errors.Is(err, errClocksApart) {
				t.Fatal(err)
			}
		}
		// What needs a clock waits: the slot is not free, and there is no new key.
		kept := f.one(`SELECT count(*) FROM mail_domain_keys WHERE selector = 'k1' AND published_at > 0`)
		if f.published() != "" || kept != "1" || f.states() != "removable:1 removable:0 removable:0" {
			t.Error(f.published(), kept, f.states())
		}
		if _, err := f.k.SendGrant(t.Context(), "acme.example", orgOne, []string{oneCell}); !errors.Is(err, errClocksApart) {
			t.Error("a grant:", err)
		}
		if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, `"database_ahead_seconds":90000`) || strings.Contains(got, "acme") {
			t.Error("told once a minute, without a domain:", got)
		}
	})
	t.Run("a write under way", func(t *testing.T) {
		f := newKeeper(t)
		f.domain(DomainVerified, 1)
		f.zone.onPut = func() { // the keys are reset and cleaned up while the write is under way
			f.zone.onPut = nil
			reset(f)
			if err := f.run(); err != nil {
				t.Error(err)
			}
		}
		f.now = f.now.Add(domainCheckEvery)
		_ = f.run()
		if f.one(`SELECT published_at FROM mail_domain_keys WHERE selector = 'k1'`) == "0" {
			t.Fatal("the late write was forgotten")
		}
		f.point()
		f.jump(publishSettled)
		if len(f.zone.records[f.target("k1")]) != 0 {
			t.Error("the late record stayed")
		}
	})
	t.Run("a write that arrives after the wait", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		old := f.zone.records[f.target("k1")]
		reset(f)
		f.jump(dkimRecordTTL)
		f.jump(24 * time.Hour)
		if f.states() != "removable:1 active:2 removable:0" || f.published() != "k2" {
			t.Fatal(f.states(), f.published())
		}
		f.zone.records[f.target("k1")] = old
		f.pass()
		f.pass()
		if f.published() != "k2" {
			t.Fatal("the destroyed key's record stayed")
		}
		f.jump(publishSettled)
		f.jump(dkimRecordTTL)
		if f.slot("k1") != "ok standby" || f.one(`SELECT published_at FROM mail_domain_keys WHERE selector = 'k1'`) != "0" {
			t.Error("the slot is not free again", f.slot("k1"))
		}
	})
	t.Run("after a restore", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		if err := ForgetRestored(t.Context(), f.g.DB); err != nil {
			t.Fatal(err)
		}
		f.org("active", 1, true)
		f.domain(DomainVerified, 1)
		f.exec(`UPDATE mail_domain_labels SET put_at = ?`, f.now.Unix()) // the restore's clock is the real one
		newer := lostRecord(t)
		f.zone.records[f.target("k3")] = []string{newer}
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); err == nil || f.reports[bindID(1)].Signing != "held" || f.published() != "k1k3" {
			t.Fatal("not held", err, f.reports[bindID(1)].Signing, f.published())
		}
		reset(f)
		f.jump(publishSettled)
		if f.zone.records[f.target("k3")] != nil && f.zone.records[f.target("k3")][0] == newer {
			t.Fatal("a record the backup does not know stayed")
		}
		f.jump(dkimRecordTTL)
		f.jump(24 * time.Hour)
		if f.reports[bindID(1)].Signing != "ready" || f.one(`SELECT count(*) FROM mail_domain_keys WHERE state = 'active' AND generation = 2`) != "1" {
			t.Error("never ready again", f.states(), f.reports[bindID(1)].Signing)
		}
	})
	t.Run("a label only KyIdentity knew", func(t *testing.T) {
		f := newKeeper(t)
		f.labels[bindID(1)] = strings.Repeat("b", 52)
		f.domain(DomainVerified, 1)
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); err == nil || f.reports[bindID(1)].Signing != "held" {
			t.Fatal("not held", err)
		}
		reset(f)
		f.point()
		f.jump(publishSettled)
		f.jump(dkimRecordTTL)
		f.jump(24 * time.Hour)
		if f.reports[bindID(1)].Signing != "ready" {
			t.Error("never ready", f.states())
		}
	})
	t.Run("lost rows", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.exec(`DELETE FROM mail_domain_keys WHERE selector = 'k1'`)
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); !errors.Is(err, mailmsg.ErrHostedDKIM) || f.reports[bindID(1)].Signing != "key_unavailable" {
			t.Fatal("no alert", err)
		}
		reset(f)
		f.pass()
		if len(f.zone.records[f.target("k1")]) != 0 {
			t.Error("its record stayed")
		}
	})
	t.Run("a lapsed domain gets no new key", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.domain(DomainLapsed, 2)
		reset(f)
		f.jump(publishSettled)
		f.jump(dkimRecordTTL)
		if f.published() != "" || f.states() != "removable:1 removable:0 removable:0" {
			t.Error(f.published(), f.states())
		}
	})
	t.Run("refused", func(t *testing.T) {
		f := newKeeper(t)
		if err := f.k.Reset(t.Context(), bindID(1)); !errors.Is(err, ErrDomainBinding) {
			t.Error(err)
		}
		f.signs()
		f.exec(`UPDATE mail_domain_labels SET held = 'conflict'`)
		if err := f.k.Reset(t.Context(), bindID(1)); !errors.Is(err, ErrDomainLabel) || f.states() != "active:1 removable:0 removable:0" {
			t.Error(err, f.states())
		}
		f.exec(`UPDATE mail_domain_labels SET held = ''`)
		f.domain(DomainRemoved, 3)
		if err := f.k.Reset(t.Context(), bindID(1)); !errors.Is(err, ErrDomainBinding) {
			t.Error(err)
		}
	})
	t.Run("without a publisher nothing is made", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.k.Publisher = nil
		reset(f)
		f.now = f.now.Add(publishSettled)
		if err := f.run(); !errors.Is(err, errNoPublisher) || f.states() != "removable:1 removable:0 removable:0" {
			t.Error(err, f.states())
		}
	})
}

func TestDomainReport(t *testing.T) {
	last := func(f *keeperFixture) mailStatus { return f.reports[bindID(1)] }
	t.Run("what each state says", func(t *testing.T) {
		f := newKeeper(t)
		f.k.Publisher = nil
		f.domain(DomainVerified, 1)
		f.pass()
		if last(f).Signing != "preparing" || !last(f).Receiving || last(f).Generation != 1 {
			t.Errorf("%+v", last(f))
		}
		f.k.Publisher = f.zone
		f.pass()
		if last(f).Signing != "awaiting_dns" || last(f).Records[0].Delegation != checkMissing || last(f).Records[0].PublicKey == nil {
			t.Errorf("%+v", last(f))
		}
		f.point()
		f.pass()
		if last(f).Signing != "awaiting_dns" || last(f).Records[0].Key != checkOK {
			t.Errorf("before the wait is over: %+v", last(f))
		}
		f.jump(absentCache)
		if last(f).Signing != "ready" || *last(f).Records[0].PublicKey != f.zone.records[f.target("k1")][0] {
			t.Errorf("%+v", last(f))
		}
		seq := last(f).Seq
		f.pass()
		if last(f).Seq <= seq {
			t.Error("no new report")
		}
		f.zone.public["k3._domainkey.acme.example"] = dnscheck.Answer{Result: dnscheck.Absent}
		f.pass()
		if last(f).Signing != "awaiting_dns" {
			t.Error("ready without the third CNAME")
		}
		delete(f.zone.public, "k3._domainkey.acme.example")
		f.zone.public["_kcdx.acme.example"] = dnscheck.Answer{Result: dnscheck.Absent}
		proof := f.due().ProofName
		f.zone.public[proof] = dnscheck.Answer{Result: dnscheck.Absent}
		f.pass()
		if last(f).Signing != "awaiting_dns" {
			t.Error("ready without the ownership proof")
		}
		f.exec(`UPDATE mail_domain_keys SET sealed = 'x' WHERE selector = 'k1'`)
		f.now = f.now.Add(domainCheckEvery)
		if err := f.run(); err == nil || last(f).Signing != "key_unavailable" || last(f).Records[0].PublicKey != nil {
			t.Errorf("%v %+v", err, last(f))
		}
	})
	t.Run("lapsed receives for seven days and signs nothing", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.domain(DomainLapsed, 2)
		at := f.now
		f.exec(`UPDATE mail_domains SET lapsed_at = ?`, at.Unix())
		f.pass()
		if last(f).Signing == "ready" || !last(f).Receiving || last(f).Revision != 2 {
			t.Errorf("%+v", last(f))
		}
		delete(f.zone.cname, "k1._domainkey.acme.example")
		f.now = f.now.Add(domainCheckEvery)
		f.pass()
		if last(f).Records[0].Delegation != checkMissing {
			t.Errorf("the checks stopped with the lapse: %+v", last(f))
		}
		f.now = at.Add(LapsedReceives - domainCheckEvery)
		f.pass()
		if !last(f).Receiving {
			t.Error("stopped early")
		}
		f.pass()
		if last(f).Receiving {
			t.Error("still receives")
		}
	})
	t.Run("continues above KyIdentity's number", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.exec(`UPDATE mail_domain_labels SET report_seq = 0`) // an older backup
		seq := last(f).Seq
		f.pass()
		if last(f).Seq != seq+1 || f.num("l.report_seq") != seq+1 {
			t.Error(last(f).Seq, f.num("l.report_seq"), seq)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		for _, c := range []struct {
			status int
			body   string
			quiet  bool
		}{{503, ``, false}, {400, `{"error":"invalid mail status"}`, false}, {404, ``, true}, {409, `{"error":"stale_binding"}`, true}, {409, `{"error":"label_missing"}`, true},
			{409, `{"error":"stale_report"}`, false}, {409, `{"error":"stale_report","report_seq":9007199254740991}`, false}, {409, `{"error":"stale_report","report_seq":500}`, false}} {
			f := newKeeper(t)
			f.domain(DomainVerified, 1)
			calls := 0
			f.reportErr = func(w http.ResponseWriter) bool {
				calls++
				w.WriteHeader(c.status)
				_, _ = fmt.Fprint(w, c.body)
				return true
			}
			f.now = f.now.Add(domainCheckEvery)
			err := f.run()
			if (err == nil) != c.quiet || calls > 2 || calls == 2 && strings.Contains(c.body, "9007199254740991") || err != nil && strings.Contains(err.Error(), "acme") {
				t.Errorf("%d %s: %v after %d calls", c.status, c.body, err, calls)
			}
			if f.num("k.published_at") == 0 {
				t.Error("a refused report stopped the keys")
			}
		}
	})
}

func TestDomainRotationRequests(t *testing.T) {
	ask := func(f *keeperFixture) string {
		f.Helper()
		f.requests = []rotationRequest{{ID: "r1", Domain: bindID(1), Org: orgOne, Revision: 1}}
		delete(f.outcomes, "r1")
		if err := f.k.Rotations(f.Context(), []string{oneCell}); err != nil {
			f.Error(err)
		}
		return f.outcomes["r1"]
	}
	t.Run("started once", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		if got := ask(f); got != "started" || f.states() != "active:1 next:2 removable:0" {
			t.Fatal(got, f.states())
		}
		if got := ask(f); got != "started" || f.states() != "active:1 next:2 removable:0" {
			t.Error("the lost answer:", got, f.states())
		}
		f.requests = []rotationRequest{{ID: "r2", Domain: bindID(1), Org: orgOne, Revision: 1}}
		if err := f.k.Rotations(t.Context(), []string{oneCell}); err != nil || f.outcomes["r2"] != "already_running" {
			t.Error(err, f.outcomes)
		}
		f.pass()
		f.jump(absentCache)
		if f.states() != "retiring:1 active:2 removable:0" {
			t.Error(f.states())
		}
	})
	t.Run("started once, a reset between", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		if got := ask(f); got != "started" {
			t.Fatal(got)
		}
		if err := f.k.Reset(t.Context(), bindID(1)); err != nil {
			t.Fatal(err)
		}
		for range 3 { // the slot of the request may be used again
			f.jump(dkimRecordTTL)
			f.jump(24 * time.Hour)
		}
		before := f.states()
		if !strings.Contains(before, "active:3") || f.reports[bindID(1)].Signing != "ready" {
			t.Fatal(before)
		}
		if got := ask(f); got != "started" || f.states() != before {
			t.Error("a second rotation for one request:", got, f.states())
		}
	})
	t.Run("a new key by itself keeps the last request", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.exec(`UPDATE mail_domain_keys SET request_id = 'r1' WHERE selector = 'k2'`)
		f.jump(rotateAfter)
		if f.states() != "active:1 next:2 removable:0" {
			t.Fatal(f.states())
		}
		if got := ask(f); got != "started" {
			t.Error(got)
		}
	})
	for what, c := range map[string]struct {
		set  func(*keeperFixture)
		want string
	}{
		"held":      {func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET held = 'restored'`) }, "refused"},
		"not ready": {func(f *keeperFixture) { f.exec(`UPDATE mail_domain_keys SET ready_at = 0 WHERE selector = 'k1'`) }, "refused"},
		"stale":     {func(f *keeperFixture) { f.now = f.now.Add(checkCounts + time.Second) }, ""},
		"retiring": {func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET state = 'retiring', sealed = 'x' WHERE selector = 'k2'`)
		}, ""},
		"no DNS":     {func(f *keeperFixture) { f.k.Publisher = nil }, ""},
		"no slot":    {func(f *keeperFixture) { f.exec(`UPDATE mail_domain_keys SET published_at = 1 WHERE selector <> 'k1'`) }, ""},
		"being made": {func(f *keeperFixture) { _ = f.k.Reset(f.Context(), bindID(1)) }, "already_running"},
		"revision":   {func(f *keeperFixture) { f.domain(DomainVerified, 2) }, ""},
		"lapsed":     {func(f *keeperFixture) { f.domain(DomainLapsed, 1) }, ""},
		"org off":    {func(f *keeperFixture) { f.org("active", 2, false) }, ""},
	} {
		t.Run(what, func(t *testing.T) {
			f := newKeeper(t)
			f.signs()
			c.set(f)
			before := f.states()
			if got := ask(f); got != c.want || f.states() != before {
				t.Errorf("%q, want %q; %s", got, c.want, f.states())
			}
		})
	}
	for _, cell := range []string{"down", "malformed"} {
		t.Run("another cell's feed is "+cell, func(t *testing.T) {
			f := newKeeper(t)
			f.signs()
			f.requests = []rotationRequest{{ID: "r1", Domain: bindID(1), Org: orgOne, Revision: 1}}
			if err := f.k.Rotations(t.Context(), []string{cell, oneCell}); err == nil || f.outcomes["r1"] != "started" {
				t.Error(err, f.outcomes)
			}
		})
	}
	t.Run("a malformed one", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		good := rotationRequest{ID: "r1", Domain: bindID(1), Org: orgOne, Revision: 1}
		for _, bad := range []rotationRequest{{ID: "", Domain: bindID(1), Org: orgOne, Revision: 1}, {ID: strings.Repeat("r", 129), Domain: bindID(1), Org: orgOne, Revision: 1},
			{ID: "", Domain: "secret@acme.example", Org: orgOne, Revision: 1}, {ID: "r2", Domain: "secret@acme.example", Org: orgOne, Revision: 1}, {ID: "r2", Domain: bindID(1), Org: "secret@acme.example", Revision: 1}} {
			f.requests = []rotationRequest{bad, good}
			f.outcomes = map[string]string{}
			err := f.k.Rotations(t.Context(), []string{oneCell})
			if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), bindID(1)) || len(f.outcomes) != 1 || f.outcomes["r1"] != "started" {
				t.Errorf("%+v: %v %v", bad, err, f.outcomes)
			}
		}
	})
	t.Run("another org's", func(t *testing.T) {
		f := newKeeper(t)
		f.signs()
		f.requests = []rotationRequest{{ID: "r1", Domain: bindID(1), Org: orgTwo, Revision: 1}, {ID: "", Domain: bindID(1), Org: orgOne, Revision: 1}}
		if err := f.k.Rotations(t.Context(), []string{oneCell}); err == nil || len(f.outcomes) != 0 || f.states() != "active:1 removable:0 removable:0" {
			t.Error(err, f.outcomes, f.states())
		}
	})
}

func TestCustomerDomainsList(t *testing.T) {
	f := newKeeper(t)
	if list, err := f.k.CustomerDomains(t.Context()); err != nil || list == nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	f.signs()
	list, err := f.k.CustomerDomains(t.Context())
	raw, _ := json.Marshal(list)
	if err != nil || len(list) != 1 || len(list[0].Slots) != 3 || list[0].Domain != "acme.example" || list[0].Slots[0].Generation != 1 || strings.Contains(string(raw), "sealed") {
		t.Errorf("%s %v", raw, err)
	}
	applyDomains(t, f.g, f.now, func() MailDomain {
		d := binding(1, orgOne, "acme.example", DomainVerified, 1)
		d.Label = f.label()
		return d
	}(),
		binding(2, orgOne, "two.example", DomainVerified, 1))
	f.pass()
	f.exec(`UPDATE mail_domain_labels SET held = 'restored' WHERE binding_id = ?`, bindID(2))
	if list, err := f.k.CustomerDomains(t.Context()); err != nil || len(list) != 2 || list[0].ID != bindID(2) {
		t.Error("the held one is not first", list, err)
	}
	f.exec(`DELETE FROM mail_domains WHERE id = ?`, bindID(2))
	f.exec(`DELETE FROM mail_domain_keys`)
	if list, err := f.k.CustomerDomains(t.Context()); err != nil || len(list) != 1 || len(list[0].Slots) != 0 {
		t.Error("a domain without its keys is not listed", list, err)
	}
}
