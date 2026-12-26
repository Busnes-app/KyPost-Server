package mailmsg

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A customer's message is signed with the customer's key or not sent, and the profile made for
// it can do nothing for a platform domain.
func TestForCustomerSignsOnlyThatDomain(t *testing.T) {
	owner := HostedDKIMOwner{Issuer: "https://id.test", Cell: "c1", Org: "org", Binding: "b1", Domain: "customer.test", Label: "l", Suffix: "dkim.test", Selector: "k2", Generation: 1, State: DKIMActive}
	key, _, err := NewHostedDKIM(owner, make([]byte, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const msg = "From: a@customer.test\r\nTo: b@other.test\r\nSubject: x\r\n\r\nbody\r\n"
	for _, mode := range []string{"", "direct"} {
		base := DomainRelay{Mode: mode, Generation: "11111111-1111-4111-8111-111111111111", Domains: []string{"platform.test"}, Issuer: "https://id.test", Host: "relay.test"}
		if mode == "" {
			base.Port, base.Username, base.Password = 465, "u", "p"
		}
		platform, err := base.newDKIMKey("platform.test", DKIMActive, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		base.DKIM = []DKIMKey{platform}
		c := base.ForCustomer(key, "b1")
		if err := c.Validate(); err != nil || !c.Signs() || !c.Sends("customer.test") || c.Sends("platform.test") {
			t.Fatalf("mode %q: validate %v, signs %v, domains %v", mode, err, c.Signs(), c.Domains)
		}
		if !base.Sends("platform.test") || base.Sends("customer.test") || !slices.EqualFunc(base.DKIM, []DKIMKey{platform}, DKIMKey.equal) || base.SignRelay {
			t.Fatalf("mode %q: the stored profile changed", mode)
		}
		signed, err := c.dkimSign("customer.test", []byte(msg))
		if err != nil || !strings.Contains(string(signed), "d=customer.test") || !strings.Contains(string(signed), "s=k2") {
			t.Fatalf("mode %q: %v\n%s", mode, err, signed)
		}
		if _, err := c.dkimSign("platform.test", []byte(msg)); err == nil {
			t.Fatalf("mode %q: signed as the platform's domain", mode)
		}
		next := key
		next.State, next.ActivatedAt = DKIMNext, time.Time{}
		if c := base.ForCustomer(next, "b1"); c.Validate() == nil {
			if _, err := c.dkimSign("customer.test", []byte(msg)); err == nil {
				t.Fatalf("mode %q: a key that is not active signed", mode)
			}
		}
	}
}

func TestDMARCEnforced(t *testing.T) {
	down := errors.New("no answer")
	for name, tc := range map[string]struct {
		records map[string][]string
		fail    string
		want    bool
		err     bool
	}{
		"reject":           {records: map[string][]string{"_dmarc.a.customer.com": {"v=DMARC1; p=reject"}}, want: true},
		"quarantine":       {records: map[string][]string{"_dmarc.a.customer.com": {"v=DMARC1; p=quarantine"}}, want: true},
		"inherited":        {records: map[string][]string{"_dmarc.customer.com": {"v=DMARC1; p=reject"}}, want: true},
		"inherited sp":     {records: map[string][]string{"_dmarc.customer.com": {"v=DMARC1; p=reject; sp=none"}}},
		"none":             {records: map[string][]string{"_dmarc.a.customer.com": {"v=DMARC1; p=none"}}},
		"half":             {records: map[string][]string{"_dmarc.a.customer.com": {"v=DMARC1; p=reject; pct=50"}}},
		"two records":      {records: map[string][]string{"_dmarc.a.customer.com": {"v=DMARC1; p=reject", "v=DMARC1; p=reject"}}},
		"missing":          {},
		"no answer":        {fail: "_dmarc.a.customer.com", err: true},
		"no parent answer": {fail: "_dmarc.customer.com", err: true},
	} {
		got, err := DMARCEnforced(context.Background(), "a.customer.com", func(_ context.Context, n string) ([]string, error) {
			if n == tc.fail {
				return nil, down
			}
			return tc.records[n], nil
		})
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
