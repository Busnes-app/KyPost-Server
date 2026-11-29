package dbbackend

import (
	"net/url"
	"testing"
)

// Multi mode adds a statement_timeout to the pool's URL unless the URL sets one; single
// mode leaves the URL as it is (KyPost H6).
func TestMultiTimeouts(t *testing.T) {
	const raw = "postgres://kypost@db.example.test/kypost?sslmode=require"
	got := func() url.Values {
		t.Helper()
		u, err := multiTimeouts(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		return p.Query()
	}
	t.Setenv("KYPOST_TENANCY", "")
	if q := got(); q.Has("statement_timeout") {
		t.Fatal("single mode set a statement timeout")
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01")
	t.Setenv("KY_CELLS", "us-east-2")
	if q := got(); q.Get("statement_timeout") != StatementTimeout || q.Get("sslmode") != "require" {
		t.Fatalf("multi mode URL query %v", q)
	}
	if u, _ := multiTimeouts(raw + "&statement_timeout=0"); u != raw+"&statement_timeout=0" {
		t.Fatalf("an operator's statement_timeout was replaced: %s", u)
	}
}
