package dbbackend

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The SQL side (kypost_rls.capability) is proven against these signatures in
// sharedv2's Postgres tests; this pins the file format and the input checks.
func TestScopeKeysAndCapabilityInput(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	keys, err := ParseScopeKeys([]byte("# rotated 2026-12\n1 " + secret + "\n\n7 " + secret + "\n"))
	if err != nil || len(keys) != 2 || newest(keys).ID != 7 {
		t.Fatalf("ParseScopeKeys: %v %v", keys, err)
	}
	for _, bad := range []string{"", "0 " + secret, "1 " + secret + "\n1 " + secret, "1 c2hvcnQ=", "x " + secret, "1 " + secret + " extra"} {
		if _, err := ParseScopeKeys([]byte(bad)); err == nil {
			t.Errorf("ParseScopeKeys accepted %q", bad)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("error quotes key material: %v", err)
		}
	}

	// Length prefixes keep ("ab","c") and ("a","bc") apart.
	a := capabilityInput(Scope{ScopeMailbox, "ab", "c"}, 1, 1)
	b := capabilityInput(Scope{ScopeMailbox, "a", "bc"}, 1, 1)
	if string(a) == string(b) {
		t.Fatal("capability inputs collide across the org/entity boundary")
	}
	if got := keys[0].sign(Scope{ScopeMailbox, "o", "m"}, 1); !strings.HasPrefix(got, "1.") || len(got) != 2+64 {
		t.Errorf("signature %q is not <kid>.<64 hex>", got)
	}

	for _, s := range []Scope{
		{"user", "o", "u"}, {ScopeMailbox, "", "m"}, {ScopeMailbox, "o", strings.Repeat("m", 256)},
		{ScopeMailbox, "o", "m\x00"}, {ScopeMailbox, "o", "\xff"}, {ScopeOrg, "o", "other"},
	} {
		if s.check() == nil {
			t.Errorf("scope %+q accepted", s)
		}
	}
	if err := (Scope{ScopeOrg, "o", "o"}).check(); err != nil {
		t.Error(err)
	}
}

// beginScoped names the transaction mode either way, so a session whose
// default_transaction_read_only is on still gets a writable scoped
// transaction (and a ReadOnly one stays read-only).
func TestBeginScopedIsExplicitlyReadWrite(t *testing.T) {
	RequirePostgres(t)
	ctx := context.Background()
	c, err := pgx.Connect(ctx, current().url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	if _, err := c.Exec(ctx, `SET default_transaction_read_only = on`); err != nil {
		t.Fatal(err)
	}
	for _, ro := range []bool{false, true} {
		begin, err := beginScoped(c, Scope{ScopeMailbox, "o", "m"}, TxOptions{ReadOnly: ro}, 1, "1."+strings.Repeat("0", 64))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := c.BeginTx(ctx, pgx.TxOptions{BeginQuery: begin})
		if err != nil {
			t.Fatal(err)
		}
		var mode string
		err = tx.QueryRow(ctx, `SHOW transaction_read_only`).Scan(&mode)
		_ = tx.Rollback(ctx)
		if want := map[bool]string{false: "off", true: "on"}[ro]; err != nil || mode != want {
			t.Errorf("ReadOnly=%t: transaction_read_only = %q, %v; want %s", ro, mode, err, want)
		}
	}
}
