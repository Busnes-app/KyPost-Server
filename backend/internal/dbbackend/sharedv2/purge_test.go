package sharedv2_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// entry is one line of an erasure's list.
func entry(kind, issuer, id string) string { return kind + "\t" + issuer + "\t" + id + "\n" }

// tenant is seeded tenant x's list: its mailbox, subject and user.
func tenant(x string) string {
	return entry("mailbox", "", "mbx"+x) + entry("subject", "iss", "subject"+x) + entry("user", "", "user"+x)
}

// memberPurge is the correct order erasing seeded tenant x's subject.
func (e *env) memberPurge(t *testing.T, x string) sharedv2test.PurgeOrder {
	return sharedv2test.NewPurgeOrder(t, e.super, "org"+x, "iss", "subject"+x)
}

const authorizeSQL = `SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3, $4)`

func authorizeSigned(c interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, key int16, order, ed, slh []byte) error {
	_, err := c.Exec(context.Background(), authorizeSQL, order, key, ed, slh)
	return err
}

func authorize(c *pgx.Conn, o sharedv2test.PurgeOrder) error {
	ed, slh := sharedv2test.Authority().Sign(o.Bytes())
	return authorizeSigned(c, 1, o.Bytes(), ed, slh)
}

func flip(b []byte, at int) []byte {
	b = slices.Clone(b)
	b[at] ^= 1
	return b
}

func TestRuntimeCannotForgePurgeAuthorization(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.connect(t, "kypost_purge")
	k := e.connect(t, "kypost")
	system := e.connect(t, "kypost_system")
	us, other := sharedv2test.Authority(), sharedv2test.NewPurgeAuthority()
	// Key 2 is another authority's. Key 3 mixes the halves of both, key 4 has only the first.
	mixed := other.Key(3)
	mixed.Ed25519 = us.Key(1).Ed25519
	if err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), append(sharedv2test.PurgeKeys(), other.Key(2), mixed)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_rls.purge_verify_keys (key_id, cell, public_key, active, expires_at)
		SELECT 4, cell, public_key, true, 0 FROM kypost_rls.purge_verify_keys WHERE key_id = 1`); err != nil {
		t.Fatal(err)
	}
	// Key 5 is ours for another cell. Provisioning refuses such a key.
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_rls.purge_verify_keys (key_id, cell, public_key, slhdsa_public_key, active, expires_at)
		SELECT 5, 'othercell', public_key, slhdsa_public_key, true, 0 FROM kypost_rls.purge_verify_keys WHERE key_id = 1`); err != nil {
		t.Fatal(err)
	}

	good := e.memberPurge(t, "A")
	msg := good.Bytes()
	ed, slh := us.Sign(msg)
	oed, oslh := other.Sign(msg)
	for name, try := range map[string]func() error{
		"signed by another authority":   func() error { return authorizeSigned(p, 1, msg, oed, oslh) },
		"only the first half is ours":   func() error { return authorizeSigned(p, 1, msg, ed, oslh) },
		"only the second half is ours":  func() error { return authorizeSigned(p, 1, msg, oed, slh) },
		"no first half":                 func() error { return authorizeSigned(p, 1, msg, make([]byte, 64), slh) },
		"no second half":                func() error { return authorizeSigned(p, 1, msg, ed, make([]byte, 16224)) },
		"the second half is null":       func() error { return authorizeSigned(p, 1, msg, ed, nil) },
		"another authority's key":       func() error { return authorizeSigned(p, 2, msg, ed, slh) },
		"a key of two authorities":      func() error { return authorizeSigned(p, 3, msg, ed, slh) },
		"a key without its second half": func() error { return authorizeSigned(p, 4, msg, ed, slh) },
		"an unknown key":                func() error { return authorizeSigned(p, 7, msg, ed, slh) },
		"a first half one byte short":   func() error { return authorizeSigned(p, 1, msg, ed[:63], slh) },
		"a first half one byte long":    func() error { return authorizeSigned(p, 1, msg, append(slices.Clone(ed), 0), slh) },
		"a second half one byte short":  func() error { return authorizeSigned(p, 1, msg, ed, slh[:16223]) },
		"a second half one byte long":   func() error { return authorizeSigned(p, 1, msg, ed, append(slices.Clone(slh), 0)) },
		"a byte added":                  func() error { return authorizeSigned(p, 1, append(slices.Clone(msg), ' '), ed, slh) },
		"the runtime role calls it":     func() error { return authorizeSigned(k, 1, msg, ed, slh) },
		"the system role calls it":      func() error { return authorizeSigned(system, 1, msg, ed, slh) },
		"the runtime role inserts a purge": func() error {
			_, err := k.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges VALUES ('orgA', 'subjectA', 0, 0)`)
			return err
		},
		"the runtime role purges": func() error {
			_, err := k.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`)
			return err
		},
		"the runtime role lists": func() error {
			_, err := k.Exec(ctx, `SELECT kypost_tenancy.sys_purge_list('orgA', '', '')`)
			return err
		},
	} {
		if err := try(); sqlState(err) != "42501" {
			t.Errorf("%s: %v, want SQLSTATE 42501", name, err)
		}
	}
	// One bit changed anywhere in the signed bytes: in the first line, and in every field.
	for at := range msg {
		if at > 24 && at%7 != 0 {
			continue
		}
		if err := authorizeSigned(p, 1, flip(msg, at), ed, slh); sqlState(err) != "42501" {
			t.Errorf("byte %d changed: %v", at, err)
		}
	}
	// No order, or only an unsigned org_purges row, authorizes nothing.
	if _, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`); err == nil || !strings.Contains(err.Error(), "no authorized purge") {
		t.Errorf("purge without an order: %v", err)
	}
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgB', 'subjectB', 0, 0);
		INSERT INTO kypost_tenancy.org_purge_members VALUES ('orgB', 'subjectB', 'mailbox', '', 'mbxB')`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgB', 'mbxB')`); err == nil || !strings.Contains(err.Error(), "no authorized purge") {
		t.Errorf("purge under an unsigned row: %v", err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_mail.mailboxes`); n != 2 {
		t.Fatalf("refused attempts removed mailboxes: %d left", n)
	}

	// Correctly signed, but each with one thing wrong.
	wrong := func(change func(*sharedv2test.PurgeOrder)) []byte {
		o := good
		o.Nonce = rand.Text()
		change(&o)
		return o.Bytes()
	}
	text := func(old, new string) []byte {
		b := strings.Replace(string(wrong(func(*sharedv2test.PurgeOrder) {})), old, new, 1)
		if !strings.Contains(b, new) {
			t.Fatal("no such text in the order:", old)
		}
		return []byte(b)
	}
	list := func(lines ...string) []byte {
		return wrong(func(o *sharedv2test.PurgeOrder) { *o = o.Covering(strings.Join(lines, "")) })
	}
	cases := []struct {
		name, why string
		order     []byte
	}{
		{"another cell with its key", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Cell = "othercell" })},
		{"kind of a whole org", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Kind = "org" })},
		{"an unknown kind", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Kind = "cell" })},
		{"a member without issuer", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Issuer = "" })},
		{"a member without subject", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Subject = "" })},
		{"no org", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.OrgID = "" })},
		{"another cell", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Cell = "othercell" })},
		{"another database", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Database = strings.Repeat("0", 32) })},
		{"a short nonce", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.Nonce = "short" })},
		{"a negative count", "fields", wrong(func(o *sharedv2test.PurgeOrder) { o.ListCount = -1 })},
		{"one field more", "fields", text(`{"kind"`, `{"more":"","kind"`)},
		{"a field twice", "fields", text(`{"kind"`, `{"kind":"member","kind"`)},
		{"a field missing", "fields", text(`"kind":"member",`, ``)},
		{"a number as text", "fields", text(`"list_count":3`, `"list_count":"3"`)},
		{"no object", "fields", append([]byte("kypost-purge-order/2\n"), "[]"...)},
		{"no JSON", "not JSON", append([]byte("kypost-purge-order/2\n"), "{"...)},
		{"another version", "malformed", append([]byte("kypost-purge-order/1\n"), msg[21:]...)},
		{"another purpose", "malformed", append([]byte("kypost-other-order/2\n"), msg[21:]...)},
		{"over five minutes old", "stale", wrong(func(o *sharedv2test.PurgeOrder) { o.IssuedAt -= 302 })},
		{"from the future", "stale", wrong(func(o *sharedv2test.PurgeOrder) { o.IssuedAt += 3600 })},
		{"another count", "another list", wrong(func(o *sharedv2test.PurgeOrder) { o.ListCount++ })},
		{"another org", "no such member", wrong(func(o *sharedv2test.PurgeOrder) { o.OrgID = "orgB" })},
		{"another issuer", "no such member", wrong(func(o *sharedv2test.PurgeOrder) { o.Issuer = "iss2" })},
		{"another subject of another org", "no such member", wrong(func(o *sharedv2test.PurgeOrder) { o.Subject = "subjectB" })},
		{"an owned mailbox missing", "another list", list(entry("subject", "iss", "subjectA"), entry("user", "", "userA"))},
		{"an owned user missing", "another list", list(entry("mailbox", "", "mbxA"), entry("subject", "iss", "subjectA"))},
		{"a foreign mailbox", "another list", list(entry("mailbox", "", "mbxA"), entry("mailbox", "", "mbxB"), entry("subject", "iss", "subjectA"), entry("user", "", "userA"))},
		{"an entry twice", "another list", list(entry("mailbox", "", "mbxA"), entry("mailbox", "", "mbxA"), entry("subject", "iss", "subjectA"), entry("user", "", "userA"))},
		{"another sequence", "another list", list(entry("user", "", "userA"), entry("subject", "iss", "subjectA"), entry("mailbox", "", "mbxA"))},
	}
	type signature struct{ ed, slh []byte }
	signatures := make([]signature, len(cases))
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Go(func() { signatures[i].ed, signatures[i].slh = us.Sign(c.order) })
	}
	wg.Wait()
	for i, c := range cases {
		// Each case in its own rolled-back transaction, so one wrongly
		// accepted order cannot mask another as "already recorded".
		tx, err := p.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		key := int16(1)
		if i == 0 {
			key = 5
		}
		err = authorizeSigned(tx, key, c.order, signatures[i].ed, signatures[i].slh)
		_ = tx.Rollback(ctx)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal with %q", c.name, err, c.why)
		}
	}

	// The genuine order works once; its replay is refused.
	if err := authorizeSigned(p, 1, msg, ed, slh); err != nil {
		t.Fatalf("a signed order: %v", err)
	}
	if err := authorizeSigned(p, 1, msg, ed, slh); sqlState(err) != "42501" || !strings.Contains(err.Error(), "replayed") {
		t.Errorf("replayed order: %v", err)
	}
}

// What an erasure covers, line for line: KyIdentity hashes these bytes too.
func TestPurgeList(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.connect(t, "kypost_purge")
	list := func(org, issuer, subject string) string {
		t.Helper()
		var b []byte
		if err := p.QueryRow(ctx, `SELECT kypost_tenancy.sys_purge_list($1, $2, $3)`, org, issuer, subject).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := list("orgA", "iss", "subjectA"); got != tenant("A") {
		t.Errorf("a member: %q", got)
	}
	if o := e.memberPurge(t, "A"); o.ListCount != 3 || o.ListSHA256 != "cfb7bab388271dbc031dbeb264a53a0a63583a4359900b3bba9a03853be82be1" {
		t.Errorf("the test vector: %d entries, %s", o.ListCount, o.ListSHA256)
	}
	// userC: another subject's user. userD: a user scope without an account or a mailbox, so of
	// no member. early: a primary mailbox and its scope whose account was never made.
	// shared: founded by A's subject, and passed on to subjectC. given: the other way round.
	// returned: passed on, and back with its founder. All three go with their org only.
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
		VALUES ('orgA', 'userC', 'user', 'active', 1), ('orgA', 'userD', 'user', 'active', 1), ('orgA', 'shared', 'mailbox', 'active', 1), ('orgA', 'early', 'user', 'active', 1);
		INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES ('userC', 'userC', 'iss', 'subjectC', '\x00');
		INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ('iss', 'subjectC', 'orgA');
		INSERT INTO kypost_native_authority.meta (key, value) VALUES ('handover:shared', '["iss","subjectC"]'), ('handover:given', '["iss","subjectA"]'), ('handover:returned', '["iss","subjectA"]')`); err != nil {
		t.Fatal(err)
	}
	for id, founder := range map[string]string{"shared": "subjectA", "returned": "subjectA", "given": "subjectC", "kept": "subjectC", "early": "subjectC", "crossed": "subjectA"} {
		if _, err := e.super.Exec(ctx, insertMailbox, "orgA", id, founder); err != nil {
			t.Fatal(err)
		}
		if id != "early" {
			e.extra(t, id, founder)
		}
	}
	// Only a shared mailbox passes on: such a row for a primary one changes nothing. And one to
	// another org's subject moves no mailbox there, with stored mail (crossed) or without (crossing).
	e.extra(t, "crossing", "subjectA")
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_native_authority.meta (key, value) VALUES ('handover:mbxA', '["iss","subjectC"]'), ('handover:crossed', '["iss","subjectB"]'), ('handover:crossing', '["iss","subjectB"]')`); err != nil {
		t.Fatal(err)
	}
	if got, want := list("orgA", "iss", "subjectA"), tenant("A"); got != want {
		t.Errorf("the member after two mailboxes passed on: %q, want %q", got, want)
	}
	if got, want := list("orgA", "iss", "subjectC"), entry("mailbox", "", "early")+entry("mailbox", "", "kept")+entry("subject", "iss", "subjectC")+entry("user", "", "early")+entry("user", "", "userC"); got != want {
		t.Errorf("the other member: %q, want %q", got, want)
	}
	if got, want := list("orgA", "", ""), entry("mailbox", "", "crossed")+entry("mailbox", "", "crossing")+entry("mailbox", "", "early")+entry("mailbox", "", "given")+entry("mailbox", "", "kept")+entry("mailbox", "", "mbxA")+entry("mailbox", "", "returned")+entry("mailbox", "", "shared")+
		entry("subject", "iss", "subjectA")+entry("subject", "iss", "subjectC")+entry("user", "", "early")+entry("user", "", "userA")+entry("user", "", "userC")+entry("user", "", "userD"); got != want {
		t.Errorf("the org: %q, want %q", got, want)
	}
	if got := list("orgB", "", ""); got != tenant("B") {
		t.Errorf("the other org: %q", got)
	}
	if got := list("orgNew", "", ""); got != "" {
		t.Errorf("an org without anything: %q", got)
	}
	if err := authorize(p, sharedv2test.NewPurgeOrder(t, e.super, "orgA", "", "")); err != nil {
		t.Errorf("a complete org purge: %v", err)
	}
	// Provisioning cut short: mailboxes only the ledger has, one of them passed on, an account
	// no org names yet, and an org's user that has no account. An account of another org is not
	// taken along by its subject.
	e.extra(t, "ledger", "subjectB")
	e.extra(t, "ledgerGiven", "subjectV")
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_native_authority.meta (key, value) VALUES ('handover:ledgerGiven', '["iss","subjectB"]');
		INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES ('unbound', 'unbound', 'iss', 'subjectU', '\x00'), ('elsewhere', 'elsewhere', 'iss', 'subjectV', '\x00');
		INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ('iss', 'subjectU', 'orgB'), ('iss', 'subjectV', 'orgB');
		INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('elsewhere', 'orgC'), ('noaccount', 'orgB')`); err != nil {
		t.Fatal(err)
	}
	if got, want := list("orgB", "iss", "subjectU"), entry("subject", "iss", "subjectU")+entry("user", "", "unbound"); got != want {
		t.Errorf("a member whose account no org names: %q, want %q", got, want)
	}
	subject := entry("subject", "iss", "subjectB")
	if got, want := list("orgB", "iss", "subjectB"), entry("mailbox", "", "ledger")+entry("mailbox", "", "mbxB")+subject+entry("user", "", "userB"); got != want {
		t.Errorf("a member with ledger mailboxes: %q, want %q", got, want)
	}
	if got, want := list("orgB", "", ""), entry("mailbox", "", "ledger")+entry("mailbox", "", "ledgerGiven")+entry("mailbox", "", "mbxB")+subject+entry("subject", "iss", "subjectU")+entry("subject", "iss", "subjectV")+
		entry("user", "", "noaccount")+entry("user", "", "unbound")+entry("user", "", "userB"); got != want {
		t.Errorf("a half-provisioned org: %q, want %q", got, want)
	}
	// orgC's list would take along an account whose person is orgB's.
	if _, err := p.Exec(ctx, `SELECT kypost_tenancy.sys_purge_list('orgC', '', '')`); sqlState(err) != "42501" {
		t.Errorf("a list with another org's account: %v", err)
	}
	if _, err := e.super.Exec(ctx, insertMailbox, "orgB", "two\nlines", "subjectB"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range [][3]string{{"orgB", "", ""}, {"orgB", "iss", ""}, {"orgB", "", "subjectB"}, {"", "", ""}, {"orgB", "iss", "subjectA"}} {
		if _, err := p.Exec(ctx, `SELECT kypost_tenancy.sys_purge_list($1, $2, $3)`, scope[0], scope[1], scope[2]); err == nil {
			t.Errorf("a list for %q", scope)
		}
	}
}

// extra makes a shared mailbox in the address ledger.
func (e *env) extra(t *testing.T, id, founder string) {
	t.Helper()
	// Without the account that a founder needs: its primary mailbox would be in the lists too.
	if _, err := e.super.Exec(t.Context(), fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role = replica;
		INSERT INTO kypost_native_authority.mailboxes (id, issuer, subject, kind, state, state_root, message_bytes, payload_bytes, records, source)
		VALUES ('%s', 'iss', '%s', 'extra', 'active', '', 1, 1, 1, ''); COMMIT`, id, founder)); err != nil {
		t.Fatal(err)
	}
}

// The ledger's part believes neither its caller about the tombstones nor the entries about
// whose mailbox it is.
func TestLedgerErasureChecksForItself(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	p := e.connect(t, "kypost_purge")
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_native_authority.addresses (address, mailbox, kind, state, generation) VALUES
			('one@example.test', 'mbxA', 'primary', 'active', 1), ('two@example.test', 'mbxA', 'alias', 'active', 1), ('b@example.test', 'mbxB', 'primary', 'active', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := authorize(p, e.memberPurge(t, "A")); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	ipad, opad := dbbackend.ScopeKey{Secret: key}.Pads()
	refused := func(when, state string, ipad, opad []byte) {
		t.Helper()
		if _, err := p.Exec(ctx, `SELECT kypost_native_authority.sys_purge_ledger('orgA', 'subjectA', $1, $2)`, ipad, opad); sqlState(err) != state {
			t.Errorf("%s: %v, want SQLSTATE %s", when, err, state)
		}
		if n := count(t, e.super, `SELECT count(*) FROM kypost_native_authority.addresses`); n != 3 {
			t.Fatalf("%s: %d addresses left", when, n)
		}
	}
	refused("no tombstone", "55000", ipad, opad)
	add := func(address string) {
		t.Helper()
		if _, err := e.super.Exec(ctx, `INSERT INTO kypost_tenancy.address_tombstones (hmac) VALUES ($1)`, tenancy.Tombstone(key, address)); err != nil {
			t.Fatal(err)
		}
	}
	add("one@example.test")
	refused("one of two", "55000", ipad, opad)
	add("two@example.test")
	refused("another key", "55000", opad, ipad)
	refused("no key", "55000", nil, nil)
	refused("half a key", "55000", ipad[:32], opad)
	// An entry for another org's mailbox, however it got there.
	entries := func(sql string) {
		t.Helper()
		if _, err := e.super.Exec(ctx, `BEGIN; SET LOCAL session_replication_role = replica; `+sql+`; COMMIT`); err != nil {
			t.Fatal(err)
		}
	}
	entries(`INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES ('orgA', 'subjectA', 'mailbox', '', 'mbxB')`)
	add("b@example.test")
	refused("another org's mailbox", "42501", ipad, opad)
	entries(`DELETE FROM kypost_tenancy.org_purge_members WHERE id = 'mbxB'`)
	entries(`UPDATE kypost_tenancy.user_orgs SET org_id = 'orgB' WHERE user_id = 'userA'`)
	refused("another org's account", "42501", ipad, opad)
	entries(`UPDATE kypost_tenancy.user_orgs SET org_id = 'orgA' WHERE user_id = 'userA'`)
	if _, err := p.Exec(ctx, `SELECT kypost_native_authority.sys_purge_ledger('orgA', 'subjectA', $1, $2)`, ipad, opad); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_native_authority.addresses`); n != 1 {
		t.Errorf("%d addresses left, want the other org's", n)
	}
}

func TestRuntimeDeleteDeniedOnParentTables(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.connect(t, "kypost")
	tx := e.capTx(t, c, "mailbox", "orgA", "mbxA", soon(), "")
	for _, table := range []string{"mailboxes", "messages", "changes", "outbox", "outbox_deliveries", "mailbox_dirty"} {
		wantDenied(t, tx, "42501", `DELETE FROM kypost_mail.`+table)
	}
	_ = tx.Rollback(ctx)
	tx = e.capTx(t, c, "scope", "orgA", "userA", soon(), "")
	wantDenied(t, tx, "42501", `DELETE FROM kypost_user_state.scopes`)
	wantDenied(t, tx, "42501", `UPDATE kypost_user_state.scopes SET status = 'purged'`)
	_ = tx.Rollback(ctx)

	// Even an owner-level delete cannot orphan children: every FK is RESTRICT.
	if _, err := e.super.Exec(ctx, `DELETE FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); sqlState(err) != "23001" {
		t.Errorf("superuser parent delete with children: %v, want restrict_violation", err)
	}
	// The status lifecycle is one-way, and purged needs a signed purge.
	if _, err := e.super.Exec(ctx, `UPDATE kypost_mail.mailboxes SET status = 'purged' WHERE mailbox_id = 'mbxA'`); sqlState(err) != "42501" {
		t.Errorf("unauthorized purged status: %v", err)
	}
	if _, err := e.super.Exec(ctx, `UPDATE kypost_mail.mailboxes SET status = 'pending' WHERE mailbox_id = 'mbxA'`); sqlState(err) != "42501" {
		t.Errorf("back to pending: %v", err)
	}

	// The authorized path: a signed order, then kypost_purge erases A only,
	// leaving a tombstone for A's S3 body.
	p := e.connect(t, "kypost_purge")
	if err := authorize(p, e.memberPurge(t, "A")); err != nil {
		t.Fatal(err)
	}
	var rows int64
	if err := p.QueryRow(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`).Scan(&rows); err != nil || rows == 0 {
		t.Fatalf("authorized purge: %d rows, %v", rows, err)
	}
	if err := p.QueryRow(ctx, `SELECT kypost_user_state.sys_purge_scope('orgA', 'userA')`).Scan(&rows); err != nil || rows == 0 {
		t.Fatalf("authorized scope purge: %d rows, %v", rows, err)
	}
	for sql, want := range map[string]int{
		`SELECT count(*) FROM kypost_mail.mailboxes WHERE org_id = 'orgA'`:                                     0,
		`SELECT count(*) FROM kypost_mail.messages WHERE org_id = 'orgA'`:                                      0,
		`SELECT count(*) FROM kypost_user_state.scopes WHERE org_id = 'orgA'`:                                  0,
		`SELECT count(*) FROM kypost_mail.body_tombstones WHERE object = 'obj-mbxA' AND at = 0`:                1,
		`SELECT count(*) FROM kypost_mail.messages WHERE org_id = 'orgB'`:                                      2,
		`SELECT count(*) FROM kypost_user_state.processed WHERE org_id = 'orgB'`:                               1,
		`SELECT count(*) FROM kypost_user_state.pending_notifications WHERE org_id = 'orgA'`:                   0,
		`SELECT count(*) FROM kypost_user_state.pending_notifications WHERE org_id = 'orgB'`:                   1,
		`SELECT count(*) FROM kypost_user_state.address_keys WHERE org_id = 'orgA'`:                            0,
		`SELECT count(*) FROM kypost_user_state.address_keys WHERE org_id = 'orgB'`:                            1,
		`SELECT count(*) FROM kypost_user_state.masked_addresses WHERE org_id = 'orgA'`:                        0,
		`SELECT count(*) FROM kypost_user_state.masked_addresses WHERE org_id = 'orgB'`:                        1,
		`SELECT count(*) FROM kypost_tenancy.org_purges WHERE org_id = 'orgA' AND auth_order_hash IS NOT NULL`: 1,
	} {
		if n := count(t, e.super, sql); n != want {
			t.Errorf("%s = %d, want %d", sql, n, want)
		}
	}
	// The order covered mbxA, not mbxB.
	if _, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxB')`); sqlState(err) != "42501" {
		t.Errorf("purging a mailbox the order does not name: %v", err)
	}
	// Purge evidence is permanent and one-way.
	for _, sql := range []string{
		`DELETE FROM kypost_tenancy.org_purges WHERE org_id = 'orgA'`,
		`UPDATE kypost_tenancy.org_purges SET auth_order_hash = '\x00' WHERE org_id = 'orgA'`,
	} {
		if _, err := e.super.Exec(ctx, sql); sqlState(err) != "42501" {
			t.Errorf("%s: %v", sql, err)
		}
	}
	if _, err := e.super.Exec(ctx, `UPDATE kypost_tenancy.org_purges SET state = 'db_rows_removed' WHERE org_id = 'orgA'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.super.Exec(ctx, `UPDATE kypost_tenancy.org_purges SET state = 'admission_blocked' WHERE org_id = 'orgA'`); sqlState(err) != "42501" {
		t.Errorf("purge state moved backwards: %v", err)
	}
}

// KyIdentity's own test vector (internal/purgeorder/testdata/order.json there, the same bytes):
// a signed member order and the list it covers. It is older than five minutes, so the database
// refuses it as stale, which it says only of an order whose signatures and fields are right.
//
//go:embed testdata/purge_order.json
var identityOrder []byte

func TestKyIdentityOrder(t *testing.T) {
	var v struct {
		Public, List string
		Fields       sharedv2test.PurgeOrder
		Signed       struct {
			Order   []byte `json:"order"`
			KeyID   int16  `json:"key_id"`
			Ed25519 []byte `json:"ed25519"`
			SLHDSA  []byte `json:"slhdsa"`
		}
	}
	if err := json.Unmarshal(identityOrder, &v); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v.Fields.Bytes(), v.Signed.Order) || v.Fields.Covering(v.List) != v.Fields || v.List != tenant("A") {
		t.Errorf("another format: %q", v.Signed.Order)
	}
	pinned, err := sharedv2.ParsePurgeKeys([]byte(v.Public))
	if err != nil {
		t.Fatal(err)
	}
	e := setup(t)
	if _, err := e.super.Exec(t.Context(), `INSERT INTO kypost_rls.purge_verify_keys (key_id, cell, public_key, slhdsa_public_key, active, expires_at) VALUES ($1, $2, $3, $4, true, 0)`,
		pinned[0].ID, pinned[0].Cell, []byte(pinned[0].Ed25519), pinned[0].SLHDSA); err != nil {
		t.Fatal(err)
	}
	if _, err := e.super.Exec(t.Context(), `UPDATE kypost_rls.database_id SET id = $1, cell = $2`, v.Fields.Database, v.Fields.Cell); err != nil {
		t.Fatal(err)
	}
	p, o := e.connect(t, "kypost_purge"), v.Signed
	for _, c := range []struct {
		want string
		err  error
	}{
		{"stale", authorizeSigned(p, o.KeyID, o.Order, o.Ed25519, o.SLHDSA)},
		{"signature", authorizeSigned(p, o.KeyID, flip(o.Order, 40), o.Ed25519, o.SLHDSA)},
		{"signature", authorizeSigned(p, o.KeyID, o.Order, o.Ed25519, flip(o.SLHDSA, 9000))},
		{"malformed", authorizeSigned(p, o.KeyID, o.Order, o.Ed25519, o.SLHDSA[1:])},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), "refused: "+c.want) {
			t.Errorf("want %q: %v", c.want, c.err)
		}
	}
}

// ed25519_verify against Go's RFC 8032 implementation, including the
// canonical-encoding and malleability rejections.
func TestEd25519VerifyMatchesRFC8032(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	verify := func(pub, msg, sig []byte) bool {
		var ok *bool
		if err := e.super.QueryRow(ctx, `SELECT kypost_rls.ed25519_verify($1, $2, $3)`, pub, msg, sig).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok != nil && *ok
	}
	// RFC 8032 §7.1 TEST 1 and TEST 2, as published.
	for _, v := range [][3]string{
		{"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
			"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
		{"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
			"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
	} {
		pub, _ := hex.DecodeString(v[0])
		msg, _ := hex.DecodeString(v[1])
		sig, _ := hex.DecodeString(v[2])
		if !verify(pub, append([]byte{}, msg...), sig) {
			t.Errorf("RFC 8032 vector %s refused", v[0][:8])
		}
	}
	// Go signs with the TEST 1 seed and two random keys.
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	rfc := ed25519.NewKeyFromSeed(seed)
	if got := hex.EncodeToString(rfc.Public().(ed25519.PublicKey)); got != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Fatalf("RFC 8032 TEST 1 public key %s", got)
	}
	keys := []ed25519.PrivateKey{rfc}
	for range 2 {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		keys = append(keys, k)
	}
	long := make([]byte, 1023)
	_, _ = rand.Read(long)
	for i, k := range keys {
		pub := k.Public().(ed25519.PublicKey)
		msg := [][]byte{{}, []byte("r"), long}[i] // {} not nil: nil is SQL NULL
		sig := ed25519.Sign(k, msg)
		if !verify(pub, msg, sig) {
			t.Fatalf("key %d: a valid signature was refused", i)
		}
		bad := append([]byte(nil), sig...)
		bad[0] ^= 1
		if verify(pub, msg, bad) {
			t.Errorf("key %d: tampered R accepted", i)
		}
		bad = append([]byte(nil), sig...)
		bad[40] ^= 1
		if verify(pub, msg, bad) {
			t.Errorf("key %d: tampered S accepted", i)
		}
		if verify(pub, append(append([]byte(nil), msg...), 'x'), sig) {
			t.Errorf("key %d: tampered message accepted", i)
		}
		if verify(keys[(i+1)%len(keys)].Public().(ed25519.PublicKey), msg, sig) {
			t.Errorf("key %d: another key's public half accepted", i)
		}
		// S + L verifies the same group equation but is not canonical.
		l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		s := new(big.Int).SetBytes(reverse(sig[32:]))
		s.Add(s, l)
		mall := append(append([]byte(nil), sig[:32]...), reverse(leftPad(s.Bytes(), 32))...)
		if verify(pub, msg, mall) {
			t.Errorf("key %d: malleable S + L accepted", i)
		}
	}
	// A non-canonical public key (y >= p) is refused rather than reduced.
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	nonCanon := reverse(leftPad(new(big.Int).Add(p, big.NewInt(1)).Bytes(), 32))
	if verify(nonCanon, []byte{}, make([]byte, 64)) {
		t.Error("non-canonical public key accepted")
	}
}

func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

func leftPad(b []byte, n int) []byte {
	if len(b) > n {
		panic(fmt.Sprintf("%d bytes do not fit %d", len(b), n))
	}
	return append(make([]byte, n-len(b)), b...)
}

// A user's primary mailbox shares the user's ID (spec §2: mailbox_id ==
// user.ID, scope_id == user.ID), so a purge member authorizes only the
// resource of its own kind. Purge rows are recorded directly to reach the
// execution-side checks; rows inserted already 'purged' skip the status
// trigger, isolating the sys_purge_* check from it.
func TestPurgeMemberKindMustMatchTheResource(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
		VALUES ('orgA', 'userA', 'iss', 'subjectA', 'purged', 1, 1, 1, 'ns', 'rg', 1),
		       ('orgA', 'userA2', 'iss', 'subjectA', 'active', 1, 1, 1, 'ns', 'rg', 1),
		       ('orgB', 'userB', 'iss', 'subjectB', 'active', 1, 1, 1, 'ns', 'rg', 1),
		       ('orgB', 'userQ', 'iss', 'subjectB', 'active', 1, 1, 1, 'ns', 'rg', 1);
		INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at) VALUES ('orgB', 'userQ', 'user', 'purged', 1);
		INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 'subjectA', 0, 0), ('orgB', 'subjectB', 0, 0);
		INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES
		       ('orgA', 'subjectA', 'user', '', 'userA'), ('orgA', 'subjectA', 'user', '', 'userA2'),
		       ('orgB', 'subjectB', 'mailbox', '', 'userB'), ('orgB', 'subjectB', 'mailbox', '', 'userQ');
		UPDATE kypost_tenancy.org_purges SET auth_order_hash = '\x01'`); err != nil {
		t.Fatal(err)
	}
	p := e.connect(t, "kypost_purge")
	call := func(fn, org, id string) error {
		_, err := p.Exec(ctx, `SELECT `+fn+`($1, $2)`, org, id)
		return err
	}
	exists := func(sql, id string) bool { return count(t, e.super, sql, id) == 1 }
	const mbx = `SELECT count(*) FROM kypost_mail.mailboxes WHERE mailbox_id = $1`
	const scope = `SELECT count(*) FROM kypost_user_state.scopes WHERE scope_id = $1`

	// A 'user' member does not authorize the mailbox sharing its ID ...
	if err := call("kypost_mail.sys_purge_mailbox", "orgA", "userA"); sqlState(err) != "42501" || !exists(mbx, "userA") {
		t.Errorf("mailbox purge under a user member: %v", err)
	}
	if _, err := e.super.Exec(ctx, `UPDATE kypost_mail.mailboxes SET status = 'purged' WHERE mailbox_id = 'userA2'`); sqlState(err) != "42501" {
		t.Errorf("mailbox marked purged under a user member: %v", err)
	}
	// ... but does authorize its user scope.
	if err := call("kypost_user_state.sys_purge_scope", "orgA", "userA"); err != nil || exists(scope, "userA") {
		t.Errorf("scope purge under its user member: %v", err)
	}
	// A 'mailbox' member does not authorize the user scope sharing its ID ...
	if err := call("kypost_user_state.sys_purge_scope", "orgB", "userQ"); sqlState(err) != "42501" || !exists(scope, "userQ") {
		t.Errorf("scope purge under a mailbox member: %v", err)
	}
	if _, err := e.super.Exec(ctx, `UPDATE kypost_user_state.scopes SET status = 'purged' WHERE scope_id = 'userB'`); sqlState(err) != "42501" {
		t.Errorf("scope marked purged under a mailbox member: %v", err)
	}
	// ... but does authorize its mailbox.
	if err := call("kypost_mail.sys_purge_mailbox", "orgB", "userQ"); err != nil || exists(mbx, "userQ") {
		t.Errorf("mailbox purge under its mailbox member: %v", err)
	}
	// A scope already erased is a no-op for an authorized member.
	if err := call("kypost_user_state.sys_purge_scope", "orgA", "userA"); err != nil {
		t.Errorf("re-running an erased scope's purge: %v", err)
	}
}

// An unsigned legacy org_purges row is adopted by a fully checked signed
// order for the same (org_id, subject): the hash is set once and the legacy
// started_at/step are kept, but only if the legacy member snapshot adds
// nothing the order lacks.
func TestSignedOrderAdoptsLegacyPurgeRow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 'subjectA', 3, 42), ('orgB', 'subjectB', 0, 7);
		INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES
		       ('orgA', 'subjectA', 'mailbox', '', 'mbxA'), ('orgA', 'subjectA', 'user', '', 'userA'),
		       ('orgB', 'subjectB', 'mailbox', '', 'mbxB'), ('orgB', 'subjectB', 'mailbox', '', 'mbxX')`); err != nil {
		t.Fatal(err)
	}
	p := e.connect(t, "kypost_purge")
	purge := func(org, mbx string) error {
		_, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox($1, $2)`, org, mbx)
		return err
	}
	refusedAsRecorded := func(err error) bool {
		return sqlState(err) == "42501" && strings.Contains(err.Error(), "already recorded")
	}
	if err := purge("orgA", "mbxA"); sqlState(err) != "42501" {
		t.Fatalf("purge under the unsigned legacy row: %v", err)
	}
	a, again := e.memberPurge(t, "A"), e.memberPurge(t, "A")
	if err := authorize(p, a); err != nil {
		t.Fatalf("adopting the legacy row: %v", err)
	}
	sum := sha256.Sum256(a.Bytes())
	if n := count(t, e.super, `SELECT count(*) FROM kypost_tenancy.org_purges
		WHERE org_id = 'orgA' AND subject = 'subjectA' AND auth_order_hash = $1 AND started_at = 42 AND step = 3`, sum[:]); n != 1 {
		t.Fatal("the adopted row does not carry the order's hash with its legacy started_at and step")
	}
	// Adopted once: a second signed order for the scope is refused.
	if err := authorize(p, again); !refusedAsRecorded(err) {
		t.Errorf("a second order for an adopted scope: %v", err)
	}
	if err := purge("orgA", "mbxA"); err != nil {
		t.Fatalf("purge under the adopted row: %v", err)
	}
	// A legacy snapshot naming a member the order lacks (mbxX) is not adopted.
	if err := authorize(p, e.memberPurge(t, "B")); !refusedAsRecorded(err) {
		t.Errorf("adopting a legacy row with an unsigned extra member: %v", err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE org_id = 'orgB' AND auth_order_hash IS NULL`); n != 1 {
		t.Error("the refused adoption changed the legacy row")
	}
}

// Nothing unsigned joins or leaves a signed purge, and its state says only what is true.
func TestSignedPurgeIsFixedAndAdvances(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p, system := e.connect(t, "kypost_purge"), e.connect(t, "kypost_system")
	const add = `INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES ('orgA', 'subjectA', 'mailbox', '', $1)`
	exec := func(c *pgx.Conn, sql string, args ...any) error {
		_, err := c.Exec(ctx, sql, args...)
		return err
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	advance := func(state string) error {
		return exec(p, `SELECT kypost_tenancy.sys_advance_purge('orgA', 'subjectA', $1)`, state)
	}
	if err := exec(system, add, "mbxA"); sqlState(err) != "42501" {
		t.Errorf("an entry without its purge: %v", err)
	}
	first, err := e.super.Begin(ctx)
	must(err)
	_, err = first.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 'subjectA', 0, 1)`)
	must(err)
	if err := exec(system, add, "mbxA"); sqlState(err) != "42501" {
		t.Errorf("an entry whose purge is not committed: %v", err)
	}
	must(first.Commit(ctx))
	must(exec(system, add, "mbxA"))
	if err := advance("db_rows_removed"); sqlState(err) != "42501" {
		t.Errorf("an unsigned purge advances: %v", err)
	}

	// An entry added while the order is judged: the order waits for it, and then counts it.
	late, err := system.Begin(ctx)
	must(err)
	_, err = late.Exec(ctx, add, "mbxX")
	must(err)
	order := e.memberPurge(t, "A")
	done := make(chan error, 1)
	go func() { done <- authorize(p, order) }()
	for wait := time.Now().Add(20 * time.Second); count(t, e.super, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND usename = 'kypost_purge' AND wait_event_type = 'Lock'`) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatal("the order did not wait for the late entry")
		}
	}
	must(late.Commit(ctx))
	if err := <-done; err == nil || !strings.Contains(err.Error(), "other entries") {
		t.Fatalf("an order beside a late entry: %v", err)
	}
	must(exec(system, `DELETE FROM kypost_tenancy.org_purge_members WHERE id = 'mbxX'`))
	must(authorize(p, e.memberPurge(t, "A")))
	for _, sql := range []string{
		`INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES ('orgA', 'subjectA', 'mailbox', '', 'mbxB')`,
		`DELETE FROM kypost_tenancy.org_purge_members WHERE org_id = 'orgA'`,
		`UPDATE kypost_tenancy.org_purge_members SET id = 'mbxB' WHERE org_id = 'orgA'`,
	} {
		if err := exec(e.super, sql); sqlState(err) != "42501" {
			t.Errorf("%s: %v", sql, err)
		}
	}

	left := func(err error) bool { return err != nil && strings.Contains(err.Error(), "rows left") }
	if err := advance("s3_objects_deleted"); sqlState(err) != "42501" {
		t.Errorf("a state left out: %v", err)
	}
	if err := advance("db_rows_removed"); !left(err) {
		t.Errorf("with every row there: %v", err)
	}
	must(exec(p, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`))
	if err := advance("db_rows_removed"); !left(err) {
		t.Errorf("with the user's rows there: %v", err)
	}
	must(exec(p, `SELECT kypost_user_state.sys_purge_scope('orgA', 'userA')`))
	must(exec(e.super, `INSERT INTO kypost_mail.body_orphans (org_id, mailbox_id, object, seen_at) VALUES ('orgA', 'mbxA', 'o', 1), ('orgA', 'other', 'o2', 1)`))
	names := func() int {
		return count(t, e.super, `SELECT (SELECT count(*) FROM kypost_mail.body_tombstones WHERE org_id = 'orgA') + (SELECT count(*) FROM kypost_mail.body_orphans WHERE org_id = 'orgA')`)
	}
	must(advance("db_rows_removed"))
	must(advance("db_rows_removed"))
	if n := names(); n != 3 {
		t.Errorf("%d object names before the bucket is empty, want 3", n)
	}
	if err := advance("s3_objects_deleted"); sqlState(err) != "55000" {
		t.Errorf("before the runner has finished: %v", err)
	}
	must(exec(system, `UPDATE kypost_tenancy.org_purges SET done_at = 1`))
	must(advance("s3_objects_deleted"))
	if n := names(); n != 1 {
		t.Errorf("%d object names after, want the other mailbox's", n)
	}
	if err := advance("backups_expired"); sqlState(err) != "55000" {
		t.Errorf("backups expired without a date: %v", err)
	}
	must(exec(system, `UPDATE kypost_tenancy.org_purges SET storage_erasure_due_at = $1`, time.Now().Add(time.Hour).Unix()))
	if err := advance("backups_expired"); sqlState(err) != "55000" {
		t.Errorf("backups expired before their date: %v", err)
	}
	must(exec(system, `UPDATE kypost_tenancy.org_purges SET storage_erasure_due_at = 1`))
	must(advance("backups_expired"))
	must(advance("db_rows_removed")) // behind it: no error, and no way back
	if n := count(t, e.super, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE state = 'backups_expired'`); n != 1 {
		t.Error("the last state is not recorded")
	}
	if err := exec(system, `SELECT kypost_tenancy.sys_advance_purge('orgA', 'subjectA', 'backups_expired')`); sqlState(err) != "42501" {
		t.Errorf("kypost_system moves the state: %v", err)
	}
}

const insertMailbox = `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
	VALUES ($1, $2, 'iss', $3, 'active', 1, 1, 1, 'ns', 'rg', 1)`

// A member's erasure takes the shared mailboxes that the member founded and that never passed
// on, and no row that kypost_system writes adds another one.
func TestSignedErasureKeepsItsMailboxes(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	p, system := e.connect(t, "kypost_purge"), e.connect(t, "kypost_system")
	must := func(_ pgconn.CommandTag, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const (
		give  = `INSERT INTO kypost_native_authority.meta (key, value) VALUES ('handover:' || $1, jsonb_build_array('iss', $2::TEXT)::TEXT)`
		pass  = `UPDATE kypost_native_authority.meta SET value = jsonb_build_array('iss', $2::TEXT)::TEXT WHERE key = 'handover:' || $1`
		take  = `DELETE FROM kypost_native_authority.meta WHERE key = 'handover:' || $1`
		erase = `SELECT kypost_mail.sys_purge_mailbox($1, $2)`
	)
	must(e.super.Exec(ctx, `INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ('iss', 'subjectC', 'orgA')`))
	for id, founder := range map[string]string{"shared": "subjectA", "racing": "subjectA", "given": "subjectC", "late": "subjectC", "open": "subjectC", "forB": "subjectB"} {
		org := "orgA"
		if id == "forB" {
			org = "orgB"
		}
		must(e.super.Exec(ctx, insertMailbox, org, id, founder))
		e.extra(t, id, founder)
	}
	must(system.Exec(ctx, give, "given", "subjectA"))
	must(system.Exec(ctx, give, "forB", "subjectB"))

	// A hand-over that began first: the order waits for it, and then its list is out of date.
	racing, err := system.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	must(racing.Exec(ctx, give, "racing", "subjectC"))
	order := e.memberPurge(t, "A")
	done := make(chan error, 1)
	go func() { done <- authorize(p, order) }()
	for wait := time.Now().Add(20 * time.Second); count(t, e.super, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND usename = 'kypost_purge' AND wait_event_type = 'Lock'`) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatal("the order did not wait for the hand-over")
		}
	}
	if err := racing.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "another list") {
		t.Fatalf("an order beside a hand-over: %v", err)
	}
	// Neither does a hand-over to that member, new or changed, put a mailbox on the list.
	order = e.memberPurge(t, "A")
	must(system.Exec(ctx, give, "late", "subjectA"))
	must(system.Exec(ctx, pass, "racing", "subjectA"))
	if err := authorize(p, order); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		sql  string
		args []any
	}{
		{give, []any{"shared", "subjectC"}},
		{take, []any{"given"}},
		{take, []any{"forB"}}, // of no erasure
		{`UPDATE kypost_native_authority.meta SET key = 'other' WHERE key = 'handover:' || $1`, []any{"racing"}},
		{`UPDATE kypost_native_authority.meta SET key = 'handover:shared' WHERE key = 'handover:' || $1`, []any{"racing"}},
	} {
		if _, err := system.Exec(ctx, c.sql, c.args...); sqlState(err) != "42501" {
			t.Errorf("%s %q: %v", c.sql, c.args, err)
		}
	}
	// A snapshot older than the order would not see it.
	old, err := system.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(ctx, give, "open", "subjectB"); sqlState(err) != "42501" {
		t.Errorf("a hand-over at REPEATABLE READ: %v", err)
	}
	_ = old.Rollback(ctx)
	for _, id := range []string{"racing", "given", "late"} { // they change hands as before
		must(system.Exec(ctx, pass, id, "subjectC"))
		must(system.Exec(ctx, pass, id, "subjectA"))
	}

	// Were a signed one to pass on all the same, its mail stays.
	around := func(sql string, args ...any) {
		t.Helper()
		tx, err := e.super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		must(tx.Exec(ctx, `SET LOCAL session_replication_role = replica`))
		must(tx.Exec(ctx, sql, args...))
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	around(give, "shared", "subjectC")
	for _, id := range []string{"shared", "given", "late", "racing"} {
		if _, err := p.Exec(ctx, erase, "orgA", id); sqlState(err) != "42501" {
			t.Errorf("the mail of %s, which passed on: %v", id, err)
		}
	}
	around(take, "shared")
	for _, id := range []string{"shared", "mbxA"} {
		must(p.Exec(ctx, erase, "orgA", id))
	}
	around(`DELETE FROM kypost_native_authority.mailboxes WHERE id = $1`, "shared")
	must(p.Exec(ctx, erase, "orgA", "shared")) // again, after the ledger's part

	// An org's erasure takes its mailboxes whoever has them.
	if err := authorize(p, sharedv2test.NewPurgeOrder(t, e.super, "orgB", "", "")); err != nil {
		t.Fatal(err)
	}
	must(p.Exec(ctx, erase, "orgB", "forB"))
}

// Erasure is final: once a purge is recorded, no runtime capability may
// re-insert the parent row it covers, and an insert racing an authorization
// of the same org cannot slip past it in either order.
func TestPurgedParentCannotBeReadmitted(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.connect(t, "kypost_purge")
	k := e.connect(t, "kypost")
	refused := func(err error, why string) bool {
		return sqlState(err) == "42501" && strings.Contains(err.Error(), why)
	}
	insert := func(tx pgx.Tx, sql string, args ...any) error {
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = sp.Exec(ctx, sql, args...)
		_ = sp.Rollback(ctx)
		return err
	}

	// A member purge runs to completion; the erased mailbox and scope stay out.
	if err := authorize(p, e.memberPurge(t, "A")); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`, `SELECT kypost_user_state.sys_purge_scope('orgA', 'userA')`} {
		if _, err := p.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tx := e.capTx(t, k, "mailbox", "orgA", "mbxA", soon(), "")
	if err := insert(tx, insertMailbox, "orgA", "mbxA", "subjectA"); !refused(err, "recorded purge") {
		t.Errorf("re-inserting the erased mailbox: %v", err)
	}
	_ = tx.Rollback(ctx)
	tx = e.capTx(t, k, "scope", "orgA", "userA", soon(), "")
	if err := insert(tx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
		VALUES ('orgA', 'userA', 'user', 'active', 1)`); !refused(err, "recorded purge") {
		t.Errorf("re-inserting the erased scope: %v", err)
	}
	_ = tx.Rollback(ctx)
	// The member purge covers only its members: another mailbox of the org is admitted.
	tx = e.capTx(t, k, "mailbox", "orgA", "mbxOther", soon(), "")
	if _, err := tx.Exec(ctx, insertMailbox, "orgA", "mbxOther", "subjectOther"); err != nil {
		t.Errorf("a mailbox the member purge does not cover: %v", err)
	}
	_ = tx.Rollback(ctx)
	// Admission requires READ COMMITTED, where each statement sees the latest commits.
	rr, err := k.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	exp := soon()
	if _, err := rr.Exec(ctx, setCapSQL, "mailbox", "orgA", "mbxOther", fmt.Sprint(exp), mac(e.secret, 1, "mailbox", "orgA", "mbxOther", exp)); err != nil {
		t.Fatal(err)
	}
	if err := insert(rr, insertMailbox, "orgA", "mbxOther", "subjectOther"); !refused(err, "READ COMMITTED") {
		t.Errorf("admission at REPEATABLE READ: %v", err)
	}
	_ = rr.Rollback(ctx)

	// Insert first: the authorization waits for it, then sees the mailbox its
	// order omits and is refused.
	tx = e.capTx(t, k, "mailbox", "orgB", "mbxLate", soon(), "")
	if _, err := tx.Exec(ctx, insertMailbox, "orgB", "mbxLate", "subjectB"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	early := e.memberPurge(t, "B")
	go func() { done <- authorize(p, early) }()
	select {
	case err := <-done:
		t.Fatalf("authorization did not wait for the racing insert: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !refused(err, "another list") {
		t.Errorf("authorization racing an insert it omits: %v", err)
	}

	// Authorization first: a whole-org purge of B; the insert waits for it,
	// then sees it and is refused.
	whole := sharedv2test.NewPurgeOrder(t, e.super, "orgB", "", "").Bytes()
	ed, slh := sharedv2test.Authority().Sign(whole)
	ptx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptx.Rollback(ctx) }()
	if err := authorizeSigned(ptx, 1, whole, ed, slh); err != nil {
		t.Fatal(err)
	}
	tx = e.capTx(t, k, "mailbox", "orgB", "mbxLater", soon(), "")
	go func() {
		_, err := tx.Exec(ctx, insertMailbox, "orgB", "mbxLater", "subjectB")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("insert did not wait for the racing authorization: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := ptx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !refused(err, "recorded purge") {
		t.Errorf("insert racing a whole-org authorization: %v", err)
	}
}

// The two ingress audits lose young records only to a signed erasure, and only those of the
// people whom it names.
func TestAuditsLeaveWithASignedErasure(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	system, p := e.connect(t, "kypost_system"), e.connect(t, "kypost_purge")
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) VALUES
			('orgA', 'userA', '1', 'add', 'b', date_part('epoch', now())), ('orgA', 'userC', '2', 'add', 'b', date_part('epoch', now())), ('orgB', 'userB', '3', 'add', 'b', date_part('epoch', now()));
		INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed) VALUES
			('userA', 'x@example.test', 'confirm', 1, date_part('epoch', now())), ('userB', 'x@example.test', 'confirm', 1, date_part('epoch', now()));
		INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 'subjectA', 0, 0);
		INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES ('orgA', 'subjectA', 'user', '', 'userA')`); err != nil {
		t.Fatal(err)
	}
	purge := func(org, subject string) (n int, err error) {
		err = system.QueryRow(ctx, `SELECT kypost_ingress.sys_purge_audits($1, $2, 1000)`, org, subject).Scan(&n)
		return n, err
	}
	for _, s := range [][2]string{{"orgA", "subjectA"}, {"orgB", ""}} { // unsigned, and none at all
		if _, err := purge(s[0], s[1]); sqlState(err) != "42501" {
			t.Errorf("%v without a signed order: %v", s, err)
		}
	}
	left := func() (blocks, forwards string) {
		t.Helper()
		if err := e.super.QueryRow(ctx, `SELECT (SELECT COALESCE(string_agg(account, ',' ORDER BY account), '') FROM kypost_ingress.org_block_audit),
			(SELECT COALESCE(string_agg(owner, ',' ORDER BY owner), '') FROM kypost_ingress.forward_audit)`).Scan(&blocks, &forwards); err != nil {
			t.Fatal(err)
		}
		return blocks, forwards
	}
	if err := authorize(p, e.memberPurge(t, "A")); err != nil {
		t.Fatal(err)
	}
	if n, err := purge("orgA", "subjectA"); err != nil || n != 2 {
		t.Errorf("the member's erasure: %d, %v", n, err)
	}
	if b, f := left(); b != "userB,userC" || f != "userB" {
		t.Errorf("after the member's erasure: %q, %q", b, f)
	}
	if err := authorize(p, sharedv2test.NewPurgeOrder(t, e.super, "orgA", "", "")); err != nil {
		t.Fatal(err)
	}
	if n, err := purge("orgA", ""); err != nil || n != 1 {
		t.Errorf("the organization's erasure: %d, %v", n, err)
	}
	if b, f := left(); b != "userB" || f != "userB" {
		t.Errorf("after the organization's erasure: %q, %q", b, f)
	}
}

// An erasure takes several thousand records in batches, each a transaction of its own. A stop
// between two loses nothing, two servers at once leave nothing, and an index serves each batch.
func TestAuditsLeaveInBatches(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	const seed = `INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at)
			SELECT $1, $2, $4 || i::text, 'add', 'b', date_part('epoch', now()) FROM generate_series(1, $3::int) AS i`
	const seedForward = `INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed)
			SELECT $1, 'x@example.test', 'confirm', 1, date_part('epoch', now()) FROM generate_series(1, $2::int)`
	add := func(org, account, name string, blocks, forwards int) {
		t.Helper()
		if _, err := e.super.Exec(ctx, seed, org, account, blocks, name); err != nil {
			t.Fatal(err)
		}
		if _, err := e.super.Exec(ctx, seedForward, account, forwards); err != nil {
			t.Fatal(err)
		}
	}
	left := func(account string) int {
		t.Helper()
		return count(t, e.super, `SELECT (SELECT count(*) FROM kypost_ingress.org_block_audit WHERE account = '`+account+`') + (SELECT count(*) FROM kypost_ingress.forward_audit WHERE owner = '`+account+`')`)
	}
	add("orgA", "userA", "a", 2500, 2600)
	add("orgA", "userC", "c", 1200, 1200)
	add("orgB", "userB", "b", 20000, 20000)
	if _, err := e.super.Exec(ctx, `ANALYZE kypost_ingress.org_block_audit; ANALYZE kypost_ingress.forward_audit;
		INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 'subjectA', 0, 0);
		INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES ('orgA', 'subjectA', 'user', '', 'userA')`); err != nil {
		t.Fatal(err)
	}
	if err := authorize(e.connect(t, "kypost_purge"), e.memberPurge(t, "A")); err != nil {
		t.Fatal(err)
	}
	purge := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, limit any) int {
		t.Helper()
		var n int
		if err := q.QueryRow(ctx, `SELECT kypost_ingress.sys_purge_audits('orgA', 'subjectA', $1::int)`, limit).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	one, two := e.connect(t, "kypost_system"), e.connect(t, "kypost_system")
	for _, limit := range []any{nil, -1, 0} {
		if n := purge(one, limit); n != 0 || left("userA") != 5100 {
			t.Fatalf("limit %v: %d found, %d left", limit, n, left("userA"))
		}
	}
	for _, want := range []int{4100, 3100} {
		if n := purge(one, 1<<30); n != 1000 || left("userA") != want {
			t.Fatalf("a batch: %d found, %d left, want 1000 and %d", n, left("userA"), want)
		}
	}

	// A server that stops in a batch loses that batch only.
	tx, err := one.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := purge(tx, 1000); n != 1000 { // the end of one table and the start of the other
		t.Fatalf("a batch over both tables: %d", n)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := left("userA"); n != 3100 {
		t.Fatalf("%d left after a stop, want 3100", n)
	}

	// The next one goes on, with another beside it.
	done := make(chan error, 2)
	for _, c := range []*pgx.Conn{one, two} {
		go func() {
			for n := 1; n != 0; {
				if err := c.QueryRow(ctx, `SELECT kypost_ingress.sys_purge_audits('orgA', 'subjectA', 1000)`).Scan(&n); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if n := left("userA"); n != 0 {
		t.Errorf("%d records of the member left", n)
	}

	// Of two on the same rows the slower deletes none, and yet does not take that for the end.
	add("orgA", "userA", "again", 300, 300)
	if tx, err = one.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	if n := purge(tx, 1000); n != 600 {
		t.Fatalf("the faster of two found %d, want 600", n)
	}
	var slower int
	go func() {
		done <- two.QueryRow(ctx, `SELECT kypost_ingress.sys_purge_audits('orgA', 'subjectA', 1000)`).Scan(&slower)
	}()
	waitForLock(t, e, two)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// It waited at the first table, so it no longer sees the second one's rows.
	if err := <-done; err != nil || slower != 300 {
		t.Errorf("the slower of two found %d, %v; want 300", slower, err)
	}
	if n := purge(two, 1000); n != 0 || left("userA") != 0 {
		t.Errorf("after both: %d found, %d left", n, left("userA"))
	}
	if c, b := left("userC"), left("userB"); c != 2400 || b != 40000 {
		t.Errorf("a colleague has %d records and another organization %d, want 2400 and 40000", c, b)
	}

	// The plans of the function's own statements.
	add("orgA", "userA", "plan", 10, 10)
	cfg := e.super.Config().Copy()
	var plans strings.Builder
	cfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) { plans.WriteString(n.Message + "\n") }
	explained, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer explained.Close(ctx)
	if _, err := explained.Exec(ctx, `LOAD 'auto_explain'; SET auto_explain.log_min_duration = 0; SET auto_explain.log_nested_statements = on; SET auto_explain.log_level = notice`); err != nil {
		t.Fatal(err)
	}
	if n := purge(explained, 1000); n != 20 {
		t.Fatalf("found %d, want 20", n)
	}
	for _, want := range []string{"org_block_audit_pkey", "forward_audit_owner"} {
		if !strings.Contains(plans.String(), want) {
			t.Errorf("%s serves no batch", want)
		}
	}
	if strings.Contains(plans.String(), "Seq Scan on org_block_audit") || strings.Contains(plans.String(), "Seq Scan on forward_audit") {
		t.Error("a batch reads a whole table")
	}
	if t.Failed() {
		t.Log(plans.String())
	}
}

// waitForLock returns once c's statement waits for a lock.
func waitForLock(t *testing.T, e *env, c *pgx.Conn) {
	t.Helper()
	for range 200 {
		if count(t, e.super, fmt.Sprintf(`SELECT count(*) FROM pg_stat_activity WHERE pid = %d AND wait_event_type = 'Lock'`, c.PgConn().PID())) == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("the second statement never waited")
}
