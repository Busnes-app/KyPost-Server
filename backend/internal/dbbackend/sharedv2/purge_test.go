package sharedv2_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type member struct {
	Kind   string `json:"kind"`
	Issuer string `json:"issuer"`
	ID     string `json:"id"`
}

type order struct {
	V        string   `json:"v"`
	Cell     string   `json:"cell"`
	OrgID    string   `json:"org_id"`
	Subject  string   `json:"subject"`
	Members  []member `json:"members"`
	Nonce    string   `json:"nonce"`
	IssuedAt int64    `json:"issued_at"`
}

func newOrder(org, subject string, members ...member) order {
	o := order{V: "kypost-purge-order/1", Cell: "testcell", OrgID: org, Subject: subject, Members: members, IssuedAt: time.Now().Unix()}
	var n [12]byte
	_, _ = rand.Read(n[:])
	o.Nonce = hex.EncodeToString(n[:])
	return o
}

// tenant returns seeded tenant x's complete members: its subject, mailbox and user.
func tenant(x string) []member {
	return []member{{"subject", "iss", "subject" + x}, {"mailbox", "", "mbx" + x}, {"user", "", "user" + x}}
}

// memberPurge is the complete, correct order erasing seeded tenant x's subject.
func memberPurge(x string, extra ...member) order {
	return newOrder("org"+x, "subject"+x, append(tenant(x), extra...)...)
}

func (o order) bytes() []byte { b, _ := json.Marshal(o); return b }

func authorize(c *pgx.Conn, key int16, body, sig []byte) error {
	_, err := c.Exec(context.Background(), `SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3)`, body, key, sig)
	return err
}

func TestRuntimeCannotForgePurgeAuthorization(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.connect(t, "kypost_purge")
	k := e.connect(t, "kypost")
	_, other, _ := ed25519.GenerateKey(rand.Reader)

	good := memberPurge("A").bytes()
	stale := memberPurge("A")
	stale.IssuedAt -= 600
	wrongCell := memberPurge("A")
	wrongCell.Cell = "othercell"
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-2] ^= 1
	for name, try := range map[string]func() error{
		"signed by another key":  func() error { return authorize(p, 1, good, ed25519.Sign(other, good)) },
		"unsigned":               func() error { return authorize(p, 1, good, make([]byte, 64)) },
		"unknown key id":         func() error { return authorize(p, 7, good, ed25519.Sign(e.purgePriv, good)) },
		"tampered after signing": func() error { return authorize(p, 1, tampered, ed25519.Sign(e.purgePriv, good)) },
		"stale":                  func() error { b := stale.bytes(); return authorize(p, 1, b, ed25519.Sign(e.purgePriv, b)) },
		"another cell":           func() error { b := wrongCell.bytes(); return authorize(p, 1, b, ed25519.Sign(e.purgePriv, b)) },
		"runtime role calls it":  func() error { return authorize(k, 1, good, ed25519.Sign(e.purgePriv, good)) },
		"runtime inserts a purge": func() error {
			_, err := k.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges VALUES ('orgA', 'subjectA', 0, 0)`)
			return err
		},
		"runtime purges directly": func() error {
			_, err := k.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`)
			return err
		},
	} {
		if err := try(); sqlState(err) != "42501" {
			t.Errorf("%s: %v, want SQLSTATE 42501", name, err)
		}
	}
	// No order, or only a legacy (unsigned) org_purges row, authorizes nothing.
	if _, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`); err == nil || !strings.Contains(err.Error(), "no authorized purge") {
		t.Errorf("purge without an order: %v", err)
	}
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgB', 'subjectB', 0, 0);
		INSERT INTO kypost_tenancy.org_purge_members VALUES ('orgB', 'subjectB', 'mailbox', 'iss', 'mbxB')`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, `SELECT kypost_mail.sys_purge_mailbox('orgB', 'mbxB')`); err == nil || !strings.Contains(err.Error(), "no authorized purge") {
		t.Errorf("purge under a legacy unsigned row: %v", err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_mail.mailboxes`); n != 2 {
		t.Fatalf("refused attempts removed mailboxes: %d left", n)
	}

	// Validly signed but wrong orders: every member must be bound to the
	// order's org and subject by rows already in the database, and the order
	// may omit nothing the purged scope owns.
	// userC: another subject's user in org A. userD (org A) and userE (org B):
	// user scopes with no account row, so bound to no subject (council r2).
	if _, err := e.super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
		VALUES ('orgA', 'userC', 'user', 'active', 1), ('orgA', 'userD', 'user', 'active', 1), ('orgB', 'userE', 'user', 'active', 1);
		INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES ('userC', 'userC', 'iss', 'subjectC', '\x00')`); err != nil {
		t.Fatal(err)
	}
	signed := func(o order) error { b := o.bytes(); return authorize(p, 1, b, ed25519.Sign(e.purgePriv, b)) }
	without := func(drop string) []member {
		var m []member
		for _, x := range tenant("A") {
			if x.Kind != drop {
				m = append(m, x)
			}
		}
		return m
	}
	for name, o := range map[string]order{
		"another org's id":                    newOrder("orgB", "subjectA", tenant("A")...),
		"a subject the members do not share":  newOrder("orgA", "subjectB", append(without("subject"), member{"subject", "iss", "subjectB"})...),
		"a foreign mailbox":                   memberPurge("A", member{"mailbox", "", "mbxB"}),
		"a foreign user":                      memberPurge("A", member{"user", "", "userB"}),
		"another subject's user in the org":   memberPurge("A", member{"user", "", "userC"}),
		"an unbound user scope in the org":    memberPurge("A", member{"user", "", "userD"}),
		"a foreign subject":                   memberPurge("A", member{"subject", "iss", "subjectB"}),
		"an unknown member kind":              memberPurge("A", member{"device", "", "dev-userA"}),
		"a mailbox member with an issuer":     newOrder("orgA", "subjectA", member{"subject", "iss", "subjectA"}, member{"mailbox", "iss", "mbxA"}, member{"user", "", "userA"}),
		"the purged subject missing":          newOrder("orgA", "subjectA", without("subject")...),
		"an owned mailbox missing":            newOrder("orgA", "subjectA", without("mailbox")...),
		"an owned user missing":               newOrder("orgA", "subjectA", without("user")...),
		"an org purge missing the org's user": newOrder("orgB", "", member{"subject", "iss", "subjectB"}, member{"mailbox", "", "mbxB"}),
	} {
		// Each case in its own rolled-back transaction, so one wrongly
		// accepted order cannot mask another as "already recorded".
		tx, err := p.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		b := o.bytes()
		_, err = tx.Exec(ctx, `SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3)`, b, int16(1), ed25519.Sign(e.purgePriv, b))
		_ = tx.Rollback(ctx)
		if sqlState(err) != "42501" || !strings.Contains(err.Error(), "purge order refused") {
			t.Errorf("%s: %v, want a 42501 purge order refusal", name, err)
		}
	}
	// A complete whole-org purge (subject "") is accepted; it stays
	// org-scoped, so it includes the org's unbound user scope.
	if err := signed(newOrder("orgB", "", append(tenant("B"), member{"user", "", "userE"})...)); err != nil {
		t.Errorf("a complete org purge: %v", err)
	}

	// The genuine order works once; its replay is refused.
	if err := authorize(p, 1, good, ed25519.Sign(e.purgePriv, good)); err != nil {
		t.Fatalf("a signed order: %v", err)
	}
	if err := authorize(p, 1, good, ed25519.Sign(e.purgePriv, good)); sqlState(err) != "42501" {
		t.Errorf("replayed order: %v", err)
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
	o := memberPurge("A").bytes()
	if err := authorize(p, 1, o, ed25519.Sign(e.purgePriv, o)); err != nil {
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
		INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at, state, auth_order_hash)
		VALUES ('orgA', 'subjectA', 0, 0, 'admission_blocked', '\x01'), ('orgB', 'subjectB', 0, 0, 'admission_blocked', '\x02');
		INSERT INTO kypost_tenancy.org_purge_members (org_id, subject, kind, issuer, id) VALUES
		       ('orgA', 'subjectA', 'user', '', 'userA'), ('orgA', 'subjectA', 'user', '', 'userA2'),
		       ('orgB', 'subjectB', 'mailbox', '', 'userB'), ('orgB', 'subjectB', 'mailbox', '', 'userQ')`); err != nil {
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
	a := memberPurge("A").bytes()
	if err := authorize(p, 1, a, ed25519.Sign(e.purgePriv, a)); err != nil {
		t.Fatalf("adopting the legacy row: %v", err)
	}
	sum := sha256.Sum256(a)
	if n := count(t, e.super, `SELECT count(*) FROM kypost_tenancy.org_purges
		WHERE org_id = 'orgA' AND subject = 'subjectA' AND auth_order_hash = $1 AND started_at = 42 AND step = 3`, sum[:]); n != 1 {
		t.Fatal("the adopted row does not carry the order's hash with its legacy started_at and step")
	}
	// Adopted once: a second signed order for the scope is refused.
	again := memberPurge("A").bytes()
	if err := authorize(p, 1, again, ed25519.Sign(e.purgePriv, again)); !refusedAsRecorded(err) {
		t.Errorf("a second order for an adopted scope: %v", err)
	}
	if err := purge("orgA", "mbxA"); err != nil {
		t.Fatalf("purge under the adopted row: %v", err)
	}
	// A legacy snapshot naming a member the order lacks (mbxX) is not adopted.
	b := memberPurge("B").bytes()
	if err := authorize(p, 1, b, ed25519.Sign(e.purgePriv, b)); !refusedAsRecorded(err) {
		t.Errorf("adopting a legacy row with an unsigned extra member: %v", err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE org_id = 'orgB' AND auth_order_hash IS NULL`); n != 1 {
		t.Error("the refused adoption changed the legacy row")
	}
}

const insertMailbox = `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
	VALUES ($1, $2, 'iss', $3, 'active', 1, 1, 1, 'ns', 'rg', 1)`

// Erasure is final: once a purge is recorded, no runtime capability may
// re-insert the parent row it covers, and an insert racing an authorization
// of the same org cannot slip past it in either order.
func TestPurgedParentCannotBeReadmitted(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.connect(t, "kypost_purge")
	k := e.connect(t, "kypost")
	signed := func(o order) (body, sig []byte) { body = o.bytes(); return body, ed25519.Sign(e.purgePriv, body) }
	auth := func(o order) error { body, sig := signed(o); return authorize(p, 1, body, sig) }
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
	if err := auth(memberPurge("A")); err != nil {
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
	go func() { done <- auth(memberPurge("B")) }()
	select {
	case err := <-done:
		t.Fatalf("authorization did not wait for the racing insert: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !refused(err, "omits") {
		t.Errorf("authorization racing an insert it omits: %v", err)
	}

	// Authorization first: a whole-org purge of B; the insert waits for it,
	// then sees it and is refused.
	members := append(tenant("B"), member{"mailbox", "", "mbxLate"})
	ptx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptx.Rollback(ctx) }()
	body, sig := signed(newOrder("orgB", "", members...))
	if _, err := ptx.Exec(ctx, `SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3)`, body, int16(1), sig); err != nil {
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
