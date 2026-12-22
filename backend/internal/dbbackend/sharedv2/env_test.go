package sharedv2_test

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	_ "github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	_ "github.com/Busnes-app/kypost-server/backend/internal/ingress"
	_ "github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	_ "github.com/Busnes-app/kypost-server/backend/internal/sso"
	_ "github.com/Busnes-app/kypost-server/backend/internal/state"
	_ "github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	_ "github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// The fixed stores' production catalog paths (dbbackend.rootSchemas), by Kind.File.
var fixedStores = map[string]string{
	"state.db": "state/state.db", "ingress.db": "state/receiving/ingress.db", "cloudflare.db": "state/receiving/cloudflare.db",
	"native-authority.db": "config/native-authority.db", "volumes.db": "state/volumes.db", "tenancy.db": "state/tenancy.db",
}

// env is one fresh database holding today's fixed schemas (created by the real
// store DDL), then provisioned for shared_v2, plus two seeded tenants A and B.
type env struct {
	url       string // superuser
	super     *pgx.Conn
	secret    []byte // scope key 1
	purgePriv ed25519.PrivateKey
	secretDir string
}

func setup(t *testing.T) *env {
	t.Helper()
	dbbackend.RequirePostgres(t)
	dir := t.TempDir()
	e := &env{secretDir: filepath.Join(dir, "secret")}
	t.Setenv("STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("CONFIG_DIR", filepath.Join(dir, "config"))
	t.Setenv("SECRET_DIR", e.secretDir)
	t.Setenv("KYPOST_TENANCY", "multi")
	e.url = dbbackend.FreshDatabaseForTest(t)
	for _, k := range dbbackend.KindsForTest() {
		rel, ok := fixedStores[k.File]
		if !ok {
			continue
		}
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		db, err := dbbackend.Open(p, dbbackend.Options{Kind: k.Name, DDL: k.DDL, Create: true})
		if err != nil {
			t.Fatalf("creating fixed store %s: %v", k.Name, err)
		}
		if err := db.Ping(); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
	}
	e.super = e.connect(t, "")
	e.secret = make([]byte, 32)
	_, _ = rand.Read(e.secret)
	if err := os.MkdirAll(e.secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyLine := "1 " + base64.StdEncoding.EncodeToString(e.secret) + "\n"
	if err := os.WriteFile(filepath.Join(e.secretDir, dbbackend.ScopeKeyFile), []byte(keyLine), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e.purgePriv = priv
	e.provision(t, pub)
	e.seed(t)
	return e
}

func (e *env) scopeKeys(t *testing.T) []dbbackend.ScopeKey {
	b, err := os.ReadFile(filepath.Join(e.secretDir, dbbackend.ScopeKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := dbbackend.ParseScopeKeys(b)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func (e *env) provision(t *testing.T, pub ed25519.PublicKey) {
	t.Helper()
	ctx := context.Background()
	err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), []sharedv2.PurgeKey{{ID: 1, Cell: "testcell", PublicKey: pub}})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
}

// connect opens a session as role ("" = the test's superuser). CI and the
// local fixture use trust authentication, like the rest of the Postgres suite.
func (e *env) connect(t *testing.T, role string) *pgx.Conn {
	t.Helper()
	u, err := url.Parse(e.url)
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		u.User = url.User(role)
	}
	c, err := pgx.Connect(context.Background(), u.String())
	if err != nil {
		t.Fatalf("connecting as %q: %v", role, err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func (e *env) roleURL(role string) string {
	u, _ := url.Parse(e.url)
	u.User = url.User(role)
	return u.String()
}

// mac is an independent implementation of the verifier's canonical input.
func mac(secret []byte, kid int16, kind, org, entity string, exp int64) string {
	b := []byte("v1")
	for _, f := range []string{kind, org, entity} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(exp))
	b = binary.BigEndian.AppendUint16(b, uint16(kid))
	h := hmac.New(sha256.New, secret)
	h.Write(b)
	return fmt.Sprintf("%d.%x", kid, h.Sum(nil))
}

const setCapSQL = `SELECT pg_catalog.set_config('kypost.cap_kind', $1, true), pg_catalog.set_config('kypost.org_id', $2, true),
 pg_catalog.set_config('kypost.entity_id', $3, true), pg_catalog.set_config('kypost.cap_exp', $4, true),
 pg_catalog.set_config('kypost.cap_sig', $5, true)`

// capTx begins a transaction on c holding a capability for (kind, org, entity)
// that expires at exp, signed with sig ("" = a valid signature).
func (e *env) capTx(t *testing.T, c *pgx.Conn, kind, org, entity string, exp int64, sig string) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sig == "" {
		sig = mac(e.secret, 1, kind, org, entity, exp)
	}
	if _, err := tx.Exec(ctx, setCapSQL, kind, org, entity, fmt.Sprint(exp), sig); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func soon() int64 { return time.Now().Add(50 * time.Second).Unix() }

func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func count(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := q.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// seed writes tenants A (orgA / mbxA / userA) and B as the superuser, which
// bypasses RLS, across the shared tables and the per-tenant fixed tables.
func (e *env) seed(t *testing.T) {
	t.Helper()
	// The legacy native-authority triggers resolve their tables through the
	// pool's search_path; every other statement below is schema-qualified.
	if _, err := e.super.Exec(context.Background(), `SET search_path = kypost_native_authority`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = e.super.Exec(context.Background(), `RESET search_path`) }()
	for _, x := range []string{"A", "B"} {
		org, mbx, user := "org"+x, "mbx"+x, "user"+x
		stmts := []string{
			`INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
			 VALUES (@org, @mbx, 'iss', @subj, 'active', 1, 1, 1, 'ns', 'rg', 1)`,
			`INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES (@org, @mbx, 'INBOX')`,
			`INSERT INTO kypost_mail.messages (org_id, mailbox_id, id, folder, body_state, digest, sender, subject, sent_to, cc, bcc, at_utc)
			 SELECT @org, @mbx, g, 'INBOX', 1, 'd', 's', 'subject ' || @subj, 't', '', '', 'now' FROM generate_series(1, 2) AS g`,
			// The messages insert's trigger creates the mailbox_dirty row.
			`INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw) VALUES (@org, @mbx, 1, 'raw')`,
			`INSERT INTO kypost_mail.bodies (org_id, mailbox_id, message_id, object, size, sha256) VALUES (@org, @mbx, 2, 'obj-' || @mbx, 1, '\x00')`,
			`INSERT INTO kypost_mail.changes (org_id, mailbox_id, revision, message_id, folder) VALUES (@org, @mbx, 1, 1, 'INBOX')`,
			`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES (@org, @mbx, 'job', 'c', 0, 1)`,
			`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES (@org, @mbx, 'job', 1, 'queued')`,
			`INSERT INTO kypost_mail.labels (org_id, mailbox_id, name) VALUES (@org, @mbx, 'Work')`,
			`INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, subscriber_id, created_at) VALUES (@org, @usr, 'user', 'active', 'sub-' || @usr, 1)`,
			`INSERT INTO kypost_user_state.processed (org_id, scope_id, message_id, seen_at) VALUES (@org, @usr, 'm1', 1)`,
			`INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id) VALUES (@org, @usr, 1, 1)`,
			`INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at) VALUES (@org, @usr, 'm1', 1)`,
			`INSERT INTO kypost_user_state.pending_notifications (org_id, scope_id, message_id, lease_until) VALUES (@org, @usr, 'm1', 1)`,
			`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, seq) VALUES (@org, @usr, 'dev-' || @usr, 1)`,
			`INSERT INTO kypost_ingress.deliveries (gateway, id, sender, created, digest, raw, state) VALUES ('gw', @mbx, 's', 1, 'd', 'raw', 'new')`,
			`INSERT INTO kypost_ingress.mail_blocks (org, account, id, kind, value) VALUES (@org, @usr, 'b', 'address', 'x@example.org')`,
			`INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES (@usr, @usr, 'iss', @subj, '\x00')`,
			`INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', 'p-' || @usr, @usr, 'b', 1)`,
			`INSERT INTO kypost_state.sessions (token_hash, user_id, sso_subject, data, expires_at) VALUES ('h-' || @usr, @usr, '', '', 1)`,
			`INSERT INTO kypost_state.scheduled_sends (id, user_id, mailbox, send_at, status, summary, created_at) VALUES ('s-' || @usr, @usr, @mbx, 1, 'pending', 'x', 1)`,
			`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES (@usr, @org)`,
			`INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ('iss', @subj, @org)`,
			`INSERT INTO kypost_native_authority.mailboxes (id, issuer, subject, kind, state, state_root, message_bytes, payload_bytes, records, source)
			 VALUES (@mbx, 'iss', @subj, 'primary', 'active', '', 1, 1, 1, '')`,
			`INSERT INTO kypost_native_authority.accounts (issuer, subject, revision, digest, desired_active, status, primary_mailbox)
			 VALUES ('iss', @subj, 1, 'd', 1, 'applied', @mbx)`,
		}
		tx, err := e.super.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range stmts {
			if _, err := tx.Exec(context.Background(), s, pgx.NamedArgs{"org": org, "mbx": mbx, "subj": "subject" + x, "usr": user}); err != nil {
				t.Fatalf("seeding %s: %v\n%s", x, err, s)
			}
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatalf("seeding %s: %v", x, err)
		}
	}
}
