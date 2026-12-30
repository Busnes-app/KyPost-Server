package mailbox_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// Serving shared_v2, the openers every caller uses today reach the owner's rows: preparation,
// its checks, the mailbox, the client, the user state, the limits and the usage. Each organization
// comes from the recorded bindings, so an unbound, foreign, lost or purged one is refused.
func TestOpenersFollowTheServedLayout(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	e.Mount(t)
	ctx := t.Context()
	root := os.Getenv("STATE_DIR")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	const address = "one@example.test"
	limits := limits
	o := owner("u1")
	dir := filepath.Join(root, "users", "u1")
	if _, err := mailbox.PrepareAccountStorageContext(ctx, root, o, address, limits); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("an owner no organization is bound to: %v", err)
	}
	exec(`INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ($1, 'sub-u1', 'orgA'), ($1, 'sub-u3', 'orgB')`, o.Issuer)
	earlier := limits
	earlier.PayloadBytes += 1 << 20
	source, err := mailbox.PrepareAccountStorageContext(ctx, root, o, address, earlier)
	if err != nil || source == "" {
		t.Fatalf("storage: %q, %v", source, err)
	}
	// Limits that cannot be written now are the database's failure, not a mailbox of somebody else.
	exec(`CREATE FUNCTION public.kt_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'kt_refuse'; END $$`)
	exec(`CREATE TRIGGER kt_refuse BEFORE UPDATE ON kypost_mail.mailboxes FOR EACH ROW EXECUTE FUNCTION public.kt_refuse()`)
	if _, err := mailbox.PrepareAccountStorageContext(ctx, root, o, address, limits); err == nil || errors.Is(err, mailbox.ErrPreparation) || !strings.Contains(err.Error(), "kt_refuse") {
		t.Fatalf("limits that cannot be written: %v", err)
	}
	exec(`DROP FUNCTION public.kt_refuse() CASCADE`)
	// The next attempt, under other limits, takes over what that one left.
	if again, err := mailbox.PrepareAccountStorageContext(ctx, root, o, address, limits); err != nil || again != source {
		t.Fatalf("storage again: %q, %v; want %q", again, err, source)
	}
	if _, err := mailbox.ValidatePreparedAccount(root, o, address, limits); err == nil {
		t.Fatal("prepared without its published document")
	}
	exec(`INSERT INTO kypost_volumes.accounts (id, username, record) VALUES
 ('u1', 'u1', '{"id":"u1","orgId":"orgA"}'), ('u2', 'u2', '{"id":"u2","orgId":"orgA"}'), ('u3', 'u3', '{"id":"u3","orgId":"orgB"}')`)
	exec(`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgA'), ('u2', 'orgA'), ('u3', 'orgB')`)
	if _, err := mailbox.FinishAccountContext(ctx, root, o, address, limits, source+"0"); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("finishing an account of another source: %v", err)
	}
	for range 2 { // the second finds it published
		if got, err := mailbox.FinishAccountContext(ctx, root, o, address, limits, source); err != nil || got != source {
			t.Fatalf("finishing: %q, %v; want %q", got, err, source)
		}
	}
	for range 2 {
		if again, err := mailbox.PrepareAccountContext(ctx, root, o, address, limits); err != nil || again != source {
			t.Fatalf("publishing: %q, %v; want %q", again, err, source)
		}
	}
	if got, err := mailbox.ValidatePreparedAccount(root, o, address, limits); err != nil || got != source {
		t.Fatalf("validating: %q, %v", got, err)
	}

	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	box, err := mailbox.OpenExisting(filepath.Join(dir, "mailbox"), o, limits, source)
	if err != nil {
		t.Fatal(err)
	}
	importMsg(t, box, "d1", "hello", "body")
	_ = box.Close()
	other := source[:len(source)-1] + map[bool]string{true: "0", false: "1"}[source[len(source)-1] != '0']
	if _, err := mailbox.OpenExisting(filepath.Join(dir, "mailbox"), o, limits, other); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("another source: %v", err)
	}
	c, err := mailbox.OpenClient(filepath.Join(dir, "mailbox"), o, limits, address, source, func(_ context.Context, held *mailbox.Prepared) error {
		got, err := held.ValidatePreparedMailbox(t.Context(), filepath.Join(root, "users"), o, address, limits)
		if err == nil && got != source {
			err = errors.New("another source")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if list, err := c.ListOverviews(ctx, "INBOX", 10); err != nil || len(list) != 1 {
		t.Fatalf("listing: %d, %v", len(list), err)
	}
	if u, err := mailbox.ReadUsage(filepath.Join(dir, "mailbox")); err != nil || u.Records == 0 {
		t.Fatalf("usage: %+v, %v", u, err)
	}

	st, err := state.OpenNative(dir, source)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCheckpoint("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := state.OpenNative(dir, other); !errors.Is(err, state.ErrMailSource) {
		t.Fatalf("state of another source: %v", err)
	}
	if ro, err := state.OpenReadOnly(dir); err != nil {
		t.Fatal(err)
	} else if v, err := ro.Checkpoint(); err != nil || v != "c1" {
		t.Fatalf("read-only state: %q, %v", v, err)
	}
	// An account without a mailbox gets its scope at the first use, and never a mailbox on it.
	for range 2 {
		if st, err = state.New(filepath.Join(root, "users", "u2")); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.BindMailSource("imap"); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ($1, 'sub-u2', 'orgA')`, o.Issuer)
	if _, err := mailbox.PrepareAccountContext(ctx, root, owner("u2"), "two@example.test", limits); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("a mailbox on an account that began without one: %v", err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.mailboxes WHERE mailbox_id = 'u2'`); n != 0 {
		t.Fatalf("the refused preparation left %d mailboxes", n)
	}
	if _, err := state.New(filepath.Join(root, "users", "nobody")); err == nil {
		t.Fatal("opened the state of an unbound account")
	}
	if root, err := state.New(root); err != nil || root.Shared() {
		t.Fatalf("the install-wide state: %v", err)
	}

	raised := limits
	raised.PayloadBytes += 1 << 20
	if wrote, err := mailbox.ConvergeLimits(ctx, dir, o, raised); err != nil || !wrote {
		t.Fatalf("raising the limits: %t, %v", wrote, err)
	}
	if _, err := mailbox.ValidatePreparedAccount(root, o, address, raised); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.OpenExisting(filepath.Join(dir, "mailbox"), o, limits, source); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("the old limits: %v", err)
	}

	// Rows that are gone are a loss, never a reason to publish an empty mailbox.
	u3 := owner("u3")
	if _, err := mailbox.PrepareAccountContext(ctx, root, u3, "three@example.test", limits); err != nil {
		t.Fatal(err)
	}
	exec(`BEGIN`)
	exec(`SET LOCAL session_replication_role = replica`)
	exec(`DELETE FROM kypost_mail.folders WHERE mailbox_id = 'u3'`)
	exec(`DELETE FROM kypost_mail.mailboxes WHERE mailbox_id = 'u3'`)
	exec(`COMMIT`)
	if _, err := mailbox.PrepareAccountContext(ctx, root, u3, "three@example.test", limits); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("preparing over lost rows: %v", err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.mailboxes WHERE mailbox_id = 'u3'`); n != 0 {
		t.Fatal("an empty mailbox replaced a lost one")
	}

	exec(`INSERT INTO kypost_catalog.stores (path, schema, kind, ddl) VALUES ('state/users/u2/', 'purged_u2', 'purged', '')`)
	if _, err := state.New(filepath.Join(root, "users", "u2")); !errors.Is(err, dbbackend.ErrPurged) {
		t.Fatalf("the state of a purged account: %v", err)
	}
}
