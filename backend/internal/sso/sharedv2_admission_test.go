package sso_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Shared_v2 admission admits a prepared mailbox only through its own bound
// scope: a hint with a wrong org or an unknown subject fails exactly as an
// unbound account does, a missing or unready mailbox or scope is
// ErrPreparation, a restore hold refuses, and a held subject fence answers
// ErrFenceWait.
func TestAdmitOpenMailboxShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	const iss = "https://identity.example.test"
	stateRoot, configDir := os.Getenv("STATE_DIR"), os.Getenv("CONFIG_DIR")
	limits := mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}
	user := func(id, org, sub string) users.User {
		return users.User{ID: id, Username: id, Role: users.RoleUser, Active: true, OrgID: org,
			SSOIssuer: iss, SSOSub: sub, NativeMailboxIssuer: iss, NativeMailboxSource: "src-" + id}
	}
	u1, u2 := user("u1", "orgA", "s1"), user("u2", "orgB", "s2")
	domains, _ := json.Marshal(map[string]any{"version": 1, "issuer": iss, "retired": []string{}, "domains": map[string]any{
		"example.test": map[string]any{"token": strings.Repeat("ab", 32), "expiresAt": time.Now().Add(time.Hour).Unix(), "established": true, "verifiedUntil": time.Now().Add(time.Hour).Unix()}}})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgA'), ('u2', 'orgB')`)
	exec(`INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ($1, 's1', 'orgA'), ($1, 's2', 'orgB')`, iss)
	exec(`INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('config', $1, NULL, $2, 0)`, sso.NativeDomainsFile, domains)
	exec(`INSERT INTO kypost_native_authority.meta (key, value) VALUES ('format', '3'), ('initialized', '1'), ('change', '0')
 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	for _, u := range []users.User{u1, u2} {
		record, _ := json.Marshal(u)
		resource := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":true,"emails":[{"value":"%s@example.test","type":"mailbox","primary":true}],"meta":{"version":"W/\"1\""}}`,
			u.SSOSub, u.SSOSub, u.SSOSub, u.ID)
		exec(`INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES ($1, $1, $2, $3, $4)`, u.ID, iss, u.SSOSub, record)
		exec(`INSERT INTO kypost_native_authority.directory (issuer, subject, revision, digest, active, event_id, resource) VALUES ($1, $2, 1, 'd', 1, 'ev', $3)`, iss, u.SSOSub, resource)
		// The mailbox's foreign key to its account is deferred; the account
		// trigger requires the mailbox first and names it unqualified.
		exec(`BEGIN`)
		exec(`SET LOCAL search_path = kypost_native_authority`)
		exec(`INSERT INTO kypost_native_authority.mailboxes (id, issuer, subject, kind, state, state_root, message_bytes, payload_bytes, records, source)
 VALUES ($1, $2, $3, 'primary', 'active', $4, $5, $6, $7, $8)`, u.ID, iss, u.SSOSub, stateRoot, limits.MessageBytes, limits.PayloadBytes, limits.Records, u.NativeMailboxSource)
		exec(`INSERT INTO kypost_native_authority.accounts (issuer, subject, revision, digest, desired_active, status, primary_mailbox) VALUES ($1, $2, 1, 'd', 1, 'applied', $3)`, iss, u.SSOSub, u.ID)
		exec(`COMMIT`)
		exec(`INSERT INTO kypost_native_authority.addresses (address, mailbox, kind, state, generation) VALUES ($1, $2, 'primary', 'active', 1)`, u.ID+"@example.test", u.ID)
	}
	life := sso.NewLifecycleStore(configDir)
	admit := func(hint users.User) (sso.NativeAssignment, error) {
		return sso.AdmitOpenMailboxSharedForTest(life, ctx, stateRoot, iss, hint, hint.ID)
	}
	expect := func(name string, hint users.User, want error) {
		t.Helper()
		if _, err := admit(hint); !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	}

	expect("before preparation", u1, mailbox.ErrPreparation)
	for _, u := range []*users.User{&u1, &u2} {
		source, err := mailbox.PrepareShared(ctx, u.OrgID, mailbox.Owner{Issuer: iss, Subject: u.SSOSub, Mailbox: u.ID}, limits, true)
		if err != nil {
			t.Fatal(err)
		}
		expect("authority at another source than the mailbox", *u, mailbox.ErrPreparation)
		u.NativeMailboxSource = source
		record, _ := json.Marshal(*u)
		exec(`UPDATE kypost_volumes.accounts SET record = $2 WHERE id = $1`, u.ID, record)
		exec(`SET session_replication_role = replica`) // the source is immutable; a real one is recorded only now
		exec(`UPDATE kypost_native_authority.mailboxes SET source = $2 WHERE id = $1`, u.ID, source)
		exec(`RESET session_replication_role`)
	}

	a, err := admit(u1)
	if err != nil || a.Owner != (mailbox.Owner{Issuer: iss, Subject: "s1", Mailbox: "u1"}) || a.Source != u1.NativeMailboxSource || a.Address != "u1@example.test" {
		t.Fatalf("admitted %+v, %v", a, err)
	}
	if _, err := admit(u2); err != nil {
		t.Fatalf("org B: %v", err)
	}

	// No existence oracle: a hint naming another org, another org's account or
	// an unknown subject fails as one error.
	wrongOrg, foreign, unknown := u1, u2, u1
	wrongOrg.OrgID = "orgB"
	foreign.OrgID = "orgA"
	unknown.SSOSub = "s9"
	for name, hint := range map[string]users.User{"wrong org": wrongOrg, "another org's account": foreign, "unknown subject": unknown} {
		expect(name, hint, sso.ErrNativeProvisioning)
	}

	var namespace string
	if err := e.Super.QueryRow(ctx, `SELECT namespace_token FROM kypost_mail.mailboxes WHERE mailbox_id = 'u1'`).Scan(&namespace); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE kypost_user_state.scopes SET mail_source = 'src-other' WHERE scope_id = 'u1'`)
	expect("scope at another mail source", u1, mailbox.ErrPreparation)
	exec(`UPDATE kypost_user_state.scopes SET mail_source = $1 WHERE scope_id = 'u1'`, u1.NativeMailboxSource)
	exec(`UPDATE kypost_mail.mailboxes SET namespace_token = 'replaced' WHERE mailbox_id = 'u1'`)
	expect("a mailbox that is not the acknowledged one", u1, mailbox.ErrPreparation)
	exec(`UPDATE kypost_mail.mailboxes SET namespace_token = $1 WHERE mailbox_id = 'u1'`, namespace)

	exec(`INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, sso.NativeRestoreHoldFile)
	expect("restore hold", u1, sso.ErrNativeRestoreHold)
	exec(`DELETE FROM kypost_volumes.documents WHERE root = 'state' AND path = $1`, sso.NativeRestoreHoldFile)

	abs, _ := filepath.Abs(stateRoot)
	key, _, _, err := state.FenceKey64(abs, vol.FenceSSOSubjectName(iss, "s1"))
	if err != nil {
		t.Fatal(err)
	}
	exec(`SELECT pg_advisory_lock($1)`, key)
	expect("held subject fence", u1, state.ErrFenceWait)
	exec(`SELECT pg_advisory_unlock($1)`, key)
	if _, err := admit(u1); err != nil {
		t.Fatalf("after the fence: %v", err)
	}

	// What an admission read is checked before a sign-out or a removal, which takes these
	// fences alone, can go on.
	lifecycle, _, _, err := state.FenceKey64(abs, vol.FenceSSOLifecycle)
	if err != nil {
		t.Fatal(err)
	}
	free := func() (lifecycleFree, subjectFree bool) {
		t.Helper()
		if err := e.Super.QueryRow(ctx, `WITH took AS MATERIALIZED (SELECT pg_try_advisory_lock($1) AS a, pg_try_advisory_lock($2) AS b)
 SELECT a, b FROM took, LATERAL (SELECT CASE WHEN a THEN pg_advisory_unlock($1) END, CASE WHEN b THEN pg_advisory_unlock($2) END) AS gave`, lifecycle, key).Scan(&lifecycleFree, &subjectFree); err != nil {
			t.Fatal(err)
		}
		return
	}
	checked := 0
	restore := sso.SetAfterValidationForTest(func() {
		checked++
		if a, b := free(); a || b {
			t.Errorf("fences free while the admission is checked: lifecycle %t, subject %t", a, b)
		}
	})
	_, err = admit(u1)
	restore()
	if a, b := free(); err != nil || checked != 1 || !a || !b {
		t.Fatalf("admitted: %v, checked %d times, then lifecycle free %t, subject free %t", err, checked, a, b)
	}

	// Serving the layout, the admission every caller uses takes this path and reads the
	// sign-in identity from the account itself; under a fence the caller holds it takes the
	// general one, which checks the same rows and also needs the published document.
	e.Serve(t)
	e.Mount(t)
	accounts, err := users.OpenExisting(ctx, configDir)
	if err != nil {
		t.Fatal(err)
	}
	life = sso.NewLifecycleStore(configDir)
	if a, err := life.AdmitNativeMailbox(ctx, stateRoot, iss, "u1", "u1", accounts); err != nil || a.Source != u1.NativeMailboxSource {
		t.Fatalf("admitted by the served layout: %+v, %v", a, err)
	}
	if _, err := life.AdmitNativeMailbox(ctx, stateRoot, "https://other.example.test", "u1", "u1", accounts); !errors.Is(err, sso.ErrNativeProvisioning) {
		t.Fatalf("another issuer: %v", err)
	}
	held := func(id string) error {
		return life.WithNativeSharedAccess(ctx, stateRoot, iss, accounts, []string{id}, func(context.Context, map[string]sso.NativeAssignment) error { return nil })
	}
	if err := held("u1"); err == nil {
		t.Fatal("admitted under the directory fence without the published document")
	}
	if _, err := mailbox.PrepareAccountContext(ctx, stateRoot, mailbox.Owner{Issuer: iss, Subject: "s1", Mailbox: "u1"}, "u1@example.test", limits); err != nil {
		t.Fatal(err)
	}
	if err := held("u1"); err != nil {
		t.Fatalf("under the directory fence: %v", err)
	}
}
