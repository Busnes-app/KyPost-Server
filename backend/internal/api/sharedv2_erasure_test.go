package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// sharedErasure is the purge fixture on the shared_v2 layout and the two halves that erase
// there: the runner as kypost_system, and the daemon as kypost_purge with KyIdentity's orders.
type sharedErasure struct {
	*purgeFixture
	e       *sharedv2test.Env
	daemon  *Eraser
	refuse  bool // KyIdentity does not sign
	busy    bool // it answers that it has no time
	change  func(*sharedv2test.PurgeOrder)
	audited []string
	later   time.Duration // the daemon's clock
}

func newSharedErasure(t *testing.T) *sharedErasure {
	t.Helper()
	x := &sharedErasure{e: sharedv2test.Setup(t)}
	x.e.Serve(t)
	x.e.Mount(t)
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv(dbbackend.EnvPurgeURL, x.e.RoleURL("kypost_purge"))
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	x.purgeFixture = newPurgeFixture(t)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		var req purgeRequest
		if r.URL.Path != "/api/suite/purge-orders" || r.Method != http.MethodPost || id != "kypost" || secret != "a secret" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Errorf("a request %s %s by %q", r.Method, r.URL.Path, id)
		}
		if x.busy {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"database_busy"}`))
			return
		}
		if x.refuse {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"not_erased"}`))
			return
		}
		o := sharedv2test.PurgeOrder{Kind: "org", OrgID: req.OrgID, Issuer: req.Issuer, Subject: req.Subject, Database: req.Database, Cell: "testcell", Nonce: rand.Text(), IssuedAt: time.Now().Unix()}.Covering(string(req.List))
		if req.Subject != "" {
			o.Kind = "member"
		}
		if x.change != nil {
			x.change(&o)
		}
		ed, slh := sharedv2test.Authority().Sign(o.Bytes())
		_ = json.NewEncoder(w).Encode(purgeOrder{Order: o.Bytes(), KeyID: 1, Ed25519: ed, SLHDSA: slh})
	}))
	t.Cleanup(idp.Close)
	settings := sso.NewStore(t.TempDir())
	check(x.orgFixture, settings.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "a secret"}))
	x.daemon = &Eraser{DB: x.db, SSO: settings, Ledger: sso.NewLifecycleStore(x.srv.configDir), Logger: x.srv.logger,
		Audit: func(action, _, target, outcome string, details map[string]any) error {
			x.audited = append(x.audited, fmt.Sprint(action, " ", target, " ", outcome, " ", details))
			return nil
		}}
	return x
}

// erase is one pass of each half, as every minute.
func (x *sharedErasure) erase(ctx context.Context) error {
	x.daemon.Objects, x.daemon.Cells = x.srv.objects, x.srv.cells
	if err := x.srv.runPurges(ctx, time.Now()); err != nil {
		return fmt.Errorf("the runner: %w", err)
	}
	return x.daemon.pass(ctx, time.Now().Add(x.later))
}

func (x *sharedErasure) rows(org string) int64 {
	return x.e.Int(x.t, `SELECT (SELECT count(*) FROM kypost_mail.messages WHERE org_id = $1) + (SELECT count(*) FROM kypost_user_state.scopes WHERE org_id = $1)`, org)
}

func TestSharedMemberErasure(t *testing.T) {
	x := newSharedErasure(t)
	others := x.rows(orgB)
	// One address the member passed to a colleague, and one that came the other way.
	p := passing(t, x.purgeFixture)
	p.pass(t, "moved@example.test", x.other.ID, x.a.ID)
	p.pass(t, "held@example.test", x.a.ID, x.other.ID)
	masked, colleagues := seedMasked(x.orgFixture, x.other), seedMasked(x.orgFixture, x.a)
	maskedRows := func(m orgMember) int64 {
		return x.e.Int(t, `SELECT count(*) FROM kypost_user_state.masked_addresses WHERE scope_id = $1`, m.ID)
	}
	if maskedRows(x.other) != 1 {
		t.Fatal("the member's masked address is not in the table")
	}
	// Provisioning cut short: a primary mailbox and its scope, whose account was never made.
	const early = "early"
	if _, err := x.e.Super.Exec(t.Context(), `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
 SELECT org_id, $2, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, $2, $2, created_at FROM kypost_mail.mailboxes WHERE mailbox_id = $1`, x.other.ID, early); err != nil {
		t.Fatal(err)
	}
	if _, err := x.e.Super.Exec(t.Context(), `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at) VALUES ($1, $2, 'user', 'active', 1)`, orgA, early); err != nil {
		t.Fatal(err)
	}
	// checkMemberErasure leaves each person's forwarding a record of its own.
	for _, m := range []orgMember{x.a, x.other} {
		_, err := x.e.Super.Exec(t.Context(), `INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) SELECT $1, $2, $2 || i, 'add', 'b', $3 FROM generate_series(1, 2500) AS i`, m.OrgID, m.ID, time.Now().Unix())
		check(x.orgFixture, err)
	}
	const audits = `SELECT (SELECT count(*) FROM kypost_ingress.org_block_audit WHERE account = $1) + (SELECT count(*) FROM kypost_ingress.forward_audit WHERE owner = $1)`
	const done = `SELECT count(*) FROM kypost_tenancy.org_purges WHERE done_at IS NOT NULL`
	checkMemberErasure(t, x.purgeFixture, func(ctx context.Context) error {
		if err := x.erase(ctx); err != nil {
			return err
		}
		// The runner is cut off after two batches of the audits. They stay gone, the erasure
		// stays open, and the next pass ends it.
		_, err := x.e.Super.Exec(ctx, `CREATE FUNCTION public.stop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
				IF (SELECT count(*) FROM kypost_ingress.org_block_audit WHERE account = TG_ARGV[0]) <= 500 THEN RAISE EXCEPTION 'cut off'; END IF;
				RETURN NULL; END $$;
			CREATE TRIGGER stop BEFORE DELETE ON kypost_ingress.org_block_audit FOR EACH STATEMENT EXECUTE FUNCTION public.stop('`+x.other.ID+`')`)
		check(x.orgFixture, err)
		if err := x.srv.runPurges(ctx, time.Now()); err == nil || !strings.Contains(err.Error(), "cut off") {
			t.Errorf("a runner cut off: %v", err)
		}
		if left, ended := x.e.Int(t, audits, x.other.ID), x.e.Int(t, done); left != 501 || ended != 0 {
			t.Errorf("after the cut: %d records left, %d erasures done; want 501 and 0", left, ended)
		}
		_, err = x.e.Super.Exec(ctx, `DROP TRIGGER stop ON kypost_ingress.org_block_audit; DROP FUNCTION public.stop()`)
		check(x.orgFixture, err)
		return x.srv.runPurges(ctx, time.Now())
	})
	check(x.orgFixture, x.daemon.pass(t.Context(), time.Now().Add(2*settleTime)))
	if n := x.e.Int(t, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE state = 's3_objects_deleted'`); n != 1 {
		t.Error("the daemon did not finish the member's erasure")
	}
	if gone, kept := x.e.Int(t, audits, x.other.ID), x.e.Int(t, audits, x.a.ID); gone != 0 || kept != 2501 {
		t.Errorf("the ingress audits: %d records of the member, %d of a colleague; want 0 and 2501", gone, kept)
	}
	if x.rows(orgB) != others {
		t.Error("another org's rows changed")
	}
	if n := x.e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes WHERE mailbox_id IN ($1, $2, $3)) + (SELECT count(*) FROM kypost_user_state.scopes WHERE scope_id IN ($1, $2, $3))`, x.other.ID, x.other.extra, early); n != 0 {
		t.Errorf("%d rows of the member are left", n)
	}
	after, err := x.srv.ssoLifecycle.NativeAddresses()
	check(x.orgFixture, err)
	if a := after["moved@example.test"]; a.Mailbox != x.a.ID || a.State != "active" || p.tombstoned(t, "moved@example.test") {
		t.Errorf("the colleague's address: %+v", a)
	}
	if a, ok := after["held@example.test"]; ok || !p.tombstoned(t, "held@example.test") {
		t.Errorf("the member's address: %+v", a)
	}
	if a, ok := after[masked]; ok || !p.tombstoned(t, masked) || maskedRows(x.other) != 0 {
		t.Errorf("the member's masked address: %+v, %d rows", a, maskedRows(x.other))
	}
	if _, err := x.srv.ssoLifecycle.AddNativeAlias(t.Context(), x.srv.stateDir, x.a.ID, masked); err == nil {
		t.Error("the member's masked address was given out again")
	}
	if a := after[colleagues]; a.State != "active" || maskedRows(x.a) != 1 {
		t.Errorf("the colleague's masked address: %+v, %d rows", a, maskedRows(x.a))
	}
}

// TestSharedMailboxThatPassedOnStays: a shared mailbox that ever had another owner goes with
// its organization only, neither with that owner nor with its founder, also once it came back.
func TestSharedMailboxThatPassedOnStays(t *testing.T) {
	x := newSharedErasure(t)
	hx, ctx := handoversOf(x.purgeFixture), t.Context()
	objects, _ := objecttest.NewFake(t, true, "testcell")
	x.srv.objects, x.srv.cells = objects, []string{"testcell"}
	body := objects.BodyPrefix("testcell", orgA, hx.box) + "kept"
	_, err := objects.Write(ctx, body, []byte("sealed"), 0)
	check(x.orgFixture, err)
	hx.members(hx.a.ID)
	hx.deliver("before")

	// grants lets m read the messages with subject, if any, and counts all that m may read.
	grants := func(m orgMember, subject string) int {
		t.Helper()
		a, _, err := x.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
		check(x.orgFixture, err)
		st, err := x.srv.openAssigned(a)
		check(x.orgFixture, err)
		defer st.Close()
		check(x.orgFixture, st.GrantReads(ctx, m.ID, subject))
		n, err := st.ReadGrants(ctx, m.ID)
		check(x.orgFixture, err)
		return n
	}
	// a member's erasure, to its end.
	gone := func(m orgMember) {
		t.Helper()
		if n := grants(m, "before"); n != 1 {
			t.Fatalf("%s may read %d messages, want 1", m.SSOSub, n)
		}
		hx.event("user.erased", m.SSOSub, false)
		check(x.orgFixture, x.erase(ctx))
		check(x.orgFixture, x.srv.runPurges(ctx, time.Now()))
		check(x.orgFixture, x.daemon.pass(ctx, time.Now().Add(2*settleTime)))
		if n := x.e.Int(t, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE state = 's3_objects_deleted' AND subject = $1`, m.SSOSub); n != 1 {
			t.Fatalf("the erasure of %s did not finish", m.SSOSub)
		}
	}
	left := func() string {
		t.Helper()
		var mail, documents, ledger, marks int64
		if err := x.e.Super.QueryRow(ctx, `SELECT (SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = $1),
			(SELECT count(*) FROM kypost_volumes.documents WHERE path LIKE 'mailboxes/' || $1 || '/%'),
			(SELECT count(*) FROM kypost_native_authority.mailboxes WHERE id = $1),
			(SELECT count(*) FROM kypost_native_authority.meta WHERE key LIKE '%:' || $1)`, hx.box).Scan(&mail, &documents, &ledger, &marks); err != nil {
			t.Fatal(err)
		}
		keys, err := objects.List(ctx, objects.BodyPrefix("testcell", orgA, hx.box))
		check(x.orgFixture, err)
		return fmt.Sprintf("mail %t, documents %t, ledger %t, marks %t, objects %d", mail > 0, documents > 0, ledger > 0, marks > 0, len(keys))
	}
	const all = "mail true, documents true, ledger true, marks true, objects 1"

	hx.event("user.deleted", "member-a2", false) // its founder
	hx.owner(hx.a.User, true)
	hx.event("user.updated", "member-a2", true)
	hx.members(hx.other.ID)
	gone(hx.a)
	hx.owner(hx.other.User, true) // back with its founder
	if got := left(); got != all {
		t.Fatalf("after the owner's erasure: %s", got)
	}
	gone(hx.other)
	if got := left(); got != all {
		t.Fatalf("after the founder's erasure: %s", got)
	}
	for _, m := range []orgMember{hx.a, hx.other} {
		if n := grants(m, "none"); n != 0 {
			t.Errorf("%s may still read %d messages", m.SSOSub, n)
		}
	}
	if _, native, err := x.srv.nativeMailboxAssignment(ctx, hx.other.ID, hx.box); native && err == nil {
		t.Error("the mailbox is open without an owner")
	}

	setOrg(t, x.db, orgA, "deleted", false, `{}`)
	check(x.orgFixture, x.erase(ctx))
	check(x.orgFixture, x.srv.runPurges(ctx, time.Now()))
	if got := left(); got != "mail false, documents false, ledger false, marks false, objects 0" || x.rows(orgA) != 0 {
		t.Errorf("after the organization's erasure: %s, %d rows", got, x.rows(orgA))
	}
}

func TestSharedOrgErasure(t *testing.T) {
	x := newSharedErasure(t)
	ctx := t.Context()
	objects, _ := objecttest.NewFake(t, true, "testcell")
	x.srv.objects, x.srv.cells = objects, []string{"testcell"}
	for _, m := range []orgMember{x.a, x.b} {
		id, err := vol.NewObjectID()
		check(x.orgFixture, err)
		_, err = objects.Write(ctx, objects.BodyPrefix("testcell", m.OrgID, m.ID)+id, []byte("sealed"), 0)
		check(x.orgFixture, err)
	}
	waitingFor := func() string {
		w := httptest.NewRecorder()
		x.srv.handlePurgeStatus(w, httptest.NewRequest("GET", "/api/admin/tenancy/purge-status?org="+orgA, nil))
		var status tenancy.PurgeStatus
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &status) != nil {
			t.Fatalf("the status: %d %s", w.Code, w.Body)
		}
		if status.DoneAt != nil {
			return "done"
		}
		return status.WaitingFor
	}
	owner, _ := json.Marshal([]string{x.a.SSOIssuer, x.a.SSOSub})
	for key, value := range map[string]string{"handover:": string(owner), "kept:": sso.MembersOpen, "passed:": `["` + x.other.ID + `",""]`} {
		_, err := x.db.Exec(`INSERT INTO kypost_native_authority.meta (key, value) VALUES (?, ?)`, key+x.a.extra, value)
		check(x.orgFixture, err)
	}
	others, before := x.rows(orgB), x.rows(orgA)
	setOrg(t, x.db, orgA, "deleted", false, `{}`)

	// KyIdentity has no time: that is not a refusal, so the next pass asks again (below).
	x.busy = true
	if err := x.erase(ctx); err == nil || !strings.Contains(err.Error(), "database_busy") || len(x.audited) != 0 {
		t.Fatalf("a busy KyIdentity: %v, audited %q", err, x.audited)
	}
	if err := x.erase(ctx); err == nil {
		t.Fatal("a busy KyIdentity was not asked again")
	}
	x.busy = false
	// Nor is a refusal without its audit entry remembered.
	audit := x.daemon.Audit
	noAudit := func(string, string, string, string, map[string]any) error { return errors.New("no audit") }
	x.refuse, x.daemon.Audit = true, noAudit
	if err := x.erase(ctx); err == nil || !strings.Contains(err.Error(), "no audit") {
		t.Fatalf("a refusal without an audit entry: %v", err)
	}
	x.daemon.Audit = audit

	// Nothing is erased without the role, by another role, without KyIdentity's order, or with
	// one that the database does not take.
	for _, c := range []struct {
		url    string
		refuse bool
		change func(*sharedv2test.PurgeOrder)
		want   string
	}{
		{"", false, nil, dbbackend.ErrNoPurgeURL.Error()},
		{x.e.RoleURL("kypost_system"), false, nil, "not the role kypost_purge"},
		{x.e.RoleURL("kypost_purge"), true, nil, "not_erased"},
		{x.e.RoleURL("kypost_purge"), true, nil, "not_erased"}, // an hour later
		{x.e.RoleURL("kypost_purge"), false, func(o *sharedv2test.PurgeOrder) { o.IssuedAt -= 400 }, "stale"},
		{x.e.RoleURL("kypost_purge"), false, func(o *sharedv2test.PurgeOrder) { o.ListCount++ }, "another list"},
	} {
		t.Setenv(dbbackend.EnvPurgeURL, c.url)
		x.refuse, x.change = c.refuse, c.change
		if err := x.erase(ctx); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("want %q: %v", c.want, err)
		}
		if got := waitingFor(); got != "erasure_order" || x.rows(orgA) != before {
			t.Fatalf("after %q: waits for %q, %d rows of %d", c.want, got, x.rows(orgA), before)
		}
		if c.refuse { // KyIdentity is not asked again within the hour
			x.refuse = false
			if err := x.erase(ctx); err != nil || waitingFor() != "erasure_order" {
				t.Fatalf("after a refusal: %v", err)
			}
			x.later += refusalInterval
		}
	}
	if len(x.audited) != 3 || !strings.HasPrefix(x.audited[0], "tenancy.purge_order org:"+orgA+" failed map[reason:KyIdentity did not sign") {
		t.Fatalf("three reasons, each audited once: %q", x.audited)
	}

	// The order is recorded, but its audit entry failed: nothing goes before there is one.
	x.refuse, x.change = false, nil
	x.daemon.Audit = noAudit
	if err := x.erase(ctx); err == nil || !strings.Contains(err.Error(), "no audit") || x.rows(orgA) != before {
		t.Fatalf("without an audit entry: %v, %d rows of %d", err, x.rows(orgA), before)
	}
	if got := waitingFor(); got != "storage_erasure" {
		t.Fatalf("with the order: waits for %q", got)
	}
	x.daemon.Audit = audit

	// A crash after the rows: the next pass goes on, and needs no second order.
	x.srv.objects = nil
	if err := x.erase(ctx); err == nil {
		t.Fatal("erased without the bucket")
	}
	if len(x.audited) != 5 || !strings.HasPrefix(x.audited[3], "tenancy.purge_order org:"+orgA+" verified map[order:") || !strings.HasPrefix(x.audited[4], "tenancy.purge_rows org:"+orgA+" verified ") {
		t.Fatalf("the order and the rows are not in the audit: %q", x.audited)
	}
	if got := waitingFor(); got != "" || x.rows(orgA) != 0 {
		t.Fatalf("halfway: waits for %q, %d rows", got, x.rows(orgA))
	}
	// The runner looks at the bucket itself, and removes no account that is another org's.
	if err := x.srv.runPurges(ctx, time.Now()); err == nil {
		t.Fatal("the runner went on without the bucket")
	}
	x.srv.objects, x.daemon.Objects, x.refuse = objects, objects, true
	bind := func(org string) { // as deleted and inserted again
		t.Helper()
		_, err := x.e.Super.Exec(ctx, fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role = replica; UPDATE kypost_tenancy.user_orgs SET org_id = '%s' WHERE user_id = '%s'; COMMIT`, org, x.a.ID))
		check(x.orgFixture, err)
	}
	bind(orgB)
	if err := x.srv.runPurges(ctx, time.Now()); err == nil || !strings.Contains(err.Error(), "another org") {
		t.Fatalf("an account of another org: %v", err)
	}
	if _, err := x.srv.users.Get(x.a.ID); err != nil {
		t.Fatalf("the account of another org: %v", err)
	}
	bind(orgA)
	check(x.orgFixture, x.srv.runPurges(ctx, time.Now()))
	if got := waitingFor(); got != "done" {
		t.Fatalf("at the end: waits for %q", got)
	}
	// An object that a write brought after the runner's look goes too, and the backups' date
	// moves with it. The daemon is content only when it finds nothing, an hour after the runner.
	state := func() (state string, due int64) {
		check(x.orgFixture, x.db.QueryRow(`SELECT state, storage_erasure_due_at FROM org_purges WHERE org_id = ?`, orgA).Scan(&state, &due))
		return state, due
	}
	const day = 24 * 60 * 60
	start, audited := time.Now(), len(x.audited)
	pass := func(after time.Duration) {
		t.Helper()
		check(x.orgFixture, x.daemon.pass(ctx, start.Add(after)))
	}
	write := func() {
		t.Helper()
		late, err := vol.NewObjectID()
		check(x.orgFixture, err)
		_, err = objects.Write(ctx, objects.BodyPrefix("testcell", orgA, x.a.ID)+late, []byte("sealed"), 0)
		check(x.orgFixture, err)
	}
	found := func() int {
		t.Helper()
		keys, err := objects.List(ctx, objects.BodyPrefix("testcell", orgA, x.a.ID))
		check(x.orgFixture, err)
		return len(keys)
	}
	_, due := state()
	pass(settleTime - time.Minute)
	if s, d := state(); s != tenancy.RowsRemoved || d != due || len(x.audited) != audited {
		t.Errorf("within the hour: %s, due %d seconds later, audited %q", s, d-due, x.audited[audited:])
	}
	write()
	pass(50 * time.Hour)
	if n := found(); n != 0 || len(x.audited) != audited {
		t.Errorf("%d late objects, audited %q", n, x.audited[audited:])
	}
	if s, d := state(); s != tenancy.RowsRemoved || d != due+3*day {
		t.Errorf("after a late object: %s, due %d seconds later", s, d-due)
	}
	pass(50 * time.Hour)
	if s, d := state(); s != tenancy.ObjectsDeleted || d != due+3*day || !strings.HasPrefix(x.audited[len(x.audited)-1], "tenancy.purge_storage org:"+orgA+" verified ") {
		t.Errorf("after the last look: %s, due %d seconds later, audited %q", s, d-due, x.audited[audited:])
	}
	// Then it looks once a day until the backups have expired.
	pass(51 * time.Hour)
	write()
	pass(52 * time.Hour)
	if s, _ := state(); s != tenancy.ObjectsDeleted || found() != 1 {
		t.Errorf("two looks within a day: %s, %d objects", s, found())
	}
	pass(51*time.Hour + lookInterval)
	if s, d := state(); s != tenancy.ObjectsDeleted || d != due+7*day || found() != 0 {
		t.Errorf("a day later: %s, due %d seconds later, %d objects", s, d-due, found())
	}
	x.assertPurged(t)
	if n := x.e.Int(t, `SELECT count(*) FROM kypost_native_authority.meta WHERE key LIKE '%:' || $1`, x.a.extra); n != 0 {
		t.Errorf("%d marks of a shared mailbox are left in the ledger", n)
	}
	if x.rows(orgB) != others {
		t.Error("another org's rows changed")
	}
	if keys, err := objects.List(ctx, objects.BodyPrefix("testcell", orgB, x.b.ID)); err != nil || len(keys) != 1 {
		t.Errorf("another org's objects: %v %v", keys, err)
	}
	var order string
	check(x.orgFixture, x.db.QueryRow(`SELECT encode(auth_order_hash, 'hex') FROM org_purges WHERE org_id = ?`, orgA).Scan(&order))
	if n := x.e.Int(t, `SELECT count(*) FROM kypost_state.backup_audit WHERE action = 'tenancy.purge' AND details LIKE '%' || $1 || '%'`, order); n != 1 || !strings.Contains(x.audited[len(x.audited)-1], order) {
		t.Errorf("the order's hash is not in the audit: %d, %q", n, x.audited)
	}

	// The last state comes when the backups are gone, by the database's clock.
	if err := x.daemon.pass(ctx, time.Now().Add(60*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "have not expired") {
		t.Errorf("the caller's clock: %v", err)
	}
	// Right before it the daemon looks once more.
	expire := func() {
		t.Helper()
		_, err := x.db.Exec(`UPDATE org_purges SET storage_erasure_due_at = 1`)
		check(x.orgFixture, err)
	}
	expire()
	write()
	pass(60 * 24 * time.Hour)
	if s, d := state(); s != tenancy.ObjectsDeleted || d < 60*day || found() != 0 {
		t.Errorf("an object at the end: %s, due %d, %d objects", s, d, found())
	}
	expire()
	pass(60 * 24 * time.Hour)
	if n := x.e.Int(t, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE state = 'backups_expired'`); n != 1 {
		t.Error("the last state is not recorded")
	}
}

// TestSharedOrgErasureWithLatePeople: a directory event may name somebody of the organization
// for the first time after its erasure was signed. The erasure ends all the same, the signed
// entries stay as they are, and nothing about the person is kept but the revision fence.
func TestSharedOrgErasureWithLatePeople(t *testing.T) {
	const orgC = "1a2b3c4d-0000-4000-8000-00000000000c"
	for _, c := range []struct{ name, org string }{{"with members", orgA}, {"empty", orgC}} {
		t.Run(c.name, func(t *testing.T) {
			x := newSharedErasure(t)
			ctx := t.Context()
			x.srv.objects, _ = objecttest.NewFake(t, true, "testcell")
			x.srv.cells = []string{"testcell"}
			issuer := x.a.SSOIssuer
			revision := 1
			event := func(kind, sub string, active bool) {
				t.Helper()
				revision++
				w := postDirectory(t, x.srv, testSyncKey, kind, fmt.Sprint("ev-", sub, "-", revision), revision, orgUser(sub, c.org, active))
				if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "pending") {
					t.Fatal(kind, sub, w.Code, w.Body)
				}
			}
			// scrubbed: the person is bound and has a revision, and nothing else is known.
			scrubbed := func(sub string) {
				t.Helper()
				d, known, err := x.srv.ssoLifecycle.Directory(issuer, sub)
				check(x.orgFixture, err)
				if !known || d.Resource != nil || d.Active || d.Revision == 0 || subjectOrgRow(t, x.srv, x.db, sub) != c.org {
					t.Errorf("%s: known %v, %+v, org %q", sub, known, d, subjectOrgRow(t, x.srv, x.db, sub))
				}
				var kept int64
				if sub == x.a.SSOSub {
					kept = 1 // the ledger's inactive account, which stays
				}
				if n := x.e.Int(t, `SELECT (SELECT count(*) FROM kypost_native_authority.directory_primary_emails WHERE subject = $1) + (SELECT count(*) FROM kypost_native_authority.accounts WHERE subject = $1) + (SELECT count(*) FROM kypost_volumes.accounts WHERE subject = $1)`, sub); n != kept {
					t.Errorf("%s: %d rows are left", sub, n)
				}
			}
			entries := func() int64 {
				return x.e.Int(t, `SELECT count(*) FROM kypost_tenancy.org_purge_members WHERE org_id = $1`, c.org)
			}
			state := func() (state string, done bool) {
				check(x.orgFixture, x.db.QueryRow(`SELECT state, done_at IS NOT NULL FROM org_purges WHERE org_id = ? AND subject = ''`, c.org).Scan(&state, &done))
				return state, done
			}
			others := x.rows(orgB)
			setOrg(t, x.db, c.org, "deleted", false, `{}`)
			check(x.orgFixture, x.erase(ctx))
			if s, done := state(); s != tenancy.RowsRemoved || done {
				t.Fatalf("after the daemon's pass: %s, done %v", s, done)
			}
			signed := entries()

			event("user.updated", "late", true)
			event("user.deleted", "late-gone", false)
			scrubbed("late")
			// As an event was stored before: with everything that it says.
			event("user.updated", "stored", true)
			people := []string{"late", "late-gone", "stored"}
			if c.org == orgA {
				people = append(people, x.a.SSOSub) // somebody whom the order names
			}
			for _, sub := range people[2:] {
				tag, err := x.e.Super.Exec(ctx, `UPDATE kypost_native_authority.directory SET resource = (SELECT resource FROM kypost_native_authority.directory WHERE subject = $1) WHERE subject = $2`, x.b.SSOSub, sub)
				check(x.orgFixture, err)
				if tag.RowsAffected() != 1 {
					t.Fatal("no directory entry of", sub)
				}
				_, err = x.e.Super.Exec(ctx, `INSERT INTO kypost_native_authority.directory_primary_emails (fold, issuer, subject) VALUES ($2 || '@signin.test', $1, $2)`, issuer, sub)
				check(x.orgFixture, err)
			}

			// Nobody may erase an account without an order that names it.
			check(x.orgFixture, tenancy.BindUser(ctx, x.db, "unsigned", c.org))
			if err := x.srv.runPurges(ctx, time.Now()); !errors.Is(err, errPurgeUnsigned) {
				t.Fatalf("with an account that the order doesn't name: %v", err)
			}
			if _, done := state(); done || userOrgRow(t, x.db, "unsigned") != c.org {
				t.Fatal("the erasure went on with an account that the order doesn't name")
			}
			_, err := x.e.Super.Exec(ctx, `DELETE FROM kypost_tenancy.user_orgs WHERE user_id = 'unsigned'`)
			check(x.orgFixture, err)

			check(x.orgFixture, x.srv.runPurges(ctx, time.Now()))
			if _, done := state(); !done {
				t.Fatal("the erasure doesn't end")
			}
			for _, sub := range people {
				scrubbed(sub)
			}
			// The same after the end.
			event("user.updated", "after", true)
			event("user.updated", "late", true)
			scrubbed("after")
			scrubbed("late")
			check(x.orgFixture, x.srv.runPurges(ctx, time.Now()))
			x.daemon.Objects = x.srv.objects
			check(x.orgFixture, x.daemon.pass(ctx, time.Now().Add(2*settleTime)))
			if s, _ := state(); s != tenancy.ObjectsDeleted {
				t.Errorf("the daemon stopped at %s", s)
			}
			if n := entries(); n != signed {
				t.Errorf("%d signed entries became %d", signed, n)
			}
			if x.rows(orgB) != others {
				t.Error("another org's rows changed")
			}
		})
	}
}
