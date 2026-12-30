package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

// TestFenceRestoredDatabase runs fence-restored-database's work on a hosted cell's database
// as a PostgreSQL restore leaves it: everything of the backup valid and queued. It crashes
// before each step and is repeated. Afterwards nothing of the backup is a credential or will
// be sent, the release waits for KyIdentity, and a marker does not hide a missing fence.
func TestFenceRestoredDatabase(t *testing.T) {
	// Production schema names: the fixture's directories lie below both roots.
	dirs := filepath.Dir(t.TempDir())
	t.Setenv("STATE_DIR", dirs)
	t.Setenv("CONFIG_DIR", dirs)
	dbbackend.FreshDatabaseForTest(t)
	px := newPurgeFixture(t)
	ctx, srv := context.Background(), px.srv
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-staff", 1, orgUser("staff-1", staffOrg, true, "kypost.admin")))
	// A finished purge before the backup: the ledger keeps the person as a tombstone.
	px.purgeOrgA(t, 0)
	mountServerDocuments(t, srv)
	staff, err := srv.users.GetBySSOSub("staff-1")
	if err != nil {
		t.Fatal(err)
	}
	if staff, err = srv.users.ClearMustChangePassword(staff.ID); err != nil {
		t.Fatal(err)
	}
	b := px.b
	if _, err := srv.users.SetPassword(ctx, b.ID, "a password from the backup", false, nil); err != nil {
		t.Fatal(err)
	}
	// Ended once before the backup, and used again since.
	if err := srv.revokeUserDevices(ctx, b.ID, credentialsChanged, nil); err != nil {
		t.Fatal(err)
	}
	mintSessionForTest(srv, b.ID)
	seedDevice(px.orgFixture, b)
	if store, err := srv.userStore(b.ID); err != nil {
		t.Fatal(err)
	} else if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone", UserID: b.ID, Platform: "android", SecretHash: users.HashDeviceSecret("secret")}); err != nil {
		t.Fatal(err)
	}
	seedOrgAgentToken(px.orgFixture, b)
	exec := func(path, kind, query string, args ...any) {
		t.Helper()
		db, err := dbbackend.Open(path, dbbackend.Options{Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(query, err)
		}
	}
	count := func(path, kind, query string) (n int) {
		t.Helper()
		db, err := dbbackend.Open(path, dbbackend.Options{Kind: kind, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(query, err)
		}
		return n
	}
	root := filepath.Join(srv.stateDir, "state.db")
	documents := filepath.Join(srv.stateDir, "volumes.db")
	// The helper also imports key and lock files, which are never documents.
	exec(documents, "volumes", `DELETE FROM documents WHERE path LIKE '%.key' OR path LIKE '%.gate' OR path LIKE '%first-run-password.txt'`)
	member := filepath.Join(srv.stateDir, "users", b.ID, "state.db")
	mail := filepath.Join(srv.stateDir, "users", b.ID, "mailbox", "mailbox.db")
	holding := filepath.Join(srv.stateDir, "receiving", "ingress.db")
	// More phones than one statement notes, in two organisations.
	if _, err := srv.userStore(staff.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{b.ID, staff.ID} {
		exec(filepath.Join(srv.stateDir, "users", id, "state.db"), "state", `INSERT INTO native_devices(device_id,user_id,platform,secret_hash,registered_at,seq) SELECT CAST(? AS TEXT)||g,?,'android','sha256:'||g,'2026-01-01T00:00:00Z',1000+g FROM generate_series(1,1300) g`, id+"-", id)
	}
	exec(root, "state", `INSERT INTO scheduled_sends(id,user_id,mailbox,send_at,status,summary,created_at) VALUES('waiting',?,?,1,'scheduled','{}',1),('sending',?,?,1,'sending','{}',1)`, b.ID, b.ID, b.ID, b.ID)
	exec(root, "state", `INSERT INTO sso_native_flows(state,nonce,code_challenge,keyring_pk_hash,redirect_uri,prefix_leaf,prefix_mid,prefix_agg,created_at,expires_at) VALUES('s','n','c','k','r','','','',1,99999999999999)`)
	exec(mail, "mailbox", `INSERT INTO outbox(id,ciphertext,sent_bytes,sent_reserved) VALUES('job','x',0,0)`)
	exec(mail, "mailbox", `INSERT INTO outbox_deliveries(job,sequence,state) VALUES('job',1,'queued'),('job',2,'submitting'),('job',3,'accepted')`)
	exec(holding, "ingress", `INSERT INTO forward_settings VALUES(?,'d',1,1,1,1,1)`, b.ID)
	exec(holding, "ingress", `INSERT INTO forward_destinations VALUES(?,'d','out@outside.test','a',1,'',0,99999999999)`, b.ID)
	if err := tenancy.SetMailboxMembers(ctx, px.db, b.extra, []string{b.ID}); err != nil {
		t.Fatal(err)
	}
	// A mailbox nobody shares any more, whose junk one account may still report.
	if err := errors.Join(tenancy.SetMailboxMembers(ctx, px.db, b.ID, []string{b.ID}), tenancy.SetReportGrant(ctx, px.db, b.ID, b.ID, true),
		tenancy.SetMailboxMembers(ctx, px.db, b.ID, nil)); err != nil {
		t.Fatal(err)
	}
	pin, revoked := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, spki := range []string{pin, revoked} {
		if _, err := tenancy.AddGateway(ctx, px.db, "mx-1", spki, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tenancy.RevokeGateway(ctx, px.db, "mx-1", revoked, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Expired and never retired: no fence removes it, and it must not hold up the release.
	if _, err := tenancy.AddGateway(ctx, px.db, "mx-2", strings.Repeat("c", 64), time.Now().Add(-tenancy.PinLifetime-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := px.db.Exec(`INSERT INTO org_storage(org_id,seq,used_bytes,ceiling_bytes,expires_at) VALUES(?,7,5,1000,99999999999)`, orgB); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"carddav-auth.json", "carddav-client.json", "imap-config.json", "rules.json"} {
		if err := vol.OpenDocument(filepath.Join(srv.configDir, "users", b.ID, name)).Replace([]byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}

	life := sso.NewLifecycleStore(srv.configDir)
	life.Purged = func() (map[string]bool, error) { return tenancy.PurgedMailboxes(ctx, px.db) }
	secrets := t.TempDir()
	if _, err := cryptutil.LoadOrCreateKey(filepath.Join(secrets, "native-relay.key")); err != nil {
		t.Fatal(err)
	}
	accepted := 0
	database := func() *backup.RestoredDatabase {
		return &backup.RestoredDatabase{ConfigDir: srv.configDir, StateDir: srv.stateDir, SecretDir: secrets, Users: srv.users, Life: life, Accept: func(context.Context) error { accepted++; return nil }}
	}
	alone := func(context.Context) error { return nil }

	// The report: nothing is changed, and it names the access that is removed, as candidates,
	// with the time since when changes are missing.
	mark, err := srv.globalStore.RaiseRestoreMark(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := database()
	report, err := first.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Refusals) != 0 {
		t.Fatal("a database of this version was refused:", report.Refusals)
	}
	if at := report.ChangesMissingSince; at == nil || at.Unix() != mark || !strings.Contains(report.BeforeAddingAgain, "What nobody confirms stays out") {
		t.Errorf("missing since %v, want %d; %q", at, mark, report.BeforeAddingAgain)
	}
	if s := report.Sending; s.Stopped != 1 || s.Uncertain != 1 || s.ScheduledReturned != 1 || s.ScheduledInterrupted != 1 {
		t.Errorf("sending: %+v", s)
	}
	want := []tenancy.RestoredMembers{{Org: orgB, Mailbox: b.extra, Members: []string{b.ID}}, {Org: orgB, Mailbox: b.ID, Members: []string{}, Reporters: []string{b.ID}}}
	slices.SortFunc(want, func(x, y tenancy.RestoredMembers) int { return strings.Compare(x.Mailbox, y.Mailbox) })
	if !reflect.DeepEqual(report.SharedMailboxes, want) {
		t.Errorf("shared mailboxes: %+v, want %+v", report.SharedMailboxes, want)
	}
	if g := report.Gateways; len(g) != 1 || g[0].ID != "mx-1" || g[0].SPKI != pin {
		t.Errorf("gateways: %+v", g)
	}
	if err := sso.RequireNativeRestoreReleased(srv.stateDir); err != nil {
		t.Fatal("the report set the hold:", err)
	}
	if left, err := backup.RestoredLeft(ctx, time.Now().Add(time.Minute)); err != nil || len(left) != 7 {
		t.Fatalf("before the fences the probes saw only %q: %v", left, err)
	}

	// A crash before every step but the first leaves the hold without a marker; the repeat finishes.
	crash := errors.New("crash")
	for _, step := range []string{"hold", "earlier qualification", "earlier release", "epoch", "forwarding", "mailboxes", "phones", "state", "devices", "credentials", "organisations", "tokens", "qualification"} {
		r := database()
		if _, err := r.Inspect(ctx); err != nil {
			t.Fatal(step, err)
		}
		r.BeforeStep = func(name string) error {
			if name == step {
				return crash
			}
			return nil
		}
		if err := r.Fence(ctx, alone); !errors.Is(err, crash) {
			t.Fatalf("%s: no such step: %v", step, err)
		}
		if err := sso.RequireNativeRestoreReleased(srv.stateDir); errors.Is(err, sso.ErrNativeRestoreHold) == (step == "hold") {
			t.Fatalf("%s: hold after a crash: %v", step, err)
		}
		if _, err := life.CheckNativeRestoreQualification(t.Context(), srv.stateDir); err == nil {
			t.Fatalf("%s: qualified after a crash", step)
		}
	}
	// Another process ends the run whenever it is seen: before the hold, right after it, and
	// before the marker.
	for seen := 1; seen <= 3; seen++ {
		other, asked := database(), 0
		if _, err := other.Inspect(ctx); err != nil {
			t.Fatal(err)
		}
		if err := other.Fence(ctx, func(context.Context) error {
			if asked++; asked == seen {
				return crash
			}
			return nil
		}); !errors.Is(err, crash) {
			t.Fatalf("fenced beside another process (%d): %v", seen, err)
		}
		if _, err := life.CheckNativeRestoreQualification(t.Context(), srv.stateDir); err == nil {
			t.Fatalf("qualified beside another process (%d)", seen)
		}
	}
	if accepted != 0 {
		t.Fatal("servers may start on a database that is not fenced")
	}
	r := database()
	if _, err := r.Inspect(ctx); err != nil {
		t.Fatal(err)
	}
	r.Accept = func(context.Context) error {
		_, err := life.CheckNativeRestoreQualification(t.Context(), srv.stateDir)
		accepted++
		return err
	}
	if err := r.Fence(ctx, alone); err != nil || accepted != 1 {
		t.Fatal(accepted, err)
	}
	q, err := life.CheckNativeRestoreQualification(t.Context(), srv.stateDir)
	if err != nil {
		t.Fatal("not qualified:", err)
	}
	// No phone is listed, and the next start lists whatever pairs again meanwhile.
	tx, err := dbbackend.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var phones, accounts int
	err = tx.QueryRow(`SELECT (SELECT count(*) FROM kypost_catalog.devices), (SELECT count(*) FROM kypost_catalog.stores WHERE kind = 'state' AND path LIKE '%/users/%' AND schema NOT IN (SELECT schema FROM kypost_catalog.devices_unlisted WHERE until > now() AND NOT failed))`).Scan(&phones, &accounts)
	if _ = tx.Rollback(); err != nil || phones != 0 || accounts != 0 {
		t.Fatalf("after the fences %d phones and %d accounts are listed (%v)", phones, accounts, err)
	}

	for _, c := range []struct {
		path, kind, query string
		want              int
	}{
		{root, "state", `SELECT count(*) FROM sessions`, 0},
		{root, "state", `SELECT count(*) FROM agent_tokens`, 0},
		{root, "state", `SELECT count(*) FROM sso_native_flows`, 0},
		{root, "state", `SELECT count(*) FROM scheduled_sends WHERE status='returning'`, 1},
		{root, "state", `SELECT count(*) FROM scheduled_sends WHERE status='uncertain'`, 1},
		{member, "state", `SELECT count(*) FROM native_devices`, 0},
		{root, "state", `SELECT count(*) FROM revoked_native_devices WHERE sign_in_again = 1 AND row_live = 0 AND user_id = '` + b.ID + `'`, 1301},
		{root, "state", `SELECT count(*) FROM revoked_native_devices WHERE sign_in_again = 1 AND row_live = 0 AND user_id = '` + staff.ID + `'`, 1300},
		{mail, "mailbox", `SELECT count(*) FROM outbox_deliveries WHERE state='quarantined'`, 1},
		{mail, "mailbox", `SELECT count(*) FROM outbox_deliveries WHERE state IN ('submitting','accepted')`, 2},
		{mail, "mailbox", `SELECT count(*) FROM messages WHERE raw IS NOT NULL`, 0},
		{holding, "ingress", `SELECT count(*) FROM forward_settings WHERE enabled<>0`, 0},
		{holding, "ingress", `SELECT count(*) FROM forward_destinations WHERE verified_until<>0`, 0},
		{documents, "volumes", `SELECT count(*) FROM documents WHERE path LIKE 'users/` + b.ID + `/%' AND path NOT LIKE '%/rules.json' AND root='config'`, 0},
		{documents, "volumes", `SELECT count(*) FROM documents WHERE path='users/` + b.ID + `/rules.json' AND root='config'`, 1},
		{filepath.Join(srv.stateDir, tenancy.File), "tenancy", `SELECT count(*) FROM orgs`, 0},
		{filepath.Join(srv.stateDir, tenancy.File), "tenancy", `SELECT count(*) FROM receiving_gateways WHERE revoked_at IS NULL AND id='mx-1'`, 0},
		{filepath.Join(srv.stateDir, tenancy.File), "tenancy", `SELECT count(*) FROM receiving_gateways WHERE revoked_at IS NOT NULL`, 1},
		{filepath.Join(srv.stateDir, tenancy.File), "tenancy", `SELECT (SELECT count(*) FROM mailbox_members)+(SELECT count(*) FROM mailbox_report_grants)`, 0},
		{filepath.Join(srv.stateDir, tenancy.File), "tenancy", `SELECT count(*) FROM org_storage WHERE seq > 1700000000000 AND ceiling_bytes=0 AND expires_at=0 AND used_bytes=5`, 1},
	} {
		if n := count(c.path, c.kind, c.query); n != c.want {
			t.Errorf("%s: %d, want %d", c.query, n, c.want)
		}
	}
	if u, err := srv.users.Get(b.ID); err != nil || u.PasswordHash != "" || !u.Active || u.LoginSalt == "" {
		t.Errorf("account after the fences: active %v, hash kept %v, salt kept %v, %v", u.Active, u.PasswordHash != "", u.LoginSalt != "", err)
	}
	for _, sub := range []string{"member-b", "staff-1"} {
		if d, ok, err := life.Directory("https://idp.example", sub); err != nil || !ok || d.RevokedBefore < q.CreatedAt.Unix() {
			t.Errorf("%s: ID tokens from before the restore stay valid: %+v %v", sub, d.RevokedBefore, err)
		}
	}
	// A removed pin can be enrolled again, a revoked one cannot.
	if _, err := tenancy.AddGateway(ctx, px.db, "mx-1", revoked, time.Now()); !errors.Is(err, tenancy.ErrGatewayKeyUsed) {
		t.Error("a revoked key was pinned again:", err)
	}
	if _, err := tenancy.AddGateway(ctx, px.db, "mx-1", pin, time.Now()); err != nil {
		t.Error("a removed key cannot be pinned again:", err)
	}

	// The release: first KyIdentity, then the data itself.
	t.Setenv("KYPOST_NATIVE_RESTORE_RELEASE", "true")
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	release := func() string {
		w := px.staffCall(staff, http.MethodPost, "/api/admin/native-recovery/release", `{}`, "")
		if w.Code != http.StatusConflict {
			t.Fatalf("release: %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	if got := release(); !strings.Contains(got, "KyIdentity has not been read in full since this restore") {
		t.Fatal("release before KyIdentity:", got)
	}
	idp.set(0, listed(orgA, suitedir.OrgDeleted, 5), listed(orgB, suitedir.OrgActive, 6))
	if err := srv.restoreReads(ctx, q.Epoch, new(erasedPosition), time.Now()); err != nil {
		t.Fatal(err)
	}
	exec(member, "state", `INSERT INTO native_devices(device_id,registered_at,user_id,seq) VALUES('unfenced','2020-01-01T00:00:00Z',?,1)`, b.ID)
	if got := release(); !strings.Contains(got, "1 paired devices from before the restore") {
		t.Fatal("release with a device the fence missed:", got)
	}
	exec(member, "state", `DELETE FROM native_devices`)
	if _, err := tenancy.AddGateway(ctx, px.db, "mx-3", strings.Repeat("d", 64), q.CreatedAt.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := release(); !strings.Contains(got, "1 receiving gateways from before the restore") {
		t.Fatal("release with a valid pin the fence missed:", got)
	}
	if err := tenancy.RetireGateway(ctx, px.db, "mx-3", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Only a password or an authenticator that is on was there before: anybody may stage one
	// while the hold stands, and the release still works.
	for name, set := range map[string]func() error{
		"password": func() error {
			_, err := srv.users.SetPassword(ctx, b.ID, "a password from the backup", false, nil)
			return err
		},
		"authenticator": func() error {
			_, err := srv.users.EnableTOTP(b.ID, "sealed", time.Now().UTC().Format(time.RFC3339), nil)
			return err
		},
	} {
		if _, err := srv.users.SetPendingTOTPSecret(b.ID, "sealed"); err != nil {
			t.Fatal(err)
		}
		if err := set(); err != nil {
			t.Fatal(name, err)
		}
		if got := release(); !strings.Contains(got, "1 local passwords from before the restore") {
			t.Errorf("release with an old %s: %s", name, got)
		}
		if err := srv.users.ClearRestoredCredentials(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// The hold ends the sessions of people with a mailbox; staff have none and sign in.
	if w := px.staffCall(staff, http.MethodPost, "/api/mfa/totp/setup", "", ""); w.Code != http.StatusOK {
		t.Fatalf("staging an authenticator: %d %s", w.Code, w.Body)
	}
	if u, err := srv.users.Get(staff.ID); err != nil || u.TOTPSecretEnc == "" || u.TOTPEnabled {
		t.Fatalf("staged authenticator: %+v %v", u, err)
	}
	if got := release(); strings.Contains(got, "from before the restore") || strings.Contains(got, "KyIdentity has not been read") {
		t.Fatal("release still refused by the restore's gates:", got)
	}
	if _, err := srv.users.Get(px.a.ID); !errors.Is(err, users.ErrNotFound) {
		t.Error("a purged account came back:", err)
	}

	// Anything this version does not know refuses the whole run.
	exec(root, "state", `CREATE TABLE from_a_newer_version(id BIGINT)`)
	if report, err = database().Inspect(ctx); err != nil || len(report.Refusals) != 1 || !strings.HasSuffix(report.Refusals[0], ".from_a_newer_version") {
		t.Errorf("unknown table: %q %v", report.Refusals, err)
	}
	exec(root, "state", `DROP TABLE from_a_newer_version`)
	exec(root, "state", `INSERT INTO meta(key,value) VALUES('tick:from_a_newer_version','1')`)
	if report, err = database().Inspect(ctx); err != nil || !slices.Equal(report.Refusals, []string{"unknown setting tick:from_a_newer_version"}) {
		t.Errorf("unknown setting: %q %v", report.Refusals, err)
	}
	exec(root, "state", `DELETE FROM meta WHERE key LIKE 'tick:%'`)
	exec(documents, "volumes", `UPDATE doc_keys SET wrapped='damaged' WHERE org_id=?`, orgB)
	if report, err = database().Inspect(ctx); err != nil || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0], "documents.key does not open") {
		t.Errorf("a key that does not open: %q %v", report.Refusals, err)
	}
}

// TestHostedRestoreToMailAgain takes a hosted cell from a PostgreSQL restore to mail received
// and sent: what was sent, ended or removed after the backup stays so, the hold stands until
// KyIdentity has answered, and the released cell works again. With KYPOST_TEST_PGBACKREST it
// is a real pgBackRest restore.
func TestHostedRestoreToMailAgain(t *testing.T) {
	dirs := filepath.Dir(t.TempDir())
	t.Setenv("STATE_DIR", dirs)
	t.Setenv("CONFIG_DIR", dirs)
	t.Setenv("KYPOST_NATIVE_RESTORE_RELEASE", "true")
	t.Setenv("KYPOST_NATIVE_RECEIVER", "")
	dbbackend.FreshDatabaseForTest(t)
	fx, _, staff := staffFixture(t)
	ctx, old := context.Background(), fx.srv
	secrets := config.SecretDir()
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(old.configDir, "native-relay.json"), filepath.Join(secrets, "native-relay.key"),
		mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "relay.test", Port: 465, Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	mountServerDocuments(t, old)
	documents, err := dbbackend.Open(filepath.Join(old.stateDir, "volumes.db"), dbbackend.Options{Kind: "volumes"})
	if err != nil {
		t.Fatal(err)
	}
	defer documents.Close()
	if _, err := documents.Exec(`DELETE FROM documents WHERE path LIKE '%.key' OR path LIKE '%.gate' OR path LIKE '%first-run-password.txt'`); err != nil {
		t.Fatal(err)
	}
	var sent []string
	mailmsg.SetRelayTransportForTest(func(_ string, to []string, wire []byte) (string, error) {
		sent = append(sent, strings.Join(to, ",")+" "+string(wire))
		return "", nil
	})
	t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })

	identity, err := pgpmailtest.GenerateIdentity("Member B", "member-b@example.test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := old.users.SetPGPIdentityClientProtected(fx.b.ID, identity.Fingerprint, identity.KeyID, identity.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := mailmsg.Message{From: "member-b@example.test", To: []string{"friend@outside.test"}, Subject: "queued", Body: "queued before the backup"}.Build()
	job := mailbox.OutboundJob{From: "member-b@example.test", NativeSendEpoch: b.NativeSendEpoch, PGPRevision: b.PGPRevision, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"friend@outside.test"}, Raw: wire}}, Sent: wire}
	queued := newID(fx)
	if err := old.nativeOutbound().Queue(ctx, b.ID, queued, job); err != nil {
		t.Fatal(err)
	}
	seedDevice(fx, fx.b)
	fx.message(fx.b)
	// The mail worker ran before the backup too: it writes documents that no handler does.
	poller, err := processor.New(config.Default(), old.logger, old.globalStore, old.users, old.stateDir, old.configDir, &health.Service{},
		classifier.NewHTTPClient("http://127.0.0.1:1", "", "", "", time.Second), nil) // nothing listens there
	if err != nil {
		t.Fatal(err)
	}
	poller.EnableNativeMail()
	poller.TriggerNow()
	var sealed int
	if err := documents.QueryRow(`SELECT count(*) FROM documents WHERE path LIKE '%/sealed-backlog-%'`).Scan(&sealed); err != nil || sealed == 0 {
		t.Fatal("the mail worker encrypted no stored message:", err)
	}

	bucket, _ := objecttest.NewFake(t, true, "test-1")
	// mark raises the restore mark as a running server does and reports a database behind it.
	mark := func(st *state.Store) (behind bool) {
		t.Helper()
		id, _, err := st.RestoreMark(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var seen int64
		if id != "" {
			if seen, err = bucket.RestoreMark(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		mark, err := st.RaiseRestoreMark(ctx, seen, -time.Hour)
		if err == nil {
			id, _, err = st.RestoreMark(ctx)
		}
		if err == nil && mark > seen {
			err = bucket.SetRestoreMark(ctx, id, mark)
		}
		if err != nil {
			t.Fatal(err)
		}
		return mark < seen
	}
	if mark(old.globalStore) {
		t.Fatal("behind before any backup")
	}
	restore := dbbackend.BackupForTest(t)
	if mark(old.globalStore) {
		t.Fatal("behind after the backup")
	}
	if err := old.nativeOutbound().Recover(ctx, b.ID, queued); err != nil || len(sent) != 1 {
		t.Fatalf("the queued mail before the restore: sent %d: %v", len(sent), err)
	}
	restore()

	// A new process on the restored database.
	srv := replicaOf(t, old)
	fx.srv = srv
	withAuditLog(t, srv)
	srv.EnableNativeMail()
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := srv.nativeDomains.Read()
		return []string{d.RecordValue()}, err
	})
	srv.useTenancy(old.tenancy, staffOrg)
	restored := &backup.RestoredDatabase{ConfigDir: srv.configDir, StateDir: srv.stateDir, SecretDir: secrets, Users: srv.users, Life: srv.ssoLifecycle, Accept: func(ctx context.Context) error {
		id, _, err := srv.globalStore.RestoreMark(ctx)
		if err != nil {
			return err
		}
		seen, err := bucket.RestoreMark(ctx, id)
		if err != nil {
			return err
		}
		_, err = srv.globalStore.AcceptRestoreMark(ctx, seen)
		return err
	}}
	if !mark(srv.globalStore) {
		t.Fatal("the restored database passes for a current one")
	}
	// Servers that start beside the run and want to send the restored queue: one comes and
	// goes while the command waits for other sessions, which that wait cannot notice, and one
	// starts during the inspection and stays. Neither may send.
	tried := make(chan struct{}, 1)
	server := func(ctx context.Context) {
		worker.Run(ctx, srv.globalStore, worker.RoleMailRuntime, worker.Options{Retry: 20 * time.Millisecond}, []worker.Job{{Run: func(ctx context.Context) {
			_ = srv.nativeOutbound().Recover(ctx, b.ID, queued)
			tried <- struct{}{}
			<-ctx.Done()
		}}})
	}
	brief := func() {
		short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		defer stop()
		server(short)
	}
	staying, stop := context.WithCancel(ctx)
	defer stop()
	var once sync.Once
	var stopped sync.WaitGroup
	if err := restored.Run(ctx, srv.globalStore, func(context.Context) error { once.Do(brief); return nil }, func(report *backup.RestoreReport) error {
		if len(report.Refusals) != 0 || report.Sending.Stopped != 1 {
			return fmt.Errorf("report: %+v", report)
		}
		stopped.Go(func() { server(staying) })
		time.Sleep(300 * time.Millisecond)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if mark(srv.globalStore) {
		t.Fatal("still behind after the fences")
	}
	select {
	case <-tried: // only now, held
	case <-time.After(10 * time.Second):
		t.Fatal("the server never got its role")
	}
	stop()
	stopped.Wait()
	if err := srv.nativeOutbound().Recover(ctx, b.ID, queued); len(sent) != 1 {
		t.Fatalf("the restore sent a mail again: %v", err)
	}

	// KyIdentity answers, a staff administrator recovers and releases.
	idp := newOrgsIdP(t)
	idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6))
	post := func(step, body string) *httptest.ResponseRecorder {
		t.Helper()
		return fx.staffCall(staff, http.MethodPost, "/api/admin/native-recovery/"+step, body, "")
	}
	if w := post("release", `{}`); w.Code != http.StatusConflict {
		t.Fatalf("released before KyIdentity answered: %d %s", w.Code, w.Body)
	}
	q, err := srv.ssoLifecycle.CheckNativeRestoreQualification(t.Context(), srv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	settings := srv.ssoStore.Load()
	pointAtOrgs(t, srv, idp, "suite-secret")
	if err := errors.Join(srv.restoreReads(ctx, q.Epoch, new(erasedPosition), time.Now()), srv.ssoStore.Save(settings)); err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256([]byte(testSyncKey))
	w := post("challenge", `{"systemId":"paired-system","keyFingerprint":"`+hex.EncodeToString(fingerprint[:])+`"}`)
	var answer struct{ Run *sso.NativeRecoveryRunRequest }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer.Run == nil {
		t.Fatal("challenge", w.Code, w.Body)
	}
	run := *answer.Run
	kid := &recoverySigner{t: t, issuer: settings.IssuerURL, next: 100, people: map[string]map[string]any{}}
	for _, id := range run.Requests[0].Subjects {
		u, err := srv.users.GetBySSOSub(id)
		if err != nil {
			t.Fatal(id, err)
		}
		if id == "staff-1" {
			kid.people[id] = orgUser(id, u.OrgID, true, "kypost.admin")
		} else {
			kid.people[id] = orgUser(id, u.OrgID, true)
		}
	}
	send := func(step string, code int, body any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		if w := post(step, string(raw)); w.Code != code {
			t.Fatal(step, w.Code, w.Body)
		}
	}
	send("part", http.StatusOK, kid.part(run.Requests[0]))
	send("repair", http.StatusAccepted, map[string]any{})
	srv.repairRecoveryRun(ctx)
	send("release", http.StatusOK, map[string]any{"statement": kid.statement(run.Nonce, true, nil)})
	if err := sso.RequireNativeRestoreReleased(srv.stateDir); err != nil {
		t.Fatal(err)
	}

	// Mail is received and sent again, and the storage report's numbers continue.
	for _, org := range []string{orgA, orgB} {
		seq, last, err := tenancy.NextStorageSeq(ctx, srv.tenancy, org)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.SetGrant(ctx, srv.tenancy, org, seq, tenancy.Grant{Admitted: last.Admitted, Ceiling: 1 << 30, Expires: time.Now().Add(time.Hour), PoolBytes: 1 << 40}); err != nil {
			t.Fatal(err)
		}
	}
	holding, err := ingress.Open(filepath.Join(srv.stateDir, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer holding.Close()
	a, _, err := srv.nativeMailAssignment(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(srv.userStateDir(b.ID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	for _, err := range []error{
		holding.SetRoute(ctx, ingress.Route{Address: "member-b@example.test", Issuer: a.Owner.Issuer, Subject: a.Owner.Subject, Mailbox: b.ID, Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}),
		holding.Bind(ctx, purgeGateway, "after", "friend@outside.test", "member-b@example.test"),
		holding.Accept(ctx, purgeGateway, "after", "friend@outside.test", strings.NewReader("From: friend@outside.test\r\nTo: member-b@example.test\r\nSubject: after\r\n\r\nreceived after the restore")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	d, err := holding.Get(ctx, purgeGateway, "after")
	if err != nil {
		t.Fatal(err)
	}
	if err := holding.ImportMailbox(ctx, d, "INBOX", box); err != nil {
		t.Fatal(err)
	}
	as := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, r, b.ID)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, r)
		return w
	}
	if w := as(http.MethodGet, "/api/inbox?mailbox=INBOX", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "received after the restore") {
		t.Fatal("inbox", w.Code, w.Body)
	}
	if w := as(http.MethodPost, "/api/mail/send", `{"to":"member-a@example.test","subject":"gone","body":"gone"}`); w.Code != http.StatusConflict || len(sent) != 1 {
		t.Fatalf("send to an account that is gone: %d %s: %q", w.Code, w.Body, sent)
	}
	setOrg(t, srv.tenancy, orgB, suitedir.OrgActive, true, `{}`) // paid, so it may send outside
	if w := as(http.MethodPost, "/api/mail/send", `{"to":"friend@outside.test","subject":"sent after the restore","body":"again"}`); w.Code != http.StatusOK || len(sent) != 2 || !strings.Contains(sent[1], "Subject: sent after the restore") {
		t.Fatalf("send %d %s: %q", w.Code, w.Body, sent)
	}
}
