package tenancy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

func TestSpamReportHostedAuthority(t *testing.T) {
	ctx := t.Context()
	raw := dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	t.Setenv("STATE_DIR", root)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(dbbackend.Check(ctx))
	db, err := Open(root, true)
	check(err)
	defer db.Close()
	st, err := state.New(root)
	check(err)
	defer st.Close()
	accounts, err := volumes.Open(root, true)
	check(err)
	defer accounts.Close()
	for _, id := range []string{"owner", "actor"} {
		check(BindUser(ctx, db, id, "00000000-0000-0000-0000-000000000001"))
		_, err = accounts.Exec("INSERT INTO accounts(id,username,record) VALUES(?,?,?)", id, id, []byte("{}"))
		check(err)
	}
	var api string
	check(db.QueryRow("SELECT current_user").Scan(&api))
	random := make([]byte, 6)
	_, err = rand.Read(random)
	check(err)
	signerURL, err := url.Parse(raw)
	check(err)
	signerURL.User = url.UserPassword(fmt.Sprintf("test_report_signer_%x", random), "receipt-fixture")
	role := signerURL.User.Username()
	_, err = db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD 'receipt-fixture'")
	check(err)
	defer func() {
		_, err := db.Exec("DROP OWNED BY " + role + "; DROP ROLE " + role)
		check(err)
	}()
	setup, err := receipt.SetupSQL(api, role)
	check(err)
	_, err = db.Exec(setup)
	check(err)
	signer, err := receipt.OpenSigner(signerURL.String())
	check(err)
	defer signer.Close()
	p := receipt.Payload{Binding: receipt.Binding{Cell: "a", OwnerID: "owner", MailboxID: "shared", CopyID: "copy"}, Sender: "news@example.org", Recipient: "shared@example.org", Generation: 1, Digest: sha256.Sum256([]byte("a")), Length: 1, DeliveryID: strings.Repeat("1", 48), SourceCell: "a"}
	h, err := signer.Stamp(ctx, []receipt.Payload{p})
	check(err)
	p, err = receipt.Inspect(h[0])
	check(err)
	r := state.ReportRequest{ReportKey: state.ReportKey{Cell: "a", Owner: "owner", Actor: "actor", Mailbox: "shared", Message: 1, Nonce: base64.RawURLEncoding.EncodeToString(p.Nonce[:])}, Multi: true, Header: h[0], CopyID: "copy"}
	run := func(a state.ReportAction, want error) state.ReportState {
		t.Helper()
		got, err := st.Report(ctx, r, a)
		if !errors.Is(err, want) {
			t.Fatalf("action %d: %v want %v", a, err, want)
		}
		return got
	}
	check(SetMailboxMembers(ctx, db, "shared", []string{"actor"}))
	for _, a := range []state.ReportAction{state.ReadReport, state.SubmitReport, state.CancelReport} {
		run(a, state.ReportDenied)
	}
	check(SetReportGrant(ctx, db, "shared", "actor", true))
	// With the report writer holding its last shared lock, neither
	// independent revocation path can commit until that writer exits.
	lock, err := accounts.BeginTx(ctx, nil)
	check(err)
	defer func() { _ = lock.Rollback() }()
	check(state.LockReportCapability(ctx, lock, "shared", "actor", true))
	for _, revoke := range []func(context.Context) error{
		func(c context.Context) error { return SetReportGrant(c, db, "shared", "actor", false) },
		func(c context.Context) error { return SetMailboxMembers(c, db, "shared", nil) },
		func(c context.Context) error { return RemoveUserOrgs(c, db, []string{"actor"}) },
	} {
		blocked, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		err := revoke(blocked)
		timedOut := errors.Is(blocked.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil || !timedOut {
			t.Fatal("revocation crossed active report", err)
		}
	}
	check(lock.Rollback())
	r.JunkFuture = true
	run(state.SubmitReport, state.SharedJunk)
	r.JunkFuture = false
	run(state.SubmitReport, state.ErrDirectFeedback)
	if row := run(state.ReadReport, nil); row.Status != "none" {
		t.Fatal("partial intent after failed attribution")
	}
	d := state.DirectDelivery{ID: p.DeliveryID, Recipient: p.Recipient, Mailbox: "other", Job: "job", UserID: "sender", OrgID: "00000000-0000-0000-0000-000000000001"}
	check(st.RecordDirectAttempt(ctx, d, time.Now().Unix()))
	if row := run(state.SubmitReport, nil); row.Krotri != "done" {
		t.Fatal(row)
	}
	var alias string
	check(accounts.QueryRow("SELECT complaint_alias_id FROM accounts WHERE id='actor'").Scan(&alias))
	if len(alias) != 32 {
		t.Fatal("missing random alias")
	}
	r.Actor = "owner"
	if row := run(state.SubmitReport, nil); row.Krotri != "done" {
		t.Fatal(row)
	}
	r.Actor = "actor"
	check(SetReportGrant(ctx, db, "shared", "actor", false))
	run(state.SubmitReport, state.ReportDenied)
	if run(state.ReadReport, nil).Next != nil {
		t.Error("revoked generation disclosed")
	}
	row := run(state.CancelReport, nil)
	if row.Work.Folder {
		t.Fatal("revoked reversal moved folder")
	}
	check(st.FinishReportMove(ctx, *row.Work, "done"))
	check(SetReportGrant(ctx, db, "shared", "actor", true))
	r.Expected = row.Generation
	run(state.SubmitReport, nil)
	row = run(state.CancelReport, nil)
	if !row.Work.Folder {
		t.Fatal("authorized reversal lost")
	}
	check(SetMailboxMembers(ctx, db, "shared", nil))
	retry := run(state.CancelReport, nil)
	if *row.Work != *retry.Work {
		t.Fatal("pending reversal changed after removal")
	}
	check(st.FinishReportMove(ctx, *retry.Work, "done"))
	row = run(state.CancelReport, nil)
	if row.Work.Folder || row.Generation != retry.Generation+1 {
		t.Fatal("stale move authority")
	}
	if run(state.ReadReport, nil).Next != nil {
		t.Fatal("removed generation disclosed")
	}
	run(state.SubmitReport, state.ReportDenied)
	// A second source uses the durable encrypted path. A rescinded
	// report must still dispatch exactly once with the original alias.
	prior := r
	check(SetMailboxMembers(ctx, db, "shared", []string{"actor"}))
	other, err := receipt.OpenSigner(signerURL.String()) // another receiving server, with its own key
	check(err)
	defer other.Close()
	remote := p
	remote.SourceCell = "b"
	remote.DeliveryID = strings.Repeat("2", 48)
	remote.CopyID = "other"
	wire, err := other.Stamp(ctx, []receipt.Payload{remote})
	check(err)
	remote, err = receipt.Inspect(wire[0])
	check(err)
	r.Header, r.Message, r.Expected, r.CopyID, r.SecretDir = wire[0], 2, 0, remote.CopyID, root
	r.Nonce = base64.RawURLEncoding.EncodeToString(remote.Nonce[:])
	if _, err = st.Report(ctx, r, state.SubmitReport); err == nil {
		t.Fatal("missing provisioned key accepted")
	}
	if row := run(state.ReadReport, nil); row.Status != "none" {
		t.Fatal("partial commit", row)
	}
	check(os.Mkdir(filepath.Join(root, "complaints"), 0700))
	key := fmt.Sprintf(`{"%d":"%s"}`, time.Now().Unix()/(30*86400), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	check(os.WriteFile(filepath.Join(root, "complaints", "intent_input.key"), []byte(key), 0600))
	if row := run(state.SubmitReport, nil); row.Krotri != "in_flight" {
		t.Fatal(row)
	}
	row = run(state.CancelReport, nil)
	check(st.FinishReportMove(ctx, *row.Work, "done"))
	attempts := 0
	send := func(_ context.Context, dest string, c state.Complaint) state.ComplaintOutcome {
		attempts++
		if dest != "b" || c.Delivery != remote.DeliveryID || c.Recipient != remote.Recipient || c.Alias != alias {
			t.Error("wrong frozen complaint")
		}
		return state.ComplaintSuccess
	}
	check(st.DispatchComplaints(ctx, root, send))
	r.Expected = row.Generation
	if row := run(state.SubmitReport, nil); row.Krotri != "done" {
		t.Fatal(row)
	}
	check(st.DispatchComplaints(ctx, root, send))
	if attempts != 1 {
		t.Fatal("duplicate complaint", attempts)
	}
	r = prior
	_, err = db.Exec("SELECT kypost_receipt.revoke_key($1)", p.KeyID)
	check(err)
	r.Actor = "owner"
	run(state.SubmitReport, receipt.ErrInvalid)
	run(state.CancelReport, nil)
	check(SetReportGrant(ctx, db, "second", "actor", true))
	check(PurgeImports(ctx, db, []string{"shared"}))
	check(RemoveUserOrgs(ctx, db, []string{"actor"}))
	if n, err := UserOrgRows(ctx, db, []string{"actor"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := ImportRows(ctx, db, []string{"shared"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
