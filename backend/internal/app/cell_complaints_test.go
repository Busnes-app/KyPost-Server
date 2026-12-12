package app

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func complaintCell(t *testing.T) (complaintTransport, *sql.DB, string) {
	t.Helper()
	root := t.TempDir()
	st, err := state.New(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	path := filepath.Join(root, "state.db")
	var db *sql.DB
	if dbbackend.Postgres() {
		schema, _, e := dbbackend.SchemaName(path)
		if e != nil {
			t.Fatal(e)
		}
		db, err = dbbackend.Pool(schema, false)
	} else {
		db, err = dbbackend.OpenSQLiteFile(path, "mode=rw")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := receivingCertificate(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return complaintTransport{st, cert}, db, spkiPin(leaf.RawSubjectPublicKeyInfo)
}

func TestSpamReportMTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	// Each independent database maps its peer to the one allocated testable code.
	client, src, clientPin := complaintCell(t)
	server, dst, serverPin := complaintCell(t)
	hs := httptest.NewUnstartedServer(server)
	hs.TLS = server.serverTLS()
	hs.StartTLS()
	defer hs.Close()
	if !hs.TLS.SessionTicketsDisabled {
		t.Fatal("ticket resumption enabled")
	}
	const insert = "INSERT INTO peer_complaint_pins VALUES('a',?,?)"
	if _, err := src.Exec(insert, hs.Listener.Addr().String(), serverPin); err != nil {
		t.Fatal(err)
	}
	input := state.Complaint{Delivery: strings.Repeat("b", 48), Recipient: "alice@example.test", Alias: strings.Repeat("c", 32)}
	d := state.DirectDelivery{ID: input.Delivery, Recipient: input.Recipient, Mailbox: "box", Job: "job", UserID: "sender", OrgID: "org"}
	if err := server.store.RecordDirectAttempt(ctx, d, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := client.send(ctx, "a", input); err == nil {
		t.Fatal("unregistered client accepted")
	}
	if _, err := dst.Exec(insert, "127.0.0.1:1", clientPin); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := client.send(ctx, "a", input); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := dst.QueryRow("SELECT count(*) FROM ses_events WHERE complaint_principal=?", "a:"+input.Alias).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := src.Exec("UPDATE peer_complaint_pins SET spki=?", clientPin); err != nil {
		t.Fatal(err)
	}
	if err := client.send(ctx, "a", input); err == nil {
		t.Fatal("old server pin reused")
	}
	if _, err := src.Exec("UPDATE peer_complaint_pins SET spki=?", serverPin); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Exec("DELETE FROM peer_complaint_pins"); err != nil {
		t.Fatal(err)
	}
	if err := client.send(ctx, "a", input); err == nil {
		t.Fatal("old client pin reused")
	}
}

func TestSpamReportJunkIdentity(t *testing.T) {
	r, owners := receivingFixtureWithLimit(t, 5<<20, "", "")
	a := assignment(t, r, owners[0])
	cell, db, _ := complaintCell(t)
	r.policy = cell.store
	const from = "news@example.org"
	if _, err := db.Exec("INSERT INTO junk_senders VALUES(?,?,?)", a.UserID(), from, "entry"); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	auth := ingress.Authentication{From: from, Sender: from, DKIM: []string{"example.org"}}
	for _, pass := range []bool{false, true} {
		auth.SPF = pass
		p := r.receiptProvenance(ctx, []byte("From: news@example.org\r\n\r\n"), auth, "")
		got, err := r.junkAtArrival(ctx, a, p.Sender)
		if err != nil || got != pass {
			t.Fatal(pass, got, err)
		}
	}
}
