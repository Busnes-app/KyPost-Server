package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func checkedReceipt(t *testing.T, raw []byte, delivery, mailboxID string) string {
	t.Helper()
	header, body, split := bytes.Cut(raw, []byte("\r\n"))
	if !split || !receipt.ContentMatches(string(header), receipt.CopyID(receivingGateway, delivery, mailboxID), body) {
		t.Fatal("stamp fails the immutable copy or content binding")
	}
	return string(header)
}

func TestReceivingReceiptFanoutAndLargeMIME(t *testing.T) {
	r, owners := receivingFixtureWithLimit(t, receipt.MaxMessage, "", "")
	ctx := t.Context()
	const delivery = "stamped-copy"
	for _, recipient := range []string{"one@example.test", "two@example.test"} {
		if err := r.bind(ctx, delivery, tlsSender, recipient); err != nil {
			t.Fatal(err)
		}
	}
	clean := []byte("From: sender@outside.test\r\nSubject: " + strings.Repeat("x", (128<<10)-512) + "\r\n\r\n")
	forged := []byte("x-KyPost-Receipt: forged\r\n folded\r\nX-KyPost-Receipt: duplicate\r\n\tcontinuation\r\n")
	clean = append(clean, bytes.Repeat([]byte("x"), receipt.MaxMessage-len(forged)-len(clean))...)
	incoming := append(append([]byte{}, forged...), clean...)
	if err := r.accept(ctx, delivery, tlsSender, bytes.NewReader(incoming), "192.0.2.1", "mx.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := r.importDelivery(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	if err := r.accept(ctx, delivery, tlsSender, bytes.NewReader(incoming)); err != nil {
		t.Fatal("exact provider bytes must replay after stripping", err)
	}
	var prior string
	for _, u := range owners {
		a := assignment(t, r, u)
		dir := filepath.Join(a.Dir(r.stateDir), "mailbox")
		store, err := mailbox.OpenExisting(dir, a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		got, err := store.Raw(ctx, "INBOX", 1)
		_ = store.Close()
		if err != nil || !bytes.Equal(receipt.Strip(got), clean) {
			t.Fatal("receiving altered the pre-receipt MIME", err)
		}
		header := checkedReceipt(t, got, delivery, a.Owner.Mailbox)
		if header == prior || bytes.Contains(got, forged) {
			t.Fatal("copy reused a receipt or retained inbound receipt bytes")
		}
		binding := receipt.Binding{
			Cell: "install", OwnerID: a.UserID(), MailboxID: a.Owner.Mailbox,
			CopyID: receipt.CopyID(receivingGateway, delivery, a.Owner.Mailbox),
		}
		p, err := receipt.VerifyLocal(filepath.Join(r.stateDir, "receiving", "receipt-signer"), header, binding)
		if err != nil || p.Digest != sha256.Sum256(clean) || p.Length != uint64(len(clean)) {
			t.Fatalf("local receipt failed verification for the delivered copy: %v", err)
		}
		prior = header
		var db *sql.DB
		path := filepath.Join(dir, "mailbox.db")
		if dbbackend.Postgres() {
			schema, _, err := dbbackend.SchemaName(path)
			if err != nil {
				t.Fatal(err)
			}
			db, err = dbbackend.Pool(schema, true)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			db, err = dbbackend.OpenSQLiteFile(path, "mode=ro")
			if err != nil {
				t.Fatal(err)
			}
		}
		var storedID string
		err = db.QueryRowContext(ctx, "SELECT copy_id FROM messages WHERE id=1").Scan(&storedID)
		_ = db.Close()
		if err != nil || storedID != receipt.CopyID(receivingGateway, delivery, a.Owner.Mailbox) {
			t.Fatalf("missing stored immutable copy ID: %q %v", storedID, err)
		}
	}
}

func TestReceivingReceiptReplaysLegacyUnstampedObligation(t *testing.T) {
	r, owners := receivingFixtureWithLimit(t, 5<<20, "", "")
	ctx := t.Context()
	const delivery = "pre-receipt-obligation"
	for _, recipient := range []string{"one@example.test", "two@example.test"} {
		if err := r.bind(ctx, delivery, tlsSender, recipient); err != nil {
			t.Fatal(err)
		}
	}
	clean := []byte("From: sender@outside.test\r\nSubject: before upgrade\r\n\r\nlegacy body\r\n")
	legacy := append([]byte("X-KyPost-Receipt: inbound\r\n folded\r\n"), clean...)
	if err := r.holding.Accept(ctx, receivingGateway, delivery, tlsSender, bytes.NewReader(legacy)); err != nil {
		t.Fatal(err)
	}
	open := func(i int) *mailbox.Store {
		t.Helper()
		a := assignment(t, r, owners[i])
		store, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	first, second := open(0), open(1)
	oldID, err := first.Import(ctx, mailbox.Receipt{
		Gateway: receivingGateway, Delivery: delivery, Sender: tlsSender,
		Recipients: []mailbox.Recipient{{Address: "one@example.test", Generation: 1}},
	}, bytes.NewReader(legacy))
	if err != nil {
		t.Fatal(err)
	}
	// The old process committed only the first mailbox and left the
	// accepted delivery pending in ingress.
	if err := r.importDelivery(ctx, delivery); err != nil {
		t.Fatal("upgraded importer could not finish the legacy obligation", err)
	}
	d, err := r.holding.Get(ctx, receivingGateway, delivery)
	if err != nil || d.State != "archived" || d.Disposition != "imported" {
		t.Fatalf("legacy obligation was not settled: %q %q %v", d.State, d.Disposition, err)
	}
	for _, tc := range []struct {
		store *mailbox.Store
		id    int64
		raw   []byte
	}{{first, oldID, legacy}, {second, 1, clean}} {
		rows, err := tc.store.List(ctx, "INBOX", 0, 10)
		if err != nil || len(rows) != 1 || rows[0].ID != tc.id {
			t.Fatalf("upgrade duplicated or replaced the mailbox copy: %+v %v", rows, err)
		}
		got, err := tc.store.Raw(ctx, "INBOX", tc.id)
		if err != nil || !bytes.Equal(got, tc.raw) {
			t.Fatalf("unexpected MIME after legacy replay: %v", err)
		}
	}
}

func TestReceivingReceiptProvenance(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &receivingRuntime{hostedLookupTXT: func(_ context.Context, _ string) ([]string, error) {
		return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)}, nil
	}}
	delivery := strings.Repeat("a1", 24)
	auth := ingress.Authentication{Sender: "sender@example.test", From: "sender@example.test", SPF: true, DKIM: []string{"example.test"}}
	for _, tc := range []struct {
		name, domain, peer, delivery  string
		covered, injected, wantID, mx bool
	}{
		{"local verified", "a.fb.krotrimail.com", "192.0.2.1", delivery, true, false, true, false},
		{"MX asserted", "a.fb.krotrimail.com", "192.0.2.2", delivery, true, false, true, true},
		{"Cloudflare", "a.fb.krotrimail.com", "", delivery, true, false, true, false},
		{"outside signing domain", "outside.test", "", delivery, true, false, false, false},
		{"unassigned cell", "q.fb.krotrimail.com", "", delivery, true, false, false, false},
		{"unsigned field", "a.fb.krotrimail.com", "", delivery, false, false, false, false},
		{"injected duplicate", "a.fb.krotrimail.com", "", delivery, true, true, false, false},
		{"malformed value", "a.fb.krotrimail.com", "", "not-a-delivery-id", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := fmt.Sprintf("From: sender@example.test\r\nX-KyPost-Delivery-ID: %s\r\n\r\nbody\r\n", tc.delivery)
			keys := []string{"From"}
			if tc.covered {
				keys = append(keys, "X-KyPost-Delivery-ID")
			}
			var signed bytes.Buffer
			if tc.injected {
				fmt.Fprintf(&signed, "X-KyPost-Delivery-ID: %s\r\n", delivery)
			}
			if err := dkim.Sign(&signed, strings.NewReader(msg), &dkim.SignOptions{
				Domain: tc.domain, Selector: "test", Signer: private, HeaderKeys: keys,
			}); err != nil {
				t.Fatal(err)
			}
			r.tenancy = nil
			if tc.mx {
				r.tenancy = &sql.DB{} // classify a supplied MX peer without querying tenancy
			}
			a := auth
			if tc.peer == "" {
				a.SPF = false
			}
			p := r.receiptProvenance(t.Context(), signed.Bytes(), a, tc.peer)
			if tc.wantID && (p.SourceCell != "a" || p.DeliveryID != delivery) ||
				!tc.wantID && (p.SourceCell != "" || p.DeliveryID != "") {
				t.Fatalf("unexpected source binding: %q %q", p.SourceCell, p.DeliveryID)
			}
			if tc.wantID && tc.mx {
				// The platform signature fixes the source for both local
				// and peer reports. Only the receiving cell changes.
				const address = "recipient@krotrimail.com"
				binding := ingress.Binding{Address: address, Generation: 1, Mailbox: "alice"}
				d := ingress.Delivery{Gateway: "mx", ID: "gateway-id", Bindings: []ingress.Binding{binding}}
				current := map[string]sso.NativeAssignment{"alice": {Owner: mailbox.Owner{Mailbox: "alice"}}}
				for _, dest := range []string{"a", "b"} {
					dir := t.TempDir()
					r.receiptSigner = receipt.Local(filepath.Join(dir, "signer"))
					r.receiptCell = dest
					headers, err := r.stampCopies(t.Context(), d, signed.Bytes(), current, p)
					if err != nil {
						t.Fatal(err)
					}
					want := receipt.Binding{Cell: dest, OwnerID: "alice", MailboxID: "alice", CopyID: receipt.CopyID(d.Gateway, d.ID, "alice")}
					got, err := receipt.VerifyLocal(filepath.Join(dir, "signer"), headers["alice"], want)
					if err != nil || got.SourceCell != "a" || got.DeliveryID != delivery || got.Recipient != address {
						t.Fatal("platform attribution lost", dest, err)
					}
				}
			}
			switch {
			case tc.mx && p.IPSource != receipt.MXAsserted,
				!tc.mx && tc.peer != "" && p.IPSource != receipt.LocalObserved,
				tc.peer == "" && (p.IPSource != receipt.NoIP || p.IP.IsValid() || p.SPFPass || p.Sender != ""):
				t.Fatal("incorrect peer or sender provenance", p.IPSource)
			}
			if tc.peer != "" && (!p.SPFPass || p.Sender != auth.Sender) {
				t.Fatal("verified SMTP sender identity was lost")
			}
		})
	}
}
