package ingress

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSenderBlockCanonicalOrigins(t *testing.T) {
	for _, tc := range []struct {
		name, envelope, headers string
		want, unwanted          []senderMatch
	}{
		{"either sender", "MAILER+L@OTHER.test", "From: Name <s@BÜCHER.test>, A <é+x@example.test>\r\n", []senderMatch{{"address", "mailer+l@other.test"}, {"address", "s@xn--bcher-kva.test"}, {"address", "é+x@example.test"}, {"domain", "xn--bcher-kva.test"}}, []senderMatch{{"address", "mailer@other.test"}, {"address", "É+x@example.test"}}},
		{"malformed header", "valid@other.test", "From: broken <s@example.test\r\n", []senderMatch{{"domain", "other.test"}}, []senderMatch{{"domain", "example.test"}}},
		{"duplicate and unrelated", "", "From: one@first.test\r\nFROM: two@second.test\r\nSender: s@another.test\r\nReturn-Path: <r@unrelated.test>\r\nReply-To: r@y.test\r\n", nil, []senderMatch{{"domain", "first.test"}, {"domain", "second.test"}, {"domain", "another.test"}, {"domain", "unrelated.test"}, {"domain", "y.test"}, {"domain", "body.test"}}},
		{"exact domain", "s@child.example.test", "", []senderMatch{{"domain", "child.example.test"}}, []senderMatch{{"domain", "example.test"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := senderMatches(tc.envelope, []byte(tc.headers+"\r\nFrom: injected@body.test\r\n"))
			for _, key := range tc.want {
				if !got[key] {
					t.Errorf("missing %+v: %v", key, got)
				}
			}
			for _, key := range tc.unwanted {
				if got[key] {
					t.Errorf("unexpected %+v: %v", key, got)
				}
			}
		})
	}
	const header = "From: one@example.test\n\n"
	if got := topLevelHeader([]byte(header + "From: not-a-header@outside.test\r\n\r\n")); string(got) != header {
		t.Fatalf("read body text as headers: %q", got)
	}
	if got := topLevelHeader([]byte("X-Long: " + strings.Repeat("x", 64<<10) + "\r\n\r\n")); got != nil {
		t.Fatal("read beyond the bounded header")
	}
	for _, value := range []string{"*.example.test", "example..test", "\x00example.test", "example.test.", "a@b.test", "[127.0.0.1]", "-bad.test"} {
		if _, err := NormalizeMailBlock("domain", value); err == nil {
			t.Errorf("accepted invalid domain %q", value)
		}
	}
	for _, value := range []string{"a\u202e@b.test", "a\u00a0@b.test", "someone <a@b.test>", "bad@@b.test"} {
		if _, err := NormalizeMailBlock("address", value); err == nil {
			t.Errorf("accepted invalid mailbox %q", value)
		}
	}
}

func TestMailBlockSettlement(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "holding")
	s, err := Open(root, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	blocked, aliases, other := "personal@example.test", "alias@example.test", "other@example.test"
	for _, route := range []Route{proofRoute(blocked, "one", 1), proofRoute(aliases, "one", 1), proofRoute(other, "two", 1)} {
		if err := s.SetRoute(ctx, route); err != nil {
			t.Fatal(err)
		}
	}
	scope := MailBlockScope{Org: "org-one", Account: "one"}
	foreign := MailBlockScope{Org: "org-two", Account: "two"}
	m, err := s.PutMailBlock(ctx, scope, "domain", "outside.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMailBlock(ctx, foreign, m.ID); !errors.Is(err, ErrMailBlockNotFound) {
		t.Fatalf("foreign removal: %v", err)
	}
	const gateway = "maddy"
	const sender = "envelope@sealed-sender.test"
	raw := []byte("From: person@outside.test\r\n\r\nfrozen payload marker\r\n")
	finish := func(id string, recipients []string) Delivery {
		t.Helper()
		for _, address := range recipients {
			if err := s.Bind(ctx, gateway, id, sender, address); err != nil {
				t.Fatal(err)
			}
		}
		d, err := s.Get(ctx, gateway, id)
		if err != nil {
			t.Fatal(err)
		}
		match, err := s.BlockedMailboxes(ctx, map[string]MailBlockScope{"one": scope, "two": foreign}, sender, raw)
		if err != nil || len(match) != 1 || match["one"] != scope {
			t.Fatalf("policy matched wrong scope: %v, %v", match, err)
		}
		if err := s.AcceptSettling(ctx, gateway, id, sender, raw, nil, d.Bindings, map[string]MailBlockScope{"one": scope}, ScanUnknown); err != nil {
			t.Fatal(err)
		}
		for _, address := range recipients {
			if err := s.Bind(ctx, gateway, id, sender, address); err != nil {
				t.Fatalf("exact RCPT replay refused: %v", err)
			}
		}
		if err := s.Accept(ctx, gateway, id, sender, bytes.NewReader(raw)); err != nil {
			t.Fatalf("exact DATA replay refused: %v", err)
		}
		if err := s.Accept(ctx, gateway, id, sender, bytes.NewReader(append(bytes.Clone(raw), 'x'))); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed DATA accepted: %v", err)
		}
		d, err = s.Get(ctx, gateway, id)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := finish("all-blocked", []string{blocked, aliases})
	if d.State != "archived" || len(d.Raw) != 0 || len(d.Bindings) != 0 || d.Sender == sender {
		t.Fatalf("all-blocked message retained an obligation: %+v", d)
	}
	if _, err := s.Claim(ctx, gateway, "all-blocked", time.Minute); err == nil {
		t.Fatal("blocked message can still be claimed")
	}
	if !s.postgres {
		for _, file := range []string{"ingress.db", "ingress.db-wal"} {
			p, err := os.ReadFile(filepath.Join(root, file))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if bytes.Contains(p, raw) {
				t.Fatalf("blocked message retained in %s", file)
			}
		}
	}
	d = finish("mixed", []string{blocked, aliases, other})
	if d.State != "pending" || len(d.Bindings) != 1 || d.Bindings[0].Address != other || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("mixed settlement lost or retained wrong obligation: %+v", d)
	}
	if n, err := s.HeldBytes(ctx, "one"); n != 0 || err != nil {
		t.Fatalf("blocked mailbox charged %d bytes: %v", n, err)
	}
	list, days, err := s.MailBlocks(ctx, scope)
	if err != nil || len(list) != 1 || len(days) != 30 || days[29].Count != 2 || days[28].Count != 0 {
		t.Fatalf("counts not scoped and once per mailbox: %v, %v, %v", list, days, err)
	}
	list, days, err = s.MailBlocks(ctx, foreign)
	if err != nil || len(list) != 0 || len(days) != 30 || days[29].Count != 0 {
		t.Fatalf("foreign count or list leaked: %v, %v, %v", list, days, err)
	}
}

func TestMailBlockPolicyFailsClosedAndErases(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	one := MailBlockScope{Org: "one", Account: "person"}
	two := MailBlockScope{Org: "two", Account: "other"}
	for i, scope := range []MailBlockScope{one, {Org: one.Org}} {
		limit := []int{500, 2000}[i]
		if _, err := s.db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
			INSERT INTO mail_blocks(org,account,id,kind,value) SELECT ?,?,CAST(i AS TEXT),'domain','a'||i||'.test' FROM n`, limit, scope.Org, scope.Account); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutMailBlock(ctx, scope, "domain", "overflow.test"); !errors.Is(err, ErrBlockFull) {
			t.Fatalf("scope over maximum was not refused: %v", err)
		}
	}
	if _, err := s.PutMailBlock(ctx, two, "domain", "independent.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO mail_block_days VALUES (?,?,unixepoch()/86400-30,1),(?,?,unixepoch()/86400,2)`, one.Org, one.Account, two.Org, two.Account); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneMailBlockDays(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM mail_block_days`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expired data was not removed: %d %v", n, err)
	}
	if err := s.PurgeMailBlockScope(ctx, MailBlockScope{Org: "one"}); err != nil {
		t.Fatal(err)
	}
	if block, _, err := s.MailBlocks(ctx, one); err != nil || len(block) != 0 {
		t.Fatalf("member list survived org erase: %v %v", block, err)
	}
	if block, _, err := s.MailBlocks(ctx, two); err != nil || len(block) != 1 {
		t.Fatalf("org erase affected a different org: %v %v", block, err)
	}
	if _, err := s.BlockedMailboxes(ctx, map[string]MailBlockScope{"m": two}, "a@other.test", nil); err == nil {
		t.Fatal("quarantine with no readable sender headers bypassed personal policy")
	}
	if blocked, err := s.BlockedMailboxes(ctx, map[string]MailBlockScope{"m": two}, "a@independent.test", nil); err != nil || blocked["m"] != two {
		t.Fatalf("an envelope match did not settle without opening quarantine: %v %v", blocked, err)
	}
	if _, err := s.db.Exec(`DROP TABLE mail_blocks`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BlockedMailboxes(ctx, map[string]MailBlockScope{"m": two}, "a@independent.test", []byte("From: b@else.test\r\n\r\nbody")); err == nil {
		t.Fatal("policy read failure treated as an empty list")
	}
}
