package ingress

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrgBlockAtomicSpend(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "ingress")
	s, err := Open(dir, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := OpenExisting(dir, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	now := time.Now().Unix()
	const session, issuer, jti = "session-hash", "issuer", "grant"
	first := MailBlockScope{Org: "org", Account: "actor"}
	second := MailBlockScope{Org: "org", Account: "other-actor"}
	add := OrgBlockAction{Action: "add", Kind: "domain", Value: "sender.test"}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.StageOrgBlock(ctx, first, session, "first", add, 60))
	must(other.StageOrgBlock(ctx, second, session, "second", OrgBlockAction{Action: "list"}, 60))
	if err := s.ApproveOrgBlock(ctx, first, "first", issuer, jti, now-60, now, 0); !errors.Is(err, ErrOrgBlockApproval) {
		t.Fatalf("expired grant accepted: %v", err)
	}
	must(s.ApproveOrgBlock(ctx, first, "first", issuer, jti, now, now+60, 0))
	must(other.ApproveOrgBlock(ctx, second, "second", issuer, jti, now, now+60, 0))
	if _, err := s.FinishOrgBlock(ctx, first, "different-session", "first", issuer, 0); !errors.Is(err, ErrOrgBlockApproval) {
		t.Fatalf("different session could finish: %v", err)
	}
	if _, err := s.FinishOrgBlock(ctx, first, session, "first", issuer, now); !errors.Is(err, ErrOrgBlockApproval) {
		t.Fatalf("pre-restore approval could finish: %v", err)
	}

	// Force the audit write to fail after the spend and block insert. Neither can survive.
	_, err = s.db.Exec(`INSERT INTO org_block_audit(org,account,operation_id,action,block_id,at) VALUES(?,?,?,?,?,unixepoch())`, first.Org, first.Account, "first", "add", "existing")
	must(err)
	if _, err := s.FinishOrgBlock(ctx, first, session, "first", issuer, 0); err == nil {
		t.Fatal("mutation committed despite an audit failure")
	}
	blocks, _, err := other.MailBlocks(ctx, MailBlockScope{Org: first.Org})
	must(err)
	if len(blocks) != 0 {
		t.Fatalf("unaudited org block survived: %v", blocks)
	}
	_, err = s.db.Exec(`DELETE FROM org_block_audit WHERE operation_id='first'`)
	must(err)

	// Two requests were approved before either spent the grant. Only one may complete.
	// Use different scopes and mutations so the policy row's own constraints cannot mask a replay.
	results := make(chan error, 2)
	go func() {
		_, err := s.FinishOrgBlock(ctx, first, session, "first", issuer, 0)
		results <- err
	}()
	go func() {
		_, err := other.FinishOrgBlock(ctx, second, session, "second", issuer, 0)
		results <- err
	}()
	var wins int
	for range 2 {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, ErrOrgBlockApproval) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d of two replica attempts spent the grant", wins)
	}
	if err := other.ApproveOrgBlock(ctx, second, "second", issuer, jti, now, now+60, 0); !errors.Is(err, ErrOrgBlockApproval) {
		t.Fatalf("spent grant was restaged: %v", err)
	}
}
