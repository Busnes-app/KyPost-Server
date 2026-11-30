package ingress

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestReceiptScanVerdictUpgrade(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "holding")
	s, err := Open(dir, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const gateway, id, sender, recipient = "maddy", "legacy", "sender@outside.test", "one@example.test"
	raw := []byte("From: sender@outside.test\r\n\r\nretained message\r\n")
	if err := s.SetRoute(ctx, proofRoute(recipient, "one", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind(ctx, gateway, id, sender, recipient); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, gateway, id, sender, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("ALTER TABLE deliveries DROP COLUMN scan_verdict"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenExisting(dir, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	d, err := reopened.Get(ctx, gateway, id)
	if err != nil || d.Scan != ScanUnknown || d.State != "pending" || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("upgrade lost bytes or changed authority: scan=%v state=%s err=%v", d.Scan, d.State, err)
	}
	if err := reopened.AcceptSettling(ctx, gateway, id, sender, raw, nil, nil, nil, ScanClean); err != nil {
		t.Fatal(err)
	}
	d, err = reopened.Get(ctx, gateway, id)
	if err != nil || d.Scan != ScanUnknown {
		t.Fatalf("replay upgraded a legacy verdict: scan=%v err=%v", d.Scan, err)
	}
}
