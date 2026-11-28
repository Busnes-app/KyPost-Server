package users

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// checkIncomingKeyHolds: every hold is its own. A key change fails while any hold is
// live, a released hold never frees another's, and a hold reads the account as it is.
// a holds; b is another store (process) over the same accounts.
func checkIncomingKeyHolds(t *testing.T, a, b *Store, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := b.SetPGPIdentity(id, "AAAA1111", "1111AAAA", "pub", "enc", "generated", "now"); err != nil {
		t.Fatal(err)
	}
	u, first, err := a.HoldIncomingKey(ctx, id)
	if err != nil || u.PGPFingerprint != "AAAA1111" {
		t.Fatalf("hold: %v %q", err, u.PGPFingerprint)
	}
	_, second, err := a.HoldIncomingKey(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ClearPGPIdentity(id, nil); !errors.Is(err, ErrIncomingEncryptionPending) {
		t.Fatalf("key deleted under two holds: %v", err)
	}
	first()
	first() // idempotent: releasing twice must not free the other hold
	if _, err := b.SetPGPIdentity(id, "BBBB2222", "2222BBBB", "pub2", "enc", "generated", "now"); !errors.Is(err, ErrIncomingEncryptionPending) {
		t.Fatalf("key replaced while a hold was still live: %v", err)
	}
	second()
	if _, err := b.SetPGPIdentity(id, "BBBB2222", "2222BBBB", "pub2", "enc", "generated", "now"); err != nil {
		t.Fatalf("key still fenced after every hold ended: %v", err)
	}
	u, release, err := a.HoldIncomingKey(ctx, id)
	if err != nil || u.PGPFingerprint != "BBBB2222" {
		t.Fatalf("hold read a stale key: %v %q", err, u.PGPFingerprint)
	}
	release()
}

func TestIncomingKeyHolds(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrMigrate(context.Background(), dir, filepath.Join(dir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenExisting(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := a.Create(context.Background(), "erin", "pw-erin-testpassword", RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	checkIncomingKeyHolds(t, a, b, u.ID)
}

func TestTableIncomingKeyHolds(t *testing.T) {
	a, b, _ := accountStores(t)
	u, err := a.CreateSSOUser("holder", RoleUser, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	checkIncomingKeyHolds(t, a, b, u.ID)
}
