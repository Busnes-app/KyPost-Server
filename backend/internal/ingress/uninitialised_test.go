package ingress

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A schema without limits is uninitialised while it is empty, and damaged once it held anything.
func TestSchemaWithoutLimits(t *testing.T) {
	if !dbbackend.Postgres() {
		t.Skip("PostgreSQL only: provisioning creates the schema before initialization")
	}
	dir := filepath.Join(t.TempDir(), "receiving")
	s, err := Open(dir, ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`DELETE FROM limits`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(dir, ReceivingLimits); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an empty buffer: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO routes(address, generation, issuer, subject, mailbox, active, valid_until) VALUES('a@example.test', 1, 'i', 's', 'm', 1, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(dir, ReceivingLimits); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a buffer that was in use: %v", err)
	}
}
