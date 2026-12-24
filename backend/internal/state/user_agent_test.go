package state

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// Older versions kept the raw User-Agent of phones and browsers. The update empties it and
// leaves the rest of the row.
func TestStoredUserAgentsAreEmptied(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO native_devices(device_id, device_name, user_agent, seq) VALUES('d', 'Pixel 9', 'Mozilla/5.0', 1)`,
		`INSERT INTO notifications(endpoint, user_agent, seq) VALUES('https://push.example/a', 'Mozilla/5.0', 1)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if dbbackend.Postgres() { // there the update runs with the schema, once
		if _, err := s.db.Exec(purgeUserAgents); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = New(dir); err != nil {
			t.Fatal(err)
		}
	}
	defer s.Close()
	var name, phone, browser string
	if err := s.db.QueryRow(`SELECT device_name, user_agent, (SELECT user_agent FROM notifications) FROM native_devices`).Scan(&name, &phone, &browser); err != nil || name != "Pixel 9" || phone+browser != "" {
		t.Fatalf("%q %q %q %v", name, phone, browser, err)
	}
}
