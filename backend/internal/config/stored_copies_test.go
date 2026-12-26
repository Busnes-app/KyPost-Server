package config

import "testing"

func TestStoredCopies(t *testing.T) {
	for value, want := range map[string]string{"": "off", " Off ": "off", "count": "count", "ON": "on", "yes": "", "true": ""} {
		t.Setenv("KYPOST_SEAL_STORED_COPIES", value)
		if got, err := StoredCopies(); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v, want %q", value, got, err, want)
		}
	}
}
