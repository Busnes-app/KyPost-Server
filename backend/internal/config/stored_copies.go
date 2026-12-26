package config

import (
	"errors"
	"os"
	"strings"
)

// What the poller does with Sent and Drafts copies stored readable before own copies were
// sealed (KYPOST_SEAL_STORED_COPIES; docs/E2E_PGP.md, "Copies stored before").
const (
	StoredCopiesOff   = "off"
	StoredCopiesCount = "count"
	StoredCopiesOn    = "on"
)

// StoredCopies reads KYPOST_SEAL_STORED_COPIES: off (the default), count or on.
func StoredCopies() (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("KYPOST_SEAL_STORED_COPIES"))); v {
	case "":
		return StoredCopiesOff, nil
	case StoredCopiesOff, StoredCopiesCount, StoredCopiesOn:
		return v, nil
	}
	return "", errors.New("KYPOST_SEAL_STORED_COPIES must be off, count or on")
}
