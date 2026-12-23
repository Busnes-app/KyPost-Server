package config

import (
	"errors"
	"os"
	"strings"
)

const InternalEncryptionEnv = "KYPOST_INTERNAL_ENCRYPTION"

// Modes of InternalEncryption.
const (
	EncryptionEnforce = "enforce" // refuse the send
	EncryptionReport  = "report"  // send it, and count it
)

// InternalEncryption is what a hosted server does with a message that a member with a key
// would get unencrypted. There is no default: a hosted start without a mode refuses. The
// mode is enforce beside every error, so a server that skipped CheckEnv enforces too.
func InternalEncryption() (mode string, err error) {
	switch mode = strings.TrimSpace(os.Getenv(InternalEncryptionEnv)); mode {
	case EncryptionEnforce, EncryptionReport:
		return mode, nil
	case "":
		return EncryptionEnforce, errors.New("KYPOST_TENANCY=multi requires " + InternalEncryptionEnv + ", enforce or report")
	default:
		return EncryptionEnforce, errors.New(InternalEncryptionEnv + " must be enforce or report")
	}
}
