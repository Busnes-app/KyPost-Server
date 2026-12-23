package config

import (
	"errors"
	"os"
	"strings"
)

const (
	InternalEncryptionEnv        = "KYPOST_INTERNAL_ENCRYPTION"
	InternalEncryptionStagingEnv = "KYPOST_INTERNAL_ENCRYPTION_STAGING"
)

// Modes of InternalEncryption.
const (
	EncryptionEnforce = "enforce" // refuse the send
	EncryptionReport  = "report"  // only count it
	EncryptionOff     = "off"
)

// InternalEncryption is what a hosted server does with a message that a member with a key
// would get unencrypted. Only a staging server may do less than enforce. The mode is
// enforce beside every error, so a server that skipped CheckEnv enforces too.
func InternalEncryption() (mode string, err error) {
	staging, err := EnvBool(InternalEncryptionStagingEnv)
	if err != nil {
		return EncryptionEnforce, err
	}
	switch mode = strings.TrimSpace(os.Getenv(InternalEncryptionEnv)); mode {
	case EncryptionEnforce:
		return mode, nil
	case EncryptionReport, EncryptionOff:
		if staging {
			return mode, nil
		}
		return EncryptionEnforce, errors.New(InternalEncryptionEnv + " may be report or off only on a staging server (" + InternalEncryptionStagingEnv + "=true); set it to enforce")
	case "":
		return EncryptionEnforce, errors.New("KYPOST_TENANCY=multi requires " + InternalEncryptionEnv + "=enforce")
	default:
		return EncryptionEnforce, errors.New(InternalEncryptionEnv + " must be enforce, report or off")
	}
}
