package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// NativeMailEnabled is an explicit operator opt-in. A typo cannot select IMAP
// or silently enable a native mailbox stack in only one process.
func NativeMailEnabled() (bool, error) {
	return EnvBool("KYPOST_NATIVE_MAIL")
}

func NativeReceivingEnabled() (bool, error) {
	return EnvBool("KYPOST_NATIVE_RECEIVING")
}

// Why AI sorting is off: AISortingOff's answers.
const (
	AIOffSetting  = "setting"   // KYPOST_DISABLE_AI_SORTING=true
	AIOffNoOllama = "no-ollama" // an image without Ollama, pointed at the loopback one
)

// AISortingDisabled turns off every automatic label (LLM and embedding sorter)
// for the whole instance; filter rules still run and the rest gets the
// fallback label. scripts/entrypoint.sh reads the same flag to keep Ollama
// from starting.
func AISortingDisabled() (bool, error) {
	why, err := AISortingOff()
	return why != "", err
}

// AISortingOff says why AI sorting is off, or "" when it is on. Besides the
// operator's flag, an image built without Ollama (the Dockerfile sets
// KYPOST_BUNDLED_OLLAMA=false) whose OLLAMA_BASE_URL still names the loopback
// Ollama is off: nothing would ever answer there. The loopback test matches
// scripts/entrypoint.sh.
func AISortingOff() (string, error) {
	if off, err := EnvBool("KYPOST_DISABLE_AI_SORTING"); off || err != nil {
		return map[bool]string{true: AIOffSetting}[off], err
	}
	switch strings.TrimSpace(os.Getenv("KYPOST_BUNDLED_OLLAMA")) {
	case "", "true":
		return "", nil
	case "false":
	default:
		return "", errors.New("KYPOST_BUNDLED_OLLAMA must be true or false")
	}
	u := strings.TrimSpace(os.Getenv("OLLAMA_BASE_URL"))
	if u == "" {
		u = strings.TrimSpace(os.Getenv("CLASSIFIER_BASE_URL"))
	}
	if u == "" || strings.HasPrefix(u, "http://127.0.0.1:") || strings.HasPrefix(u, "http://localhost:") {
		return AIOffNoOllama, nil
	}
	return "", nil
}

// NativeRestoreReleaseEnabled gates the future hold release; off by default.
func NativeRestoreReleaseEnabled() (bool, error) {
	return EnvBool("KYPOST_NATIVE_RESTORE_RELEASE")
}

// Mailbox quota bounds: the floor fits ten 25 MiB messages, the ceiling is 1 TiB.
const (
	MinMailboxQuotaBytes = 256 << 20
	MaxMailboxQuotaBytes = 1 << 40
)

// MailboxQuotaBytes is every native mailbox's storage quota, from
// KYPOST_MAILBOX_QUOTA_BYTES (default 5 GiB, 5 × 2^30 bytes). Every process
// reads the same value; migrate-native applies a change at the next start.
func MailboxQuotaBytes() (int64, error) {
	raw := strings.TrimSpace(os.Getenv("KYPOST_MAILBOX_QUOTA_BYTES"))
	if raw == "" {
		return 5 << 30, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < MinMailboxQuotaBytes || n > MaxMailboxQuotaBytes {
		return 0, errors.New("KYPOST_MAILBOX_QUOTA_BYTES must be a whole number of bytes from 268435456 (256 MiB) to 1099511627776 (1 TiB)")
	}
	return n, nil
}
