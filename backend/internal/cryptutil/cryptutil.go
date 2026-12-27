// Package cryptutil provides the shared AES-GCM "envelope" encrypt/decrypt
// primitives used to protect credentials and other sensitive payloads at
// rest (IMAP credentials, notification keys, etc). It is a leaf package with
// no dependencies on the rest of this codebase besides fsutil.
package cryptutil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// EncryptedPayload is the on-disk envelope format for an AES-GCM sealed
// payload.
type EncryptedPayload struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// ParseEnvelope parses raw as an EncryptedPayload. ok is false when raw does
// not unmarshal as a well-formed version-1 envelope (missing nonce/
// ciphertext, or an unrecognized version) — callers use this to fall back to
// treating raw as plaintext for backward compatibility with data written
// before encryption-at-rest was introduced.
func ParseEnvelope(raw []byte) (EncryptedPayload, bool) {
	var env EncryptedPayload
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != 1 || strings.TrimSpace(env.Nonce) == "" || strings.TrimSpace(env.Ciphertext) == "" {
		return EncryptedPayload{}, false
	}
	return env, true
}

// LoadOrCreateKey reads the 32-byte base64-encoded master key at path, creating a random
// one on first use. Creation is exclusive (fsutil.CreateExclusive): when two goroutines,
// the api and daemon, or replicas sharing SECRET_DIR on one host race a missing key, one
// file wins and every loser reads it back, so nothing is ever sealed under a key that was
// not persisted.
func LoadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		return DecodeKey(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := RefuseCreate(path); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	created, err := fsutil.CreateExclusive(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600)
	if err != nil {
		return nil, err
	}
	if created {
		return key, nil
	}
	return LoadKey(path)
}

// ErrKeyNotProvisioned is a missing key that an operator must provision: table mode
// (multi-host design, MH5) creates no key at runtime, since each host would make its own.
var ErrKeyNotProvisioned = errors.New("key is not provisioned")

// provisioned holds the paths (key files or directories of them) table-mode startup
// marks as provisioned.
var provisioned struct {
	sync.RWMutex
	paths []string
}

// ProvisionKeys marks paths, key files or the directories holding them, as provisioned
// until release: no key under them is created.
func ProvisionKeys(paths ...string) (release func()) {
	abs := make([]string, 0, len(paths))
	for _, p := range paths {
		if a, err := filepath.Abs(p); err == nil {
			abs = append(abs, a)
		}
	}
	provisioned.Lock()
	provisioned.paths = append(provisioned.paths, abs...)
	provisioned.Unlock()
	return func() {
		provisioned.Lock()
		defer provisioned.Unlock()
		for _, a := range abs {
			for i, p := range provisioned.paths {
				if p == a {
					provisioned.paths = append(provisioned.paths[:i], provisioned.paths[i+1:]...)
					break
				}
			}
		}
	}
}

// RefuseCreate is ErrKeyNotProvisioned, naming the file only, for a key at a provisioned
// path. Every key creator calls it before creating.
func RefuseCreate(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	provisioned.RLock()
	defer provisioned.RUnlock()
	for _, p := range provisioned.paths {
		if abs == p || strings.HasPrefix(abs, p+string(filepath.Separator)) {
			return fmt.Errorf("%w: %s; provision it in SECRET_DIR on every host", ErrKeyNotProvisioned, filepath.Base(path))
		}
	}
	return nil
}

// LoadKey reads the 32-byte base64-encoded master key at path. Unlike
// LoadOrCreateKey, it never creates the file — it errors if the key is
// missing.
func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeKey(b)
}

// DecodeKey reads the content of a master key file.
func DecodeKey(raw []byte) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, err
	}
	if len(decoded) != 32 {
		return nil, errors.New("invalid encryption master key length")
	}
	return decoded, nil
}

// Seal AES-GCM encrypts payload with key, returning the envelope ready to be
// marshaled to disk.
func Seal(payload, key []byte) (EncryptedPayload, error) {
	return SealAssociated(payload, key, nil)
}

// SealAssociated seals payload and authenticates its storage identity alongside it.
func SealAssociated(payload, key, associated []byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return EncryptedPayload{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, err
	}

	sealed := gcm.Seal(nil, nonce, payload, associated)
	return EncryptedPayload{
		Version:    1,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// SealString AES-GCM seals plaintext with the master key at keyPath
// (creating the key on first use) and returns the JSON envelope as a
// string, ready to persist. Shared by every caller that seals a single
// secret string as an encrypted-at-rest envelope (PGP private keys, TOTP
// secrets).
func SealString(plaintext, keyPath string) (string, error) {
	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		return "", err
	}
	env, err := Seal([]byte(plaintext), key)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// OpenString reverses SealString, returning the plaintext. errNotEnvelope is
// returned verbatim when enc isn't a well-formed envelope, so callers can
// supply their own contextual message.
// It uses LoadKey, never LoadOrCreateKey: creating a master key on a
// decrypt path is how a missing/unmounted SECRET_DIR turns a loud "the key
// is gone" into a silent catastrophe. LoadOrCreateKey would mint a fresh
// random key, fail GCM authentication on every existing secret, and then
// leave the next SealString writing real data under the new key — half the
// volume encrypted under one key and half under another, with no way to
// tell which is which and no way back. LoadOrCreateKey's own doc comment
// restricts it to callers allowed to originate the key; this is not one.
func OpenString(enc, keyPath string, errNotEnvelope error) (string, error) {
	env, ok := ParseEnvelope([]byte(enc))
	if !ok {
		return "", errNotEnvelope
	}
	key, err := LoadKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load master key %s: %w", keyPath, err)
	}
	plain, err := Open(env, key)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ErrNotEncrypted reports that a stored payload is not a well-formed
// encryption envelope — it was written before encryption-at-rest existed,
// or it is corrupt.
var ErrNotEncrypted = errors.New("stored payload is not encrypted")

// OpenBytes decrypts a stored payload written as a marshaled
// EncryptedPayload, returning ErrNotEncrypted if raw is not one.
//
// It deliberately does NOT fall back to returning raw as plaintext. That
// fallback previously existed here (twice, copy-pasted) under a
// "backward-compatibility with plaintext credentials" comment, and a comment
// that exists to justify code is a sign the code is wrong: it made
// encryption-at-rest permanently optional and unenforced. Nothing ever
// re-encrypted the legacy file, nothing logged, and nothing could tell a
// legacy plaintext config apart from a corrupt one — so an IMAP password
// could sit in cleartext on disk forever while every call site reported
// success. Failing here is loud, loses nothing (the file is untouched), and
// has an obvious remedy: re-save the credentials once.
func OpenBytes(raw []byte, keyPath string) ([]byte, error) {
	env, ok := ParseEnvelope(raw)
	if !ok {
		return nil, ErrNotEncrypted
	}
	key, err := LoadKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load master key %s: %w", keyPath, err)
	}
	return Open(env, key)
}

// Open AES-GCM decrypts env with key.
func Open(env EncryptedPayload, key []byte) ([]byte, error) {
	return OpenAssociated(env, key, nil)
}

// OpenAssociated refuses an envelope copied to another authenticated identity.
func OpenAssociated(env EncryptedPayload, key, associated []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid encryption nonce length")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, associated)
}
