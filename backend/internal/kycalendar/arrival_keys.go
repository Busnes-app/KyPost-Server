package kycalendar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Busnes-app/ky-primitives/hybridsig"
)

// The receiving process signs each calendar part once, right after it sealed it (contract
// section 4.7), with keys that do nothing else.

const (
	arrivalKeysEnv = "KYPOST_CALENDAR_ARRIVAL_KEYS_FILE"
	// ArrivalLabel is the signature's label.
	ArrivalLabel = "kycalendar/e2ee/v3/kypost-arrival"
)

// ErrNoArrivalKey means that no key is valid for the cell at that second.
var ErrNoArrivalKey = errors.New("kycalendar: no valid arrival key")

// ArrivalSignature is the field "signed" of a part's hand-over. It is complete or absent.
type ArrivalSignature struct {
	KeyVersion uint64 `json:"key_version"`
	Mailbox    string `json:"mailbox"`
	ArrivedAt  int64  `json:"arrived_at"`
	Signature  []byte `json:"signature"`
}

// ArrivalKeys are the signing keys by cell, lowest version first. A key is forgotten when it ends.
// Nil has none.
type ArrivalKeys struct {
	mu    sync.Mutex
	cells map[string][]arrivalKey
	ended bool // the file held a key that has ended
}

type arrivalKey struct {
	version             uint64
	priv                *hybridsig.PrivateKey
	notBefore, notAfter int64
}

// RefuseArrivalKeys is for every process but the receiving one: the keys must not be there.
func RefuseArrivalKeys() error {
	if os.Getenv(arrivalKeysEnv) != "" {
		return errors.New(arrivalKeysEnv + " is for the receiving process only")
	}
	return nil
}

// LoadArrivalKeys reads KYPOST_CALENDAR_ARRIVAL_KEYS_FILE. Unset is (nil, nil).
func LoadArrivalKeys() (*ArrivalKeys, error) {
	path := strings.TrimSpace(os.Getenv(arrivalKeysEnv))
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New(arrivalKeysEnv + " cannot be read")
	}
	k, err := ParseArrivalKeys(raw)
	if err != nil {
		return nil, errors.New(arrivalKeysEnv + " is not a kypost-arrival-keys/1 file")
	}
	return k, nil
}

// ParseArrivalKeys parses a kypost-arrival-keys/1 file.
func ParseArrivalKeys(raw []byte) (*ArrivalKeys, error) {
	var f struct {
		Format string `json:"format"`
		Cells  map[string][]struct {
			Version   uint64 `json:"version"`
			MLDSA     []byte `json:"mldsa_seed"`
			Ed25519   []byte `json:"ed25519_seed"`
			NotBefore int64  `json:"not_before"`
			NotAfter  int64  `json:"not_after"`
		} `json:"cells"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.More() || f.Format != "kypost-arrival-keys/1" || len(f.Cells) == 0 {
		return nil, errors.New("malformed")
	}
	k := &ArrivalKeys{cells: map[string][]arrivalKey{}}
	for cell, keys := range f.Cells {
		if !sealedToken.MatchString(cell) || len(keys) == 0 {
			return nil, errors.New("malformed")
		}
		for _, e := range keys {
			priv, err := hybridsig.FromSeeds(e.MLDSA, e.Ed25519)
			dup := slices.ContainsFunc(k.cells[cell], func(o arrivalKey) bool { return o.version == e.Version })
			if err != nil || dup || e.Version == 0 || e.NotBefore <= 0 || e.NotAfter <= e.NotBefore {
				return nil, errors.New("malformed")
			}
			k.cells[cell] = append(k.cells[cell], arrivalKey{e.Version, priv, e.NotBefore, e.NotAfter})
		}
		slices.SortFunc(k.cells[cell], func(a, b arrivalKey) int { return cmp.Compare(a.version, b.version) })
	}
	return k, nil
}

// Check forgets the keys that have ended by now. ended: the file held such a key. missing: a cell
// has no valid key.
func (k *ArrivalKeys) Check(now int64) (ended, missing bool) {
	if k == nil {
		return false, true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.forget(now)
	for cell := range k.cells {
		if k.valid(cell, now) == nil {
			missing = true
		}
	}
	return k.ended, missing
}

func (k *ArrivalKeys) forget(now int64) {
	for cell, keys := range k.cells {
		k.cells[cell] = slices.DeleteFunc(keys, func(e arrivalKey) bool {
			k.ended = k.ended || e.notAfter <= now
			return e.notAfter <= now
		})
	}
}

func (k *ArrivalKeys) valid(cell string, now int64) *arrivalKey {
	for _, e := range k.cells[cell] {
		if e.notBefore <= now && now < e.notAfter {
			return &e
		}
	}
	return nil
}

// Has reports whether a key is valid for cell at now.
func (k *ArrivalKeys) Has(cell string, now int64) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.valid(cell, now) != nil
}

// Sign signs a, sealed to in under eventID, as arrived at a.At for the mailbox whose main address is
// mailbox. The error is ErrNoArrivalKey when no key is valid at that second.
func (k *ArrivalKeys) Sign(in InboxKey, eventID, mailbox string, a Arrival) (*ArrivalSignature, error) {
	if k == nil {
		return nil, ErrNoArrivalKey
	}
	k.mu.Lock()
	k.forget(a.At)
	key := k.valid(in.Cell, a.At)
	k.mu.Unlock()
	if key == nil {
		return nil, ErrNoArrivalKey
	}
	s := &ArrivalSignature{KeyVersion: key.version, Mailbox: strings.ToLower(mailbox), ArrivedAt: a.At}
	if !BareLower(s.Mailbox) {
		return nil, errors.New("kycalendar: the mailbox has no usable main address")
	}
	var err error
	if s.Signature, err = key.priv.Sign(ArrivalLabel, s.message(in, eventID, a)); err != nil {
		return nil, err
	}
	return s, nil
}

// message is what is signed; the object and its skeleton are covered by the sealed bytes' hash.
func (s ArrivalSignature) message(in InboxKey, eventID string, a Arrival) []byte {
	sealed := sha256.Sum256(a.Sealed)
	return bind("1", strconv.FormatUint(s.KeyVersion, 10), in.Cell, in.OrgID, in.Account, s.Mailbox, a.From, a.Method, eventID, a.Proof,
		strconv.FormatInt(s.ArrivedAt, 10), strconv.FormatUint(a.KeyVersion, 10), a.KeyHash, hex.EncodeToString(sealed[:]))
}
