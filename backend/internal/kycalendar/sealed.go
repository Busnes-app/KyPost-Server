package kycalendar

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// Sealed send (docs/calendar-sealed-send.md): an end-to-end encrypted KyCalendar hands KyPost
// an iMIP object its organizer's client sealed to KyPost's sending key for the cell.

// EventSealed is the sealed-send route's event type.
const EventSealed = "kycalendar.itip.sealed"

// SealedInfo is the HPKE info a sealed payload uses (KyCalendar EE10).
const SealedInfo = "kycalendar/e2ee/v2/kypost-mail"

// SealedMaxAhead bounds how far ahead a payload's expiry may be: 24 hours plus clock skew.
const SealedMaxAhead = 24*time.Hour + 5*time.Minute

// sealedKeyGrace is how long a key stays usable after its not-after: a payload sealed just
// before it can wait that long.
const sealedKeyGrace = 24 * time.Hour

// SealedKeys are KyPost's private sending keys, by cell and version. Nil means sealed send is
// off.
type SealedKeys struct {
	cells map[string]map[uint64]sealedKey
	rooms map[string]string // cell -> KyMessages console origin, for booking guest links
}

type sealedKey struct {
	priv     xwing.PrivateKey
	notAfter time.Time
}

// LoadSealedKeys reads KYPOST_CALENDAR_SENDING_KEYS_FILE. Unset is (nil, nil): sealed send is
// off. A file that is set but unusable is an error, so startup refuses.
func LoadSealedKeys() (*SealedKeys, error) {
	path := strings.TrimSpace(os.Getenv("KYPOST_CALENDAR_SENDING_KEYS_FILE"))
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("KYPOST_CALENDAR_SENDING_KEYS_FILE cannot be read")
	}
	k, err := ParseSealedKeys(raw)
	if err != nil {
		return nil, errors.New("KYPOST_CALENDAR_SENDING_KEYS_FILE is not a kypost-sending-keys/1 file")
	}
	return k, nil
}

// ParseSealedKeys parses a kypost-sending-keys/1 file.
func ParseSealedKeys(raw []byte) (*SealedKeys, error) {
	var f struct {
		Format string `json:"format"`
		Cells  map[string][]struct {
			Version  uint64 `json:"version"`
			Seed     []byte `json:"seed"`
			NotAfter int64  `json:"not_after"`
		} `json:"cells"`
		Rooms map[string]string `json:"rooms"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.More() || f.Format != "kypost-sending-keys/1" || len(f.Cells) == 0 {
		return nil, errors.New("malformed")
	}
	k := &SealedKeys{cells: map[string]map[uint64]sealedKey{}, rooms: map[string]string{}}
	for cell, origin := range f.Rooms {
		u, err := url.Parse(origin)
		if !sealedToken.MatchString(cell) || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
			(&url.URL{Scheme: u.Scheme, Host: u.Host}).String() != origin {
			return nil, errors.New("malformed")
		}
		k.rooms[cell] = origin
	}
	for cell, keys := range f.Cells {
		if !sealedToken.MatchString(cell) || len(keys) == 0 {
			return nil, errors.New("malformed")
		}
		k.cells[cell] = map[uint64]sealedKey{}
		for _, e := range keys {
			priv, err := xwing.FromSeed(e.Seed)
			if _, dup := k.cells[cell][e.Version]; err != nil || e.Version == 0 || e.NotAfter <= 0 || dup {
				return nil, errors.New("malformed")
			}
			k.cells[cell][e.Version] = sealedKey{priv: priv, notAfter: time.Unix(e.NotAfter, 0)}
		}
	}
	return k, nil
}

// Serves reports whether k holds a key for cell. Nil-safe.
func (k *SealedKeys) Serves(cell string) bool { return k != nil && k.cells[cell] != nil }

// SealedMail is a sealed-send request's bound fields: the payload's AAD.
type SealedMail struct {
	Cell          string `json:"cell"`
	OrgID         string `json:"org_id"`
	SenderAccount string `json:"sender_account"`
	From          string `json:"from"`
	Recipient     string `json:"recipient"`
	Method        string `json:"method"`
	MessageID     string `json:"message_id"`
	KeyVersion    uint64 `json:"key_version"`
	Expires       int64  `json:"expires"`
}

// sealedToken is a cell, org or account ID; sealedMessageID is 16+ random bytes, base64url.
var (
	sealedToken     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	sealedMessageID = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
)

// ValidMessageID reports whether id has the form of a browser's message ID.
func ValidMessageID(id string) bool { return sealedMessageID.MatchString(id) }

// Valid checks the field rules, not the time.
func (m SealedMail) Valid() bool {
	return sealedToken.MatchString(m.SenderAccount) && m.routeOK()
}

// routeOK is Valid without the sender account, which booking mail doesn't carry.
func (m SealedMail) routeOK() bool {
	return sealedToken.MatchString(m.Cell) && sealedToken.MatchString(m.OrgID) &&
		BareLower(m.From) && BareLower(m.Recipient) && (m.Method == "REQUEST" || m.Method == "CANCEL" || m.Method == "REPLY") &&
		sealedMessageID.MatchString(m.MessageID) && m.KeyVersion > 0 && m.Expires > 0
}

// BareLower reports whether a is one bare address in small letters.
func BareLower(a string) bool {
	return a != "" && len(a) <= 320 && a == strings.ToLower(a) && strings.Count(a, "@") == 1 &&
		!strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune(`<>()[],;:"\`, r) })
}

// AAD is bind(cell, org_id, sender account, from, recipient, method, message ID, key
// version, expires), each field a 4-byte big-endian length then its bytes (KyCalendar EE20).
func (m SealedMail) AAD() []byte {
	var b []byte
	for _, f := range []string{m.Cell, m.OrgID, m.SenderAccount, m.From, m.Recipient, m.Method, m.MessageID,
		strconv.FormatUint(m.KeyVersion, 10), strconv.FormatInt(m.Expires, 10)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// Version 2 (docs/calendar-sealed-send-v2.md section 2): one message to one guest outside Krotri.

// The event types of version 2's questions (sections 6 and 7).
const (
	EventRecipients = "kycalendar.recipients"
	EventStates     = "kycalendar.itip.states"
)

// SealedInfoV2 is the HPKE info of a version 2 payload.
const SealedInfoV2 = "kycalendar/e2ee/v3/kypost-mail"

// MaxSealed bounds a version 2 payload before base64.
const MaxSealed = 45056

// Who the organizer's browser took the guest for (section 3a).
const (
	ClassOutside = "outside"
	ClassKrotri  = "krotri"
)

// SealedMailV2 is a version 2 request's bound fields.
type SealedMailV2 struct {
	SealedMail
	Version int    `json:"version"`
	Class   string `json:"class"`
}

// Valid checks the field rules, not the time.
func (m SealedMailV2) Valid() bool {
	return m.Version == 2 && (m.Class == ClassOutside || m.Class == ClassKrotri) && m.SealedMail.Valid()
}

// AAD binds every field but the payload.
func (m SealedMailV2) AAD() []byte {
	return bind("2", m.Cell, m.OrgID, m.SenderAccount, m.From, m.Recipient, m.Class, m.Method, m.MessageID,
		strconv.FormatUint(m.KeyVersion, 10), strconv.FormatInt(m.Expires, 10))
}

// recordChanged is a guest outside's record in a message that isn't their first about the event.
const recordChanged = "changed"

// OpenV2 opens sealed as Open does and returns the calendar object, and whether the guest was
// invited to the event before, which the payload's second field, the record, says for a guest
// outside. For guests in other Krotri organisations, who aren't built, it will hold something else.
func (k *SealedKeys) OpenV2(m SealedMailV2, sealed []byte, now time.Time) (ics []byte, changed bool, err error) {
	key, ok := k.key(m.SealedMail, now)
	if !ok || len(sealed) > MaxSealed {
		return nil, false, ErrSealed
	}
	plain, err := xwing.Open(key.priv, []byte(SealedInfoV2), m.AAD(), sealed)
	if err != nil {
		return nil, false, ErrSealed
	}
	f, ok := unbind(plain, 2)
	if !ok {
		return nil, false, ErrSealed
	}
	changed = f[1] == recordChanged && m.Method == "REQUEST"
	if m.Class == ClassOutside && f[1] != "" && !changed {
		return nil, false, ErrSealed
	}
	return []byte(f[0]), changed, nil
}

// ErrSealed is a payload that doesn't open: an unknown or retired key, or changed fields. It
// says nothing more, on purpose.
var ErrSealed = errors.New("kycalendar: sealed payload does not open")

// Open opens sealed under m's cell and key version at now. The plaintext lives only in the
// returned slice.
func (k *SealedKeys) Open(m SealedMail, sealed []byte, now time.Time) ([]byte, error) {
	key, ok := k.key(m, now)
	if !ok {
		return nil, ErrSealed
	}
	plain, err := xwing.Open(key.priv, []byte(SealedInfo), m.AAD(), sealed)
	if err != nil {
		return nil, ErrSealed
	}
	return plain, nil
}

// key is m's cell and version's key, while it is still accepted at now.
func (k *SealedKeys) key(m SealedMail, now time.Time) (sealedKey, bool) {
	if k == nil {
		return sealedKey{}, false
	}
	key, ok := k.cells[m.Cell][m.KeyVersion]
	return key, ok && !now.After(key.notAfter.Add(sealedKeyGrace))
}

// RepeatingInviteKept is how long the invitation to a repeating event stays open after the last
// message about it, in either direction (contract 3c).
const RepeatingInviteKept = 90 * 24 * time.Hour
