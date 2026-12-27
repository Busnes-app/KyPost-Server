package kycalendar

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
)

// The hand-over of a calendar part that was sealed while its mail arrived (contract section 4,
// version 2; multi mode only).

// ArrivalInfo is the HPKE info of an object sealed at arrival.
const ArrivalInfo = "kycalendar/e2ee/v3/kypost-inbound"

// Arrival is everything KyCalendar gets about one part. In KyPost's database it exists only
// encrypted, under the organisation's data key and bound by ArrivalAAD.
type Arrival struct {
	From       string `json:"from"`
	Method     string `json:"method"`
	Proof      string `json:"proof"`
	Skeleton   string `json:"skeleton"`
	KeyVersion uint64 `json:"inbox_key_version"`
	KeyHash    string `json:"inbox_key_hash"`
	Sealed     []byte `json:"sealed"`
	At         int64  `json:"at"`
	// Signed is made once, at arrival, and goes out unchanged with every attempt. Nil: not signed.
	Signed *ArrivalSignature `json:"signed,omitempty"`
}

// NewArrivalID is a part's event ID, kept for all attempts.
func NewArrivalID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "kypost-inbound-" + hex.EncodeToString(b)
}

// ArrivalAAD binds the encrypted row to its organisation, account and event ID.
func ArrivalAAD(org, owner, eventID string) []byte {
	return bind("calendar-part/1", org, owner, eventID)
}

// SealArrival seals the object to the account's key. a holds the other fields.
func SealArrival(k InboxKey, eventID string, a Arrival, ics []byte) (Arrival, error) {
	if !k.Usable() {
		return Arrival{}, errors.New("kycalendar: unusable inbox key")
	}
	pub, err := xwing.ParsePublicKey(k.Key)
	if err != nil {
		return Arrival{}, err
	}
	a.KeyVersion, a.KeyHash = k.Version, k.Hash
	a.Sealed, err = xwing.Seal(pub, []byte(ArrivalInfo), bind("2", k.Cell, k.OrgID, k.Account, a.From, a.Method, eventID,
		strconv.FormatUint(k.Version, 10), k.Hash, a.Proof), ics)
	return a, err
}

// Usable reports whether parts can be sealed to k at arrival: it is complete and its hash is the
// one of its key. A KyCalendar from before version 2 sends no hash.
func (k InboxKey) Usable() bool {
	_, err := xwing.ParsePublicKey(k.Key)
	sum := sha256.Sum256(k.Key)
	return err == nil && k.Hash == hex.EncodeToString(sum[:]) && k.Version != 0 && k.Version <= math.MaxInt64 && k.Cell != "" && k.OrgID != "" && k.Account != ""
}

// ArrivalResult is what KyPost does after KyCalendar's answer to a part.
type ArrivalResult struct {
	Done    bool
	Missed  string // the code under which the part counts as not handed over
	Refresh bool   // ask for the account's key again
	NoUser  bool   // the account has no calendar any more: forget its key
}

// Answered reports whether KyCalendar itself answered about this one account or part. A proxy, a
// deploy, an outage, a wrong secret or a limit is no answer: every other request would get the same.
func Answered(status int, body []byte) bool {
	switch {
	case status >= http.StatusInternalServerError, status == http.StatusTooManyRequests, status == http.StatusUnauthorized,
		status == http.StatusNotFound && Outcome(body) != "no_user":
		return false
	}
	return json.Valid(body)
}

// ArrivalAnswer reads KyCalendar's answer (contract 4b). Whatever isn't listed is tried again.
func ArrivalAnswer(status int, body []byte) ArrivalResult {
	code := Outcome(body)
	switch {
	case status == http.StatusOK && (code == "pending" || code == "duplicate"):
		var v struct {
			Refresh bool `json:"refresh_key"`
		}
		_ = json.Unmarshal(body, &v)
		return ArrivalResult{Done: true, Refresh: v.Refresh}
	case status == http.StatusNotFound && code == "no_user":
		return ArrivalResult{Done: true, NoUser: true}
	case status == http.StatusConflict && code == "stale_key":
		return ArrivalResult{Done: true, Missed: "stale_key", Refresh: true}
	case status == http.StatusBadRequest && code == "bad_body", status == http.StatusUnprocessableEntity && code == "bad_itip":
		return ArrivalResult{Done: true, Missed: "refused"}
	}
	return ArrivalResult{}
}

// Tags makes the keyed hashes under which KyPost counts senders and recognises invitations. Its
// key lies in the secret store only: with the database alone nobody can test an address.
type Tags struct{ key []byte }

// TagsKeyFile is the name of the key's file in the secret store.
const TagsKeyFile = "calendar-hash.key"

// LoadTags reads calendar-hash.key. It never creates it: every replica and the receiving process
// need the same one.
func LoadTags() (*Tags, error) {
	key, err := cryptutil.LoadKey(config.SecretFile("KYPOST_CALENDAR_HASH_KEY_FILE", TagsKeyFile))
	if err != nil {
		return nil, err
	}
	return NewTags(key)
}

// NewTags uses key, which has 32 bytes.
func NewTags(key []byte) (*Tags, error) {
	if len(key) != 32 {
		return nil, errors.New("calendar-hash.key must hold 32 bytes")
	}
	return &Tags{key: key}, nil
}

func (t *Tags) tag(label string, fields ...string) string {
	m := hmac.New(sha256.New, t.key)
	m.Write(bind(append([]string{"kypost/calendar/" + label + "/1"}, fields...)...))
	return hex.EncodeToString(m.Sum(nil))
}

// Invitation says "this person got this invitation from this organizer". uid is as written.
func (t *Tags) Invitation(owner, uid, organizer string) string {
	return t.tag("invitation", owner, uid, organizer)
}

// Event stands for one event of sender's to one guest, to find an older message about it. It names
// the sender because a uid is no secret: every guest knows it.
func (t *Tags) Event(org, sender, uid, from, guest string) string {
	return t.tag("event", org, sender, uid, from, guest)
}

// Guest stands for the address of a guest, whoever invites them.
func (t *Tags) Guest(address string) string { return t.tag("guest", address) }

// Sender and Domain stand for a sender and their domain among one person's waiting parts.
func (t *Tags) Sender(owner, address string) string { return t.tag("sender", owner, address) }
func (t *Tags) Domain(owner, domain string) string  { return t.tag("domain", owner, domain) }
