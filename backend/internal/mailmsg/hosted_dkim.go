package mailmsg

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
)

// HostedDKIMOwner is whose key a hosted customer domain's DKIM key is. It is sealed with the
// key and compared when the key is opened, so a row moved to another organisation, binding,
// domain or slot, or put back from an earlier generation, does not open.
type HostedDKIMOwner struct {
	Issuer     string `json:"issuer"`
	Cell       string `json:"cell"`
	Org        string `json:"org_id"`
	Binding    string `json:"binding_id"`
	Domain     string `json:"domain"` // A-label form
	Label      string `json:"label"`
	Suffix     string `json:"suffix"`
	Selector   string `json:"selector"`
	Generation int64  `json:"generation"`
	State      string `json:"state"`
}

type hostedDKIMRecord struct {
	Version int             `json:"version"`
	Owner   HostedDKIMOwner `json:"owner"`
	Key     DKIMKey         `json:"key"`
}

const (
	hostedDKIMVersion = 1
	hostedDKIMContext = "kypost/hosted-dkim/v1"
)

// ErrHostedDKIM is a hosted key that is missing, damaged or not its row's. Nothing replaces
// it on its own: a new key would sign what no published record verifies.
var ErrHostedDKIM = errors.New("hosted DKIM key unusable")

// newDKIMPrivate makes an RSA-2048 key in PKCS #8 DER.
func newDKIMPrivate() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// NewHostedDKIM makes o's key and returns it with its sealed form.
func NewHostedDKIM(o HostedDKIMOwner, wrap []byte, now time.Time) (DKIMKey, string, error) {
	der, err := newDKIMPrivate()
	if err != nil {
		return DKIMKey{}, "", err
	}
	k := DKIMKey{Domain: o.Domain, Selector: o.Selector, State: o.State, Private: der, CreatedAt: at(now)}
	if o.State == DKIMActive {
		k.ActivatedAt = k.CreatedAt
	}
	sealed, err := sealHostedDKIM(k, o, wrap)
	return k, sealed, err
}

func sealHostedDKIM(k DKIMKey, o HostedDKIMOwner, wrap []byte) (string, error) {
	raw, err := json.Marshal(hostedDKIMRecord{Version: hostedDKIMVersion, Owner: o, Key: k})
	if err != nil {
		return "", err
	}
	env, err := cryptutil.SealAssociated(raw, wrap, []byte(hostedDKIMContext))
	if err != nil {
		return "", err
	}
	sealed, err := json.Marshal(env)
	return string(sealed), err
}

// ActivateHostedDKIM seals k, o's next key, again as the one that signs from now on.
func ActivateHostedDKIM(k DKIMKey, o HostedDKIMOwner, wrap []byte, now time.Time) (string, error) {
	o.State, k.State, k.ActivatedAt = DKIMActive, DKIMActive, at(now)
	return sealHostedDKIM(k, o, wrap)
}

// RetireHostedDKIM seals k, o's active key, again as one that signs nothing more and whose
// record stays until keep.
func RetireHostedDKIM(k DKIMKey, o HostedDKIMOwner, wrap []byte, now, keep time.Time) (string, error) {
	o.State, k.State, k.RetiredAt, k.KeepPublishedUntil = DKIMRetiring, DKIMRetiring, at(now), at(keep)
	return sealHostedDKIM(k, o, wrap)
}

func openHostedDKIM(sealed string, wrap []byte) ([]byte, error) {
	env, ok := cryptutil.ParseEnvelope([]byte(sealed))
	if !ok {
		return nil, ErrHostedDKIM
	}
	raw, err := cryptutil.OpenAssociated(env, wrap, []byte(hostedDKIMContext))
	if err != nil {
		return nil, ErrHostedDKIM
	}
	return raw, nil
}

// HostedDKIMOpens reports whether wrap opens a sealed key, whoever's it is.
func HostedDKIMOpens(sealed string, wrap []byte) bool {
	_, err := openHostedDKIM(sealed, wrap)
	return err == nil
}

// OpenHostedDKIM opens a sealed key only if it is exactly o's.
func OpenHostedDKIM(sealed string, o HostedDKIMOwner, wrap []byte) (DKIMKey, error) {
	raw, err := openHostedDKIM(sealed, wrap)
	if err != nil {
		return DKIMKey{}, err
	}
	var r hostedDKIMRecord
	if json.Unmarshal(raw, &r) != nil || r.Version != hostedDKIMVersion || r.Owner != o ||
		r.Key.Domain != o.Domain || r.Key.Selector != o.Selector || r.Key.State != o.State {
		return DKIMKey{}, ErrHostedDKIM
	}
	if _, err := r.Key.signer(); err != nil {
		return DKIMKey{}, ErrHostedDKIM
	}
	return r.Key, nil
}

// PublicRecord is the TXT value receivers fetch for k.
func (k DKIMKey) PublicRecord() (string, error) { return k.publicRecord() }

// IsHostedDKIMRecord is true of every PublicRecord, of this server's or a lost key, and of no
// other text.
func IsHostedDKIMRecord(value string) bool {
	spki, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, dkimRecordStart))
	if err != nil {
		return false
	}
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return false
	}
	public, ok := key.(*rsa.PublicKey)
	if !ok {
		return false
	}
	again, err := dkimRecord(public)
	return err == nil && again == value
}

// Verifies reports whether a message k signs here verifies against record. Nothing is sent.
func (k DKIMKey) Verifies(record string) bool { return dkimSelfTest(k, record) }
