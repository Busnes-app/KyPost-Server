package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"golang.org/x/net/idna"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// internalKeys classifies the addresses on a hosted cell's own mail domains, in every
// org, for asker. The result holds each of them as asked, trimmed and in lower case: with
// its account's current key, or with tierNone for every address without one, whatever the
// reason. An address on another domain is absent. The answer is final: no contact, pin or
// WKD key replaces it.
func (s *Server) internalKeys(ctx context.Context, asker string, addresses []string, preferV6 bool) (map[string]resolvedKey, error) {
	out := map[string]resolvedKey{}
	err := s.internalAccounts(ctx, asker, addresses, func(address string, u *users.User, masked string) error {
		rk, err := s.recipientKey(ctx, asker, u, masked, preferV6)
		out[address] = rk
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// recipientKey is the key of an address as keyHolderOf found it: accountKey, or for a masked
// address the key of its own that its owner's webmail published, which nothing ties to the
// account. A masked address without one has tierNone.
//
// Like the reads before it, it costs an address without a key as much as a masked one: the
// asker's own list is read then, and not used. Whether the owner's devices are ready for v6
// isn't asked for a masked address: the answer would tell something about the account.
func (s *Server) recipientKey(ctx context.Context, asker string, u *users.User, masked string, preferV6 bool) (resolvedKey, error) {
	none := resolvedKey{Tier: tierNone}
	if u != nil && masked == "" {
		if rk, err := s.accountKey(*u, preferV6); err != nil || rk.Usable {
			return rk, err
		}
	}
	id, address := asker, "none"
	if masked != "" {
		id, address = u.ID, masked
	}
	if id == "" {
		return none, nil
	}
	keyRead("store")
	store, err := s.userStore(id)
	var k state.AddressKey
	found := false
	if err == nil {
		k, found, err = store.PublishedAddressKey(ctx, address)
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	switch {
	case masked == "":
		return none, nil // the asker's own, read for the time only
	case err != nil:
		return none, err
	case !found, u.PGPProtection() != users.PGPProtectionClient, u.PGPKeyring == nil, k.Secret != u.PGPKeyring.AddressSecret:
		return none, nil // none yet, or calculated from a secret the account no longer has or uses
	}
	certificate, fingerprint, selected := k.V4Certificate, k.V4, "v4"
	if preferV6 {
		certificate, fingerprint, selected = k.V6Certificate, k.V6, "pq"
	}
	armored, err := armorCertificate(certificate)
	if err != nil {
		return none, err
	}
	return resolvedKey{Armored: armored, Fingerprint: fingerprint, Tier: tierContactVerified, Usable: true, Capability: "pq", SelectedCapability: selected, masked: true}, nil
}

// armorCertificate writes the bytes as they are, so that the owner can compare them.
func armorCertificate(certificate []byte) (string, error) {
	var b strings.Builder
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(certificate); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil { // writes the end of the text
		return "", err
	}
	return b.String(), nil
}

// internalAccounts is the one classification of a hosted cell's addresses. It calls visit
// once for each address on a mail domain the cell has configured or an organisation has here,
// with the account whose key it may have, or nil for none, and for a masked address that
// address (keyHolderOf).
//
// An error means that at least one address could not be told, which is never "no key", and
// what visit was told is void: callers send nothing. A domain that is not verified yet is
// such a case, and so is a domain added, verified or retired while this runs: the domains
// are read again at the end, so they and the ledger make one reading. No refusal of the
// ledger is read as an answer either, since it reports failed reads as refusals too
// (sso.ErrNativeProvisioning).
func (s *Server) internalAccounts(ctx context.Context, asker string, addresses []string, visit func(address string, u *users.User, masked string) error) error {
	set, err := s.nativeDomains.ReadSet()
	if err != nil {
		return err
	}
	if len(set.Domains) == 0 {
		return errors.New("no mail domain is configured")
	}
	customers := map[string]string{} // the scope of each other domain asked for, "" if nobody's here
	done := map[string]bool{}
	for _, address := range addresses {
		if err := ctx.Err(); err != nil { // not every reading below stops by itself
			return err
		}
		asked := strings.ToLower(strings.TrimSpace(address))
		if done[asked] {
			continue
		}
		done[asked] = true
		// However it is written (quotes, a display name, umlauts), a hosted address is never
		// taken for an outside one.
		address = asked
		clean, parseErr := asciiAddress(asked)
		if errors.Is(parseErr, errNoASCIIDomain) {
			if err := visit(asked, nil, ""); err != nil { // nobody can tell whose it is: no key, never outside
				return &unreadableAddress{asked, err}
			}
			continue
		}
		if parseErr == nil {
			address = strings.ToLower(clean)
		}
		name := sso.AddressDomain(address)
		domain, own := set.Domains[name]
		switch {
		case own && !domain.Established:
			return &unreadableAddress{asked, fmt.Errorf("the mail domain %s is not verified yet", name)}
		case !own && slices.Contains(set.Retired, name):
			continue // served elsewhere now; the ledger keeps its old addresses
		case !own:
			scope, seen := customers[name]
			if !seen {
				if scope, err = s.customerDomain(ctx, name); err != nil {
					return &unreadableAddress{asked, err}
				}
				customers[name] = scope
			}
			own = scope != ""
		}
		var u *users.User
		masked := ""
		if parseErr == nil {
			reader := asker
			if !own {
				reader = "" // only whether the ledger has it
			}
			hosted, owner, base, err := s.keyHolderOf(ctx, reader, address)
			if err == nil && hosted && !own {
				err = fmt.Errorf("the ledger has an address on %s, which is no mail domain of this server", name)
			}
			if err != nil {
				return &unreadableAddress{asked, err}
			}
			u, masked = owner, base
		}
		if !own {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := visit(asked, u, masked); err != nil {
			return &unreadableAddress{asked, err}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	after, err := s.nativeDomains.ReadSet()
	if err == nil && (after.Generation != set.Generation || !slices.Equal(after.Retired, set.Retired) ||
		!maps.EqualFunc(after.Domains, set.Domains, func(a, b sso.NativeDomain) bool { return a.Established == b.Established })) {
		err = errors.New("the mail domains changed during the reading")
	}
	for name, scope := range customers {
		if err != nil {
			return err
		}
		var now string
		if now, err = s.customerDomain(ctx, name); err == nil && now != scope {
			err = errors.New("a customer's mail domain changed during the reading")
		}
	}
	return err
}

// customerDomain is the scope of an organisation's own mail domain, "" for a domain that no
// organisation here has. A binding that can't be told is an error.
func (s *Server) customerDomain(ctx context.Context, name string) (string, error) {
	// Startup refused a bad value.
	if on, err := config.CustomDomainsEnabled(); err != nil || !on || s.tenancy == nil {
		return "", nil
	}
	scope, known, err := tenancy.MailDomainScope(ctx, s.tenancy, name)
	if err == nil && !known {
		err = errors.New("a customer's mail domain isn't confirmed since the restore")
	}
	return scope, err
}

var errNoASCIIDomain = errors.New("the domain of a recipient address has no ASCII form")

// recipientDomain is idna.Lookup with hyphens where browsers and ICU take them: "ab--cd".
var recipientDomain = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.Transitional(false), idna.CheckHyphens(false))

// asciiAddress is the one form of a recipient of a hosted server: no name, comment or quotes,
// and the domain as the ledger, the domain settings and SMTP have it. The apps bring addresses
// into the same form (testdata/recipient-addresses.json).
func asciiAddress(entry string) (string, error) {
	parsed, err := mail.ParseAddress(entry)
	if err != nil {
		return "", err
	}
	at := strings.LastIndexByte(parsed.Address, '@')
	domain := strings.ToLower(parsed.Address[at+1:])
	if strings.ContainsFunc(domain, func(r rune) bool { return r > unicode.MaxASCII }) {
		if domain, err = recipientDomain.ToASCII(domain); err != nil {
			return "", errNoASCIIDomain
		}
	}
	return parsed.Address[:at+1] + domain, nil
}

// asciiRecipients brings the recipients of a send into that form before anything reads them, or
// answers the request and reports false. A server for one organisation takes them as they are.
func (s *Server) asciiRecipients(w http.ResponseWriter, lists ...[]string) bool {
	for _, list := range lists {
		for i, entry := range list {
			clean, err := asciiAddress(entry)
			switch {
			case !s.multiTenant() || strings.TrimSpace(entry) == "":
			case err != nil:
				http.Error(w, "invalid recipient address", http.StatusBadRequest)
				return false
			default:
				list[i] = clean
			}
		}
	}
	return true
}

// unreadableAddress is an address whose state can't be told. Its text doesn't name it.
type unreadableAddress struct {
	address string
	err     error
}

func (e *unreadableAddress) Error() string { return e.err.Error() }
func (e *unreadableAddress) Unwrap() error { return e.err }

// recipientKeysFailed tells the monitor of every failure, and the log at most once a
// minute for the same account and address, since a client asks again and again. An account
// has a few lines a minute for all addresses together, so invented ones can't fill the log.
func (s *Server) recipientKeysFailed(userID string, err error) {
	s.markRecipientKeysUnread(err)
	var at *unreadableAddress
	address := ""
	if errors.As(err, &at) {
		address = at.address
	}
	if ok, _ := s.keyErrorLogAccount.allow(userID); !ok {
		return
	}
	if ok, _ := s.keyErrorLog.allow(userID + "\x00" + address); ok {
		s.logger.Error("recipient keys could not be read", "user_id", userID, "error", logging.WithoutAddresses(err.Error(), address))
	}
}

// hostedRecipientKeys is internalKeys for the lookup routes: it counts the addresses
// towards the sender's limits and answers every failure itself, reporting false. On a
// server for one organisation it classifies nothing.
func (s *Server) hostedRecipientKeys(w http.ResponseWriter, r *http.Request, sender users.User, addresses []string, preferV6 bool) (map[string]resolvedKey, bool) {
	if !s.multiTenant() {
		return nil, true
	}
	keys, err := s.internalKeys(r.Context(), sender.ID, addresses, preferV6)
	if err == nil && len(keys) > 0 {
		err = s.chargeKeyLookups(r.Context(), sender, keys)
	}
	switch {
	case err == nil:
		return keys, true
	case errors.Is(err, tenancy.ErrKeyLookupQuota):
		writeKeyLookupLimit(w)
	default:
		s.recipientKeysFailed(sender.ID, err)
		writeUnavailable(w)
	}
	return nil, false
}

func writeKeyLookupLimit(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"code": "key_lookup_limit", "error": "Too many new addresses looked up today. Try again later."})
}

func (s *Server) chargeKeyLookups(ctx context.Context, sender users.User, keys map[string]resolvedKey) error {
	if !s.pairingSecretConfigured() {
		return errors.New("no secret to count lookups with")
	}
	lookups := make([]tenancy.KeyLookup, 0, len(keys))
	for address, rk := range keys {
		mac := hmac.New(sha256.New, []byte(s.pairingSecret))
		fmt.Fprintf(mac, "recipient-key-lookup\x00%s\x00%s", sender.ID, address)
		lookups = append(lookups, tenancy.KeyLookup{MAC: hex.EncodeToString(mac.Sum(nil)), Miss: !rk.Usable})
	}
	return tenancy.ChargeKeyLookups(ctx, s.tenancy, sender.OrgID, sender.ID, lookups, time.Now())
}

// StartKeyLookupSweeper deletes counted lookups older than a day.
func (s *Server) StartKeyLookupSweeper(ctx context.Context) {
	if !s.multiTenant() {
		return
	}
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := tenancy.SweepKeyLookups(ctx, s.tenancy, time.Now()); err != nil && ctx.Err() == nil {
			s.logger.Error("key lookup sweep failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
