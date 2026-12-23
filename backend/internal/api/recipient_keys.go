package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// internalKeys classifies the addresses on a hosted cell's own mail domains, in every
// org. The result holds each of them as asked, trimmed and in lower case: with its account's current key, or
// with tierNone for every address without one, whatever the reason. An address on
// another domain is absent. The answer is final: no contact, pin or WKD key replaces it.
//
// An error means that at least one address could not be told, which is never "no key":
// callers answer 503 and nothing is sent. No refusal of the ledger is read as an answer
// either, since it reports failed reads as refusals too (sso.ErrNativeProvisioning).
func (s *Server) internalKeys(ctx context.Context, addresses []string, preferV6 bool) (map[string]resolvedKey, error) {
	out := map[string]resolvedKey{}
	err := s.internalAccounts(ctx, addresses, func(address string, u *users.User) error {
		rk, err := resolvedKey{Tier: tierNone}, error(nil)
		if u != nil {
			rk, err = s.accountKey(*u, preferV6)
		}
		out[address] = rk
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// internalAccounts calls visit once for each address on the cell's own mail domains, with
// the active account whose key it may have, or nil for none. See internalKeys.
func (s *Server) internalAccounts(ctx context.Context, addresses []string, visit func(address string, u *users.User) error) error {
	set, err := s.nativeDomains.ReadSet()
	if err != nil {
		return err
	}
	if len(set.Domains) == 0 {
		return errors.New("no mail domain is configured")
	}
	done := map[string]bool{}
	for _, address := range addresses {
		asked := strings.ToLower(strings.TrimSpace(address))
		if done[asked] {
			continue
		}
		done[asked] = true
		// However it is written (quotes, a display name), a hosted address is never taken
		// for an outside one.
		address = asked
		parsed, parseErr := mail.ParseAddress(asked)
		if parseErr == nil {
			address = strings.ToLower(parsed.Address)
		}
		if !set.Domains[sso.AddressDomain(address)].Established {
			continue
		}
		var u *users.User
		if parseErr == nil {
			if u, err = s.internalAccount(ctx, address); err != nil {
				return err
			}
		}
		if err := visit(asked, u); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) internalAccount(ctx context.Context, address string) (*users.User, error) {
	_, owner, err := s.keyOwnerOf(ctx, address)
	if err != nil || owner == "" {
		return nil, err
	}
	u, err := s.users.Get(owner)
	if errors.Is(err, users.ErrNotFound) {
		return nil, nil
	}
	if err != nil || !u.Active {
		return nil, err
	}
	return &u, nil
}

// hostedRecipientKeys is internalKeys for the lookup routes: it counts the addresses
// towards the sender's limits and answers every failure itself, reporting false. On a
// server for one organisation it classifies nothing.
func (s *Server) hostedRecipientKeys(w http.ResponseWriter, r *http.Request, sender users.User, addresses []string, preferV6 bool) (map[string]resolvedKey, bool) {
	if !s.multiTenant() {
		return nil, true
	}
	keys, err := s.internalKeys(r.Context(), addresses, preferV6)
	if err == nil && len(keys) > 0 {
		err = s.chargeKeyLookups(r.Context(), sender, keys)
	}
	switch {
	case err == nil:
		return keys, true
	case errors.Is(err, tenancy.ErrKeyLookupQuota):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"code": "key_lookup_limit", "error": "Too many new addresses looked up today. Try again later."})
	default:
		s.markRecipientKeysUnread(err)
		s.logger.Error("recipient keys could not be read", "user_id", sender.ID, "error", err.Error())
		writeUnavailable(w)
	}
	return nil, false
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
