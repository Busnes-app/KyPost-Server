package mailmsg

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const forwardSRSHours = 7 * 24

var errForwardSRS = errors.New("invalid or unsupported forwarding return address")

var srsEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ForwardSRS emits one SRS0 envelope sender for a forwarding attempt. Store
// the full address with the attempt; authenticating it does not authorize a
// replay or delivery of a bounce to the original sender.
func ForwardSRS(sender, domain string, key []byte, now time.Time) (string, error) {
	user, host, found := strings.Cut(sender, "@")
	host = strings.ToLower(host)
	if !found || !relayDNSName(domain) || !relayDNSName(host) || validateSMTPAddress("sender", sender) != nil || len(key) != 32 || now.Unix() < 0 ||
		strings.ContainsFunc(user, func(c rune) bool { return c < 33 || c > 126 }) {
		return "", errForwardSRS
	}
	// Collision resistance here is within the same sender and hour. The
	// caller still reserves this exact address uniquely with its attempt.
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errForwardSRS
	}
	seed := srsEncoding.EncodeToString(nonce[:])
	tail := strconv.FormatInt(now.Unix()/3600, 36) + "=" + host + "=" + user
	local := "SRS0=" + seed + forwardSRSHash(key, domain, seed, tail) + "=" + tail
	address := local + "@" + domain
	if len(address) > 254 || len(local) > 64 || validateSMTPAddress("sender", address) != nil {
		return "", errForwardSRS
	}
	return address, nil
}

func forwardSRSHash(key []byte, domain, seed, tail string) string {
	m := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(m, "kypost-forward-srs0\x00%s\x00%s\x00%s", domain, seed, tail)
	return srsEncoding.EncodeToString(m.Sum(nil)[:8])
}

// ValidForwardSRS only authenticates the service return path. Feedback must
// additionally match an existing, scoped attempt in the durable ledger.
func ValidForwardSRS(address, domain string, key []byte, now time.Time) bool {
	local, host, found := strings.Cut(address, "@")
	if !found || host != domain || !relayDNSName(domain) || len(key) != 32 || len(local) > 64 || len(address) > 254 || validateSMTPAddress("recipient", address) != nil {
		return false
	}
	parts := strings.SplitN(local, "=", 5)
	if len(parts) != 5 || parts[0] != "SRS0" || len(parts[1]) != 23 || !relayDNSName(parts[3]) || parts[4] == "" {
		return false
	}
	hour, err := strconv.ParseInt(parts[2], 36, 64)
	nowHour := now.Unix() / 3600
	if err != nil || hour < 0 || hour > nowHour || nowHour-hour >= forwardSRSHours {
		return false
	}
	seed, signature := parts[1][:10], parts[1][10:]
	return hmac.Equal([]byte(signature), []byte(forwardSRSHash(key, domain, seed, strings.Join(parts[2:], "="))))
}
