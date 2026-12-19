package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/Busnes-app/ky-primitives/netallow"
)

// TrustedProxies is which peers may name the client address, and the one
// header they name it in.
type TrustedProxies struct {
	Nets []*net.IPNet
	// Header is the canonical header name: X-Forwarded-For or CF-Connecting-IP.
	Header string
}

// LoadTrustedProxies reads TRUSTED_PROXY_CIDRS and TRUSTED_PROXY_HEADER.
func LoadTrustedProxies() (TrustedProxies, error) {
	return ParseTrustedProxies(os.Getenv("TRUSTED_PROXY_CIDRS"), os.Getenv("TRUSTED_PROXY_HEADER"))
}

// ParseTrustedProxies parses comma-separated CIDRs or bare IPs, and a header of
// x-forwarded-for (default) or cf-connecting-ip. Any malformed value is an
// error: a typo must not change who is trusted.
func ParseTrustedProxies(cidrs, header string) (TrustedProxies, error) {
	var p TrustedProxies
	switch strings.ToLower(strings.TrimSpace(header)) {
	case "", "x-forwarded-for":
		p.Header = "X-Forwarded-For"
	case "cf-connecting-ip":
		p.Header = "CF-Connecting-IP"
	default:
		return p, errors.New("TRUSTED_PROXY_HEADER must be x-forwarded-for or cf-connecting-ip")
	}
	for _, field := range strings.Split(cidrs, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(field); err == nil {
			p.Nets = append(p.Nets, n)
			continue
		}
		ip := net.ParseIP(field)
		if ip == nil {
			return TrustedProxies{}, errors.New("TRUSTED_PROXY_CIDRS: " + field + " is not a CIDR or IP address")
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		p.Nets = append(p.Nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return p, nil
}

// LoadRateLimitExemptCIDRs reads RATE_LIMIT_EXEMPT_CIDRS, the operator's office
// networks whose requests skip per-IP sign-in limits, and returns its canonical
// form. Too broad, loopback or malformed refuses startup.
func LoadRateLimitExemptCIDRs() (string, error) {
	l, err := netallow.Parse(os.Getenv("RATE_LIMIT_EXEMPT_CIDRS"))
	if err != nil {
		return "", fmt.Errorf("RATE_LIMIT_EXEMPT_CIDRS: %w", err)
	}
	return l.String(), nil
}

// DefaultSSOStartPerMinute is the per-address SSO sign-in start rate: an office of 200
// behind one NAT address signs in within a minute.
const DefaultSSOStartPerMinute = 300

// SSOStartPerMinute reads KYPOST_SSO_START_PER_MINUTE, the SSO sign-in starts one
// address (IPv4, or IPv6 /64) may begin per minute; unset is DefaultSSOStartPerMinute.
// Anything but a whole number from 1 refuses startup.
func SSOStartPerMinute() (int, error) {
	raw := strings.TrimSpace(os.Getenv("KYPOST_SSO_START_PER_MINUTE"))
	if raw == "" {
		return DefaultSSOStartPerMinute, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, errors.New("KYPOST_SSO_START_PER_MINUTE must be a whole number of sign-ins per minute, at least 1")
	}
	return n, nil
}
