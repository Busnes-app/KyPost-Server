// Package rulesort files a message under one of the four default labels with fixed
// rules and no model: the sorter for instances that run without AI. It reads only
// what the caller already holds in memory, stores nothing and logs nothing.
package rulesort

import (
	"net/mail"
	"strings"
)

const (
	Primary    = "Primary"
	Updates    = "Updates"
	Promotions = "Promotions"
	Social     = "Social"
)

// maxBody bounds the text scanned, so a huge message costs the same as a small one.
const maxBody = 8 << 10

// Classify returns a default label for one message. h holds the header fields by
// canonical name and may be nil. Headers are sender-controlled, so they only
// move a message between the machine labels; a person's mail stays Primary.
func Classify(h map[string][]string, from, subject, body string) string {
	local, domain := splitFrom(from)
	text := strings.ToLower(subject + "\n" + clip(body))
	subj := strings.ToLower(subject)

	listy := len(h["List-Id"]) > 0 || len(h["List-Unsubscribe"]) > 0
	marketing := hasHeader(h, "Feedback-Id", "X-Campaign", "X-Campaignid", "X-Mailchimp-Id", "X-Mc-User", "X-Sg-Eid", "X-Mailgun-Tag", "X-Ses-Outgoing")
	auto := false
	for _, v := range h["Auto-Submitted"] {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" && v != "no" {
			auto = true
		}
	}
	for _, v := range h["Precedence"] {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "bulk", "list", "junk":
			listy = true
		}
	}

	security := containsAny(subj, securityMarkers)
	if socialDomain(domain) {
		if security {
			return Updates
		}
		return Social
	}
	if !listy && !marketing && !auto && !roleLocal(local) && !containsAny(text, unsubscribeMarkers) {
		return Primary
	}

	upd, promo := count(subj, updateMarkers)*2+count(text, updateMarkers), count(subj, promoMarkers)*2+count(text, promoMarkers)
	if auto || security {
		upd += 2
	}
	if marketing || containsAny(text, unsubscribeMarkers) {
		promo++
	}
	if local == "forum" || local == "community" {
		return Social
	}
	if promo > upd {
		return Promotions
	}
	if upd > 0 {
		return Updates
	}
	if marketing || listy {
		return Promotions
	}
	return Primary
}

func splitFrom(from string) (local, domain string) {
	addr := from
	if a, err := mail.ParseAddress(from); err == nil {
		addr = a.Address
	}
	addr = strings.ToLower(strings.TrimSpace(addr))
	local, domain, _ = strings.Cut(addr, "@")
	return local, domain
}

func socialDomain(d string) bool {
	for _, l := range strings.Split(d, ".") {
		if socialSites[l] {
			return true
		}
	}
	return false
}

func roleLocal(l string) bool {
	if strings.Contains(l, "noreply") || strings.Contains(l, "no-reply") || strings.Contains(l, "donotreply") {
		return true
	}
	return roleLocals[l]
}

func hasHeader(h map[string][]string, names ...string) bool {
	for _, n := range names {
		if len(h[n]) > 0 {
			return true
		}
	}
	return false
}

func clip(s string) string {
	if len(s) > maxBody {
		return s[:maxBody]
	}
	return s
}

func containsAny(s string, words []string) bool { return count(s, words) > 0 }

func count(s string, words []string) int {
	n := 0
	for _, w := range words {
		if strings.Contains(s, w) {
			n++
		}
	}
	return n
}
