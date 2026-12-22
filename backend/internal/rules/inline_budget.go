package rules

import (
	"net/mail"
	"net/textproto"
	"strings"
)

// Inline pre-evaluation bounds for synchronous same-cell local delivery sorting.
// Go's regexp.MatchString cannot be interrupted mid-match once started, so the
// send path estimates total rule work BEFORE calling Evaluate and defers any
// over-budget (message, rule-set) pair unlabelled to the background poller.
//
// Chosen from the measured regex cost documented in engine.go / budget_test.go
// (~32 ms per MiB for a 25-alternative legal alternation): 128 KiB of total
// regex candidate text and 2 MiB of total non-regex candidate text keep the
// worst allowed case well under 200 ms per recipient even under -race, while
// passing ordinary user rule sets and typical messages inline.
const (
	maxInlineRules             = 64
	maxInlineConditions        = 256
	maxInlineRegexOps          = 32
	maxInlineRegexWorkBytes    = 128 << 10
	maxInlineNonRegexWorkBytes = 2 << 20
)

// WithinInlineBudget reports whether evaluating activeRules against input fits
// inside the synchronous inline delivery work cap without running any regex or
// allocating candidate copies. Callers that receive false leave the message
// unlabelled for the background poller.
func WithinInlineBudget(input EvalInput, activeRules []Rule) bool {
	var (
		enabledRules    int
		totalConditions int
		regexOps        int
		regexWorkBytes  int64
		otherWorkBytes  int64
	)
	var walk func(MatchGroup) bool
	walk = func(g MatchGroup) bool {
		for _, c := range g.Conditions {
			totalConditions++
			if totalConditions > maxInlineConditions {
				return false
			}
			if c.Group != nil {
				if !walk(*c.Group) {
					return false
				}
				continue
			}
			ops, bytes := inlineConditionWork(c, input)
			if isRegexComparator(c.Comparator) {
				regexOps += ops
				regexWorkBytes += bytes
				if regexOps > maxInlineRegexOps || regexWorkBytes > maxInlineRegexWorkBytes {
					return false
				}
			} else {
				otherWorkBytes += bytes
				if otherWorkBytes > maxInlineNonRegexWorkBytes {
					return false
				}
			}
		}
		return true
	}
	for _, r := range activeRules {
		if !r.Enabled || !folderInScope(r.Scope, input.Folder) {
			continue
		}
		enabledRules++
		if enabledRules > maxInlineRules {
			return false
		}
		if !walk(r.Match) {
			return false
		}
	}
	return true
}

func isRegexComparator(comparator string) bool {
	switch strings.ToLower(strings.TrimSpace(comparator)) {
	case "matches", "regex":
		return true
	default:
		return false
	}
}

func inlineConditionWork(c Condition, input EvalInput) (ops int, bytes int64) {
	field := strings.ToLower(strings.TrimSpace(c.Field))
	switch field {
	case "header":
		if input.Headers == nil {
			return 0, 0
		}
		values := input.Headers[textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(c.Header))]
		if len(values) == 0 {
			return 0, 0
		}
		for _, v := range values {
			bytes += int64(len(v))
		}
		return len(values), bytes
	case "keyword":
		if len(input.Keywords) == 0 {
			return 0, 0
		}
		for _, k := range input.Keywords {
			bytes += int64(len(k))
		}
		return len(input.Keywords), bytes
	default:
		val := fieldValue(input, field)
		if c.Part != "" {
			// Guard raw length before parsing so WithinInlineBudget itself never
			// spends time parsing an oversized address list.
			if int64(len(val)) > maxInlineNonRegexWorkBytes {
				return maxInlineRegexOps + 1, int64(len(val))
			}
			list, err := mail.ParseAddressList(val)
			if err != nil {
				if len(val) == 0 {
					return 0, 0
				}
				return 1, int64(len(val))
			}
			// Count each parsed address, matching addressParts/conditionMatches,
			// and charge both the list parse and the per-address match text.
			var partBytes int64
			for _, a := range list {
				partBytes += int64(len(a.Address))
			}
			return len(list), int64(len(val)) + partBytes
		}
		return 1, int64(len(val))
	}
}
