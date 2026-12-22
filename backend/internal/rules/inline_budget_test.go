package rules

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Pins the empirical basis for the inline budget constants: the worst allowed
// expensive legal regex rule set (using expensiveRuleSet's 25-alternative regex
// at the exact 128 KiB regex-work cap) and worst allowed body-contains rule set
// (at the exact 2 MiB non-regex cap) must both be accepted by WithinInlineBudget
// and finish Evaluate well under 200 ms with no artificial sleep.
func TestWithinInlineBudgetWorstAllowedCaseUnder200ms(t *testing.T) {
	t.Run("regex-at-cap", func(t *testing.T) {
		// 4 rules × 4 regex conditions = 16 regex ops × 8 KiB body = 128 KiB (exact cap).
		rs := expensiveRuleSet(t, 4, 4)
		body := strings.Repeat("harmless filler text ", 390) // ~8,190 B (16 × 8,190 = 131,040 <= 131,072)
		input := EvalInput{Folder: "INBOX", Body: body}
		if !WithinInlineBudget(input, rs) {
			t.Fatalf("expected 16×%d B regex rule set to fit within inline budget", len(body))
		}
		start := time.Now()
		Evaluate(context.Background(), input, rs)
		if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
			t.Fatalf("worst allowed regex case took %s; want < 200ms", elapsed)
		}
	})

	t.Run("body-contains-at-cap", func(t *testing.T) {
		conds := make([]Condition, 32)
		for i := range conds {
			conds[i] = Condition{Field: "body", Comparator: "contains", Value: fmt.Sprintf("needle-%02d", i)}
		}
		rs := []Rule{{
			Name:    "body-contains",
			Enabled: true,
			Match:   MatchGroup{Op: "anyof", Conditions: conds},
			Actions: []Action{{Type: "archive"}},
		}}
		body := strings.Repeat("a", 64<<10) // 32 × 64 KiB = 2 MiB (exact cap)
		input := EvalInput{Folder: "INBOX", Body: body}
		if !WithinInlineBudget(input, rs) {
			t.Fatal("expected 32×64 KiB body-contains rule to fit within inline budget")
		}
		start := time.Now()
		Evaluate(context.Background(), input, rs)
		if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
			t.Fatalf("worst allowed body-contains case took %s; want < 200ms", elapsed)
		}
	})
}

func TestWithinInlineBudgetRejectsExpensiveLegalRuleSets(t *testing.T) {
	t.Run("budget-test-expensive-ruleset", func(t *testing.T) {
		rs := expensiveRuleSet(t, 100, 300)
		input := EvalInput{Folder: "INBOX", Body: strings.Repeat("harmless filler text ", 5000)}
		if WithinInlineBudget(input, rs) {
			t.Fatal("expensive 100×300 legal regex rule set must be rejected before Evaluate")
		}
	})

	t.Run("single-regex-on-large-body", func(t *testing.T) {
		rs := expensiveRuleSet(t, 1, 1)
		input := EvalInput{Folder: "INBOX", Body: strings.Repeat("x", (128<<10)+1)}
		if WithinInlineBudget(input, rs) {
			t.Fatal("single regex on body > 128 KiB must be rejected before Evaluate")
		}
	})

	t.Run("multi-header-regex-amplification", func(t *testing.T) {
		rs := []Rule{{
			Name:    "hdr-regex",
			Enabled: true,
			Match:   MatchGroup{Op: "anyof", Conditions: []Condition{{Field: "header", Header: "X-Custom", Comparator: "regex", Value: "(foo|bar)+"}}},
			Actions: []Action{{Type: "archive"}},
		}}
		vals := make([]string, maxInlineRegexOps+1)
		for i := range vals {
			vals[i] = "value"
		}
		input := EvalInput{Folder: "INBOX", Headers: map[string][]string{"X-Custom": vals}}
		if WithinInlineBudget(input, rs) {
			t.Fatal("multi-valued header exceeding maxInlineRegexOps must be rejected")
		}
	})

	t.Run("large-body-contains", func(t *testing.T) {
		rs := []Rule{{
			Name:    "body-contains",
			Enabled: true,
			Match:   MatchGroup{Op: "allof", Conditions: []Condition{{Field: "body", Comparator: "contains", Value: "needle"}}},
			Actions: []Action{{Type: "spam"}},
		}}
		input := EvalInput{Folder: "INBOX", Body: strings.Repeat("a", (2<<20)+1)}
		if WithinInlineBudget(input, rs) {
			t.Fatal("body contains over 2 MiB must be rejected before Evaluate")
		}
	})

	t.Run("too-many-enabled-rules", func(t *testing.T) {
		rs := make([]Rule, maxInlineRules+1)
		for i := range rs {
			rs[i] = Rule{
				Name:    fmt.Sprintf("r-%d", i),
				Enabled: true,
				Match:   MatchGroup{Op: "allof", Conditions: []Condition{{Field: "from", Comparator: "is", Value: "a@b.test"}}},
				Actions: []Action{{Type: "archive"}},
			}
		}
		if WithinInlineBudget(EvalInput{Folder: "INBOX", From: "x@y.test"}, rs) {
			t.Fatal("more than maxInlineRules enabled rules must be rejected")
		}
		// Disabling one rule brings it back to the cap.
		rs[0].Enabled = false
		if !WithinInlineBudget(EvalInput{Folder: "INBOX", From: "x@y.test"}, rs) {
			t.Fatal("disabled rules must not count toward maxInlineRules")
		}
	})

	t.Run("address-part-counts-each-address", func(t *testing.T) {
		rs := []Rule{{
			Name:    "addr-part-regex",
			Enabled: true,
			Match:   MatchGroup{Op: "anyof", Conditions: []Condition{{Field: "to", Part: "user", Comparator: "regex", Value: "(foo|bar)+"}}},
			Actions: []Action{{Type: "archive"}},
		}}
		makeList := func(n int) string {
			addrs := make([]string, n)
			for i := range n {
				addrs[i] = fmt.Sprintf("u%02d+tag@example.test", i)
			}
			return strings.Join(addrs, ", ")
		}
		if !WithinInlineBudget(EvalInput{Folder: "INBOX", To: makeList(maxInlineRegexOps)}, rs) {
			t.Fatalf("expected %d addresses to fit within maxInlineRegexOps=%d", maxInlineRegexOps, maxInlineRegexOps)
		}
		if WithinInlineBudget(EvalInput{Folder: "INBOX", To: makeList(maxInlineRegexOps + 1)}, rs) {
			t.Fatalf("expected %d addresses to exceed maxInlineRegexOps=%d", maxInlineRegexOps+1, maxInlineRegexOps)
		}
		// Display names containing '@' do not inflate the parsed address count.
		quoted := `"a@b@c@d@e" <u00+tag@example.test>`
		if !WithinInlineBudget(EvalInput{Folder: "INBOX", To: quoted}, rs) {
			t.Fatal("single address with quoted '@' in display name should fit within budget")
		}
	})
}
