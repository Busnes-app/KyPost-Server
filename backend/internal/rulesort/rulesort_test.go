package rulesort

import (
	"encoding/json"
	"os"
	"sort"
	"testing"
)

type corpusEmail struct {
	ID, Bucket, Sender, Subject, Body, Gold string
}

func loadCorpus(t *testing.T) []corpusEmail {
	t.Helper()
	b, err := os.ReadFile("../../cmd/modeleval/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ Emails []corpusEmail }
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c.Emails
}

// The floors are the measured rates, rounded down: a rule change that costs a
// label accuracy must say so here.
func TestCorpusAccuracyFloor(t *testing.T) {
	floor := map[string]float64{Primary: 0.9, Updates: 0.9, Promotions: 0.85, Social: 0.85}
	hit, total := map[string]int{}, map[string]int{}
	all := 0
	for _, e := range loadCorpus(t) {
		total[e.Gold]++
		if got := Classify(nil, e.Sender, e.Subject, e.Body); got == e.Gold {
			hit[e.Gold]++
			all++
		} else {
			t.Logf("miss %s: want %s got %s", e.ID, e.Gold, got)
		}
	}
	labels := make([]string, 0, len(total))
	for l := range total {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		rate := float64(hit[l]) / float64(total[l])
		t.Logf("%s: %d/%d = %.0f%%", l, hit[l], total[l], rate*100)
		if rate < floor[l] {
			t.Errorf("%s hit rate %.2f below floor %.2f", l, rate, floor[l])
		}
	}
	if r := float64(all) / 60; r < 0.9 {
		t.Errorf("overall %.2f below 0.90", r)
	}
}

func TestHeaders(t *testing.T) {
	h := func(k, v string) map[string][]string { return map[string][]string{k: {v}} }
	for _, c := range []struct {
		name, want, from, subj, body string
		h                            map[string][]string
	}{
		{"person", Primary, "Ann <ann.lee@corp.example>", "lunch?", "free thursday?", nil},
		{"person with list header is not Primary-proof", Updates, "ann@corp.example", "build deploy failed", "deploy failed", h("List-Id", "<ci.corp.example>")},
		{"auto-submitted", Updates, "ci@corp.example", "report", "see attached", h("Auto-Submitted", "auto-generated")},
		{"marketing feedback id", Promotions, "ann@shop.example", "hi", "hello", h("Feedback-Id", "1:camp:esp")},
		{"social domain", Social, "no-reply@mail.reddit.com", "reply", "hi", nil},
		{"social security alert", Updates, "security@facebookmail.com", "New device login", "x", nil},
		{"auto-submitted no", Primary, "ann@corp.example", "hi", "hello", h("Auto-Submitted", "no")},
	} {
		if got := Classify(c.h, c.from, c.subj, c.body); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}
