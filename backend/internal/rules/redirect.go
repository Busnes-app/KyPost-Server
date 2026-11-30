package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
)

var redirectID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func RedirectDestinations(list []Rule, activeOnly bool) []string {
	var ids []string
	seen := map[string]bool{}
	for _, r := range list {
		if activeOnly && !r.Enabled {
			continue
		}
		for _, a := range r.Actions {
			if a.Type == "redirect" && !seen[a.Value] {
				seen[a.Value] = true
				ids = append(ids, a.Value)
			}
		}
	}
	return ids
}

// ForwardRoutingHash excludes metadata and reads, which cannot change routing.
func ForwardRoutingHash(list []Rule) string {
	var relevant []Rule
	for _, r := range list {
		if !r.Enabled && len(RedirectDestinations([]Rule{r}, false)) == 0 {
			continue
		}
		var actions []Action
		for _, a := range r.Actions {
			if a.Type != "read" {
				actions = append(actions, a)
			}
		}
		if len(actions) != 0 {
			relevant = append(relevant, Rule{Enabled: r.Enabled, Order: r.Order, Scope: r.Scope, Match: r.Match, Actions: actions})
		}
	}
	sort.SliceStable(relevant, func(i, j int) bool { return relevant[i].Order < relevant[j].Order })
	raw, _ := json.Marshal(relevant)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func ForwardRoutingFileHash(raw []byte) (string, error) {
	var file rulesFile
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &file); err != nil {
			return "", err
		}
	}
	return ForwardRoutingHash(file.Rules), nil
}
