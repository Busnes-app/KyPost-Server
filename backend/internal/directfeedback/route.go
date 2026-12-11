package directfeedback

import "strings"

const BaseDomain = "fb.krotrimail.com"

// InNamespace reserves the entire feedback DNS subtree before any
// recipient lookup, even on deployments that have no feedback route.
func InNamespace(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	return domain == BaseDomain || strings.HasSuffix(domain, "."+BaseDomain)
}
