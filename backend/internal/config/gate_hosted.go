//go:build kyhosted && !kye2e

package config

// The private hosted build (ky-kubernetes docs/HOSTED-BUILD.md). It runs only
// KYPOST_TENANCY=multi, and only with one of hostedIssuerHosts. No public image carries it:
// scripts/check-release-image.sh refuses one that does. With kye2e as well, nothing compiles.
const MultiTenantBuild = true

const HostedBuild = true
