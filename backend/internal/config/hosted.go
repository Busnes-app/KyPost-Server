package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

// hostedIssuerHosts are the only issuers a hosted build serves (ky-kubernetes
// docs/HOSTED-BUILD.md): production and the qualification cell. Exact hosts, no suffixes.
var hostedIssuerHosts = []string{"id.krotri.app", "id.staging.krotri.app"}

// hostedIssuer refuses anything but exactly https://<a hosted issuer host>.
func hostedIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" ||
		!slices.Contains(hostedIssuerHosts, strings.ToLower(u.Hostname())) {
		return fmt.Errorf("this is a hosted build: the issuer must be https://%s, got %q",
			strings.Join(hostedIssuerHosts, " or https://"), issuer)
	}
	return nil
}

// CheckBuildIssuer is the issuer check of a build that opens multi mode: the hosted issuers
// in the hosted build, .test in the end-to-end test build (CheckTestIssuer).
func CheckBuildIssuer(issuer string) error {
	if HostedBuild {
		return hostedIssuer(issuer)
	}
	return CheckTestIssuer(issuer)
}

// hostedCommands are what a hosted build runs besides the server modes (flags only): the
// multi-aware receiving family, the replica handshake, the entrypoint's native migration and
// the shared_v2 layout provisioning/probe (KyPost database redesign), the body size
// measurement of the hosted layout and the fences after a database restore. The others (setup wizard, backup verbs,
// migrate-to-postgres) act on a single-tenant install.
var hostedCommands = []string{"receiving", "accept-replica-config", "migrate-native", "shared-v2", "body-size-histogram", "fence-restored-database"}

// HostedCommand refuses, in a hosted build, every command outside hostedCommands and every
// KYPOST_TENANCY but exactly multi (unset included), before any single-tenant default.
// Server modes and accept-replica-config also require KYPOST_NATIVE_MAIL=true (K2).
func HostedCommand(args []string) error {
	if !HostedBuild {
		return nil
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !slices.Contains(hostedCommands, args[0]) {
		return fmt.Errorf("%s: not available in this hosted build", args[0])
	}
	if os.Getenv("KYPOST_TENANCY") != TenancyMulti {
		return errors.New("this is a hosted build: KYPOST_TENANCY=multi is required")
	}
	// Stateless MX hosts run `receiving` without KYPOST_NATIVE_MAIL; server modes and
	// accept-replica-config require native mail unconditionally.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") || args[0] == "accept-replica-config" {
		native, err := NativeMailEnabled()
		if err != nil {
			return err
		}
		if !native {
			return errors.New("this is a hosted build: KYPOST_NATIVE_MAIL=true is required")
		}
	}
	return nil
}
