package config

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// AppleAppIDEnv is the one Apple app ID named in GET /.well-known/apple-app-site-association.
const AppleAppIDEnv = "KY_APPLE_APP_ID"

// allowedAppleAppIDs lists the official KyPost Apple app IDs, production and staging. The
// app named in the association file may receive this host's sign-in callback, so nothing
// else is accepted, and a host names one of them, never both.
var allowedAppleAppIDs = map[string]bool{
	"TATYN4X57D.org.kysecurity.mail":         true,
	"TATYN4X57D.org.kysecurity.mail.staging": true,
}

// AppleAppSiteAssociation returns the association file built from KY_APPLE_APP_ID, or ""
// when unset. A hosted or multi-tenant install refuses any other app ID; a single-tenant
// install logs a warning and returns "".
//
// The file names the app under webcredentials only. An applinks section would let any page
// or app push a callback into the app, so it is never written.
func AppleAppSiteAssociation() (string, error) {
	id := strings.TrimSpace(os.Getenv(AppleAppIDEnv))
	if id == "" {
		return "", nil
	}
	if !allowedAppleAppIDs[id] {
		err := fmt.Errorf("%s: unexpected app ID %q", AppleAppIDEnv, id)
		if HostedBuild || strings.TrimSpace(os.Getenv("KYPOST_TENANCY")) == TenancyMulti {
			return "", err
		}
		slog.Warn("ignoring invalid "+AppleAppIDEnv, "error", err.Error())
		return "", nil
	}
	return `{"webcredentials":{"apps":["` + id + `"]}}`, nil
}
