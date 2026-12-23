package config

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
)

// AppleAppIDEnv is the one Apple app ID named in GET /.well-known/apple-app-site-association.
const AppleAppIDEnv = "KY_APPLE_APP_ID"

// appleAppIDHosts pins each official KyPost Apple app ID to the one SERVER_BASE_URL host that
// may name it. The app named in the association file may receive that host's sign-in
// callback, so production never names the staging app, nor staging the production one.
var appleAppIDHosts = map[string]string{
	"TATYN4X57D.org.kysecurity.mail":         "mail.krotri.app",
	"TATYN4X57D.org.kysecurity.mail.staging": "mail.staging.krotri.app",
}

// AppleAppSiteAssociation returns the association file built from KY_APPLE_APP_ID, or ""
// when unset. A hosted or multi-tenant install refuses an unknown app ID, or one that
// belongs to another host; a single-tenant install logs a warning and returns "".
//
// The file names the app under webcredentials only. An applinks section would let any page
// or app push a callback into the app, so it is never written.
func AppleAppSiteAssociation() (string, error) {
	id := strings.TrimSpace(os.Getenv(AppleAppIDEnv))
	if id == "" {
		return "", nil
	}
	host, known := appleAppIDHosts[id]
	base, err := url.Parse(strings.TrimSpace(os.Getenv("SERVER_BASE_URL")))
	if !known || err != nil || base.Scheme != "https" || !strings.EqualFold(base.Host, host) {
		if known {
			err = fmt.Errorf("%s: app ID %q belongs to https://%s, not to this SERVER_BASE_URL", AppleAppIDEnv, id, host)
		} else {
			err = fmt.Errorf("%s: unexpected app ID %q", AppleAppIDEnv, id)
		}
		if HostedBuild || strings.TrimSpace(os.Getenv("KYPOST_TENANCY")) == TenancyMulti {
			return "", err
		}
		slog.Warn("ignoring invalid "+AppleAppIDEnv, "error", err.Error())
		return "", nil
	}
	return `{"webcredentials":{"apps":["` + id + `"]}}`, nil
}
