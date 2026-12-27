package tenancy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Busnes-app/ky-primitives/keyfile"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/route53"
)

// DKIMCredentialsFile holds the access key of the DNS zone at the DKIM suffix, in SECRET_DIR.
// The operator provisions it, and no backup takes it.
const DKIMCredentialsFile = "dkim-dns.credentials"

// LoadDKIMPublisher returns the writer of the zone that config.DKIMZoneEnv names, nil when it
// names none. It does not ask whether customers' domains are on: the erasure of an
// organization has to remove its records where they are off too. Nothing is sent here.
func LoadDKIMPublisher(secretDir string) (DKIMPublisher, error) {
	zone := os.Getenv(config.DKIMZoneEnv) // blanks alone are a mistake, not "none"
	if zone == "" {
		return nil, nil
	}
	if mode, _, err := config.Tenancy(); err != nil || mode != config.TenancyMulti {
		return nil, errors.New(config.DKIMZoneEnv + " requires KYPOST_TENANCY=multi")
	}
	suffix, _, err := config.CustomDomainDNS()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", config.DKIMZoneEnv, err)
	}
	raw, err := keyfile.ReadPrivate(filepath.Join(secretDir, DKIMCredentialsFile), 1024)
	if err != nil {
		return nil, fmt.Errorf("%s requires %s, a private file in SECRET_DIR", config.DKIMZoneEnv, DKIMCredentialsFile)
	}
	id, secret, ok := accessKey(string(raw))
	if !ok {
		return nil, errors.New(DKIMCredentialsFile + " must hold one AWS_ACCESS_KEY_ID= line and one AWS_SECRET_ACCESS_KEY= line")
	}
	c, err := route53.New(zone, suffix, id, secret)
	if err != nil {
		return nil, fmt.Errorf("%s or %s: %w", config.DKIMZoneEnv, DKIMCredentialsFile, err)
	}
	return c, nil
}

// accessKey reads the two lines of the file. route53.New refuses an empty value.
func accessKey(file string) (id, secret string, ok bool) {
	values := map[string]string{}
	for line := range strings.Lines(file) {
		name, value, _ := strings.Cut(strings.TrimRight(line, "\r\n"), "=")
		if _, twice := values[name]; twice {
			return "", "", false
		}
		values[name] = value
	}
	return values["AWS_ACCESS_KEY_ID"], values["AWS_SECRET_ACCESS_KEY"], len(values) == 2
}
