// Package brand holds the user-visible product names from ky-ui's brand profiles.
//
// brand.json (Ky) and brand-krotri.json (Krotri) are byte-for-byte copies of
// frontend/src/ky-ui/ (brand_test.go enforces it); after a ky-ui sync, copy them
// again. Only the private hosted build (config.HostedBuild) selects Krotri; every
// other build is Ky (ky-ui README "Brand"), never a runtime setting. Display
// names only: identifiers (capsule AppName, X-KyPost-* headers, KYPOST_* env,
// the kypost:// scheme) stay Ky.
package brand

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

var (
	//go:embed brand.json
	kyProfile []byte
	//go:embed brand-krotri.json
	hostedProfile []byte
)

type profile struct {
	Suite   string `json:"suite"`
	Strings struct {
		EncryptedMailSubject string `json:"encryptedMailSubject"`
	} `json:"strings"`
	Products map[string]struct {
		Name string `json:"name"`
	} `json:"products"`
}

// load parses the hosted build's profile, or Ky's for every other build.
func load(hosted bool) profile {
	raw := kyProfile
	if hosted {
		raw = hostedProfile
	}
	var p profile
	if err := json.Unmarshal(raw, &p); err != nil {
		panic("brand: " + err.Error())
	}
	return p
}

var selected = load(config.HostedBuild)

// Name is this app's display name ("KyPost"; "Krotri Mail" in the hosted build).
func Name() string { return selected.Products["kypost"].Name }

// Suite is the suite's name ("Ky"; "Krotri" in the hosted build).
func Suite() string { return selected.Suite }

// EncryptedMailSubject is the outer Subject of new encrypted mail.
func EncryptedMailSubject() string { return selected.Strings.EncryptedMailSubject }

// EncryptedMailSubjects is that Subject in every flavour: an app of one flavour may send
// through a server of the other.
func EncryptedMailSubjects() []string {
	return []string{load(false).Strings.EncryptedMailSubject, load(true).Strings.EncryptedMailSubject}
}

// CheckFrontend refuses a web app in dir whose page title is not this build's name. The
// hosted build runs it at startup, so a hosted image that carries the Ky web app (built
// without KY_BRAND=krotri) never serves it.
func CheckFrontend(dir string) error { return checkFrontend(dir, Name()) }

func checkFrontend(dir, name string) error {
	index, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		return fmt.Errorf("the web app: %w", err)
	}
	if !bytes.Contains(index, []byte("<title>"+name+"</title>")) {
		return fmt.Errorf("%s is not the %s web app", filepath.Join(dir, "index.html"), name)
	}
	return nil
}
