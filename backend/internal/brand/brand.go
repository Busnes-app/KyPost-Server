// Package brand holds the user-visible product names from ky-ui's brand.json.
//
// brand.json here is a byte-for-byte copy of frontend/src/ky-ui/brand.json
// (brand_test.go enforces it); after a ky-ui sync, copy it again. Display names
// only: identifiers (capsule AppName, X-KyPost-* headers, KYPOST_* env, the
// kypost:// scheme) stay Ky.
package brand

import (
	_ "embed"
	"encoding/json"
)

//go:embed brand.json
var raw []byte

type product struct {
	Name string `json:"name"`
}

var config struct {
	Strings struct {
		EncryptedMailSubject string `json:"encryptedMailSubject"`
	} `json:"strings"`
	Products map[string]product `json:"products"`
}

func init() {
	if err := json.Unmarshal(raw, &config); err != nil {
		panic("brand: " + err.Error())
	}
}

// Name is this app's display name ("Zentri.me Mail").
func Name() string { return config.Products["kypost"].Name }

// EncryptedMailSubject is the outer Subject of new encrypted mail.
func EncryptedMailSubject() string { return config.Strings.EncryptedMailSubject }
