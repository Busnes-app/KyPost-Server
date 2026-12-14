package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
)

// AndroidAssetLinksEnv holds either a JSON array or a path to a JSON array file
// served at GET /.well-known/assetlinks.json for Android App Link verification.
const AndroidAssetLinksEnv = "KY_ANDROID_ASSETLINKS_JSON"

const androidAssetLinkHandleAllURLs = "delegate_permission/common.handle_all_urls"

// allowedAndroidAssetLinkPackages lists the official KyPost Android application IDs
// (Play, GitHub Releases, own F-Droid repo, and their staging variants) allowed to
// claim verified https:// App Links for native keyring sign-in.
var allowedAndroidAssetLinkPackages = map[string]bool{
	"org.kysecurity.mail":                       true,
	"org.kysecurity.mail.github":                true,
	"org.kysecurity.mail.fdroid":                true,
	"org.kysecurity.mail.krotri.fdroid":         true,
	"org.kysecurity.mail.krotri.fdroid.staging": true,
	"org.kysecurity.mail.staging":               true,
	"org.kysecurity.mail.github.staging":        true,
	"org.kysecurity.mail.fdroid.staging":        true,
}

type androidAssetLinkStatement struct {
	Relation []string `json:"relation"`
	Target   struct {
		Namespace              string   `json:"namespace"`
		PackageName            string   `json:"package_name"`
		SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
	} `json:"target"`
}

// AndroidAssetLinks reads and validates KY_ANDROID_ASSETLINKS_JSON. A hosted or
// multi-tenant install refuses a malformed, empty, unreadable, or structurally
// invalid value; a single-tenant install logs a warning and returns "".
func AndroidAssetLinks() (string, error) {
	strict := HostedBuild || strings.TrimSpace(os.Getenv("KYPOST_TENANCY")) == TenancyMulti
	return LoadAndroidAssetLinks(os.Getenv(AndroidAssetLinksEnv), strict)
}

// IsValidAndroidAssetLinks reports whether raw is a non-empty, structurally valid
// Android Digital Asset Links JSON array targeting an approved KyPost Android
// package with SHA-256 signing certificate fingerprints and handle_all_urls.
func IsValidAndroidAssetLinks(raw string) bool {
	raw = strings.TrimSpace(raw)
	return raw != "" && validateAndroidAssetLinksJSON(raw) == nil
}

// LoadAndroidAssetLinks parses raw (inline JSON array or file path) and verifies
// every statement targets an approved KyPost Android package with namespace
// android_app, relation delegate_permission/common.handle_all_urls, and valid
// uppercase SHA-256 certificate fingerprints. When strict is true, invalid values
// return an error; otherwise a warning is logged and "" is returned.
func LoadAndroidAssetLinks(raw string, strict bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.HasPrefix(raw, "[") {
		if strings.HasPrefix(raw, "{") {
			return assetLinksFailure(strict, errors.New("not a JSON array"))
		}
		data, err := os.ReadFile(raw)
		if err != nil {
			return assetLinksFailure(strict, fmt.Errorf("unreadable file %q: %w", raw, err))
		}
		raw = strings.TrimSpace(string(data))
	}
	if err := validateAndroidAssetLinksJSON(raw); err != nil {
		return assetLinksFailure(strict, err)
	}
	return raw, nil
}

func validateAndroidAssetLinksJSON(raw string) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var stmts []androidAssetLinkStatement
	if err := dec.Decode(&stmts); err != nil {
		return fmt.Errorf("invalid Android Asset Links JSON array: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data after JSON array")
	}
	if len(stmts) == 0 {
		return errors.New("empty array")
	}
	for i, stmt := range stmts {
		if stmt.Target.Namespace != "android_app" {
			return fmt.Errorf("entry %d: target.namespace must be android_app", i)
		}
		if !allowedAndroidAssetLinkPackages[stmt.Target.PackageName] {
			return fmt.Errorf("entry %d: unexpected target.package_name %q", i, stmt.Target.PackageName)
		}
		if !slices.Contains(stmt.Relation, androidAssetLinkHandleAllURLs) {
			return fmt.Errorf("entry %d: relation must include %s", i, androidAssetLinkHandleAllURLs)
		}
		if len(stmt.Target.SHA256CertFingerprints) == 0 {
			return fmt.Errorf("entry %d: target.sha256_cert_fingerprints must be non-empty", i)
		}
		for _, fp := range stmt.Target.SHA256CertFingerprints {
			if !validAndroidCertFingerprint(fp) {
				return fmt.Errorf("entry %d: invalid sha256_cert_fingerprints entry", i)
			}
		}
	}
	return nil
}

func validAndroidCertFingerprint(fp string) bool {
	// 32 uppercase hex byte pairs separated by 31 colons: 64 + 31 = 95 bytes.
	if len(fp) != 95 {
		return false
	}
	for i := range len(fp) {
		c := fp[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func assetLinksFailure(strict bool, err error) (string, error) {
	if strict {
		return "", fmt.Errorf("%s: %w", AndroidAssetLinksEnv, err)
	}
	slog.Warn("ignoring invalid "+AndroidAssetLinksEnv, "error", err.Error())
	return "", nil
}
