package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// AndroidAssetLinksEnv holds either a JSON array or a path to a JSON array file
// served at GET /.well-known/assetlinks.json for Android App Link verification.
const AndroidAssetLinksEnv = "KY_ANDROID_ASSETLINKS_JSON"

// AndroidAssetLinks reads and validates KY_ANDROID_ASSETLINKS_JSON. A hosted or
// multi-tenant install refuses a malformed, empty, or unreadable value; a
// single-tenant install logs a warning and returns "".
func AndroidAssetLinks() (string, error) {
	strict := HostedBuild || strings.TrimSpace(os.Getenv("KYPOST_TENANCY")) == TenancyMulti
	return LoadAndroidAssetLinks(os.Getenv(AndroidAssetLinksEnv), strict)
}

// LoadAndroidAssetLinks parses raw (inline JSON array or file path) and ensures
// it is a non-empty JSON array. When strict is true, invalid values return an
// error; otherwise a warning is logged and "" is returned.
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
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return assetLinksFailure(strict, fmt.Errorf("not a JSON array: %w", err))
	}
	if len(arr) == 0 {
		return assetLinksFailure(strict, errors.New("empty array"))
	}
	return raw, nil
}

func assetLinksFailure(strict bool, err error) (string, error) {
	if strict {
		return "", fmt.Errorf("%s: %w", AndroidAssetLinksEnv, err)
	}
	slog.Warn("ignoring invalid "+AndroidAssetLinksEnv, "error", err.Error())
	return "", nil
}
