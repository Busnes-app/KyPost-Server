package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testS3Secret = "test-secret-value-5b1d"

func setS3(t *testing.T) {
	t.Setenv("KYPOST_S3_ENDPOINT", "https://s3.example.test")
	t.Setenv("KYPOST_S3_BUCKET", "kypost-test")
	t.Setenv("KYPOST_S3_REGION", "")
	t.Setenv("KYPOST_S3_ACCESS_KEY", "test-access")
	t.Setenv("KYPOST_S3_SECRET_KEY", testS3Secret)
	t.Setenv("KYPOST_S3_SECRET_KEY_FILE", "")
}

func clearS3(t *testing.T) {
	for _, k := range S3Vars {
		t.Setenv(k, "")
	}
}

// Single mode refuses every KYPOST_S3_* variable, so it cannot half-configure object storage.
func TestSingleRefusesObjectStorage(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "")
	t.Setenv("KYPOST_STAFF_ORG_ID", "")
	t.Setenv("KY_CELLS", "")
	for _, k := range S3Vars {
		clearS3(t)
		t.Setenv(k, "x")
		if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KYPOST_S3_") {
			t.Errorf("%s in single mode: %v", k, err)
		}
	}
	clearS3(t)
	t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", "65536")
	if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KYPOST_BODY_OBJECT_THRESHOLD") {
		t.Errorf("threshold in single mode: %v", err)
	}
	t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", "")
	if _, _, err := Tenancy(); err != nil {
		t.Fatal(err)
	}
}

// The threshold defaults to 128 KiB, accepts 8 KiB to 4 MiB and refuses 0, anything outside
// and anything that is not a whole number of bytes.
func TestObjectThreshold(t *testing.T) {
	for raw, want := range map[string]int{"": 128 << 10, " 8192 ": 8 << 10, "65536": 64 << 10, "4194304": 4 << 20} {
		t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", raw)
		if got, err := ObjectThreshold(); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{"0", "8191", "4194305", "-1", "64k", "1e5"} {
		t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", raw)
		if _, err := ObjectThreshold(); err == nil || !strings.Contains(err.Error(), "8 KiB") {
			t.Errorf("%q accepted: %v", raw, err)
		}
	}
	// A multi start refuses it with the rest of its tenancy, before any store opens.
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "0b8f4d2e-6c1a-4e3b-9f7d-5a2c8e1b4d60")
	t.Setenv("KY_CELLS", "test-1")
	if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KYPOST_BODY_OBJECT_THRESHOLD") {
		t.Errorf("multi start with threshold 0: %v", err)
	}
	// Compose passes an unset variable as empty: in multi mode that is the default.
	t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", " ")
	if mode, _, err := Tenancy(); err != nil || mode != TenancyMulti {
		t.Errorf("multi start with an empty threshold: %q %v", mode, err)
	}
	if got, err := ObjectThreshold(); err != nil || got != DefaultObjectThreshold {
		t.Errorf("empty threshold: %d %v", got, err)
	}
}

// The bucket's rule keeps a hidden version 35 days unless the setting says otherwise. A multi
// start refuses a number it can't use, before a purge would write a wrong date down.
func TestObjectVersionDays(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "0b8f4d2e-6c1a-4e3b-9f7d-5a2c8e1b4d60")
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", "")
	for raw, want := range map[string]int{"": 35, " 32 ": 32, "1": 1, "365": 365} {
		t.Setenv("KYPOST_S3_VERSION_DAYS", raw)
		if got, err := ObjectVersionDays(); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", raw, got, err, want)
		}
		if _, _, err := Tenancy(); err != nil {
			t.Errorf("%q refused a multi start: %v", raw, err)
		}
	}
	for _, raw := range []string{"0", "-1", "366", "32d", "3.5"} {
		t.Setenv("KYPOST_S3_VERSION_DAYS", raw)
		if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KYPOST_S3_VERSION_DAYS") {
			t.Errorf("%q accepted: %v", raw, err)
		}
	}
}

// Compose passes an unset variable as empty: a single-mode start does not refuse it.
func TestSingleAcceptsAnEmptyObjectThreshold(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "")
	t.Setenv("KYPOST_STAFF_ORG_ID", "")
	t.Setenv("KY_CELLS", "")
	clearS3(t)
	for _, v := range []string{"", " "} {
		t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", v)
		if mode, _, err := Tenancy(); err != nil || mode != TenancySingle {
			t.Errorf("%q in single mode: %q %v", v, mode, err)
		}
	}
}

// Multi mode requires the endpoint, bucket, access key and one secret; no refusal echoes one.
func TestObjectStorage(t *testing.T) {
	setS3(t)
	if _, err := ObjectStorage(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"KYPOST_S3_ENDPOINT", "KYPOST_S3_BUCKET", "KYPOST_S3_ACCESS_KEY", "KYPOST_S3_SECRET_KEY"} {
		setS3(t)
		t.Setenv(k, "")
		if _, err := ObjectStorage(); err == nil || !strings.Contains(err.Error(), "requires object storage") {
			t.Errorf("without %s: %v", k, err)
		}
	}
	setS3(t)
	t.Setenv("KYPOST_S3_ENDPOINT", "http://user:"+testS3Secret+"@s3.example.test")
	if _, err := ObjectStorage(); err == nil || strings.Contains(err.Error(), testS3Secret) {
		t.Fatalf("plain http endpoint: %v", err)
	}

	file := filepath.Join(t.TempDir(), "s3-secret")
	if err := os.WriteFile(file, []byte(testS3Secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setS3(t)
	t.Setenv("KYPOST_S3_SECRET_KEY", "")
	t.Setenv("KYPOST_S3_SECRET_KEY_FILE", file)
	if _, err := ObjectStorage(); err != nil {
		t.Fatal("secret file:", err)
	}
	t.Setenv("KYPOST_S3_SECRET_KEY", "another-secret")
	if _, err := ObjectStorage(); err == nil || strings.Contains(err.Error(), testS3Secret) || strings.Contains(err.Error(), "another-secret") {
		t.Fatalf("two secrets that differ: %v", err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_S3_SECRET_KEY", "")
	if _, err := ObjectStorage(); err == nil {
		t.Fatal("a world-readable secret file was accepted")
	}
}

// KYPOST_S3_PREFIX is the first segment of every object key, so apps can share a bucket.
// Unset is "kypost"; a set value must be one segment.
func TestObjectPrefix(t *testing.T) {
	t.Setenv("KYPOST_S3_PREFIX", "") // restored after the test
	os.Unsetenv("KYPOST_S3_PREFIX")
	if app, err := ObjectPrefix(); err != nil || app != "kypost" {
		t.Fatalf("default: %q %v", app, err)
	}
	t.Setenv("KYPOST_S3_PREFIX", "post-eu")
	if app, err := ObjectPrefix(); err != nil || app != "post-eu" {
		t.Fatalf("set: %q %v", app, err)
	}
	for _, bad := range []string{"", "/kypost", "kypost/", "ky/post", "..", "ky..post", "KyPost"} {
		t.Setenv("KYPOST_S3_PREFIX", bad)
		if _, err := ObjectPrefix(); err == nil || !strings.Contains(err.Error(), "KYPOST_S3_PREFIX") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
