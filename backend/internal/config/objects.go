package config

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/applysetup"
	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// S3Vars configure the multi-mode bucket for message bodies
// (docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md, "MH11 object storage,
// amended"), as KyDrive's KYDRIVE_S3_*.
var S3Vars = []string{"KYPOST_S3_ENDPOINT", "KYPOST_S3_BUCKET", "KYPOST_S3_REGION", "KYPOST_S3_ACCESS_KEY", "KYPOST_S3_SECRET_KEY", "KYPOST_S3_SECRET_KEY_FILE", "KYPOST_S3_PREFIX", "KYPOST_S3_VERSION_DAYS"}

func s3Set() bool {
	for _, k := range S3Vars {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

// ObjectStorage reads KYPOST_S3_* for a multi start: the endpoint, bucket, access key and a
// secret (inline or from a private file, not two that differ) are required; the region
// defaults to us-east-1. The client checks the endpoint is HTTPS. No error repeats a value.
func ObjectStorage() (*s3.Client, error) {
	get := func(k string) string { return strings.TrimSpace(os.Getenv(k)) }
	secret := os.Getenv("KYPOST_S3_SECRET_KEY")
	if file := get("KYPOST_S3_SECRET_KEY_FILE"); file != "" {
		fromFile, err := applysetup.Secret(file)
		if err != nil {
			return nil, errors.New("KYPOST_S3_SECRET_KEY_FILE must be a private regular file")
		}
		if secret != "" && secret != fromFile {
			return nil, errors.New("KYPOST_S3_SECRET_KEY and KYPOST_S3_SECRET_KEY_FILE differ")
		}
		secret = fromFile
	}
	if get("KYPOST_S3_ENDPOINT") == "" || get("KYPOST_S3_BUCKET") == "" || get("KYPOST_S3_ACCESS_KEY") == "" || secret == "" {
		return nil, errors.New("KYPOST_TENANCY=multi requires object storage: KYPOST_S3_ENDPOINT, KYPOST_S3_BUCKET, KYPOST_S3_ACCESS_KEY and KYPOST_S3_SECRET_KEY or KYPOST_S3_SECRET_KEY_FILE")
	}
	bucket := objectHTTP()
	bucket.Transport = vol.NoteProgress(bucket.Transport)
	c, err := s3.New(s3.Config{Endpoint: get("KYPOST_S3_ENDPOINT"), Bucket: get("KYPOST_S3_BUCKET"), Region: get("KYPOST_S3_REGION"), AccessKey: get("KYPOST_S3_ACCESS_KEY"), SecretKey: secret, HTTP: bucket})
	if err != nil {
		return nil, errors.New("KYPOST_S3_ENDPOINT must be an https URL without credentials, query or fragment, and KYPOST_S3_BUCKET a valid bucket name")
	}
	return c, nil
}

// objectHTTP is the bucket's own HTTP client. It keeps 16 idle connections (Go's default is
// two per host), so a page's parallel reads do not each pay for a TLS handshake. HTTP/1.1
// only: over HTTP/2 every request shares one connection, and the second try of a stalled
// read (vol.Object.ReadBody) would wait on the connection that stalled the first.
func objectHTTP() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 16
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	if t.TLSClientConfig != nil {
		// The clone still offers the default transport's h2; a bucket that picks it would
		// get HTTP/1.1 on an HTTP/2 connection and close it.
		t.TLSClientConfig.NextProtos = nil
	}
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}

// ObjectPrefix reads KYPOST_S3_PREFIX, the first segment of every object key, so the suite's
// apps can share a bucket. Unset means "kypost"; a set value, even empty, must be valid.
func ObjectPrefix() (string, error) {
	app, set := os.LookupEnv("KYPOST_S3_PREFIX")
	if !set {
		return vol.DefaultAppPrefix, nil
	}
	if !vol.ValidAppPrefix(app) {
		return "", errors.New("KYPOST_S3_PREFIX must be one key segment: lowercase letters, digits, '.', '_' or '-', no slash and no '..'")
	}
	return app, nil
}

// ObjectVersionDays reads KYPOST_S3_VERSION_DAYS: how long the bucket's lifecycle rule keeps a
// hidden (noncurrent) version, 35 days unless set. KyPost can't read the rule itself. The purge
// status counts with it, so a number below the rule's would promise an erasure too early.
func ObjectVersionDays() (int, error) {
	raw := strings.TrimSpace(os.Getenv("KYPOST_S3_VERSION_DAYS"))
	if raw == "" {
		return 35, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 365 {
		return 0, errors.New("KYPOST_S3_VERSION_DAYS must be a whole number of days from 1 to 365")
	}
	return n, nil
}

// Body object threshold bounds (KYPOST_BODY_OBJECT_THRESHOLD). The default is the spec's;
// below ObjectBillingFloor each object bills as that many bytes, and every object is one PUT
// and one GET per read against a bucket's request cap (ObjectRequestCap per second).
const (
	DefaultObjectThreshold = 128 << 10
	MinObjectThreshold     = 8 << 10
	MaxObjectThreshold     = 4 << 20
	ObjectBillingFloor     = 64 << 10
	ObjectRequestCap       = 750
)

// ObjectThreshold reads KYPOST_BODY_OBJECT_THRESHOLD, the smallest body a multi process writes
// to object storage, in bytes. Unset or empty (Compose passes an unset variable as empty)
// means DefaultObjectThreshold; 0 and values outside 8 KiB to 4 MiB are refused.
func ObjectThreshold() (int, error) {
	raw := strings.TrimSpace(os.Getenv("KYPOST_BODY_OBJECT_THRESHOLD"))
	if raw == "" {
		return DefaultObjectThreshold, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < MinObjectThreshold || n > MaxObjectThreshold {
		return 0, errors.New("KYPOST_BODY_OBJECT_THRESHOLD must be a whole number of bytes from 8192 (8 KiB) to 4194304 (4 MiB)")
	}
	return n, nil
}
