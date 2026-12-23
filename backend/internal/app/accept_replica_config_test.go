package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/replica"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// AC17: accept-replica-config's -h changes nothing; it refuses SQLite, a live instance and a
// different totp-secret.key; it rewrites the record naming fields only, never a value.
func TestAcceptReplicaConfig(t *testing.T) {
	stateDir, secretDir := t.TempDir(), t.TempDir()
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("CONFIG_DIR", t.TempDir())
	t.Setenv("SECRET_DIR", secretDir)
	key := filepath.Join(secretDir, "totp-secret.key")
	if err := os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	t.Run("SQLite", func(t *testing.T) {
		dbbackend.SetURLForTest(t, "")
		if err := runAcceptReplicaConfig(nil, &out); err == nil || !strings.Contains(err.Error(), "PostgreSQL") {
			t.Fatalf("SQLite: %v", err)
		}
	})
	dbbackend.RequirePostgres(t)
	dbbackend.FreshDatabaseForTest(t)
	if err := runAcceptReplicaConfig([]string{"-h"}, &out); err != nil || !strings.Contains(out.String(), "usage") {
		t.Fatalf("-h: %v %q", err, out.String())
	}
	if ok, _ := dbbackend.Exists(filepath.Join(stateDir, "state.db")); ok {
		t.Fatal("-h created the state database")
	}
	ctx := context.Background()
	if err := dbbackend.Check(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t.Setenv("SERVER_BASE_URL", "https://mail.example.org")
	if err := replica.CheckConfig(ctx, st, key, nil); err != nil {
		t.Fatal(err)
	}
	release, err := st.RegisterInstance(ctx, state.Instance{ID: "api-live", BootID: "b", VolumeID: "v", Role: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runAcceptReplicaConfig(nil, &out); err == nil || !strings.Contains(err.Error(), "stop every replica") {
		t.Fatalf("live instance: %v", err)
	}
	release()
	t.Setenv("SERVER_BASE_URL", "https://new.example.org")
	out.Reset()
	if err := runAcceptReplicaConfig(nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SERVER_BASE_URL") || strings.Contains(out.String(), "new.example") || regexp.MustCompile(`[0-9a-f]{32}`).MatchString(out.String()) {
		t.Fatalf("output names a value or a digest: %q", out.String())
	}
	if strings.Contains(out.String(), "copy is complete") {
		t.Fatalf("a changed base URL warns about object storage: %q", out.String())
	}
	if err := replica.CheckConfig(ctx, st, key, nil); err != nil {
		t.Fatalf("after accepting: %v", err)
	}
	if err := os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAcceptReplicaConfig(nil, &out); err == nil || !strings.Contains(err.Error(), replica.KeyField) {
		t.Fatalf("different key: %v", err)
	}
	// K2: accept-replica-config refuses KYPOST_TENANCY=multi without KYPOST_NATIVE_MAIL=true.
	t.Run("MultiRequiresNativeMail", func(t *testing.T) {
		t.Setenv("KYPOST_TENANCY", "multi")
		t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
		t.Setenv("KY_CELLS", "eu-central-1")
		for _, v := range []string{"", "false"} {
			t.Setenv("KYPOST_NATIVE_MAIL", v)
			if err := runAcceptReplicaConfig(nil, &out); err == nil || !strings.Contains(err.Error(), "KYPOST_NATIVE_MAIL=true") {
				t.Fatalf("multi with KYPOST_NATIVE_MAIL=%q: got %v, want KYPOST_NATIVE_MAIL=true refusal", v, err)
			}
		}
	})
}

// Another bucket, endpoint or prefix may be an incomplete copy, and the hourly check cannot
// tell a message that was not copied from a lost one: the command says to look first.
func TestAcceptReplicaConfigObjectStorage(t *testing.T) {
	dbbackend.RequirePostgres(t)
	secretDir := t.TempDir()
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("CONFIG_DIR", t.TempDir())
	t.Setenv("SECRET_DIR", secretDir)
	for _, file := range provisionedKeys(secretDir) {
		if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dbbackend.FreshDatabaseForTest(t)
	if err := dbbackend.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
	t.Setenv("KY_CELLS", "eu-central-1")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	setObjectStorageEnv(t)
	t.Setenv("KYPOST_S3_PREFIX", "kypost")
	// The command asks the bucket first, and marks the new database in it: every host name
	// leads to an empty one here.
	bucket := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			return
		}
		if !r.URL.Query().Has("list-type") {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
	}))
	t.Cleanup(bucket.Close)
	toBucket := bucket.Client().Transport.(*http.Transport).Clone()
	toBucket.TLSClientConfig.ServerName = "example.com"
	toBucket.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, bucket.Listener.Addr().String())
	}
	transport := http.DefaultTransport
	http.DefaultTransport = toBucket
	t.Cleanup(func() { http.DefaultTransport = transport })
	if err := runAcceptReplicaConfig(nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"KYPOST_S3_ENDPOINT": "https://other.example.test", "KYPOST_S3_BUCKET": "other", "KYPOST_S3_PREFIX": "other",
	} {
		t.Setenv(name, value)
		var out bytes.Buffer
		if err := runAcceptReplicaConfig(nil, &out); err != nil || !strings.Contains(out.String(), name) || !strings.Contains(out.String(), "check that the copy is complete") {
			t.Fatalf("a changed %s: %q: %v", name, out.String(), err)
		}
	}
}
