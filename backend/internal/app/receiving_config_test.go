//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"golang.org/x/sys/unix"
)

func TestHostedMXConcurrency(t *testing.T) {
	t.Setenv(mxProfileEnv, "16gib")
	t.Setenv(config.ReceivingConcurrency.Key, "64")
	t.Setenv(config.ReceivingIPConcurrency.Key, "33")
	if _, _, err := mxConcurrency(true); err == nil {
		t.Fatal("a peer could consume more than half of all TCP sessions")
	}
	t.Setenv(config.ReceivingConcurrency.Key, "")
	t.Setenv(config.ReceivingIPConcurrency.Key, "")
	if global, peer, err := mxConcurrency(true); err != nil || global != 64 || peer != 8 {
		t.Fatalf("the 16gib profile's own sessions were refused: %d/%d %v", global, peer, err)
	}
}

func TestNativeReceivingConfigUsesConfiguredLimits(t *testing.T) {
	r, _ := receivingFixture(t)
	cert, key, leaf := receivingTestCertificate(t, t.TempDir())
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{
		"KYPOST_RECEIVING_CONCURRENCY":        "8",
		"KYPOST_RECEIVING_IP_CONCURRENCY":     "4",
		"KYPOST_RECEIVING_RATE_PER_MINUTE":    "600",
		"KYPOST_RECEIVING_IP_RATE_PER_MINUTE": "300",
	}
	for name, value := range settings {
		t.Setenv(name, value)
	}
	render := func() (string, error) {
		var output bytes.Buffer
		err := r.writeConfig(context.Background(), executable, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, "", &output)
		return output.String(), err
	}
	output, err := render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"all concurrency 8", "ip concurrency 4", "all rate 600 1m", "ip rate 300 1m"} {
		if !strings.Contains(output, want) {
			t.Errorf("generated profile lacks %q", want)
		}
	}
	for name, valid := range settings {
		for _, invalid := range []string{"0", "-1", "1000001", "1\ninclude attacker", "invalid"} {
			t.Setenv(name, invalid)
			if output, err := render(); err == nil || !strings.Contains(err.Error(), name) || output != "" {
				t.Fatalf("%s=%q produced configuration: %v %q", name, invalid, err, output)
			}
		}
		t.Setenv(name, valid)
	}
}

func TestNativeReceivingConfigRefusesUnsafeInputs(t *testing.T) {
	r, _ := receivingFixture(t)
	t.Setenv("CONFIG_DIR", r.configDir)
	t.Setenv("STATE_DIR", r.stateDir)
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	t.Setenv("KYPOST_NATIVE_RECEIVING", "true")
	root := t.TempDir()
	cert, key, leaf := receivingTestCertificate(t, root)
	args := []string{"127.0.0.1:2525", leaf.DNSNames[0], cert, key}
	badCert := filepath.Join(root, "bad.pem")
	if err := os.WriteFile(badCert, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cert-link")
	if err := os.Symlink(cert, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		index int
		value string
	}{
		{"no port", 0, "127.0.0.1"}, {"zero port", 0, "127.0.0.1:0"},
		{"hostname bind", 0, "localhost:25"}, {"zone", 0, "[fe80::1%eth0]:25"},
		{"hostname injection", 1, "mail.example.test\ninclude attacker"},
		{"hostname wildcard", 1, "*.example.test"}, {"wrong certificate name", 1, "wrong.example.test"},
		{"relative path", 2, "cert.pem"}, {"quote", 2, "/tmp/a\"b"},
		{"expansion", 2, "/tmp/{env:SECRET}"}, {"dollar", 2, "/tmp/$SECRET"},
		{"backslash", 2, "/tmp/a\\b"}, {"control", 2, "/tmp/a\x00b"},
		{"malformed certificate", 2, badCert}, {"FIFO", 2, fifo}, {"symlink", 2, link},
		{"missing key", 3, filepath.Join(root, "missing")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := append([]string(nil), args...)
			input[tc.index] = tc.value
			var output bytes.Buffer
			if err := runReceivingConfig(input, &output); err == nil || output.Len() != 0 {
				t.Fatal("unsafe input produced configuration", err, output.String())
			}
		})
	}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runReceivingConfig(args, &output); err == nil || output.Len() != 0 {
		t.Fatal("publicly readable private key accepted", err)
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stateDir, "native-restore-hold.json"), []byte("held"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runReceivingConfig(args, &output); err == nil || output.Len() != 0 {
		t.Fatal("restore hold produced configuration", err)
	}
	if err := os.Remove(filepath.Join(r.stateDir, "native-restore-hold.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_NATIVE_RECEIVING", "false")
	if err := runReceivingConfig(args, &output); err == nil || output.Len() != 0 {
		t.Fatal("disabled reception produced configuration", err)
	}
	t.Setenv("KYPOST_NATIVE_RECEIVING", "true")
	if err := r.holding.Close(); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(r.stateDir, "receiving")
	if err := os.Rename(spool, spool+"-retained"); err != nil {
		t.Fatal(err)
	}
	if err := runReceivingConfig(args, &output); err == nil || output.Len() != 0 {
		t.Fatal("missing spool produced configuration", err)
	}
	if _, err := os.Lstat(spool); !os.IsNotExist(err) {
		t.Fatal("configuration recreated missing spool", err)
	}
}

func TestNativeReceivingConfigRejectsCertificatePurpose(t *testing.T) {
	r, _ := receivingFixture(t)
	t.Setenv("CONFIG_DIR", r.configDir)
	t.Setenv("STATE_DIR", r.stateDir)
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	t.Setenv("KYPOST_NATIVE_RECEIVING", "true")
	cert, key, leaf := receivingTestCertificate(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, known := range []bool{false, true} {
		template := *leaf
		template.ExtKeyUsage = nil
		template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
		if known {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			template.UnknownExtKeyUsage = nil
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, &template, pair.PrivateKey.(crypto.Signer).Public(), pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runReceivingConfig([]string{"127.0.0.1:2525", leaf.DNSNames[0], cert, key}, &output)
		if err == nil || !strings.Contains(err.Error(), "server authentication") || output.Len() != 0 {
			t.Fatalf("known=%v certificate purpose reached DNS or output: %v %s", known, err, output.String())
		}
	}
}

func TestNativeReceivingConfigRefusesRSACertificateBelow2048(t *testing.T) {
	r, _ := receivingFixture(t)
	t.Setenv("CONFIG_DIR", r.configDir)
	t.Setenv("STATE_DIR", r.stateDir)
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	t.Setenv("KYPOST_NATIVE_RECEIVING", "true")
	cert, key, leaf := receivingTestCertificate(t, t.TempDir())
	weak, err := rsa.GenerateKey(rand.Reader, 2047)
	if err != nil {
		t.Fatal(err)
	}
	template := *leaf
	template.PublicKey = nil
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &weak.PublicKey, weak)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(weak)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err = runReceivingConfig([]string{"127.0.0.1:2525", leaf.DNSNames[0], cert, key}, &output)
	if err == nil || !strings.Contains(err.Error(), "at least 2048 bits") || output.Len() != 0 {
		t.Fatalf("RSA-2047 receiving certificate: %v %s", err, output.String())
	}
}

func TestHostedMXConfigOmitsMaddyIPConcurrencyAndUsesProxy(t *testing.T) {
	for _, tc := range []struct {
		profile string
		global  int
		perIP   int
	}{
		{"16gib", 64, 8},
		{"8gib", 24, 4},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			t.Setenv(mxProfileEnv, tc.profile)
			for _, e := range mxLimitEnvs {
				t.Setenv(e.Key, "")
			}
			for _, withFeedback := range []bool{false, true} {
				root := t.TempDir()
				if err := os.Chmod(root, 0o700); err != nil {
					t.Fatal(err)
				}
				cert, key, leaf := receivingTestCertificate(t, root)
				fb := ""
				if withFeedback {
					fb = testFeedbackDomain
				}
				load := func(context.Context) (receivingConfigReply, error) {
					return receivingConfigReply{Destinations: []string{"example.test"}, FeedbackDomain: fb}, nil
				}
				var out bytes.Buffer
				if err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, ` "{source_ip}" "{source_host}"`, hostedBindCodes, hostedAcceptCodes, true, load, &out); err != nil {
					t.Fatalf("withFeedback=%v: %v", withFeedback, err)
				}
				cfg := out.String()
				if strings.Contains(cfg, "ip concurrency") {
					t.Fatalf("hosted config (withFeedback=%v) rendered ip concurrency:\n%s", withFeedback, cfg)
				}
				if strings.Contains(cfg, "smtp tcp://") {
					t.Fatalf("hosted config (withFeedback=%v) bypassed Unix proxy socket:\n%s", withFeedback, cfg)
				}
				wantProxyCount := 1
				if withFeedback {
					wantProxyCount = 2
				}
				if got := strings.Count(cfg, "proxy_protocol { trust 127.0.0.1 }"); got != wantProxyCount {
					t.Fatalf("proxy_protocol count = %d, want %d:\n%s", got, wantProxyCount, cfg)
				}
				for _, want := range []string{"all concurrency ", "all rate ", "ip rate "} {
					if strings.Count(cfg, want) != wantProxyCount {
						t.Fatalf("hosted config missing %q (%d listeners):\n%s", want, wantProxyCount, cfg)
					}
				}
			}
			// Receiving proxy enforces the profile's per-address session ceiling in front of Maddy.
			global, perIP, err := mxConcurrency(true)
			if err != nil || global != tc.global || perIP != tc.perIP {
				t.Fatalf("mxConcurrency(%s) = %d/%d, %v; want %d/%d", tc.profile, global, perIP, err, tc.global, tc.perIP)
			}
			adm := newMXProxyAdmission(global, perIP, 0)
			peer := mxPeer(netip.MustParseAddr("198.51.100.10"))
			for i := range perIP {
				if !adm.admit(peer, "mailbox") {
					t.Fatalf("proxy refused slot %d of %d for peer", i+1, perIP)
				}
			}
			if adm.admit(peer, "mailbox") {
				t.Fatalf("proxy admitted session %d past per-address limit %d", perIP+1, perIP)
			}
		})
	}
}
