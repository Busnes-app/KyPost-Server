//go:build linux

package app

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

var mxLimitEnvs = []config.IntEnv{config.ReceivingConcurrency, config.ReceivingIPConcurrency, config.ReceivingRatePerMinute, config.ReceivingIPRatePerMinute}

func TestHostedMXProfileLimits(t *testing.T) {
	for _, tc := range []struct {
		profile string
		want    [4]int
	}{
		{"", [4]int{64, 8, 6000, 600}}, // the default stays the 16 GiB profile
		{"16gib", [4]int{64, 8, 6000, 600}},
		{"8gib", [4]int{28, 4, 2600, 260}},
	} {
		t.Setenv(mxProfileEnv, tc.profile)
		for i, e := range mxLimitEnvs {
			t.Setenv(e.Key, "")
			if got, err := mxLimit(e, true); err != nil || got != tc.want[i] {
				t.Errorf("profile %q %s default = %d, %v; want %d", tc.profile, e.Key, got, err, tc.want[i])
			}
			// The chosen profile's value is the floor: it passes, one below is refused.
			t.Setenv(e.Key, strconv.Itoa(tc.want[i]))
			if _, err := mxLimit(e, true); err != nil {
				t.Errorf("profile %q refused its own %s: %v", tc.profile, e.Key, err)
			}
			if tc.want[i] > 1 {
				t.Setenv(e.Key, strconv.Itoa(tc.want[i]-1))
				if _, err := mxLimit(e, true); err == nil || !strings.Contains(err.Error(), e.Key) {
					t.Errorf("profile %q accepted %s below its floor: %v", tc.profile, e.Key, err)
				}
			}
			t.Setenv(e.Key, "")
		}
	}
}

func TestHostedMXProfileRefusals(t *testing.T) {
	// The 16 GiB defaults are below nothing; the 8 GiB ones are below the 16 GiB floor.
	t.Setenv(mxProfileEnv, "8gib")
	t.Setenv(config.ReceivingConcurrency.Key, "32")
	if g, _, err := mxConcurrency(true); err != nil || g != 32 {
		t.Fatalf("8gib refused a limit above its floor: %d %v", g, err)
	}
	t.Setenv(mxProfileEnv, "16gib")
	if _, _, err := mxConcurrency(true); err == nil {
		t.Fatal("16gib accepted 32 sessions")
	}
	for _, bad := range []string{"4gib", "8GiB", "8gib,16gib", "-"} {
		t.Setenv(mxProfileEnv, bad)
		t.Setenv(config.ReceivingConcurrency.Key, "")
		if _, _, err := mxConcurrency(true); err == nil || !strings.Contains(err.Error(), mxProfileEnv) {
			t.Errorf("profile %q accepted: %v", bad, err)
		}
	}
	// A peer still gets at most half the sessions, in either profile.
	t.Setenv(mxProfileEnv, "8gib")
	t.Setenv(config.ReceivingIPConcurrency.Key, "15")
	if _, _, err := mxConcurrency(true); err == nil {
		t.Fatal("a peer could take more than half of the 8gib sessions")
	}
}

func TestMXProfileIgnoredOutsideHosted(t *testing.T) {
	t.Setenv(mxProfileEnv, "bogus")
	for _, e := range mxLimitEnvs {
		t.Setenv(e.Key, "")
		if got, err := mxLimit(e, false); err != nil || got != e.Default {
			t.Errorf("non-hosted %s = %d, %v; want default %d", e.Key, got, err, e.Default)
		}
	}
}

func TestHostedMXProfile8GiBPartition(t *testing.T) {
	t.Setenv(mxProfileEnv, "8gib")
	for _, e := range mxLimitEnvs {
		t.Setenv(e.Key, "")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, leaf := receivingTestCertificate(t, root)
	load := func(context.Context) (receivingConfigReply, error) {
		return receivingConfigReply{Destinations: []string{"example.test"}, FeedbackDomain: testFeedbackDomain}, nil
	}
	var out bytes.Buffer
	if err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, ` "{source_ip}" "{source_host}"`, hostedBindCodes, hostedAcceptCodes, true, load, &out); err != nil {
		t.Fatal(err)
	}
	cfg := out.String()
	fb := strings.Index(cfg, `smtp "unix://`+mxFeedbackSocket(root)+`" {`)
	if fb < 0 {
		t.Fatalf("no feedback listener:\n%s", cfg)
	}
	// Mailbox + feedback stay within the profile: 21+7 sessions, 3+1 per peer, 2340+260 and 234+26 a minute.
	for _, want := range []string{"all concurrency 21", "ip concurrency 3", "all rate 2340 1m", "ip rate 234 1m"} {
		if !strings.Contains(cfg[:fb], want) {
			t.Errorf("mailbox listener lacks %q:\n%s", want, cfg[:fb])
		}
	}
	for _, want := range []string{"all concurrency 7", "ip concurrency 1", "all rate 260 1m", "ip rate 26 1m"} {
		if !strings.Contains(cfg[fb:], want) {
			t.Errorf("feedback listener lacks %q:\n%s", want, cfg[fb:])
		}
	}
}
