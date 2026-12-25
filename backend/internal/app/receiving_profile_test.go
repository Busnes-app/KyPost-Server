//go:build linux

package app

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

var mxLimitEnvs = []config.IntEnv{config.ReceivingConcurrency, config.ReceivingIPConcurrency, config.ReceivingRatePerMinute, config.ReceivingIPRatePerMinute}

func TestHostedMXCheckProfile(t *testing.T) {
	bin := buildServer(t)
	check := func(profile string, want int, env ...string) {
		t.Helper()
		cmd := exec.Command(bin, "receiving", "config", "--check-profile")
		cmd.Env = append([]string{"KYPOST_TENANCY=multi", "KYPOST_RECEIVING_REMOTE=/missing/remote.json",
			"KYPOST_DATABASE_URL_FILE=/missing/database", mxProfileEnv + "=" + profile,
			"PUSH_RELAY_URL=", "APNS_RELAY_URL="}, env...)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || (want == 0 && len(out) != 0) {
			t.Fatalf("profile %q %v: want exit %d, got %v: %s", profile, env, want, err, out)
		}
	}
	check("", 1)
	check("unknown", 1)
	check("8gib", 1, "KYPOST_RECEIVING_REMOTE=")
	check("8gib", 1, "KYPOST_TENANCY=single")
	for _, profile := range []string{"8gib", "16gib"} {
		check(profile, 0)
		for _, e := range mxLimitEnvs {
			n := hostedMX[profile][e.Key]
			check(profile, 0, e.Key+"="+strconv.Itoa(n))
			check(profile, 1, e.Key+"="+strconv.Itoa(n-1))
			check(profile, 1, e.Key+"="+strconv.Itoa(n+1))
		}
	}
}

func TestHostedMXProfileLimits(t *testing.T) {
	for _, tc := range []struct {
		profile string
		want    [4]int
	}{
		{"16gib", [4]int{64, 8, 6000, 600}},
		{"8gib", [4]int{24, 4, 2250, 225}},
	} {
		t.Setenv(mxProfileEnv, tc.profile)
		for i, e := range mxLimitEnvs {
			for _, other := range mxLimitEnvs {
				t.Setenv(other.Key, "")
			}
			if got, err := mxLimit(e, true); err != nil || got != tc.want[i] {
				t.Errorf("profile %q %s default = %d, %v; want %d", tc.profile, e.Key, got, err, tc.want[i])
			}
			t.Setenv(e.Key, strconv.Itoa(tc.want[i]))
			if _, err := mxLimit(e, true); err != nil {
				t.Errorf("profile %q refused its own %s: %v", tc.profile, e.Key, err)
			}
			t.Setenv(e.Key, strconv.Itoa(tc.want[i]-1))
			if _, err := mxLimit(e, true); err == nil || !strings.Contains(err.Error(), "at least") {
				t.Errorf("profile %q accepted %s below its floor: %v", tc.profile, e.Key, err)
			}
			t.Setenv(e.Key, strconv.Itoa(tc.want[i]+1))
			// A value past the setting's own range (64 sessions) is refused whatever the profile.
			_, err := mxLimit(e, true)
			if err == nil || tc.want[i]+1 <= e.Max && !strings.Contains(err.Error(), "at most") {
				t.Errorf("profile %q accepted %s above its maximum: %v", tc.profile, e.Key, err)
			}
			t.Setenv(e.Key, "")
		}
	}
}

// The mutation this guards: 64 sessions under the 6 GiB limit, reached through the real entry points.
func TestHostedMXProfileRefusals(t *testing.T) {
	t.Setenv(mxProfileEnv, "8gib")
	for _, e := range mxLimitEnvs {
		t.Setenv(e.Key, "")
	}
	t.Setenv(config.ReceivingConcurrency.Key, "64")
	if _, _, err := mxConcurrency(true); err == nil || !strings.Contains(err.Error(), config.ReceivingConcurrency.Key) {
		t.Fatalf("8gib accepted 64 sessions: %v", err)
	}
	t.Setenv(mxProfileEnv, "16gib")
	t.Setenv(config.ReceivingConcurrency.Key, "32")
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
	t.Setenv(mxProfileEnv, "16gib")
	t.Setenv(config.ReceivingConcurrency.Key, "")
	t.Setenv(config.ReceivingIPConcurrency.Key, "33")
	if _, _, err := mxConcurrency(true); err == nil {
		t.Fatal("a peer could take more than half of the 16gib sessions")
	}
}

// The mutation this guards: a manifest that omits the profile starting 64 sessions in a 6 GiB container.
func TestHostedMXRequiresProfile(t *testing.T) {
	for _, e := range mxLimitEnvs {
		t.Setenv(e.Key, "")
	}
	for _, missing := range []string{"", "  "} {
		t.Setenv(mxProfileEnv, missing)
		for _, e := range mxLimitEnvs {
			if got, err := mxLimit(e, true); err == nil || !strings.Contains(err.Error(), mxProfileEnv) {
				t.Errorf("hosted %s with profile %q = %d, %v; want a refusal naming %s", e.Key, missing, got, err, mxProfileEnv)
			}
		}
		if cfg, err := renderHostedMX(t); err == nil || !strings.Contains(err.Error(), mxProfileEnv) || cfg != "" {
			t.Errorf("hosted profile %q rendered: %v", missing, err)
		}
	}
	for _, profile := range []string{"16gib", "8gib"} {
		t.Setenv(mxProfileEnv, profile)
		if cfg, err := renderHostedMX(t); err != nil || cfg == "" {
			t.Errorf("hosted %s did not render: %v", profile, err)
		}
	}
}

// A self-hosted single-tenant install keeps the home limits, whether the profile is unset or set.
func TestMXProfileIgnoredOutsideHosted(t *testing.T) {
	for _, profile := range []string{"", "bogus", "8gib"} {
		t.Setenv(mxProfileEnv, profile)
		for _, e := range mxLimitEnvs {
			t.Setenv(e.Key, "")
			if got, err := mxLimit(e, false); err != nil || got != e.Default {
				t.Errorf("non-hosted %s with profile %q = %d, %v; want default %d", e.Key, profile, got, err, e.Default)
			}
		}
	}
}

func renderHostedMX(t *testing.T) (string, error) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, leaf := receivingTestCertificate(t, root)
	load := func(context.Context) (receivingConfigReply, error) {
		return receivingConfigReply{Destinations: []string{"example.test"}, FeedbackDomain: testFeedbackDomain}, nil
	}
	var out bytes.Buffer
	err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, ` "{source_ip}" "{source_host}"`, hostedBindCodes, hostedAcceptCodes, true, load, &out)
	return out.String(), err
}

// listenerLimits is the three Maddy limits of the mailbox and feedback listeners in a hosted profile
// (the receiving proxy enforces per-address session concurrency in front of Maddy).
func listenerLimits(t *testing.T, cfg string) (mailbox, feedback [3]int) {
	t.Helper()
	if strings.Contains(cfg, "ip concurrency") {
		t.Fatalf("hosted config must not render ip concurrency:\n%s", cfg)
	}
	re := regexp.MustCompile(`all concurrency (\d+)\s+all rate (\d+) 1m\s+ip rate (\d+) 1m`)
	matches := re.FindAllStringSubmatch(cfg, -1)
	if len(matches) != 2 {
		t.Fatalf("want 2 limit blocks, got %d:\n%s", len(matches), cfg)
	}
	for i, m := range matches {
		for j := range 3 {
			n, _ := strconv.Atoi(m[j+1])
			if i == 0 {
				mailbox[j] = n
			} else {
				feedback[j] = n
			}
		}
	}
	return
}

func TestHostedMXProfilePartitionsStayWithinProfile(t *testing.T) {
	maddyLimitEnvs := []config.IntEnv{config.ReceivingConcurrency, config.ReceivingRatePerMinute, config.ReceivingIPRatePerMinute}
	for _, tc := range []struct {
		profile           string
		mailbox, feedback [3]int
	}{
		{"16gib", [3]int{48, 5400, 540}, [3]int{16, 600, 60}},
		{"8gib", [3]int{18, 2025, 203}, [3]int{6, 225, 22}},
	} {
		t.Setenv(mxProfileEnv, tc.profile)
		for _, e := range mxLimitEnvs {
			t.Setenv(e.Key, "")
		}
		cfg, err := renderHostedMX(t)
		if err != nil {
			t.Fatal(err)
		}
		mailbox, feedback := listenerLimits(t, cfg)
		if mailbox != tc.mailbox || feedback != tc.feedback {
			t.Errorf("%s: mailbox %v feedback %v; want %v and %v", tc.profile, mailbox, feedback, tc.mailbox, tc.feedback)
		}
		for i, e := range maddyLimitEnvs {
			if got := mailbox[i] + feedback[i]; got > hostedMX[tc.profile][e.Key] {
				t.Errorf("%s: listeners hold %d of %s, over the profile's %d", tc.profile, got, e.Key, hostedMX[tc.profile][e.Key])
			}
		}
	}
}

// Every limit above its profile's maximum stops generation (and so the MX launcher), and so does a profile it does not know.
func TestHostedMXRenderRefusesAboveProfileAndUnknownProfile(t *testing.T) {
	for _, profile := range []string{"16gib", "8gib"} {
		for i, e := range mxLimitEnvs {
			t.Setenv(mxProfileEnv, profile)
			for _, other := range mxLimitEnvs {
				t.Setenv(other.Key, "")
			}
			t.Setenv(e.Key, strconv.Itoa(hostedMX[profile][e.Key]+1))
			if cfg, err := renderHostedMX(t); err == nil || !strings.Contains(err.Error(), e.Key) || cfg != "" {
				t.Errorf("%s with %s above its maximum rendered: %v", profile, mxLimitEnvs[i].Key, err)
			}
		}
	}
	for _, e := range mxLimitEnvs {
		t.Setenv(e.Key, "")
	}
	for _, bad := range []string{"4gib", "8GiB", "32gib"} {
		t.Setenv(mxProfileEnv, bad)
		if cfg, err := renderHostedMX(t); err == nil || !strings.Contains(err.Error(), mxProfileEnv) || cfg != "" {
			t.Errorf("profile %q rendered: %v", bad, err)
		}
	}
}
