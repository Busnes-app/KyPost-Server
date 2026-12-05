package config

import "testing"

func hostedScannerEnv(t *testing.T) {
	t.Helper()
	if HostedBuild {
		t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")
	}
}

func TestOutboundScanDefaultsAndRefusals(t *testing.T) {
	for _, key := range []string{"KYPOST_OUTBOUND_SCAN", "KYPOST_OUTBOUND_RSPAMD_URL", "KYPOST_OUTBOUND_REJECT_SCORE", "KYPOST_OUTBOUND_SPAM_STRIKES", "KYPOST_OUTBOUND_SCAN_TIMEOUT_SECONDS"} {
		t.Setenv(key, "")
	}
	c, err := OutboundScanning()
	if HostedBuild {
		if err == nil {
			t.Fatal("hosted scan started without engines")
		}
		return
	}
	if err != nil || c.Enabled {
		t.Fatalf("self-hosted default: %+v %v", c, err)
	}
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	if _, err = OutboundScanning(); err == nil {
		t.Fatal("missing engines allowed")
	}
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")
	if _, err = OutboundScanning(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"NaN", "+Inf", "0", "-1", "bad"} {
		t.Setenv("KYPOST_OUTBOUND_REJECT_SCORE", bad)
		if _, err = OutboundScanning(); err == nil {
			t.Fatal("bad score accepted", bad)
		}
	}
	t.Setenv("KYPOST_OUTBOUND_REJECT_SCORE", "")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://user:secret@127.0.0.1:11333/checkv2")
	if _, err = OutboundScanning(); err == nil {
		t.Fatal("credential URL accepted")
	}
}
