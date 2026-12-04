package config

import (
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// OutboundScanConfig names operator-controlled private services, never request URLs.
type OutboundScanConfig struct {
	Enabled     bool
	Rspamd      string
	RejectScore float64
	Strikes     int
	Timeout     time.Duration
}

func OutboundScanning() (OutboundScanConfig, error) {
	c := OutboundScanConfig{Enabled: HostedBuild, RejectScore: 15, Strikes: 3, Timeout: 10 * time.Second}
	if raw := strings.TrimSpace(os.Getenv("KYPOST_OUTBOUND_SCAN")); raw != "" {
		on, err := EnvBool("KYPOST_OUTBOUND_SCAN")
		if err != nil {
			return c, err
		}
		if HostedBuild && !on {
			return c, errors.New("hosted builds require KYPOST_OUTBOUND_SCAN=true")
		}
		c.Enabled = on
	}
	c.Rspamd = strings.TrimSpace(os.Getenv("KYPOST_OUTBOUND_RSPAMD_URL"))
	if c.Rspamd != "" {
		if strings.TrimSpace(os.Getenv("KYPOST_OUTBOUND_SCAN")) == "false" {
			return c, errors.New("KYPOST_OUTBOUND_SCAN=false conflicts with KYPOST_OUTBOUND_RSPAMD_URL; remove it to disable self-hosted scanning")
		}
		c.Enabled = true
	}
	if raw := os.Getenv("KYPOST_OUTBOUND_REJECT_SCORE"); raw != "" {
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil || !(n > 0 && n <= 1000) {
			return c, errors.New("KYPOST_OUTBOUND_REJECT_SCORE must be greater than zero and at most 1000")
		}
		c.RejectScore = n
	}
	strikes, err := (IntEnv{"KYPOST_OUTBOUND_SPAM_STRIKES", 3, 1, 1000}).Get()
	if err != nil {
		return c, err
	}
	c.Strikes = strikes
	seconds, err := (IntEnv{"KYPOST_OUTBOUND_SCAN_TIMEOUT_SECONDS", 10, 1, 30}).Get()
	if err != nil {
		return c, err
	}
	c.Timeout = time.Duration(seconds) * time.Second
	if !c.Enabled {
		return c, nil
	}
	u, err := url.Parse(c.Rspamd)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.Port() == "" || u.User != nil || u.Path != "/checkv2" || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("KYPOST_OUTBOUND_RSPAMD_URL must name a private http://host:port/checkv2 service")
	}
	return c, nil
}
