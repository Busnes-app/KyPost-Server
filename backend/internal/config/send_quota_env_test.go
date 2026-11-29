package config

import (
	"strings"
	"testing"
)

func TestInstallSendQuotaEnv(t *testing.T) {
	saved := SendQuota{MessagesPerHour: 60, RecipientsPerDay: 1000}
	if got := InstallSendQuota(saved); got != saved {
		t.Fatalf("unset env changed the quota: %+v", got)
	}
	if got := InstallSendQuota(SendQuota{}); got != Default().SendQuota {
		t.Fatalf("invalid saved quota: %+v", got)
	}
	t.Setenv("KYPOST_SEND_MESSAGES_PER_HOUR", "20")
	t.Setenv("KYPOST_SEND_RECIPIENTS_PER_DAY", "100")
	if got := InstallSendQuota(saved); got != (SendQuota{MessagesPerHour: 20, RecipientsPerDay: 100}) {
		t.Fatalf("hosted env: %+v", got)
	}
	t.Setenv("KYPOST_SEND_RECIPIENTS_PER_DAY", "")
	if got := InstallSendQuota(saved); got != (SendQuota{MessagesPerHour: 20, RecipientsPerDay: 1000}) {
		t.Fatalf("one half set: %+v", got)
	}
	if got := InstallSendQuota(SendQuota{}); got != (SendQuota{MessagesPerHour: 20, RecipientsPerDay: 1000}) {
		t.Fatalf("one half set over an invalid saved quota: %+v", got)
	}
}

func TestCheckEnvRefusesBadSESFeedbackSettings(t *testing.T) {
	t.Setenv("KYPOST_SEND_MESSAGES_PER_HOUR", "0")
	t.Setenv(SESTopicARNEnv, "arn:aws:sqs:eu-central-1:123456789012:not-a-topic")
	err := CheckEnv()
	if err == nil || !strings.Contains(err.Error(), "KYPOST_SEND_MESSAGES_PER_HOUR") || !strings.Contains(err.Error(), SESTopicARNEnv) {
		t.Fatalf("CheckEnv = %v", err)
	}
	t.Setenv("KYPOST_SEND_MESSAGES_PER_HOUR", "20")
	t.Setenv(SESTopicARNEnv, "arn:aws:sns:eu-central-1:123456789012:ses-feedback")
	// Owner D4: feedback is the cell's own topic and configuration set.
	if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), SESConfigSetEnv) {
		t.Fatalf("a topic without a configuration set: %v", err)
	}
	t.Setenv(SESConfigSetEnv, "kypost-cell-a")
	if err := CheckEnv(); err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
}

// One topic per cell (owner D4): a multi deployment serving two cells cannot
// turn SES feedback on, because both cells' feedback would share its state.db.
func TestSESVerifierNeedsOneCellInMultiMode(t *testing.T) {
	t.Setenv(SESTopicARNEnv, "arn:aws:sns:eu-central-1:123456789012:ses-feedback")
	t.Setenv(SESConfigSetEnv, "kypost-cell-a")
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "0b0e3f9c-7f2a-4c5e-9d1a-2b3c4d5e6f70")
	t.Setenv("KY_CELLS", "eu-central-1a,eu-central-1b")
	if _, err := SESVerifier(); err == nil || !strings.Contains(err.Error(), "exactly one cell") {
		t.Fatalf("two cells: %v", err)
	}
	t.Setenv("KY_CELLS", "eu-central-1a")
	if v, err := SESVerifier(); err != nil || v == nil || v.ConfigSet() != "kypost-cell-a" {
		t.Fatalf("one cell: %v %v", v, err)
	}
}

// KyPost H9: multi mode sends under 20/100 by default and as a ceiling that
// the env vars and an account override may lower but never raise; single
// mode is unchanged (the override wins, then the install quota).
func TestMemberSendQuota(t *testing.T) {
	big := &SendQuota{MessagesPerHour: 1000, RecipientsPerDay: 10_000}
	small := &SendQuota{MessagesPerHour: 5, RecipientsPerDay: 500}
	install := SendQuota{MessagesPerHour: 60, RecipientsPerDay: 1000}
	for name, c := range map[string]struct {
		override *SendQuota
		multi    bool
		env      [2]string
		want     SendQuota
	}{
		"single install":         {nil, false, [2]string{}, install},
		"single override wins":   {big, false, [2]string{}, *big},
		"single env":             {nil, false, [2]string{"7", ""}, SendQuota{7, 1000}},
		"multi default":          {nil, true, [2]string{}, HostedSendQuota},
		"multi override capped":  {big, true, [2]string{}, HostedSendQuota},
		"multi override lowers":  {small, true, [2]string{}, SendQuota{5, 100}},
		"multi env lowers":       {nil, true, [2]string{"10", "50"}, SendQuota{10, 50}},
		"multi env cannot raise": {nil, true, [2]string{"60", "1000"}, HostedSendQuota},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KYPOST_SEND_MESSAGES_PER_HOUR", c.env[0])
			t.Setenv("KYPOST_SEND_RECIPIENTS_PER_DAY", c.env[1])
			if got := MemberSendQuota(install, c.override, c.multi); got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
}
