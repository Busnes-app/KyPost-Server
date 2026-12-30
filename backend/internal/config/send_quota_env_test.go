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
	hostedScannerEnv(t)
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

func TestExternalCellBudgetOperatorSettingsAndMessageCaps(t *testing.T) {
	t.Setenv(ExternalCellRecipientsPerDay.Key, "")
	if n, err := ExternalCellRecipientsPerDay.Get(); err != nil || n != 500 {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"0", "-1", "not-a-number"} {
		t.Setenv(ExternalCellRecipientsPerDay.Key, bad)
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), ExternalCellRecipientsPerDay.Key) {
			t.Fatal(bad, err)
		}
	}
	t.Setenv(ExternalCellRecipientsPerDay.Key, "750")
	if n, err := ExternalCellRecipientsPerDay.Get(); err != nil || n != 750 {
		t.Fatal(n, err)
	}
	if CheckRecipientCount(100, true) != nil || CheckRecipientCount(101, true) == nil || CheckRecipientCount(500, false) != nil || CheckRecipientCount(501, false) == nil {
		t.Fatal("hosted100/selfhost500 cap changed")
	}
}

func TestMemberSendQuota(t *testing.T) {
	big := &SendQuota{MessagesPerHour: 1000, RecipientsPerDay: 10_000}
	small := &SendQuota{MessagesPerHour: 5, RecipientsPerDay: 500}
	business := &SendQuota{MessagesPerHour: 60, RecipientsPerDay: 1000}
	install := SendQuota{MessagesPerHour: 61, RecipientsPerDay: 1001}
	for name, c := range map[string]struct {
		override *SendQuota
		hosted   *SendQuota
		env      [2]string
		want     SendQuota
	}{
		"single install":         {nil, nil, [2]string{}, install},
		"single override wins":   {big, nil, [2]string{}, *big},
		"single env":             {nil, nil, [2]string{"7", ""}, SendQuota{7, 1001}},
		"multi personal":         {nil, &HostedSendQuota, [2]string{}, SendQuota{20, 100}},
		"multi personal clamped": {small, &HostedSendQuota, [2]string{"60", "1000"}, SendQuota{5, 100}},
		"multi business clamped": {big, business, [2]string{"1000", "10000"}, SendQuota{60, 1000}},
		"multi business lowered": {small, business, [2]string{"4", "600"}, SendQuota{4, 500}},
		"multi blocked":          {big, &SendQuota{0, 1000}, [2]string{"60", "1000"}, SendQuota{0, 1000}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KYPOST_SEND_MESSAGES_PER_HOUR", c.env[0])
			t.Setenv("KYPOST_SEND_RECIPIENTS_PER_DAY", c.env[1])
			if got := MemberSendQuota(install, c.override, c.hosted); got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestExternalCellReserve(t *testing.T) {
	t.Setenv("KYPOST_CALENDAR_SENDING_KEYS_FILE", "")
	if n := ExternalCellReserve(500); n != 0 {
		t.Fatal(n)
	}
	t.Setenv("KYPOST_CALENDAR_SENDING_KEYS_FILE", "/run/keys")
	if a, b := ExternalCellReserve(500), ExternalCellReserve(5); a != 50 || b != 0 {
		t.Fatal(a, b)
	}
}

func TestMaskedCreationsPerHourSetting(t *testing.T) {
	v := MaskedCreationsPerHour
	t.Setenv(v.Key, "")
	if n, err := v.Get(); err != nil || n != 500 {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"0", "4", "-1", "1000001", "many"} {
		t.Setenv(v.Key, bad)
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), v.Key) {
			t.Fatal(bad, err)
		}
	}
	t.Setenv(v.Key, "25")
	if n, err := v.Get(); err != nil || n != 25 {
		t.Fatal(n, err)
	}
}
