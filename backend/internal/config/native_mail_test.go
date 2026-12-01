package config

import "testing"

func TestNativeMailRequiresExplicitBoolean(t *testing.T) {
	for _, value := range []string{"", "false", "true", "yes", "tru"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("KYPOST_NATIVE_MAIL", value)
			enabled, err := NativeMailEnabled()
			valid := value == "" || value == "false" || value == "true"
			if (err == nil) != valid || enabled != (value == "true") {
				t.Fatalf("enabled=%v error=%v", enabled, err)
			}
		})
	}
}

func TestMailboxQuotaBytes(t *testing.T) {
	for value, want := range map[string]int64{"": 5 << 30, "268435456": 256 << 20, "1099511627776": 1 << 40, " 10737418240 ": 10 << 30, "268435455": 0, "1099511627777": 0, "5GiB": 0, "-1": 0} {
		t.Setenv("KYPOST_MAILBOX_QUOTA_BYTES", value)
		got, err := MailboxQuotaBytes()
		if got != want || (err == nil) != (want != 0) {
			t.Fatalf("%q: got %d, %v", value, got, err)
		}
	}
}

// An image without Ollama, still pointed at the loopback one, has AI sorting
// off; the operator's flag wins the reason; an external Ollama keeps it on.
func TestAISortingOff(t *testing.T) {
	for _, c := range []struct{ disable, bundled, url, classifier, want string }{
		{"", "", "", "", ""},
		{"", "true", "http://127.0.0.1:11434", "", ""},
		{"true", "", "", "", AIOffSetting},
		{"true", "false", "", "", AIOffSetting},
		{"", "false", "http://127.0.0.1:11434", "", AIOffNoOllama},
		{"", "false", " http://localhost:11434 ", "", AIOffNoOllama},
		{"", "false", "", "", AIOffNoOllama},
		{"", "false", "", "https://ollama.example", ""},
		{"", "false", "https://ollama.example", "", ""},
	} {
		t.Setenv("KYPOST_DISABLE_AI_SORTING", c.disable)
		t.Setenv("KYPOST_BUNDLED_OLLAMA", c.bundled)
		t.Setenv("OLLAMA_BASE_URL", c.url)
		t.Setenv("CLASSIFIER_BASE_URL", c.classifier)
		got, err := AISortingOff()
		off, _ := AISortingDisabled()
		if err != nil || got != c.want || off != (c.want != "") {
			t.Fatalf("%+v: got %q, %v, %v", c, got, off, err)
		}
	}
	t.Setenv("KYPOST_BUNDLED_OLLAMA", "no")
	if _, err := AISortingOff(); err == nil {
		t.Fatal("KYPOST_BUNDLED_OLLAMA=no accepted")
	}
}
