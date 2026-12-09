package processor

import (
	"context"
	"reflect"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/redaction"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// KYPOST_DISABLE_AI_SORTING overrides a user who left auto-apply on: their
// mail gets the fallback label and Ollama is never called.
func TestDisableAISorting_OverridesAutoApply(t *testing.T) {
	mail := &scriptedMailbox{msgs: []imapadapter.Message{
		{ID: "1", Sender: "deals@store.example", Subject: "40% off everything", Body: "Shop the sale now."},
	}}
	p, u := newTickTestPoller(t, mail)
	settings := config.DefaultUserSettings()
	settings.Labels.AutoApplyEnabled = true
	settings.Labels.Allowlist = []string{"Promotions", "Primary"}
	settings.Labels.Seeded = true
	if err := config.SaveUserSettings(p.userSettingsPath(u.ID), settings); err != nil {
		t.Fatal(err)
	}
	var calls func() [][]string
	p.classifier, calls = fakeOllama(t, "Promotions")
	p.DisableAISorting()

	if err := p.tickUser(u, time.Time{}); err != nil {
		t.Fatalf("tickUser: %v", err)
	}
	if want := []string{"1:Promotions"}; !reflect.DeepEqual(mail.labelled, want) {
		t.Fatalf("labelled = %v, want %v", mail.labelled, want)
	}
	if n := len(calls()); n != 0 {
		t.Fatalf("Ollama called %d times with AI sorting disabled", n)
	}
}

// Mail that already carries a label keyword keeps that label when the
// classifier is skipped; the fallback must not be stacked on as a second tab.
func TestAutoLabelOff_KeepsExistingLabel(t *testing.T) {
	mail := &scriptedMailbox{msgs: []imapadapter.Message{
		{ID: "1", Sender: "deals@store.example", Subject: "40% off", Body: "Sale.", Keywords: []string{"promotions"}},
		{ID: "2", Sender: "friend@example.com", Subject: "Hi", Body: "Lunch?"},
	}}
	p, u := newTickTestPoller(t, mail)
	settings := config.DefaultUserSettings()
	settings.Labels.AutoApplyEnabled = false
	settings.Labels.Allowlist = []string{"Primary", "Promotions"}
	settings.Labels.Seeded = true
	if err := config.SaveUserSettings(p.userSettingsPath(u.ID), settings); err != nil {
		t.Fatal(err)
	}

	if err := p.tickUser(u, time.Time{}); err != nil {
		t.Fatalf("tickUser: %v", err)
	}
	if want := []string{"1:Promotions", "2:Primary"}; !reflect.DeepEqual(mail.labelled, want) {
		t.Fatalf("labelled = %v, want %v", mail.labelled, want)
	}
}

func TestRuleLabel(t *testing.T) {
	uc := userCtx{ruleSort: true, allowlist: config.DefaultLabels, knownSenders: map[string]bool{"pal@example.com": true}}
	promo := imapadapter.Message{Sender: "deals@store.example", Subject: "40% off everything", Body: "Shop the sale."}
	for _, c := range []struct {
		name string
		uc   userCtx
		msg  imapadapter.Message
		want string
	}{
		{"rules on", uc, promo, "Promotions"},
		{"contact stays Primary", uc, imapadapter.Message{Sender: "Pal <pal@example.com>", Subject: "40% off sale", Body: "sale"}, "Primary"},
		{"encrypted is not classified", uc, imapadapter.Message{Sender: promo.Sender, Subject: promo.Subject, PGPEncrypted: true}, ""},
		{"AI on: rules not used", userCtx{allowlist: uc.allowlist}, promo, ""},
		{"deleted label is not applied", userCtx{ruleSort: true, allowlist: []string{"Primary"}}, promo, ""},
	} {
		if got := ruleLabel(c.uc, c.msg, 0); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// The import sorter (hosted, sealed mail) uses the rules when AI is off and the
// AI sorter's answer when it is on.
func TestChooseLabel_RulesWhenAIOffAIWhenOn(t *testing.T) {
	msg := imapadapter.Message{Sender: "deals@store.example", Subject: "40% off everything", Body: "Shop the sale."}
	p, _ := newTickTestPoller(t, &scriptedMailbox{})
	if p.globalStore == nil {
		gs, err := state.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		p.globalStore = gs
	}
	off := userCtx{ruleSort: true, allowlist: config.DefaultLabels, keywordMappings: map[string][]string{}}
	if l, _, _, err := p.chooseLabel(context.Background(), off, msg, 0, false, "x"); err != nil || l != "Promotions" {
		t.Fatalf("AI off: %q, %v; want Promotions", l, err)
	}
	var calls func() [][]string
	p.classifier, calls = fakeOllama(t, "Updates")
	var err error
	if p.redaction, err = redaction.New(config.Default().Redaction.Patterns); err != nil {
		t.Fatal(err)
	}
	on := userCtx{autoLabelEnabled: true, allowlist: config.DefaultLabels, keywordMappings: map[string][]string{}, guesses: map[string]sortGuess{}}
	if l, _, _, err := p.chooseLabel(context.Background(), on, msg, 0, true, "x"); err != nil || l != "Updates" || len(calls()) != 1 {
		t.Fatalf("AI on: %q, %v, %d classifier calls; want Updates from the classifier", l, err, len(calls()))
	}
}
