package tenancy

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

func TestCellFeedbackConfiguration(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", "11111111-1111-4111-8111-111111111111")
	t.Setenv("KY_CELLS", "eu-central-1")
	t.Setenv(FeedbackDKIMSelectorEnv, "")
	if got, err := CellFeedback(); err != nil || got != (FeedbackCell{}) {
		t.Fatalf("unconfigured feedback: %+v, %v", got, err)
	}
	t.Setenv(FeedbackDKIMSelectorEnv, "cell-2026")
	got, err := CellFeedback()
	if want := (FeedbackCell{Code: "a", Domain: "a.fb.krotrimail.com", Selector: "cell-2026"}); err != nil || got != want {
		t.Fatalf("feedback cell = %+v, %v; want %+v", got, err, want)
	}
	for _, domain := range []string{got.Domain, "unallocated.fb.krotrimail.com", "fb.krotrimail.com", "a.fb.krotrimail.com.example.test", "x.a.fb.krotrimail.com"} {
		if ValidFeedbackDomain(domain) != (domain == got.Domain) {
			t.Errorf("wrong feedback DNS decision for %s", domain)
		}
	}
	for _, tc := range []struct{ mode, cells, selector string }{
		{config.TenancySingle, "", "cell-2026"},
		{config.TenancyMulti, "eu-central-1,another-test-region", "cell-2026"},
		{config.TenancyMulti, "unallocated-test-region", "cell-2026"},
		{config.TenancyMulti, "eu-central-1", "cell.example"},
	} {
		t.Setenv("KYPOST_TENANCY", tc.mode)
		t.Setenv("KY_CELLS", tc.cells)
		t.Setenv(FeedbackDKIMSelectorEnv, tc.selector)
		if _, err := CellFeedback(); err == nil {
			t.Errorf("accepted invalid feedback deployment %+v", tc)
		}
	}
}
