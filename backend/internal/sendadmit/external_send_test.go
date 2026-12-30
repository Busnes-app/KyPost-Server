package sendadmit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestExternalSendAdmission(t *testing.T) {
	a, db := fixture(t, `{"external_send":"plan","external_send_since":1}`)
	ctx, now := context.Background(), time.Now()
	u := users.User{ID: "a1", OrgID: orgA, SendQuota: &config.SendQuota{MessagesPerHour: 500, RecipientsPerDay: 5000}}
	apply := func(payment tenancy.ExternalSend) {
		t.Helper()
		if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, HomeRegion: "cell-a", Quotas: json.RawMessage(`{"external_send":"plan","external_send_since":1}`), MemberSendPerHour: 60, MemberRecipientsPerDay: 1000}, now, payment); err != nil {
			t.Fatal(err)
		}
	}
	apply(tenancy.ExternalSend{State: "none"})
	a.LocalDomains = []string{"local.test"}
	if err := tenancy.SetSendDomains(ctx, db, []string{"other-cell.test"}, now); err != nil {
		t.Fatal(err)
	}
	recipients := []string{"friend@local.test", "outside@elsewhere.test", "friend@other-cell.test", "other@elsewhere.test"}
	_, err := a.Admit(ctx, "mixed", u, recipients, install, now)
	var denied *tenancy.ExternalSendError
	if !errors.As(err, &denied) || len(denied.Recipients) != 2 || denied.Recipients[0] != recipients[1] || denied.Recipients[1] != recipients[3] {
		t.Fatalf("mixed recipients: %v %+v", err, denied)
	}
	if charged, _ := a.Store.SendCharged(ctx, "mixed"); charged {
		t.Fatal("mixed refusal was charged")
	}
	for i, r := range []string{"friend@local.test", "friend@OTHER-CELL.TEST"} {
		if _, err := a.Admit(ctx, fmt.Sprint("internal", i), u, []string{r}, install, now); err != nil {
			t.Fatal(err)
		}
	}
	for i, p := range []tenancy.ExternalSend{{}, {State: "mystery", Since: 1}, {State: "ramp"}, {State: "none", Since: 1}, {State: "plan", Since: now.Unix()}, {State: "ramp", Since: now.Add(time.Hour).Unix()}} {
		apply(p)
		if _, err := a.Admit(ctx, fmt.Sprint("bad", i), u, []string{"x@elsewhere.test"}, install, now); !errors.As(err, &denied) {
			t.Fatalf("invalid authority %+v: %v", p, err)
		}
	}
	// Every member reads the org's payment, not a claim or the payer's account.
	apply(tenancy.ExternalSend{State: "ramp", Since: now.Add(-time.Hour).Unix()})
	for i := range 10 {
		if _, err := a.Admit(ctx, fmt.Sprint("ramp", i), u, []string{"x@elsewhere.test"}, install, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := a.Admit(ctx, "ramp-over", u, []string{"x@elsewhere.test"}, install, now); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("11th outside message: %v", err)
	}
	if _, err := a.Admit(ctx, "internal-after-ramp", u, []string{"x@local.test"}, install, now); err != nil {
		t.Fatalf("ramp spent by internal mail: %v", err)
	}
	if _, err := a.Admit(ctx, "member2", users.User{ID: "a2", OrgID: orgA}, []string{"x@elsewhere.test"}, install, now); err != nil {
		t.Fatalf("other member remains locked: %v", err)
	}
	if _, err := db.Exec(`UPDATE orgs SET polled_at=polled_at-? WHERE id=?`, int64(tenancy.StaleAfter/time.Second)+1, orgA); err != nil {
		t.Fatal(err)
	}
	// An outage ages the shared poll stamp too; ageing the row alone leaves the org fresh.
	if _, err := db.Exec(`UPDATE org_poll SET polled_at=polled_at-?`, int64(tenancy.StaleAfter/time.Second)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admit(ctx, "stale", u, []string{"x@elsewhere.test"}, install, now); !errors.Is(err, tenancy.ErrStale) {
		t.Fatalf("stale paid authority: %v", err)
	}
	// Self-hosted has no billing authority and keeps its existing limits.
	a.Tenancy = nil
	if _, err := a.Admit(ctx, "selfhost", u, []string{"x@elsewhere.test"}, install, now); err != nil {
		t.Fatalf("selfhost: %v", err)
	}
}

func TestExternalRampAtomicUnderConcurrency(t *testing.T) {
	a, db := fixture(t, `{}`)
	ctx, now := context.Background(), time.Now()
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true}, now, tenancy.ExternalSend{State: "ramp", Since: now.Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	u := users.User{ID: "a1", OrgID: orgA}
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	acceptedID := ""
	for i := range 24 {
		wg.Go(func() {
			_, err := a.Admit(ctx, fmt.Sprint("concurrent-", i), u, []string{"outside@other.test"}, install, now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				accepted++
				acceptedID = fmt.Sprint("concurrent-", i)
			} else if !errors.Is(err, state.ErrSendQuota) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if accepted != 10 {
		t.Fatalf("concurrent ramp admitted %d, want exactly 10", accepted)
	}
	if m, r, err := a.Store.OrgSendUsage(ctx, []string{u.ID}, now.Unix()); err != nil || m != 10 || r != 10 {
		t.Fatalf("partial/refused charge: %d %d %v", m, r, err)
	}
	if _, err := a.Admit(ctx, acceptedID, u, []string{"outside@other.test"}, install, now); err != nil {
		t.Fatalf("retry consumed the ramp twice: %v", err)
	}
}

func TestExternalPlanCeilings(t *testing.T) {
	for _, hourly := range []int{20, 60} {
		t.Run(fmt.Sprint(hourly), func(t *testing.T) {
			a, db := fixture(t, `{}`)
			ctx, now := context.Background(), time.Now()
			if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, MemberSendPerHour: hourly, MemberRecipientsPerDay: 1000}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: hourly / 2, RecipientsPerDay: 200}); err != nil {
				t.Fatal(err)
			}
			u := users.User{ID: "a1", OrgID: orgA}
			for i := range hourly / 2 {
				if _, err := a.Admit(ctx, fmt.Sprint("plan", i), u, []string{"outside@other.test"}, install, now); err != nil {
					t.Fatal(i, err)
				}
			}
			if _, err := a.Admit(ctx, "plan-over", u, []string{"outside@other.test"}, install, now); !errors.Is(err, state.ErrSendQuota) {
				t.Fatalf("plan %d ceiling: %v", hourly, err)
			}
		})
	}
}

func TestExternalDestinationLimitsAndMessageCap(t *testing.T) {
	for _, memberHour := range []int{20, 60} {
		for _, destination := range []string{"krotri", "outside", "mixed"} {
			t.Run(fmt.Sprintf("%d/%s", memberHour, destination), func(t *testing.T) {
				a, db := fixture(t, `{"recipientsPerDay":999999}`)
				ctx, now := context.Background(), time.Now()
				day := 50
				if memberHour == 60 {
					day = 200
				}
				if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, MemberSendPerHour: memberHour, MemberRecipientsPerDay: 1000}, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: memberHour / 2, RecipientsPerDay: day}); err != nil {
					t.Fatal(err)
				}
				a.LocalDomains = []string{"krotri.test"}
				u := users.User{ID: "a1", OrgID: orgA, SendQuota: &config.SendQuota{MessagesPerHour: 999999, RecipientsPerDay: 999999}}
				recipients := []string{"inside@krotri.test"}
				count := memberHour
				if destination != "krotri" {
					count = memberHour / 2
					recipients = []string{"outside@other.test"}
					if destination == "mixed" {
						recipients = append(recipients, "inside@krotri.test")
					}
				}
				for i := range count {
					if _, err := a.Admit(ctx, fmt.Sprint("m", i), u, recipients, install, now); err != nil {
						t.Fatal(i, err)
					}
				}
				if _, err := a.Admit(ctx, "over", u, recipients, install, now); !errors.Is(err, state.ErrSendQuota) {
					t.Fatalf("destination cap bypassed: %v", err)
				}
				if destination != "krotri" {
					if _, err := a.Admit(ctx, "internal-after", u, []string{"inside@krotri.test"}, install, now); err != nil {
						t.Fatalf("outside ceiling restricted Krotri mail: %v", err)
					}
				}
			})
		}
	}
	a, _ := fixture(t, `{}`)
	a.LocalDomains = []string{"krotri.test"}
	ctx, now := context.Background(), time.Now()
	u := users.User{ID: "a1", OrgID: orgA}
	many := make([]string, 501)
	for i := range many {
		many[i] = fmt.Sprintf("m%d@krotri.test", i)
	}
	if _, err := a.Admit(ctx, "101-hosted", u, many[:101], install, now); !errors.Is(err, config.ErrMessageRecipientLimit) {
		t.Fatal(err)
	}
	a.Tenancy = nil
	if _, err := a.Admit(ctx, "500-selfhost", u, many[:500], install, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admit(ctx, "501-selfhost", u, many, install, now); !errors.Is(err, config.ErrMessageRecipientLimit) {
		t.Fatal(err)
	}
}

func TestExternalOrgCeilingCannotBeRaised(t *testing.T) {
	a, db := fixture(t, `{"recipientsPerDay":999999}`)
	ctx, now := context.Background(), time.Now()
	o := suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, MemberSendPerHour: 60, MemberRecipientsPerDay: 1000, Quotas: json.RawMessage(`{"recipientsPerDay":999999}`)}
	if err := tenancy.ApplyOrg(ctx, db, o, now, tenancy.ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix(), PerHour: 30, RecipientsPerDay: 200}); err != nil {
		t.Fatal(err)
	}
	recipients := make([]string, 100)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("r%d@outside.test", i)
	}
	for member := range 5 {
		u := users.User{ID: fmt.Sprint("member", member), OrgID: orgA, SendQuota: &config.SendQuota{MessagesPerHour: 999999, RecipientsPerDay: 999999}}
		if err := tenancy.BindUser(ctx, db, u.ID, orgA); err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			if _, err := a.Admit(ctx, fmt.Sprintf("m%d-%d", member, i), u, recipients, install, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := a.Admit(ctx, "org-over", users.User{ID: "a1", OrgID: orgA}, []string{"outside@other.test"}, install, now); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("editable org/user quota raised1000/day: %v", err)
	}
}

func TestExternalRampRecipientsAndClockBoundary(t *testing.T) {
	a, db := fixture(t, `{}`)
	ctx, now := context.Background(), time.Now().Truncate(time.Second)
	first := now.Add(-tenancy.ExternalRamp + time.Second)
	if dbbackend.Postgres() {
		first = now.Add(-24 * time.Hour)
	}
	apply := func(at time.Time) {
		if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, HomeRegion: "cell-a", MemberSendPerHour: 60, MemberRecipientsPerDay: 1000}, at, tenancy.ExternalSend{State: "ramp", Since: first.Unix(), PerHour: 30, RecipientsPerDay: 200}); err != nil {
			t.Fatal(err)
		}
	}
	apply(now)
	a.LocalDomains = []string{"local.test"}
	u := users.User{ID: "a1", OrgID: orgA}
	// 50 outside recipients, plus one local, consumes exactly the outside day budget.
	recipients := []string{"local@local.test"}
	for i := range 50 {
		recipients = append(recipients, fmt.Sprintf("r%d@outside.test", i))
	}
	if _, err := a.Admit(ctx, "fifty", u, recipients, install, now); err != nil {
		t.Fatal(err)
	}
	if wait, err := a.Admit(ctx, "fifty-one", u, []string{"x@outside.test"}, install, now); !errors.Is(err, state.ErrSendQuota) || wait < 23*time.Hour {
		t.Fatalf("51st outside recipient: %v %v", wait, err)
	}
	if _, err := a.Admit(ctx, "internal", u, []string{"x@local.test"}, install, now); err != nil {
		t.Fatal(err)
	}
	if !dbbackend.Postgres() {
		// No feed revision or timer: the exact seven-day boundary changes the cap.
		if _, err := a.Admit(ctx, "boundary", u, []string{"x@outside.test"}, install, now.Add(time.Second)); err != nil {
			t.Fatalf("seven-day transition: %v", err)
		}
	}
}

// Under a grant each member sends 10 mails an hour to 30 outside recipients a day, whatever higher
// number the feed names, until its end; the first payment brings the normal rules at once.
func TestExternalGrantAdmission(t *testing.T) {
	a, db := fixture(t, `{}`)
	a.LocalDomains = []string{"local.test"}
	ctx, now := context.Background(), time.Now()
	apply := func(e tenancy.ExternalSend) {
		t.Helper()
		if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 2, Enabled: true, HomeRegion: "cell-a", MemberSendPerHour: 60, MemberRecipientsPerDay: 1000}, now, e); err != nil {
			t.Fatal(err)
		}
	}
	member := func(id string) users.User {
		if err := tenancy.BindUser(ctx, db, id, orgA); err != nil {
			t.Fatal(err)
		}
		return users.User{ID: id, OrgID: orgA}
	}
	outside := func(n int) []string {
		to := make([]string, n)
		for i := range to {
			to[i] = fmt.Sprintf("r%d@outside.test", i)
		}
		return to
	}
	end := now.Add(time.Hour).Unix()
	apply(tenancy.ExternalSend{State: "granted", Until: end, PerHour: 30, RecipientsPerDay: 200})
	hour, day := member("grant-hour"), member("grant-day")
	for i := range 10 {
		if _, err := a.Admit(ctx, fmt.Sprint("hour", i), hour, outside(1), install, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := a.Admit(ctx, "hour-over", hour, outside(1), install, now); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("11th mail in an hour: %v", err)
	}
	if _, err := a.Admit(ctx, "hour-local", hour, []string{"x@local.test"}, install, now); err != nil {
		t.Fatalf("mail inside: %v", err)
	}
	if _, err := a.Admit(ctx, "day-31", day, outside(31), install, now); !errors.Is(err, state.ErrSendTooLarge) {
		t.Fatalf("31 recipients at once: %v", err)
	}
	if _, err := a.Admit(ctx, "day-30", day, outside(30), install, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admit(ctx, "day-over", day, outside(1), install, now); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("31st recipient in a day: %v", err)
	}
	var denied *tenancy.ExternalSendError
	for i, e := range []tenancy.ExternalSend{{State: "granted"}, {State: "granted", Until: now.Add(-time.Minute).Unix()}, {State: "granted", Since: now.Add(-time.Hour).Unix()}} {
		apply(e)
		if _, err := a.Admit(ctx, fmt.Sprint("ended", i), member("grant-ended"), outside(1), install, now); !errors.As(err, &denied) {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	for i, e := range []tenancy.ExternalSend{{State: "granted", Until: end, PerHour: -1}, {State: "granted", Until: end, RecipientsPerDay: -1}} {
		apply(e)
		none := member(fmt.Sprint("grant-none", i))
		// Refused, not told to wait, and nothing is counted.
		if wait, err := a.Admit(ctx, fmt.Sprint("none", i), none, outside(1), install, now); !errors.As(err, &denied) || wait != 0 {
			t.Fatalf("%+v: %v, wait %s", e, err, wait)
		}
		if messages, recipients, err := a.Store.OrgSendUsage(ctx, []string{none.ID}, now.Unix()); err != nil || messages != 0 || recipients != 0 {
			t.Fatalf("%+v counted %d and %d, %v", e, messages, recipients, err)
		}
		if _, err := a.Admit(ctx, fmt.Sprint("none-local", i), none, []string{"x@local.test"}, install, now); err != nil {
			t.Fatalf("%+v, mail inside: %v", e, err)
		}
	}
	apply(tenancy.ExternalSend{State: "ramp", Since: now.Add(-time.Minute).Unix(), Until: end})
	if _, err := a.Admit(ctx, "paid", member("grant-paid"), outside(50), install, now); err != nil {
		t.Fatalf("50 recipients after the first payment: %v", err)
	}
}
