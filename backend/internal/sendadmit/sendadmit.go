// Package sendadmit is the one admission every outgoing message passes,
// from the API's send paths and from out-of-office replies alike (KyPost H9;
// docs/superpowers/specs/2026-11-28-ses-feedback-design.md, "Hosted send limits").
package sendadmit

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// ErrUnavailable is a send refused because there is no ledger to charge.
var ErrUnavailable = errors.New("sending quota unavailable")

// DefaultOrgQuota is an org's ceiling in multi mode when its quotas_json sets
// none: ten hosted accounts' worth. Billing's caps replace it.
var DefaultOrgQuota = config.SendQuota{MessagesPerHour: 200, RecipientsPerDay: 1000}

// Admitter admits sends. Tenancy is the org cache in multi mode, nil in single.
type Admitter struct {
	Store    *state.Store
	Tenancy  *sql.DB
	StaffOrg string
	SES      bool // SES feedback on: pauses and suppressions refuse first
}

// Admit charges one message from u to recipients under id, which keeps a
// retry from counting twice, on the shared clock (state.SendNow). In
// order: SES pauses and suppressions, the org being served, then the
// account's quota (config.MemberSendQuota) and its org's ceiling in one
// statement. It fails closed. A quota refusal says how long to wait.
func (a Admitter) Admit(ctx context.Context, id string, u users.User, recipients []string, install config.SendQuota, now time.Time) (time.Duration, error) {
	if a.Store == nil {
		return 0, ErrUnavailable
	}
	now, err := a.Store.SendNow(ctx, now)
	if err != nil {
		return 0, err
	}
	if a.SES {
		if err := a.Store.SendRefusal(ctx, u.ID, u.OrgID, recipients, now.Unix()); err != nil {
			return 0, err
		}
	}
	multi := a.Tenancy != nil
	var org state.OrgSendLimit
	if multi {
		if err := (&tenancy.Gate{DB: a.Tenancy, StaffOrg: a.StaffOrg}).Serve(ctx, u.OrgID); err != nil {
			return 0, err
		}
		if u.OrgID != a.StaffOrg {
			if org, err = a.orgLimit(ctx, u); err != nil {
				return 0, err
			}
		}
		org.OrgID = u.OrgID
	}
	q := config.MemberSendQuota(install, u.SendQuota, multi)
	return a.Store.AdmitOrgSend(ctx, id, u.ID, len(recipients), q.MessagesPerHour, q.RecipientsPerDay, org, now.Unix())
}

// orgLimit is u's org ceiling: its quotas_json caps, DefaultOrgQuota for any
// it leaves unset, over every member and u (whose user_orgs row may lag).
func (a Admitter) orgLimit(ctx context.Context, u users.User) (state.OrgSendLimit, error) {
	o, err := tenancy.LookupOrg(ctx, a.Tenancy, u.OrgID)
	if err != nil {
		return state.OrgSendLimit{}, err
	}
	limit := state.OrgSendLimit{OrgID: u.OrgID, MessagesPerHour: DefaultOrgQuota.MessagesPerHour, RecipientsPerDay: DefaultOrgQuota.RecipientsPerDay}
	if dbbackend.Postgres() {
		if err := a.Tenancy.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&limit.MembershipSchema); err != nil {
			return state.OrgSendLimit{}, err
		}
	} else {
		members, err := tenancy.OrgUsers(ctx, a.Tenancy, u.OrgID)
		if err != nil {
			return state.OrgSendLimit{}, err
		}
		if !slices.Contains(members, u.ID) {
			members = append(members, u.ID)
		}
		limit.Members = members
	}
	if q := o.Quotas.SendPerHour; q != nil {
		limit.MessagesPerHour = int(min(*q, 1<<31-1))
	}
	if q := o.Quotas.RecipientsPerDay; q != nil {
		limit.RecipientsPerDay = int(min(*q, 1<<31-1))
	}
	return limit, nil
}
