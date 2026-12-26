// Package sendadmit is the one admission every outgoing message passes,
// from the API's send paths and from out-of-office replies alike (KyPost H9;
// docs/superpowers/specs/2026-11-28-ses-feedback-design.md, "Hosted send limits").
package sendadmit

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// ErrUnavailable is a send refused because there is no ledger to charge.
var ErrUnavailable = errors.New("sending quota unavailable")

// DefaultOrgQuota is an org's ceiling in multi mode when quotas_json sets no org caps.
const MaxOrgRecipientsPerDay = 1000

var DefaultOrgQuota = config.SendQuota{MessagesPerHour: 200, RecipientsPerDay: MaxOrgRecipientsPerDay}

// Admitter admits sends. Tenancy is the org cache in multi mode, nil in single.
type Admitter struct {
	Store        *state.Store
	Tenancy      *sql.DB
	StaffOrg     string
	LocalDomains []string // established domains served by this cell, from local authority
	CheckOnly    bool     // hosted native callers defer the charge to the immutable outbox job
}

// Admit charges one message from u to recipients under id, which keeps a
// retry from counting twice, on the shared clock (state.SendNow). In
// order: feedback pauses and suppressions, the org being served, then the
// account's quota (config.MemberSendQuota) and its org's ceiling in one
// statement. It fails closed. A quota refusal says how long to wait.
func (a Admitter) Admit(ctx context.Context, id string, u users.User, recipients []string, install config.SendQuota, now time.Time) (time.Duration, error) {
	return a.AdmitFrom(ctx, id, u, recipients, "", install, now)
}

// AdmitFrom is Admit for a message that also counts against the cap of a customer's new
// domain (state.NewDomainRecipientsPerDay). newDomain is "" where none applies.
func (a Admitter) AdmitFrom(ctx context.Context, id string, u users.User, recipients []string, newDomain string, install config.SendQuota, now time.Time) (time.Duration, error) {
	if a.Store == nil {
		return 0, ErrUnavailable
	}
	if err := config.CheckRecipientCount(len(recipients), a.Tenancy != nil); err != nil {
		return 0, err
	}
	now, err := a.Store.SendNow(ctx, now)
	if err != nil {
		return 0, err
	}
	if err := a.Store.SendRefusal(ctx, u.ID, u.OrgID, recipients, now.Unix()); err != nil {
		return 0, err
	}
	var org state.OrgSendLimit
	var hosted *config.SendQuota
	if a.Tenancy != nil {
		gate := &tenancy.Gate{DB: a.Tenancy, StaffOrg: a.StaffOrg, Now: func() time.Time { return now }}
		o, err := gate.ServedOrg(ctx, u.OrgID)
		if err != nil {
			return 0, err
		}
		ceiling := o.MemberSendCeiling()
		hosted = &ceiling
		if u.OrgID != a.StaffOrg {
			if org, err = a.orgLimit(ctx, u, o.Quotas); err != nil {
				return 0, err
			}
		}
		org.OrgID, org.NewDomain = u.OrgID, newDomain
		external, outside, err := gate.CheckExternal(ctx, u.OrgID, recipients, a.LocalDomains, now)
		if err != nil {
			return 0, err
		}
		org.ExternalRecipients = len(external)
		org.ExternalMessagesPerHour, org.ExternalRecipientsPerDay = outside.MessagesPerHour, outside.RecipientsPerDay
	}
	q := config.MemberSendQuota(install, u.SendQuota, hosted)
	if a.CheckOnly || newDomain == "" && strings.HasPrefix(id, state.CalendarFreeSendID) {
		return 0, nil
	}
	return a.Store.AdmitOrgSend(ctx, id, u.ID, len(recipients), q.MessagesPerHour, q.RecipientsPerDay, org, now.Unix())
}

// orgLimit is u's org ceiling: its quotas_json caps, DefaultOrgQuota for any
// it leaves unset, over every member and u (whose user_orgs row may lag).
func (a Admitter) orgLimit(ctx context.Context, u users.User, quotas tenancy.Quotas) (state.OrgSendLimit, error) {
	limit := state.OrgSendLimit{OrgID: u.OrgID, MessagesPerHour: DefaultOrgQuota.MessagesPerHour, RecipientsPerDay: min(DefaultOrgQuota.RecipientsPerDay, MaxOrgRecipientsPerDay)}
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
	if q := quotas.SendPerHour; q != nil {
		limit.MessagesPerHour = int(min(*q, 1<<31-1))
	}
	if q := quotas.RecipientsPerDay; q != nil {
		limit.RecipientsPerDay = int(min(*q, int64(MaxOrgRecipientsPerDay)))
	}
	return limit, nil
}
