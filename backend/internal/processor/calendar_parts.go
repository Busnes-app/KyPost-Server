package processor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The hand-over of calendar parts that the receiving process sealed while their mail arrived
// (docs/calendar-sealed-send.md section 4, multi mode only). The parts here are never readable.

const (
	// CalendarPartsEvery is the pause between two hand-over passes.
	CalendarPartsEvery = 15 * time.Second
	calendarPruneEvery = time.Hour
	calendarKeyAsks    = 50 // keys asked for in one pass
	// calendarKeyGrace covers mail that was arriving while its account's first key was stored. A
	// part that comes twice changes nothing in KyCalendar, one that never comes is lost.
	calendarKeyGrace = time.Minute
)

// openOrg is vol.OpenOrg, a var so that tests need no organisation key.
var openOrg = vol.OpenOrg

// SetCalendarParts gives the poller the store of waiting parts. Startup-only, before Start.
func (p *Poller) SetCalendarParts(s *ingress.Store) { p.calendarParts = s }

// HandOverCalendarParts is one pass: it asks KyCalendar for the keys that are wanted and posts the
// parts that are due. Only one goroutine calls it.
func (p *Poller) HandOverCalendarParts(ctx context.Context) {
	if p.calendarParts == nil {
		return
	}
	if now := time.Now(); now.Sub(p.calendarPruned) >= calendarPruneEvery {
		ended, err := p.calendarParts.PruneCalendar(ctx, now)
		for _, id := range ended {
			p.logCalendarPart(id, "expired")
		}
		if err != nil {
			p.calendarPartsFailed(ctx, err)
			return
		}
		p.calendarPruned = now
	}
	if p.itip == nil || !p.itip.client.Available() {
		return
	}
	owners, err := p.calendarParts.ClaimCalendarKeys(ctx, time.Now(), calendarKeyAsks)
	for _, owner := range owners {
		if ctx.Err() != nil {
			return
		}
		err = errors.Join(err, p.fetchCalendarKey(ctx, owner))
	}
	for err == nil && ctx.Err() == nil {
		var part *ingress.WaitingPart
		if part, err = p.calendarParts.ClaimCalendarPart(ctx, time.Now()); err != nil || part == nil {
			break
		}
		var reached bool
		if reached, err = p.handOverCalendarPart(ctx, *part); !reached {
			break // the others wait too: KyCalendar doesn't answer
		}
	}
	p.calendarPartsFailed(ctx, err)
}

func (p *Poller) calendarPartsFailed(ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil {
		p.log.Error("calendar parts not handed over; they stay and are tried again", "task_id", "calendar-parts", "error", err.Error())
	}
}

// logCalendarPart logs a part's random ID and one code of the contract's list, never anything else.
func (p *Poller) logCalendarPart(id, code string) {
	p.log.Info("calendar part", "task_id", "calendar-parts", "event_id", id, "result", code)
}

type calendarAccess int

const (
	calendarWaits calendarAccess = iota // paused, disabled, unlinked or unreadable: nothing now
	calendarGone                        // the account was deleted
	calendarOff                         // the person switched KyCalendar off
	calendarOn
)

// calendarAccount says whether KyPost may act for owner's calendar now, and names the account.
func (p *Poller) calendarAccount(owner string) (userCtx, calendarAccess) {
	u, err := p.users.Get(owner)
	if errors.Is(err, users.ErrNotFound) {
		return userCtx{}, calendarGone
	}
	if err != nil {
		return userCtx{}, calendarWaits
	}
	settings, err := config.LoadUserSettings(p.userSettingsPath(u.ID))
	if err != nil {
		return userCtx{}, calendarWaits
	}
	if !settings.KyCalendarOn(p.itip.client.DefaultOn()) {
		return userCtx{}, calendarOff
	}
	uc := userCtx{id: u.ID, kycalOrg: u.OrgID}
	uc.kycalSub, uc.kycalIssuer = p.kyCalendarIdentity(u, settings)
	if !u.Active || u.Paused || uc.kycalSub == "" || uc.kycalOrg == "" {
		return userCtx{}, calendarWaits
	}
	return uc, calendarOn
}

// fetchCalendarKey asks for owner's key and stores it. Without a clear answer it stays wanted.
func (p *Poller) fetchCalendarKey(ctx context.Context, owner string) error {
	uc, access := p.calendarAccount(owner)
	switch access {
	case calendarWaits:
		return nil
	case calendarGone:
		return p.calendarParts.ForgetCalendar(ctx, owner)
	case calendarOff:
		return p.calendarParts.SetCalendarKey(ctx, ingress.CalendarKey{Owner: owner}, time.Now())
	}
	key, answer := p.askInboxKey(ctx, uc)
	stored := ingress.CalendarKey{Owner: owner}
	switch {
	case answer == inboxRetry:
		return nil
	case answer == inboxKey && key.Usable():
		stored.Cell, stored.Account, stored.Version, stored.Key, stored.Hash = key.Cell, key.Account, key.Version, key.Key, key.Hash
	}
	return p.calendarParts.SetCalendarKey(ctx, stored, time.Now())
}

// handOverCalendarPart posts one part. reached is false when KyCalendar gave no usable answer.
func (p *Poller) handOverCalendarPart(ctx context.Context, part ingress.WaitingPart) (reached bool, err error) {
	uc, access := p.calendarAccount(part.Owner)
	switch access {
	case calendarWaits:
		return true, nil
	case calendarGone:
		return true, p.calendarParts.ForgetCalendar(ctx, part.Owner)
	case calendarOff:
		return true, errors.Join(p.calendarParts.SetCalendarKey(ctx, ingress.CalendarKey{Owner: part.Owner}, time.Now()),
			p.calendarParts.FinishCalendarPart(ctx, part, ""))
	}
	var a kycalendar.Arrival
	row, err := openOrg(ctx, p.stateDir, uc.kycalIssuer, uc.kycalSub, part.Org, kycalendar.ArrivalAAD(part.Org, part.Owner, part.ID), part.Sealed)
	if err != nil || json.Unmarshal(row, &a) != nil {
		// Perhaps only the key store is away: it stays until it expires and is counted then.
		p.logCalendarPart(part.ID, "unreadable")
		return true, nil
	}
	post, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	status, answer, err := p.itip.client.Post(post, "/api/itip/inbound", kycalendar.EventInbound, part.ID, arrivalBody(uc, a))
	if err != nil {
		return false, nil
	}
	result := kycalendar.ArrivalAnswer(status, answer)
	if !result.Done {
		return status != http.StatusTooManyRequests && status < http.StatusInternalServerError, nil
	}
	if result.Refresh {
		err = p.calendarParts.WantCalendarKey(ctx, part.Owner, part.Org)
	}
	if result.NoUser {
		err = p.calendarParts.SetCalendarKey(ctx, ingress.CalendarKey{Owner: part.Owner}, time.Now())
	}
	if err = errors.Join(err, p.calendarParts.FinishCalendarPart(ctx, part, result.Missed)); err != nil {
		return true, err
	}
	if status == http.StatusOK && a.Method == "REPLY" {
		p.prolongInvite(ctx, part.Owner, a)
	}
	switch {
	case result.Missed != "":
		p.logCalendarPart(part.ID, result.Missed)
	case status == http.StatusOK:
		p.logCalendarPart(part.ID, "handed_over")
	}
	return true, nil
}

// prolongInvite keeps the invitation to a repeating event open: its guest answered. If that fails,
// it only ends a little earlier.
func (p *Poller) prolongInvite(ctx context.Context, owner string, a kycalendar.Arrival) {
	tags, err := kycalendar.LoadTags()
	if err != nil || p.globalStore == nil {
		return
	}
	uid, organizer := calpart.Meeting([]byte(a.Skeleton))
	if err := p.globalStore.ProlongCalendarInvite(ctx, tags.Event(owner, uid, organizer, a.From), time.Now().Add(kycalendar.RepeatingInviteKept)); err != nil {
		p.log.Error("calendar invitation not prolonged", "error", err.Error())
	}
}

// arrivalBody is the body of an inbound post, version 2.
func arrivalBody(uc userCtx, a kycalendar.Arrival) map[string]any {
	body := uc.kycalBody()
	body["version"], body["from"], body["method"], body["proof"], body["skeleton"] = 2, a.From, a.Method, a.Proof, a.Skeleton
	body["inbox_key_version"], body["inbox_key_hash"], body["sealed"] = a.KeyVersion, a.KeyHash, a.Sealed
	return body
}

// takenAtArrival reports whether the receiving process already dealt with msg's calendar part. It
// does so for a person's own mailbox from the moment KyPost knows their key.
func (p *Poller) takenAtArrival(ctx context.Context, uc userCtx, msg imapadapter.Message) bool {
	if p.calendarParts == nil || uc.extraMailbox() {
		return false
	}
	key, err := p.calendarParts.CalendarKeyOf(ctx, uc.id)
	if err != nil || key.Hash == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339, msg.AtUTC)
	return err != nil || at.After(time.Unix(key.Since, 0).Add(calendarKeyGrace))
}
