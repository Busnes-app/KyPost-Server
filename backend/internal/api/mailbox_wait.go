package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The first sign-in right after a sign-up can arrive before the organisation list and the
// directory event that makes the account. Such a person waits; nobody is let in here.

const (
	mailboxWaitCookie = "__Host-kypost_mailbox_wait"
	mailboxWaitTime   = 3 * time.Minute

	// Early reads of the organisation list: two at once, then one every five seconds, for
	// everybody and on every server together (UseSharedState), so sign-ins can't drive KyIdentity.
	orgsSoonBurst        = 2
	orgsSoonRefillPerSec = 1.0 / 5
)

// readOrgsSoon starts one read of the organisation list without waiting for anything, because an
// organisation was named that no poll has listed yet. Callers may hold directory and
// organisation fences, which the read takes itself: it gets a context of its own, as theirs
// would say that the fences are held.
func (s *Server) readOrgsSoon() {
	s.orgsSoonRuns.Go(func() {
		if _, held := s.heldEpoch(); held { // the restore reads the list itself, in full
			return
		}
		if ok, _ := s.orgsSoon.allow("orgs"); !ok {
			return
		}
		if err := s.pollOrgsShared(context.Background()); err != nil {
			// The error can quote an org ID; the line names none.
			s.logger.Warn("org entitlements not read early; the next poll tries again", "error", "suite directory unavailable or its answer malformed")
		}
	})
}

// mailboxOnItsWay reports whether a verified person of org without an account here is likely to
// get one by themselves soon. False for everybody whose answer is known: an organisation that is
// stopped, deleted or another cell's, and a person who is disabled, erased, bound to another
// organisation or was given no mailbox. It grants nothing.
func (s *Server) mailboxOnItsWay(ctx context.Context, issuer, subject, org string) (bool, error) {
	if bound, err := tenancy.SubjectOrg(ctx, s.tenancy, issuer, subject); err != nil || bound != "" && bound != org {
		return false, err
	}
	if gone, err := tenancy.Purged(ctx, s.tenancy, org, subject); err != nil || gone {
		return false, err
	}
	directory, known, err := s.ssoLifecycle.Directory(issuer, subject)
	if err != nil || known && !directory.Active {
		return false, err
	}
	if org != s.staffOrg {
		o, err := tenancy.LookupOrg(ctx, s.tenancy, org)
		if err != nil {
			return false, err
		}
		if !o.Known {
			if foreign, err := tenancy.Foreign(ctx, s.tenancy, org); err != nil || foreign {
				return false, err
			}
			s.readOrgsSoon()
			return true, nil
		}
		if err := o.ServeErr(time.Now()); errors.Is(err, tenancy.ErrStale) {
			s.readOrgsSoon() // it may be stopped by now: "try again later" until the list says
			return false, err
		} else if err != nil {
			return false, nil
		}
	}
	if !known {
		return true, nil // the event that makes the account is still to come
	}
	if directory.Resource == nil {
		return false, nil
	}
	mailbox := false
	for _, email := range directory.Resource.Emails {
		mailbox = mailbox || email.Type == "mailbox"
	}
	if !mailbox { // known before provisioning looked at them; an administrator has to add one
		return false, nil
	}
	assigned, _, err := s.ssoLifecycle.NativeAssignment(issuer, subject)
	if err != nil {
		return false, err
	}
	switch assigned.Failure { // an address that is somebody else's needs an administrator
	case "", "primary_domain_unavailable", "storage_conflict_or_unavailable": // tried again every minute
		return true, nil
	}
	return false, nil
}

// mailboxWait is what the sealed cookie of a waiting browser says: whom KyIdentity vouched for.
// It is no credential: all it gets is whether signing in again is worth it.
type mailboxWait struct {
	Subject string `json:"s"`
	Org     string `json:"o"`
	Until   int64  `json:"u"`
}

func mailboxWaitAD(settings sso.SSOSettings) []byte {
	return []byte("kypost-mailbox-wait/1\n" + strings.TrimRight(settings.IssuerURL, "/") + "\n" + settings.ClientID)
}

// writeMailboxPending refuses the sign-in of somebody whose mailbox is still being set up. A phone
// reads the code; a browser gets the page that waits, and the cookie it asks with.
func (s *Server) writeMailboxPending(w http.ResponseWriter, settings sso.SSOSettings, subject, org string) {
	if b, ok := w.(*ssoBrowserResponse); ok {
		b.reason = "mailbox_pending"
		if aead := s.sealingAEAD("kypost mailbox wait/1"); aead != nil {
			plain, err := json.Marshal(mailboxWait{Subject: subject, Org: org, Until: time.Now().Add(mailboxWaitTime).Unix()})
			if err == nil {
				setMailboxWait(w, base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plain, mailboxWaitAD(settings))), int(mailboxWaitTime/time.Second))
			}
		}
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"code": "mailbox_pending", "error": "Your mailbox is still being set up. Wait a minute and sign in again. If that doesn't help, ask your administrator."})
}

func setMailboxWait(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: mailboxWaitCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) openMailboxWait(r *http.Request, settings sso.SSOSettings) (wait mailboxWait, ok bool) {
	cookie, err := r.Cookie(mailboxWaitCookie)
	aead := s.sealingAEAD("kypost mailbox wait/1")
	if err != nil || aead == nil {
		return wait, false
	}
	sealed, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return wait, false
	}
	plain, err := aead.Open(nil, nil, sealed, mailboxWaitAD(settings))
	if err != nil || json.Unmarshal(plain, &wait) != nil || time.Now().Unix() >= wait.Until {
		return mailboxWait{}, false
	}
	return wait, true
}

// handleMailboxWait tells the waiting page whether to go on: "waiting", "changed" (sign in again;
// that sign-in alone decides, also for somebody refused by now) or "over".
func (s *Server) handleMailboxWait(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	settings := s.ssoStore.Load()
	if !s.multiTenant() || !s.nativeMail || !settings.Enabled {
		http.NotFound(w, r)
		return
	}
	wait, ok := s.openMailboxWait(r, settings)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"state": "over"})
		return
	}
	if ok, _ := s.ssoStartLimiter.allow("sso-wait:" + s.limiterAddr(r)); !ok {
		writeTryLater(w)
		return
	}
	waiting := false
	_, err := s.users.GetBySSOSubIssuer(settings.IssuerURL, wait.Subject)
	if errors.Is(err, users.ErrNotFound) {
		waiting, err = s.mailboxOnItsWay(r.Context(), settings.IssuerURL, wait.Subject, wait.Org)
	} else if errors.Is(err, users.ErrNativeAccountConflict) {
		err = nil
	}
	switch {
	case err != nil:
		s.logger.Error("a waiting sign-in could not be checked", "error", "account, organisation or directory state unreadable or too old")
		writeTryLater(w)
	case waiting:
		writeJSON(w, http.StatusOK, map[string]any{"state": "waiting"})
	default:
		setMailboxWait(w, "", -1)
		writeJSON(w, http.StatusOK, map[string]any{"state": "changed"})
	}
}
