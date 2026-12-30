package api

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// setOrg writes org's cache row as a good poll would, now.
func setOrg(t *testing.T, db *sql.DB, org, status string, enabled bool, quotas string) {
	t.Helper()
	setOrgExport(t, db, org, status, enabled, quotas, false)
}

// setOrgExport is setOrg with KyIdentity's word on the members' export.
func setOrgExport(t *testing.T, db *sql.DB, org, status string, enabled bool, quotas string, export bool) {
	t.Helper()
	ctx := context.Background()
	var rev int64
	if err := db.QueryRowContext(ctx, `SELECT coalesce(MAX(revision),0)+1 FROM orgs`).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM orgs WHERE id = ?`, org); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: status, Revision: rev, Enabled: enabled, Quotas: json.RawMessage(quotas), HomeRegion: testCell, Export: suitedir.OptIn(export)}, time.Now(), tenancy.ExternalSend{State: "plan", Since: time.Now().Add(-8 * 24 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
}

// agePoll moves org's last good poll back by d.
func agePoll(t *testing.T, db *sql.DB, org string, d time.Duration) {
	t.Helper()
	if _, err := db.Exec(`UPDATE orgs SET polled_at = polled_at - ? WHERE id = ?`, int64(d/time.Second), org); err != nil {
		t.Fatal(err)
	}
}

// orgCase is one cache state for org A and what every surface must answer under it.
type orgCase struct {
	name    string
	set     func(t *testing.T, db *sql.DB)
	served  bool
	receive tenancy.Receiving
	// retry: the cache is only stale, so credentials answer "try again later".
	retry bool
	// hold: refused for now, with every credential kept (errPaused).
	hold bool
}

func orgCases() []orgCase {
	state := func(status string, enabled bool) func(*testing.T, *sql.DB) {
		return func(t *testing.T, db *sql.DB) { setOrg(t, db, orgA, status, enabled, `{}`) }
	}
	aged := func(d time.Duration) func(*testing.T, *sql.DB) {
		return func(t *testing.T, db *sql.DB) { setOrg(t, db, orgA, "active", true, `{}`); agePoll(t, db, orgA, d) }
	}
	return []orgCase{
		{"active", state("active", true), true, tenancy.ReceiveAccept, false, false},
		{"suspended", state("suspended", true), false, tenancy.ReceiveTemporary, false, true},
		{"deletion_scheduled", state("deletion_scheduled", true), false, tenancy.ReceiveUnknown, false, true},
		{"deleted", state("deleted", true), false, tenancy.ReceiveUnknown, false, false},
		{"disabled for KyPost", state("active", false), false, tenancy.ReceiveTemporary, false, true},
		{"not in the cache", func(t *testing.T, db *sql.DB) {
			if _, err := db.Exec(`DELETE FROM orgs WHERE id = ?`, orgA); err != nil {
				t.Fatal(err)
			}
		}, false, tenancy.ReceiveTemporary, false, false},
		{"last good poll 23 hours ago", aged(23 * time.Hour), true, tenancy.ReceiveAccept, false, false},
		{"last good poll 25 hours ago (stale)", aged(25 * time.Hour), false, tenancy.ReceiveAccept, true, false},
		{"stale and suspended", func(t *testing.T, db *sql.DB) {
			setOrg(t, db, orgA, "suspended", true, `{}`)
			agePoll(t, db, orgA, 25*time.Hour)
		}, false, tenancy.ReceiveTemporary, false, true},
		// Kept credentials work again with nothing re-issued.
		{"active again", state("active", true), true, tenancy.ReceiveAccept, false, false},
	}
}

// Each org status against each surface (tenancy design "Org status"): session, paired
// device, MCP agent token, sending, a queued native send and receiving. Every
// credential is kept and works again once the org is active.
func TestOrgStatusOnEverySurface(t *testing.T) {
	fx, _ := newOrgFixture(t)
	db := fx.srv.tenancy
	ctx := context.Background()
	deviceID, deviceSecret := pairNativeDevice(t, fx.srv, fx.a.ID, "org-status-device")
	_, agentToken := seedAgentToken(t, fx.srv, fx.a.ID, state.AgentScopeRead, time.Now())

	for i, c := range orgCases() {
		t.Run(c.name, func(t *testing.T) {
			c.set(t, db)
			got := map[string]bool{}

			req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
			authRequestAs(fx.srv, req, fx.a.ID)
			_, ok, err := fx.srv.currentUser(req)
			if (err != nil) != (c.retry || c.hold) || errors.Is(err, errPaused) != c.hold {
				t.Errorf("session: err %v, want come back later %v, on hold %v", err, c.retry, c.hold)
			}
			got["session"] = ok
			if c.retry || c.hold {
				// Kept, not dropped: the same session works once the organisation is served.
				setOrg(t, db, orgA, "active", true, `{}`)
				if _, ok, err := fx.srv.currentUser(req); !ok || err != nil {
					t.Errorf("session once served again: ok %v err %v", ok, err)
				}
				c.set(t, db)
			}

			req = httptest.NewRequest(http.MethodGet, "/api/contacts", nil)
			setDeviceHeaders(req, deviceID, deviceSecret)
			_, _, _, ok, retry := fx.srv.deviceAuthSnapshot(req)
			got["device"] = ok
			_, got["device org"], err = fx.srv.deviceOrg(fx.a.ID)
			if (err != nil) != c.retry || c.retry != (retry == retryAfterKDFBusy) {
				t.Errorf("device: retry %v, deviceOrg err %v; want come back later %v", retry, err, c.retry)
			}

			mcp := rawMCP(t, fx.srv, listToolsRPC, bearerHeader(agentToken)).Code
			got["mcp"] = mcp == http.StatusOK
			refused := http.StatusUnauthorized
			if c.retry {
				refused = http.StatusServiceUnavailable
			} else if c.hold {
				refused = http.StatusForbidden
			}
			if !c.served && mcp != refused {
				t.Errorf("mcp %d, want %d", mcp, refused)
			}

			_, err = fx.srv.chargeSend(ctx, "org-status-"+strconv.Itoa(i), fx.a.ID, []string{"r@example.org"}, time.Now())
			if err != nil && !errors.Is(err, tenancy.ErrNotServed) {
				t.Fatal(err)
			}
			got["send"] = err == nil
			// A refused send, scheduling preflight or org sender block answers 503 "try
			// again" for a stale cache, never "paused", "approval" or a payment refusal.
			refusedSend := http.StatusForbidden
			if c.retry {
				refusedSend = http.StatusServiceUnavailable
			}
			if err != nil {
				rec := httptest.NewRecorder()
				fx.srv.writeSendRefusal(rec, fx.a.ID, 0, err)
				if rec.Code != refusedSend || c.retry && rec.Header().Get("Retry-After") == "" {
					t.Errorf("send refusal %d %q, want %d", rec.Code, rec.Body.String(), refusedSend)
				}
			}
			preq := httptest.NewRequest(http.MethodPost, "/api/scheduled", nil)
			preq = preq.WithContext(withAuthContext(preq.Context(), AuthContext{UserID: fx.a.ID, OrgID: orgA}))
			prec := httptest.NewRecorder()
			if ok := fx.srv.preflightHostedRecipients(prec, preq, []string{"r@example.org"}); !c.served && (ok || prec.Code != refusedSend) {
				t.Errorf("scheduling preflight %v %d, want %d", ok, prec.Code, refusedSend)
			}
			if err := fx.srv.orgServe(ctx, orgA); err != nil {
				rec := httptest.NewRecorder()
				orgBlockReply(rec, err)
				if rec.Code != refusedSend {
					t.Errorf("org sender block %d, want %d", rec.Code, refusedSend)
				}
			}
			if _, _, err := fx.srv.orgGate().CheckExternal(ctx, orgA, []string{"r@outside.example"}, nil, time.Now()); c.retry && !errors.Is(err, tenancy.ErrStale) {
				t.Errorf("outside recipients under a stale cache: %v, want ErrStale", err)
			}
			got["queued send"] = fx.srv.orgGate().Serve(ctx, orgA) == nil
			// A due scheduled send is held: retried with reasonHeld, which it keeps when it
			// returns to Drafts past the retry window.
			u, err := fx.srv.users.Get(fx.a.ID)
			if err != nil {
				t.Fatal(err)
			}
			job := scheduledJob{ID: "org-scheduled-" + strconv.Itoa(i), UserID: u.ID, Job: mailbox.OutboundJob{NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision}}
			next, reason := fx.srv.dispatchScheduled(ctx, job, time.Now)
			wantReason := reasonHeld
			if c.retry {
				wantReason = reasonStale // retried, never shown as paused
			}
			got["scheduled send"] = next != state.ScheduledWaiting || reason != wantReason

			for surface, ok := range got {
				if ok != c.served {
					t.Errorf("%s: admitted %v, want %v", surface, ok, c.served)
				}
			}
			o, err := tenancy.LookupOrg(ctx, db, orgA)
			if err != nil {
				t.Fatal(err)
			}
			if o.Receiving() != c.receive {
				t.Errorf("receiving %v, want %v", o.Receiving(), c.receive)
			}
			// Org B is untouched by A's status.
			if err := fx.srv.orgServe(ctx, orgB); err != nil {
				t.Errorf("org B: %v", err)
			}
		})
	}
}

// A due scheduled send waits out an out-of-date org cache for six hours past its
// send time, then returns to Drafts unsent; a status confirmed meanwhile, or any
// other failure, before or after, keeps the one-hour window.
func TestScheduledSendWaitsOutStaleOrg(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outage   time.Duration
		before   string // holds it up until ten minutes before the hour, when the cache is stale
		then     string // half an hour in: "suspended" (confirmed) or "unreadable" (cache)
		outbox   bool   // only the outbox, on its own clock, finds the cache stale
		want     string
		wantWhy  string
		returned time.Duration // first sweep that finds it back in Drafts
	}{
		{name: "2 hour outage", outage: 2 * time.Hour, want: "queued", wantWhy: "handed to the outbox for delivery"},
		{name: "2 hour outage seen by the outbox", outage: 2 * time.Hour, outbox: true, want: "queued", wantWhy: "handed to the outbox for delivery"},
		{name: "7 hour outage", outage: 7 * time.Hour, want: "returned", wantWhy: reasonLateOrg, returned: scheduledStaleWindow},
		{name: "confirmed suspended", outage: 2 * time.Hour, then: "suspended", want: "returned", wantWhy: reasonHeld, returned: scheduledRetryWindow},
		{name: "quota first", outage: 2 * time.Hour, before: "quota", want: "returned", wantWhy: reasonQuota, returned: scheduledRetryWindow},
		{name: "suspended first", outage: 2 * time.Hour, before: "suspended", want: "returned", wantWhy: reasonHeld, returned: scheduledRetryWindow},
		{name: "unreadable first", outage: 2 * time.Hour, before: "unreadable", want: "returned", wantWhy: reasonLate, returned: scheduledRetryWindow},
		{name: "then the cache unreadable", outage: 2 * time.Hour, then: "unreadable", want: "returned", wantWhy: reasonLate, returned: scheduledRetryWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := newNativeRuntimeServer(t)
			db := makeMultiTenant(t, srv)
			u := provisionMember(t, srv, db, "alice", orgA)
			keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
			if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(srv.configDir, "native-relay.json"), keyPath, mailmsg.DomainRelay{
				Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "operator-login", Password: "operator-secret",
			}); err != nil {
				t.Fatal(err)
			}
			a, _, err := srv.nativeMailAssignment(ctx, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			box, err := mailbox.OpenExisting(filepath.Join(srv.userStateDir(u.ID), "mailbox"), a.Owner, a.Limits, a.Source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = box.Close() })
			key, err := cryptutil.LoadKey(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			f := &nativeScheduled{s: srv, u: u, box: box, key: key}
			id := f.schedule(t, "/api/mail/send", map[string]any{"to": "visible@outside.test", "subject": "later", "body": "native body", "sendAt": sendTime().Format(time.RFC3339)}, nil)
			// The outage is in the past, so it ends now: the outbox rechecks the org
			// on the real clock.
			now := time.Now().Truncate(time.Second)
			at := now.Add(-tc.outage)
			global, err := dbbackend.OpenFile(filepath.Join(srv.stateDir, "state.db"), "")
			if err != nil {
				t.Fatal(err)
			}
			defer global.Close()
			if _, err := global.Exec(`UPDATE scheduled_sends SET send_at = ?, next_attempt = ? WHERE id = ?`, at.Unix(), at.Unix(), id); err != nil {
				t.Fatal(err)
			}
			// The org's last good poll, on the sweep's clock.
			polled := func(status string, when time.Time) {
				setOrg(t, db, orgA, status, true, `{}`)
				if _, err := db.Exec(`UPDATE orgs SET polled_at = ? WHERE id = ?`, when.Unix(), orgA); err != nil {
					t.Fatal(err)
				}
			}
			stale := at.Add(-tenancy.StaleAfter - time.Minute)
			polled("active", stale)
			switch tc.before {
			case "quota": // the row a quota refusal leaves, due again at 50 minutes
				if _, err := global.Exec(`UPDATE scheduled_sends SET reason = ?, next_attempt = ? WHERE id = ?`, reasonQuota, at.Add(50*time.Minute).Unix(), id); err != nil {
					t.Fatal(err)
				}
			case "suspended":
				polled("suspended", now)
			case "unreadable":
				if _, err := db.Exec(`ALTER TABLE orgs RENAME TO orgs_away`); err != nil {
					t.Fatal(err)
				}
			}
			for d := time.Duration(0); d < tc.outage; d += scheduledRetryDelay {
				switch {
				case tc.before != "" && d == 50*time.Minute:
					if tc.before == "unreadable" {
						if _, err := db.Exec(`ALTER TABLE orgs_away RENAME TO orgs`); err != nil {
							t.Fatal(err)
						}
					}
					polled("active", stale)
				case tc.then == "suspended" && d == 30*time.Minute:
					polled("suspended", at.Add(d))
				case tc.then == "unreadable" && d == 30*time.Minute:
					if _, err := db.Exec(`ALTER TABLE orgs RENAME TO orgs_away`); err != nil {
						t.Fatal(err)
					}
				case tc.outbox && d <= tc.outage-20*time.Minute:
					polled("active", at.Add(d-tenancy.StaleAfter+time.Minute)) // fresh on the sweep's clock, stale on the outbox's
				}
				srv.sweepScheduledSends(ctx, clockAt(at.Add(d)))
				row := scheduledRow(t, srv, id)
				// Returned at the last sweep whose next retry would fall past the window.
				if tc.returned > 0 && d+scheduledRetryDelay >= tc.returned {
					if row.Status != "returned" || row.Reason != tc.wantWhy {
						t.Fatalf("%v past send time: %s %q, want returned %q", d, row.Status, row.Reason, tc.wantWhy)
					}
					continue
				}
				why := reasonStale
				if d >= 30*time.Minute {
					why = map[string]string{"": reasonStale, "suspended": reasonHeld, "unreadable": ""}[tc.then]
				}
				if tc.before != "" { // kept once the cache is stale
					why = map[string]string{"quota": reasonQuota, "suspended": reasonHeld, "unreadable": ""}[tc.before]
				}
				if row.Status != state.ScheduledWaiting || row.Reason != why {
					t.Fatalf("%v past send time: %s %q, want waiting %q", d, row.Status, row.Reason, why)
				}
			}
			if tc.then == "unreadable" {
				if _, err := db.Exec(`ALTER TABLE orgs_away RENAME TO orgs`); err != nil {
					t.Fatal(err)
				}
			}
			polled("active", now)
			for _, d := range []time.Duration{0, scheduledRetryDelay} {
				srv.sweepScheduledSends(ctx, clockAt(now.Add(d)))
			}
			row := scheduledRow(t, srv, id)
			_, statuses, _, err := box.ReadOutbound(ctx, key, id)
			queued := err == nil && len(statuses) == 1
			if row.Status != tc.want || row.Reason != tc.wantWhy || queued != (tc.want == "queued") {
				t.Fatalf("after the outage: %s %q, queued %v %v; want %s %q", row.Status, row.Reason, statuses, err, tc.want, tc.wantWhy)
			}
		})
	}
}

func scheduledRow(t *testing.T, srv *Server, id string) state.ScheduledSend {
	t.Helper()
	row, found, err := srv.globalStore.GetScheduledSend(context.Background(), id)
	if err != nil || !found {
		t.Fatal(id, found, err)
	}
	return row
}

// Browser sign-in and device sign-on are refused under every status but a served one,
// with no session and no log line naming the org.
func TestOrgStatusAtSignIn(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	claims := map[string]any{"sub": "alice", "preferred_username": "u_alice", "roles": []string{}, "org_id": orgA}
	for _, c := range orgCases() {
		c.set(t, db)
		rec := signInRecorder(t, srv, idp, claims)
		refused := http.StatusForbidden
		if c.retry {
			refused = http.StatusServiceUnavailable
		}
		if got := sessionCookieFrom(rec) != nil; got != c.served || !c.served && rec.Code != refused {
			t.Errorf("%s: status %d, session %v; want session %v", c.name, rec.Code, got, c.served)
		}
	}
	// A confirmed refusal about the account is not hidden by a stale cache: a
	// revoked link is refused (403), not "try again".
	alice, err := srv.users.GetBySSOSub("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.users.RevokeSSOLink(alice.ID); err != nil {
		t.Fatal(err)
	}
	setOrg(t, db, orgA, "active", true, `{}`)
	agePoll(t, db, orgA, 25*time.Hour)
	if rec := signInRecorder(t, srv, idp, claims); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Errorf("revoked link under a stale cache: status %d, want 403", rec.Code)
	}
	// Nor is a deactivated account.
	bob := provisionMember(t, srv, db, "bob", orgA)
	if _, err := srv.users.Deactivate(bob.ID); err != nil {
		t.Fatal(err)
	}
	bobClaims := map[string]any{"sub": "bob", "preferred_username": "u_bob", "roles": []string{}, "org_id": orgA}
	if rec := signInRecorder(t, srv, idp, bobClaims); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "deactivated") || sessionCookieFrom(rec) != nil {
		t.Errorf("deactivated account under a stale cache: %d %q, want 403 deactivated", rec.Code, rec.Body.String())
	}

	dsrv, didp := nativeSignOnServer(t)
	dsrv.pairingSecret = testSyncKey
	ddb := makeMultiTenant(t, dsrv)
	provisionMember(t, dsrv, ddb, "sso-sub-12345", orgA)
	for i, c := range orgCases() {
		c.set(t, ddb)
		didp.SetClaims(deviceClaims(map[string]any{"jti": "jti-status-" + strconv.Itoa(i), "org_id": orgA}))
		rec := httptest.NewRecorder()
		dsrv.handleNativeSignOn(rec, signOnRequest(didp.IDToken()))
		if ok := rec.Code == http.StatusOK; ok != c.served {
			t.Errorf("device sign-on, %s: status %d, want served %v", c.name, rec.Code, c.served)
		}
	}
	member, err := dsrv.users.GetBySSOSub("sso-sub-12345")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dsrv.users.Deactivate(member.ID); err != nil {
		t.Fatal(err)
	}
	setOrg(t, ddb, orgA, "active", true, `{}`)
	agePoll(t, ddb, orgA, 25*time.Hour)
	didp.SetClaims(deviceClaims(map[string]any{"jti": "jti-status-deactivated", "org_id": orgA}))
	rec := httptest.NewRecorder()
	dsrv.handleNativeSignOn(rec, signOnRequest(didp.IDToken()))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "deactivated") {
		t.Errorf("device sign-on, deactivated under a stale cache: %d %q, want 403 deactivated", rec.Code, rec.Body.String())
	}
}

// Every refusal known about an account wins over everything temporary, in any
// combination: the one ruling that sign-in, the second factor and the session
// check share.
func TestAccountStandingRefusalsFirst(t *testing.T) {
	s := &Server{tenancy: new(sql.DB)} // multi mode; accountStanding reads nothing
	cacheDown := errors.New("orgs cache: database is locked")
	markerDown := errors.New("restore hold marker: not a directory")
	member := users.User{Active: true, OrgID: orgA}
	refusals := []struct {
		name               string
		u                  users.User
		orgErr, restoreErr error
		want               error
	}{
		{"deactivated", users.User{OrgID: orgA}, nil, nil, errAccountInactive},
		{"hold in place", member, nil, sso.ErrNativeRestoreHold, sso.ErrNativeRestoreHold},
		{"link revoked", users.User{Active: true, OrgID: orgA, SSOSub: "sub", SSOLinkRevokedAt: 1}, nil, nil, errLinkRevoked},
		{"no org", users.User{Active: true}, nil, nil, errNoOrg},
		{"org not served", member, fmt.Errorf("org: %w", tenancy.ErrNotServed), nil, tenancy.ErrNotServed},
		{"org on hold", member, fmt.Errorf("org: %w", tenancy.ErrOnHold), nil, errPaused},
	}
	temporaries := []struct {
		name               string
		orgErr, restoreErr error
	}{
		{"stale cache", fmt.Errorf("org: %w", tenancy.ErrStale), nil},
		{"unreadable cache", cacheDown, nil},
		{"unreadable marker", nil, markerDown},
		{"stale cache and unreadable marker", tenancy.ErrStale, markerDown},
	}
	for _, r := range refusals {
		for _, tmp := range temporaries {
			// A refusal's own org or marker state is what is known; a temporary
			// one cannot also be read for the same thing.
			temporary, err := s.accountStanding(r.u, true, cmp.Or(r.orgErr, tmp.orgErr), cmp.Or(r.restoreErr, tmp.restoreErr))
			if temporary || !errors.Is(err, r.want) {
				t.Errorf("%s with %s: temporary %v, %v; want refused %v", r.name, tmp.name, temporary, err, r.want)
			}
		}
	}
	for _, tmp := range temporaries {
		if temporary, err := s.accountStanding(member, true, tmp.orgErr, tmp.restoreErr); !temporary || err == nil {
			t.Errorf("%s alone: temporary %v, %v; want temporary", tmp.name, temporary, err)
		}
	}
	revoked := users.User{Active: true, OrgID: orgA, SSOSub: "sub", SSOLinkRevokedAt: 1}
	if _, err := s.accountStanding(revoked, false, nil, nil); err != nil {
		t.Errorf("a revoked link refused a credential that did not come through it: %v", err)
	}
	if _, err := (&Server{}).accountStanding(users.User{Active: true}, true, nil, nil); err != nil {
		t.Errorf("single mode refused an account without an org: %v", err)
	}
}

// A web session from an earlier generation is over at once, whatever the org cache
// knows; one from after it is kept while the cache is out of date or unreadable.
func TestEarlierGenerationRefusedBeforeStaleCache(t *testing.T) {
	for _, cache := range []string{"stale", "unreadable"} {
		t.Run(cache, func(t *testing.T) {
			srv, _, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			old, _ := mintSessionForTest(srv, alice.ID)
			old = renameSession(t, srv, old, "earlier")
			// A hosted member's role never changes; a deactivation raises it the same way.
			if _, err := srv.users.Deactivate(alice.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.users.Reactivate(alice.ID); err != nil {
				t.Fatal(err)
			}
			fresh, _ := mintSessionForTest(srv, alice.ID)
			if cache == "stale" {
				agePoll(t, db, orgA, tenancy.StaleAfter+time.Minute)
			} else if _, err := db.Exec(`ALTER TABLE orgs RENAME TO orgs_away`); err != nil {
				t.Fatal(err)
			}
			check := func(token string) error {
				req := httptest.NewRequest(http.MethodGet, "/api/contacts", nil)
				req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
				_, ok, err := srv.currentUser(req)
				if ok {
					t.Error("a session worked without a known org status")
				}
				return err
			}
			if err := check(old); err != nil || sessionStored(srv, old) {
				t.Errorf("earlier generation: %v, still stored %v; want refused and dropped", err, sessionStored(srv, old))
			}
			if err := check(fresh); err == nil || !sessionStored(srv, fresh) {
				t.Errorf("current generation: %v, still stored %v; want come back later and kept", err, sessionStored(srv, fresh))
			}
		})
	}
}

// A paired device and an agent token get every known refusal at once, a stale or
// unreadable org cache or not; the cache alone is "try again later".
func TestDeviceAndAgentRefusalsBeforeStaleCache(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), testKeyringPK(t), "198.51.100.90:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	plainID, plainSecret := pairNativeDevice(t, srv, alice.ID, "plain-device")
	_, agentToken := seedAgentToken(t, srv, alice.ID, state.AgentScopeRead, time.Now())
	store, err := srv.userStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	ssoDevice, ok, err := store.GetNativeDevice(ex.DeviceID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	usersPath := filepath.Join(srv.configDir, "users.json")
	usersFile, err := os.ReadFile(usersPath)
	if err != nil {
		t.Fatal(err)
	}
	// account changes one field of alice's stored record.
	account := func(field string, value any) func(*testing.T) {
		return func(t *testing.T) {
			var file map[string]any
			if err := json.Unmarshal(usersFile, &file); err != nil {
				t.Fatal(err)
			}
			for _, u := range file["users"].([]any) {
				if u := u.(map[string]any); u["id"] == alice.ID {
					u[field] = value
				}
			}
			raw, err := json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(usersPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const live = time.Duration(1) // no refusal
	for _, c := range []struct {
		name       string
		set        func(*testing.T)
		sso, plain time.Duration
		mcp        int
	}{
		{"none", func(*testing.T) {}, live, live, 0},
		{"deactivated", account("active", false), retryAfterDeviceRevoked, retryAfterDeviceRevoked, http.StatusUnauthorized},
		{"no org", account("orgId", ""), retryAfterDeviceRevoked, retryAfterDeviceRevoked, http.StatusUnauthorized},
		{"link revoked", account("ssoLinkRevokedAt", 1), retryAfterDeviceRevoked, retryAfterDeviceRevoked, 0},
		// A role change ends agent tokens; paired devices carry no generation and stay.
		{"earlier generation", account("credentialGeneration", 1), live, live, http.StatusUnauthorized},
		{"password change owed", account("mustChangePassword", true), 0, 0, 0},
		{"administrator", account("role", users.RoleAdmin), live, live, http.StatusForbidden},
		{"sign-in expired", func(t *testing.T) {
			d := ssoDevice
			d.ExpiresAt = time.Now().Add(-time.Hour).Unix()
			if err := store.UpsertNativeDeviceByID(d); err != nil {
				t.Fatal(err)
			}
		}, retryAfterSessionExpired, live, 0},
	} {
		for _, cache := range []string{"fresh", "stale", "unreadable"} {
			t.Run(c.name+"/"+cache, func(t *testing.T) {
				setOrg(t, db, orgA, "active", true, `{}`)
				t.Cleanup(func() {
					if err := errors.Join(os.WriteFile(usersPath, usersFile, 0o600), store.UpsertNativeDeviceByID(ssoDevice)); err != nil {
						t.Fatal(err)
					}
				})
				c.set(t)
				switch cache {
				case "stale":
					agePoll(t, db, orgA, tenancy.StaleAfter+time.Minute)
				case "unreadable":
					if _, err := db.Exec(`ALTER TABLE orgs RENAME TO orgs_away`); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if _, err := db.Exec(`ALTER TABLE orgs_away RENAME TO orgs`); err != nil {
							t.Fatal(err)
						}
					})
				}
				for _, d := range []struct {
					name, id, secret string
					want             time.Duration
				}{{"SSO", ex.DeviceID, ex.DeviceSecret, c.sso}, {"plain", plainID, plainSecret, c.plain}} {
					req := httptest.NewRequest(http.MethodGet, "/api/contacts", nil)
					setDeviceHeaders(req, d.id, d.secret)
					_, _, _, ok, retry := srv.deviceAuthSnapshot(req)
					want, wantOK := d.want, d.want == live && cache == "fresh"
					if d.want == live {
						want = 0
						if cache != "fresh" {
							want = retryAfterKDFBusy
						}
					}
					if ok != wantOK || retry != want {
						t.Errorf("%s device: ok %v retry %v, want ok %v retry %v", d.name, ok, retry, wantOK, want)
					}
				}
				want := c.mcp
				if want == 0 {
					want = http.StatusOK
					if cache != "fresh" {
						want = http.StatusServiceUnavailable
					}
				}
				if w := rawMCP(t, srv, listToolsRPC, bearerHeader(agentToken)); w.Code != want {
					t.Errorf("mcp: %d %s, want %d", w.Code, w.Body, want)
				}
			})
		}
	}
}

// orgsIdP is KyIdentity's /api/suite/orgs: it lists the orgs changed after since.
type orgsIdP struct {
	*httptest.Server
	mu     sync.Mutex
	orgs   []suitedir.Org
	status int
	sinces []string
	page   int // orgs or erased people per page; 0 lists as many as asked for
	erased []suitedir.ErasedSubject
	asked  []string // since of every request for the erased list
}

func newOrgsIdP(t *testing.T) *orgsIdP {
	idp := &orgsIdP{}
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); r.URL.Path != "/api/suite/orgs" && r.URL.Path != "/api/suite/erased" || !ok || id != "kypost" || secret != "suite-secret" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		idp.mu.Lock()
		defer idp.mu.Unlock()
		if r.URL.Path == "/api/suite/erased" {
			idp.asked = append(idp.asked, r.URL.Query().Get("since"))
			if idp.status != 0 {
				http.Error(w, "down", idp.status)
				return
			}
			since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			if idp.page != 0 {
				limit = min(limit, idp.page)
			}
			list := []suitedir.ErasedSubject{}
			for _, e := range idp.erased {
				if len(list) > limit {
					break // one more than the page says that there is a next one
				}
				if e.Revision > since {
					list = append(list, e)
				}
			}
			answer := map[string]any{"subjects": list}
			if len(list) > limit {
				answer["subjects"], answer["next"] = list[:limit], strconv.FormatInt(list[limit-1].Revision, 10)
			}
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		idp.sinces = append(idp.sinces, r.URL.Query().Get("since"))
		if idp.status != 0 {
			http.Error(w, "down", idp.status)
			return
		}
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		if c := r.URL.Query().Get("cursor"); c != "" {
			since, _ = strconv.ParseInt(c, 10, 64)
		}
		list := []suitedir.Org{}
		for _, o := range idp.orgs {
			if o.Revision > since {
				list = append(list, o)
			}
		}
		slices.SortStableFunc(list, func(a, b suitedir.Org) int { return cmp.Compare(a.Revision, b.Revision) })
		next := ""
		if idp.page > 0 && len(list) > idp.page {
			list = list[:idp.page]
			next = strconv.FormatInt(list[len(list)-1].Revision, 10)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"orgs": list, "next": next})
	}))
	t.Cleanup(idp.Close)
	return idp
}

func (idp *orgsIdP) set(status int, orgs ...suitedir.Org) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.status, idp.orgs = status, orgs
}

func (idp *orgsIdP) setErased(list ...suitedir.ErasedSubject) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.erased = list
}

// takeAsked returns since of every request for the erased list and forgets them.
func (idp *orgsIdP) takeAsked() string {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	asked := strings.Join(idp.asked, " ")
	idp.asked = nil
	return asked
}

func (idp *orgsIdP) lastSince() string {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	return idp.sinces[len(idp.sinces)-1]
}

func listed(id, status string, rev int64, quotas ...string) suitedir.Org {
	q := `{}`
	if len(quotas) > 0 {
		q = quotas[0]
	}
	return suitedir.Org{ID: id, Status: status, Revision: rev, Enabled: true, Quotas: json.RawMessage(q), HomeRegion: testCell}
}

// pointAtOrgs makes idp answer the suite directory reads of srv's issuer, which stays the one
// that srv's accounts belong to. A server without an issuer gets idp itself.
func pointAtOrgs(t *testing.T, srv *Server, idp *orgsIdP, secret string) {
	t.Helper()
	settings := srv.ssoStore.Load()
	settings.Enabled, settings.ClientID, settings.ClientSecret = true, "kypost", secret
	if settings.IssuerURL == "" {
		settings.IssuerURL = idp.URL
	}
	issuer, err := url.Parse(settings.IssuerURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	was := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = was })
	http.DefaultTransport = orgsTransport{was, issuer.Host, strings.TrimPrefix(idp.URL, "http://")}
}

type orgsTransport struct {
	http.RoundTripper
	issuer, idp string // hosts
}

func (o orgsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == o.issuer && (r.URL.Path == "/api/suite/orgs" || r.URL.Path == "/api/suite/erased") {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = "http", o.idp
	}
	return o.RoundTripper.RoundTrip(r)
}

func orgRow(t *testing.T, db *sql.DB, org string) tenancy.Org {
	t.Helper()
	o, err := tenancy.LookupOrg(context.Background(), db, org)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The poller applies KyIdentity's answer: a suspension refuses the members on the next
// request and keeps their sessions, a deletion ends them; a stale revision, a change after deleted, a failed
// or unauthenticated poll and a malformed or oversize answer change nothing; the cursor
// re-lists the top revision.
func TestOrgPoller(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	if _, err := db.Exec(`DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	idp.set(0, listed(orgA, "active", 5), listed(orgB, "active", 6))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	if idp.lastSince() != "0" || !orgRow(t, db, orgA).Served(now) || !orgRow(t, db, orgB).Served(now) {
		t.Fatalf("first poll: since %s, %+v %+v", idp.lastSince(), orgRow(t, db, orgA), orgRow(t, db, orgB))
	}

	// A member's live session, made once, is kept by the suspension.
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	authRequestAs(srv, req, fx.a.ID)
	token := "session-token-" + fx.a.ID
	idp.set(0, listed(orgA, "suspended", 7), listed(orgB, "active", 6))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	if idp.lastSince() != "5" {
		t.Errorf("cursor %s, want 5 (top revision minus one)", idp.lastSince())
	}
	if _, ok, err := srv.currentUser(req); ok || !errors.Is(err, errPaused) {
		t.Fatalf("suspended member: %v %v, want errPaused", ok, err)
	}
	if _, ok, _ := srv.lookupSession(ctx, token); !ok {
		t.Fatal("the suspension ended a session")
	}
	if !orgRow(t, db, orgB).Served(now) {
		t.Fatal("org B changed")
	}

	// Stale revision: ignored.
	idp.set(0, listed(orgA, "active", 3))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	if o := orgRow(t, db, orgA); o.Status != "suspended" || o.Revision != 7 {
		t.Fatalf("a stale revision applied: %+v", o)
	}
	// Deleted is terminal.
	idp.set(0, listed(orgB, "deleted", 8))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	idp.set(0, listed(orgB, "active", 9))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	if o := orgRow(t, db, orgB); o.Status != "deleted" {
		t.Fatalf("deleted org resumed: %+v", o)
	}

	// Resume: the kept session goes on.
	idp.set(0, listed(orgA, "active", 10))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := srv.currentUser(req); !ok || err != nil {
		t.Fatalf("the kept session after the resume: %v %v", ok, err)
	}

	// Failures change nothing, revoke no session and stamp no poll.
	authRequestAs(srv, req, fx.a.ID)
	before := orgRow(t, db, orgA)
	later := now.Add(10 * time.Minute)
	for name, prep := range map[string]func(){
		"KyIdentity down":    func() { idp.set(http.StatusServiceUnavailable) },
		"wrong credentials":  func() { pointAtOrgs(t, srv, idp, "wrong-secret") },
		"malformed status":   func() { idp.set(0, listed(orgA, "paused", 11)) },
		"non-canonical org":  func() { idp.set(0, listed("ORG-A", "suspended", 11)) },
		"oversize quotas":    func() { idp.set(0, listed(orgA, "suspended", 11, `{"x":"`+strings.Repeat("a", 5000)+`"}`)) },
		"no suite directory": func() { _ = srv.ssoStore.Save(sso.SSOSettings{}) },
	} {
		prep()
		if err := srv.pollOrgs(ctx, later); err == nil {
			t.Errorf("%s: poll succeeded", name)
		}
		if o := orgRow(t, db, orgA); o != before {
			t.Errorf("%s: org changed %+v -> %+v", name, before, o)
		}
		if _, ok, _ := srv.lookupSession(ctx, token); !ok {
			t.Fatalf("%s: a served org's session was revoked", name)
		}
		pointAtOrgs(t, srv, idp, "suite-secret")
	}
	// A good poll with nothing new stamps every row.
	idp.set(0, listed(orgA, "active", 10))
	if err := srv.pollOrgs(ctx, later); err != nil {
		t.Fatal(err)
	}
	if o := orgRow(t, db, orgA); !o.PolledAt.Equal(time.Unix(later.Unix(), 0)) {
		t.Fatalf("good poll not stamped: %v", o.PolledAt)
	}
}

// With the poller failing past the stale bound and the staff org absent from the cache,
// staff keep the console; customers are refused (K8).
func TestStaffKeepTheConsoleWithThePollerFailing(t *testing.T) {
	fx, _, staff := staffFixture(t)
	idp := newOrgsIdP(t)
	pointAtOrgs(t, fx.srv, idp, "suite-secret")
	idp.set(http.StatusBadGateway)
	if err := fx.srv.pollOrgs(context.Background(), time.Now()); err == nil {
		t.Fatal("failing poll succeeded")
	}
	agePoll(t, fx.srv.tenancy, orgA, 25*time.Hour)
	agePoll(t, fx.srv.tenancy, orgB, 25*time.Hour)
	if orgRow(t, fx.srv.tenancy, staffOrg).Known {
		t.Fatal("staff org is cached")
	}
	for _, org := range []string{"", orgA} {
		w := fx.staffCall(staff, http.MethodGet, "/api/admin/mailboxes", "", org)
		if org == "" && w.Code != http.StatusBadRequest || org != "" && w.Code != http.StatusOK {
			t.Errorf("staff console (org %q): %d %s", org, w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	authRequestAs(fx.srv, req, fx.a.ID)
	if _, ok, _ := fx.srv.currentUser(req); ok {
		t.Fatal("a customer kept a session on a stale cache")
	}
}

func listedWithSendEntitlements(id string, revision int64, quotas string, hourly, daily int) suitedir.Org {
	o := listed(id, "active", revision, quotas)
	o.MemberSendPerHour, o.MemberRecipientsPerDay = hourly, daily
	return o
}

func TestPolledMemberSendEntitlements(t *testing.T) {
	t.Setenv(config.SendMessagesPerHour.Key, "")
	t.Setenv(config.SendRecipientsPerDay.Key, "")
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	ctx, now := t.Context(), time.Now()
	const editable = `{"memberSendPerHour":500,"memberRecipientsPerDay":5000,"recipientsPerDay":2000}`
	plan := func(org string, revision int64, hourly, daily int) suitedir.Org {
		return listedWithSendEntitlements(org, revision, editable, hourly, daily)
	}
	poll := func(orgs ...suitedir.Org) {
		t.Helper()
		idp.set(0, orgs...)
		if err := srv.pollOrgs(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	seq := 0
	charge := func(m orgMember, recipients int, want error) {
		t.Helper()
		seq++
		_, err := srv.chargeSend(ctx, strconv.Itoa(seq), m.ID, slices.Repeat([]string{"inside@example.test"}, recipients), now)
		if !errors.Is(err, want) {
			t.Fatalf("send %d with %d recipients: got %v, want %v", seq, recipients, err, want)
		}
	}

	poll(plan(orgA, 10, 0, 0), plan(orgB, 11, 20, 100))
	for range 20 {
		charge(fx.a, 1, nil)
	}
	charge(fx.a, 1, state.ErrSendQuota)
	charge(fx.other, 100, nil)
	charge(fx.other, 1, state.ErrSendQuota)
	charge(fx.b, 100, nil)
	charge(fx.b, 1, state.ErrSendQuota)

	poll(plan(orgA, 12, 60, 1000))
	charge(fx.a, 1, nil)
	// An old poller can update the org revision without writing the entitlement columns.
	if _, err := srv.tenancy.ExecContext(ctx, `UPDATE orgs SET revision=13 WHERE id=?`, orgA); err != nil {
		t.Fatal(err)
	}
	charge(fx.a, 1, state.ErrSendQuota)
	poll(plan(orgA, 13, 20, 100))
	charge(fx.a, 1, state.ErrSendQuota)
	poll(plan(orgA, 14, 60, 1000))
	for range 39 {
		charge(fx.a, 1, nil)
	}
	charge(fx.a, 1, state.ErrSendQuota)
	// The fixed whole-org ceiling is now 1,000/day and one message is at most100.
	for range 8 {
		charge(fx.other, 100, nil)
	}
	charge(fx.other, 40, nil)
	charge(fx.other, 1, state.ErrSendQuota)
	charge(fx.b, 1, state.ErrSendQuota)

	poll(plan(orgB, 15, -1, 1000))
	charge(fx.b, 1, state.ErrSendQuota)
}

// Each quota from quotas_json: the org send caps (summed over members, refusing without
// charging), the mailboxes cap, and the parse rules. A lowered quota keeps what exists.
func TestOrgQuotas(t *testing.T) {
	fx, _, staff := staffFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	now := time.Now()
	charge := func(m orgMember, id string, recipients int) error {
		now = time.Now()
		_, err := srv.chargeSend(ctx, id, m.ID, slices.Repeat([]string{"inside@example.test"}, recipients), now)
		return err
	}

	if err := tenancy.ApplyOrg(ctx, db, listedWithSendEntitlements(orgA, 10, `{"sendPerHour":2}`, 60, 1000), now); err != nil {
		t.Fatal(err)
	}
	if err := charge(fx.a, "q1", 1); err != nil {
		t.Fatal(err)
	}
	if err := charge(fx.other, "q2", 1); err != nil {
		t.Fatal(err)
	}
	if err := charge(fx.a, "q3", 1); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("third org message in an hour: %v", err)
	}
	if err := charge(fx.b, "q4", 1); err != nil {
		t.Fatalf("org B is not capped by A: %v", err)
	}
	if m, _, err := srv.globalStore.OrgSendUsage(ctx, []string{fx.a.ID, fx.other.ID}, now.Unix()); err != nil || m != 2 {
		t.Fatalf("a refused send was charged: %d %v", m, err)
	}
	// A retry of an admitted send is admitted again without a second charge.
	if err := charge(fx.a, "q1", 1); err != nil {
		t.Fatalf("retry of an admitted send: %v", err)
	}
	// A retry refused by a lowered cap keeps its earlier charge.
	setOrg(t, db, orgA, "active", true, `{"sendPerHour":1}`)
	if err := charge(fx.a, "q1", 1); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("retry past a lowered cap: %v", err)
	}
	if m, _, err := srv.globalStore.OrgSendUsage(ctx, []string{fx.a.ID, fx.other.ID}, now.Unix()); err != nil || m != 2 {
		t.Fatalf("a refused retry released its earlier charge: %d %v", m, err)
	}

	setOrg(t, db, orgA, "active", true, `{"recipientsPerDay":5}`)
	// q1 and q2 hold 2 of org A's recipients today.
	if err := charge(fx.other, "r1", 4); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("org recipients past the day cap: %v", err)
	}
	if err := charge(fx.other, "r2", 3); err != nil {
		t.Fatal(err)
	}

	// Malformed and negative quotas read as zero: nothing new is sent.
	for _, q := range []string{`{"sendPerHour":-1}`, `{"sendPerHour":"10"}`, `{"sendPerHour":1.5}`} {
		setOrg(t, db, orgA, "active", true, q)
		if err := charge(fx.a, "bad-"+q, 1); !errors.Is(err, state.ErrSendQuota) {
			t.Errorf("%s: %v", q, err)
		}
	}

	// mailboxes: org A holds two extra mailboxes (one per member).
	createExtra := func(m orgMember, addr string) *httptest.ResponseRecorder {
		return fx.staffCall(staff, http.MethodPost, "/api/admin/mailboxes", `{"user":"`+m.ID+`","address":"`+addr+`"}`, orgA)
	}
	setOrg(t, db, orgA, "active", true, `{"mailboxes":2}`)
	if w := createExtra(fx.a, "third-a@example.test"); w.Code != http.StatusConflict {
		t.Fatalf("extra mailbox past the quota: %d %s", w.Code, w.Body.String())
	}
	setOrg(t, db, orgA, "active", true, `{"mailboxes":3}`)
	if w := createExtra(fx.a, "third-a@example.test"); w.Code != http.StatusOK {
		t.Fatalf("extra mailbox within the quota: %d %s", w.Code, w.Body.String())
	}
	// Lowering the quota keeps all three.
	setOrg(t, db, orgA, "active", true, `{"mailboxes":1}`)
	mailboxes, err := srv.ssoLifecycle.NativeMailboxes()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range mailboxes {
		if m.Kind == "extra" && (m.User == fx.a.ID || m.User == fx.other.ID) {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("org A has %d extra mailboxes after lowering the quota, want 3", n)
	}
}

// Single mode: no poll, no gate, no org cap, and chargeSend unchanged.
func TestSingleTenantHasNoLifecycle(t *testing.T) {
	srv := newTestServer(t)
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.StartOrgPoller(ctx)
	if len(idp.sinces) != 0 || len(idp.asked) != 0 {
		t.Fatal("a single-tenant install polled KyIdentity")
	}
	if err := srv.orgServe(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	u := srv.mustBootstrapUserID(t)
	if _, err := srv.chargeSend(context.Background(), "single-1", u, []string{"r@example.org"}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Two replicas on one PostgreSQL see one suspension: the poll on A refuses the member's
// session and sends on B at the next request (tenancy design "Replicas").
func TestTwoReplicasSeeOneSuspension(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, _ := setupSSOTestServer(t)
	a.pairingSecret = testSyncKey
	a.configPath = filepath.Join(a.configDir, "config.yaml")
	if err := config.Save(a.configPath, a.cfg); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dbA, err := tenancy.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dbA.Close() })
	a.tenancy, a.staffOrg, a.users.StaffOrg = dbA, staffOrg, staffOrg
	setOrg(t, dbA, orgA, "active", true, `{}`)
	member := provisionMember(t, a, dbA, "replica-member", orgA)

	b := replicaOf(t, a)
	dbB, err := tenancy.Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dbB.Close() })
	b.tenancy, b.staffOrg, b.users.StaffOrg = dbB, staffOrg, staffOrg
	a.cells, b.cells = []string{testCell}, []string{testCell} // else a poll moves the org to another cell
	a.UseSharedState(a.globalStore)
	b.UseSharedState(b.globalStore)

	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	authRequestAs(a, req, member.ID)
	if _, ok, err := b.currentUser(req); !ok || err != nil {
		t.Fatalf("B before the suspension: %v %v", ok, err)
	}
	idp := newOrgsIdP(t)
	pointAtOrgs(t, a, idp, "suite-secret")
	idp.set(0, listed(orgA, "suspended", 2))
	if err := a.pollOrgs(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.currentUser(req); ok || !errors.Is(err, errPaused) {
		t.Fatalf("B after the suspension on A: %v %v, want errPaused", ok, err)
	}
	if _, err := b.chargeSend(context.Background(), "replica-send", member.ID, []string{"r@example.org"}, time.Now()); !errors.Is(err, tenancy.ErrNotServed) {
		t.Fatalf("B sent for a suspended org: %v", err)
	}
	idp.set(0, listed(orgA, "active", 3))
	if err := a.pollOrgs(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.currentUser(req); !ok || err != nil {
		t.Fatalf("B after the resume on A: %v %v", ok, err)
	}
	idp.set(0, listed(orgA, "deleted", 4))
	if err := a.pollOrgs(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.lookupSession(context.Background(), "session-token-"+member.ID); ok {
		t.Fatal("the shared session survived the deletion")
	}
}

// An unreadable org cache is "try again later" on every credential path, never a dead
// credential: a 401 would make a phone re-pair.
func TestOrgCacheOutageIsRetryable(t *testing.T) {
	fx, _ := newOrgFixture(t)
	deviceID, deviceSecret := pairNativeDevice(t, fx.srv, fx.a.ID, "outage-device")
	_, agentToken := seedAgentToken(t, fx.srv, fx.a.ID, state.AgentScopeRead, time.Now())
	if err := fx.srv.tenancy.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	authRequestAs(fx.srv, req, fx.a.ID)
	if _, ok, err := fx.srv.currentUser(req); ok || err == nil {
		t.Errorf("session: ok %v err %v, want a retryable error", ok, err)
	}
	if _, ok, err := fx.srv.currentUser(req); err == nil || ok {
		t.Error("the session was dropped by the outage")
	}
	req = httptest.NewRequest(http.MethodGet, "/api/contacts", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)
	if _, _, _, ok, retry := fx.srv.deviceAuthSnapshot(req); ok || retry != retryAfterKDFBusy {
		t.Errorf("device: ok %v retry %v, want come back later", ok, retry)
	}
	if _, _, err := fx.srv.deviceOrg(fx.a.ID); err == nil {
		t.Error("deviceOrg hid the outage")
	}
	if w := rawMCP(t, fx.srv, listToolsRPC, bearerHeader(agentToken)); w.Code != http.StatusServiceUnavailable {
		t.Errorf("mcp: %d, want 503", w.Code)
	}
}

// A poll that cannot apply one org stamps nobody it did not write: neither that org
// nor an unchanged one reads fresher, and the next poll applies the change.
func TestOrgPollerStampsNothingWhenAnOrgCannotBeApplied(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("the failure is a SQLite trigger")
	}
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	if _, err := db.Exec(`DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	const unchanged = "00000000-0000-4000-8000-000000000001"
	now := time.Now()
	idp.set(0, listed(unchanged, "active", 1), listed(orgA, "active", 5), listed(orgB, "active", 6))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	a, b, c := orgRow(t, db, orgA), orgRow(t, db, orgB), orgRow(t, db, unchanged)

	if _, err := db.Exec(`CREATE TRIGGER refuse_b BEFORE UPDATE ON orgs WHEN NEW.id = '` + orgB + `' AND NEW.revision = 8 BEGIN SELECT RAISE(ABORT, 'test'); END`); err != nil {
		t.Fatal(err)
	}
	later := now.Add(10 * time.Minute)
	idp.set(0, listed(orgA, "active", 7), listed(orgB, "suspended", 8))
	if err := srv.pollOrgs(ctx, later); err == nil {
		t.Fatal("poll succeeded")
	}
	if got := orgRow(t, db, orgB); got != b {
		t.Fatalf("the org that could not be applied changed: %+v -> %+v", b, got)
	}
	if got := orgRow(t, db, unchanged); got != c {
		t.Fatalf("an unchanged org reads fresher after a failed poll: %+v -> %+v", c, got)
	}
	if got := orgRow(t, db, orgA); got.Revision != 7 || !got.PolledAt.After(a.PolledAt) {
		t.Fatalf("the applied org: %+v", got)
	}

	if _, err := db.Exec(`DROP TRIGGER refuse_b`); err != nil {
		t.Fatal(err)
	}
	if err := srv.pollOrgs(ctx, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := orgRow(t, db, orgB); got.Status != "suspended" {
		t.Fatalf("the next poll did not apply the change: %+v", got)
	}
}

// A backlog past one Orgs call's page bound (100 pages) is read to the end before
// MarkPolled, so a suspension on page 101 is not hidden behind a fresh stamp.
func TestOrgPollerReadsPastThePageBound(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newOrgsIdP(t)
	pointAtOrgs(t, srv, idp, "suite-secret")
	if _, err := db.Exec(`DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	idp.set(0, listed(orgA, "active", 1))
	if err := srv.pollOrgs(ctx, now); err != nil {
		t.Fatal(err)
	}
	backlog := []suitedir.Org{}
	for i := range 100 {
		backlog = append(backlog, listed(fmt.Sprintf("00000000-0000-4000-8000-%012d", i), "active", int64(i+2)))
	}
	idp.set(0, append(backlog, listed(orgA, "suspended", 102))...)
	idp.mu.Lock()
	idp.page = 1
	idp.mu.Unlock()
	if err := srv.pollOrgs(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if orgRow(t, db, orgA).Served(now.Add(time.Minute)) {
		t.Fatal("a suspension past the page bound was stamped fresh and left served")
	}
}
