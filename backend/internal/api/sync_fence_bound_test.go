package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func setSyncFenceBudgetForTest(t *testing.T, d time.Duration) {
	t.Helper()
	old := syncFenceBudget
	syncFenceBudget = d
	t.Cleanup(func() { syncFenceBudget = old })
}

func postDirectoryWithContext(t *testing.T, ctx context.Context, srv *Server, key, eventType, eventID string, revision int, user map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	if _, ok := user["meta"]; !ok {
		user["meta"] = map[string]any{"version": fmt.Sprintf(`W/"%d"`, revision)}
	}
	body, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/sync/webhook", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/scim+json")
	h, err := syncauth.Sign([]byte(key), time.Now().UTC(), eventType, eventID, body)
	if err != nil {
		t.Fatal(err)
	}
	h.Apply(req)
	srv.handleSyncWebhook(rec, req)
	return rec
}

func assertNoDirectoryWrite(t *testing.T, srv *Server, issuer, subject, eventID string, checkTenancy bool) {
	t.Helper()
	if _, known, err := srv.ssoLifecycle.Directory(issuer, subject); err != nil || known {
		t.Fatalf("unexpected directory write for %s: known=%v err=%v", subject, known, err)
	}
	if _, err := srv.users.GetBySSOSubIssuer(issuer, subject); !errors.Is(err, users.ErrNotFound) {
		t.Fatalf("unexpected user write for %s: err=%v", subject, err)
	}
	if checkTenancy {
		if got := subjectOrgRow(t, srv, srv.tenancy, subject); got != "" {
			t.Fatalf("unexpected subject_orgs binding for %s: %q", subject, got)
		}
	}
	// Also confirm the event ID was not recorded in the replay ledger.
	if seen, err := srv.ssoLifecycle.DirectoryEventSeen(context.Background(), issuer, eventID, ""); err != nil || seen {
		t.Fatalf("unexpected event replay record for %s: seen=%v err=%v", eventID, seen, err)
	}
}

// TestSyncWebhookHeldLockAnswers503WithRetryAfterAndNoWrite proves that any held
// lock on the directory sync path answers 503 with Retry-After within syncFenceBudget
// and writes nothing (no directory row, no user row, no subject-org binding).
func TestSyncWebhookHeldLockAnswers503WithRetryAfterAndNoWrite(t *testing.T) {
	t.Run("files", func(t *testing.T) {
		setSyncFenceBudgetForTest(t, 150*time.Millisecond)
		srv := newDirectoryTestServer(t)
		issuer := srv.ssoStore.Load().IssuerURL

		release, err := fsutil.LockFile(filepath.Join(srv.configDir, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer release()

		start := time.Now()
		rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.created", "held-file-lock-1", 1, scimUser("sub-held-file", "heldfile", true))
		elapsed := time.Since(start)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("missing Retry-After header on 503")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("elapsed = %v, want bounded near %v", elapsed, syncFenceBudget)
		}
		release()
		assertNoDirectoryWrite(t, srv, issuer, "sub-held-file", "held-file-lock-1", false)
	})

	t.Run("tables", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		for _, tc := range []struct {
			name  string
			fence func(issuer, subject string) string
		}{
			{name: "org", fence: func(string, string) string { return vol.FenceOrg + orgA }},
			{name: "sso-lifecycle", fence: func(string, string) string { return vol.FenceSSOLifecycle }},
			{name: "sso-directory-read", fence: func(string, string) string { return vol.FenceSSODirectoryRead }},
			{name: "sso-subject", fence: func(issuer, subject string) string { return vol.FenceSSOSubjectName(issuer, subject) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fx, _ := newOrgFixture(t)
				setSyncFenceBudgetForTest(t, 200*time.Millisecond)
				srv := fx.srv
				mountServerDocuments(t, srv)
				issuer := srv.ssoStore.Load().IssuerURL
				sub := "sub-held-" + tc.name
				eventID := "held-table-" + tc.name

				_, release, err := srv.globalStore.HoldFences(context.Background(), []state.Fence{{Name: tc.fence(issuer, sub)}})
				if err != nil {
					t.Fatal(err)
				}
				defer release()

				start := time.Now()
				rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.created", eventID, 1, orgUser(sub, orgA, true))
				elapsed := time.Since(start)

				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("fence %s: status = %d (%s), want 503", tc.name, rec.Code, rec.Body.String())
				}
				if rec.Header().Get("Retry-After") == "" {
					t.Fatalf("fence %s: missing Retry-After header on 503", tc.name)
				}
				if elapsed > 2*time.Second {
					t.Fatalf("fence %s: elapsed = %v, want bounded near %v", tc.name, elapsed, syncFenceBudget)
				}
				release()
				assertNoDirectoryWrite(t, srv, issuer, sub, eventID, true)
			})
		}
	})
}

// TestSyncWebhookNothingLandsAfterDeadline proves that when either syncFenceBudget or
// the request context expires while a lock is held, releasing the lock afterwards never
// lets a late write commit, and a subsequent retry of the exact same event succeeds.
func TestSyncWebhookNothingLandsAfterDeadline(t *testing.T) {
	for _, mode := range []string{"files", "tables"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "tables" {
				dbbackend.RequirePostgres(t)
			}
			for _, cause := range []string{"fence-budget", "request-deadline"} {
				t.Run(cause, func(t *testing.T) {
					var srv *Server
					var issuer string
					var bodyMap map[string]any
					var checkTenancy bool
					sub := "sub-late-" + mode + "-" + cause
					eventID := "evt-late-" + mode + "-" + cause

					if mode == "tables" {
						fx, _ := newOrgFixture(t)
						srv = fx.srv
						mountServerDocuments(t, srv)
						issuer = srv.ssoStore.Load().IssuerURL
						bodyMap = orgUser(sub, orgA, true)
						checkTenancy = true
					} else {
						srv = newDirectoryTestServer(t)
						issuer = srv.ssoStore.Load().IssuerURL
						bodyMap = scimUser(sub, "late"+cause, true)
					}

					var release func()
					var err error
					if mode == "tables" {
						_, release, err = srv.globalStore.HoldFences(context.Background(), []state.Fence{{Name: vol.FenceSSODirectoryRead}})
					} else {
						release, err = fsutil.LockFile(filepath.Join(srv.configDir, "sso-lifecycle.json"))
					}
					if err != nil {
						t.Fatal(err)
					}

					reqCtx := context.Background()
					var cancel context.CancelFunc
					if cause == "fence-budget" {
						setSyncFenceBudgetForTest(t, 250*time.Millisecond)
					} else {
						setSyncFenceBudgetForTest(t, 3*time.Second)
						reqCtx, cancel = context.WithTimeout(context.Background(), 150*time.Millisecond)
						defer cancel()
					}

					// Release the lock AFTER the deadline has passed.
					released := make(chan struct{})
					go func() {
						time.Sleep(350 * time.Millisecond)
						release()
						close(released)
					}()

					done := make(chan *httptest.ResponseRecorder, 1)
					go func() {
						done <- postDirectoryWithContext(t, reqCtx, srv, testSyncKey, "user.created", eventID, 1, bodyMap)
					}()

					rec := <-done
					if rec.Code != http.StatusServiceUnavailable {
						<-released
						t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
					}
					if rec.Header().Get("Retry-After") == "" {
						<-released
						t.Fatal("missing Retry-After header on 503")
					}

					// Wait past lock release and confirm nothing landed late.
					<-released
					time.Sleep(150 * time.Millisecond)
					assertNoDirectoryWrite(t, srv, issuer, sub, eventID, checkTenancy)

					// Now retry the exact same event with normal budget and verify it applies cleanly.
					setSyncFenceBudgetForTest(t, 3*time.Second)
					retryRec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.created", eventID, 1, bodyMap)
					if got := directoryStatus(t, retryRec); got != "applied" {
						t.Fatalf("retry status = %q, want applied", got)
					}
					if _, known, err := srv.ssoLifecycle.Directory(issuer, sub); err != nil || !known {
						t.Fatalf("retry did not persist directory state: known=%v err=%v", known, err)
					}
				})
			}
		})
	}
}

// TestSyncWebhookConcurrentOrgCreationBurstZeroUncertain simulates KyIdentity's
// 5-second sync client (where 503 is retryable and 500 or client timeout is
// "uncertain") firing a concurrent burst of new-org user.created webhooks under
// active lock contention. Every event must converge with zero uncertain outcomes.
func TestSyncWebhookConcurrentOrgCreationBurstZeroUncertain(t *testing.T) {
	for _, mode := range []string{"files", "tables"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "tables" {
				dbbackend.RequirePostgres(t)
			}
			setSyncFenceBudgetForTest(t, 250*time.Millisecond)
			useRealInlineBudget(t)

			var srv *Server
			var issuer string
			if mode == "tables" {
				fx, _ := newOrgFixture(t)
				srv = fx.srv
				mountServerDocuments(t, srv)
				issuer = srv.ssoStore.Load().IssuerURL
			} else {
				srv = newDirectoryTestServer(t)
				issuer = srv.ssoStore.Load().IssuerURL
			}

			const burstCount = 120
			orgIDs := make([]string, burstCount)
			for i := range burstCount {
				orgIDs[i] = fmt.Sprintf("1a2b3c4d-0000-4000-8000-%012d", i+100)
				if mode == "tables" {
					setOrg(t, srv.tenancy, orgIDs[i], "active", true, `{}`)
				}
			}

			ts := httptest.NewServer(http.HandlerFunc(srv.handleSyncWebhook))
			defer ts.Close()
			// KyIdentity's delivery timeout, and how long the burst may take, are a measurement for an
			// idle machine: they count only with KT_BURST set, as in TestDirectoryBurstAckTime.
			answerWithin, doneWithin := 5*time.Minute, 5*time.Minute
			if os.Getenv("KT_BURST") != "" {
				answerWithin, doneWithin = kyIdentityDeliveryTimeout, 30*time.Second
			}
			client := &http.Client{Timeout: answerWithin}

			// Inject brief lock contention during the burst so 503 + Retry-After retry
			// behavior is genuinely exercised rather than passing only when uncontended.
			stopContend := make(chan struct{})
			contendDone := make(chan struct{})
			go func() {
				defer close(contendDone)
				for range 3 {
					var release func()
					var err error
					if mode == "tables" {
						_, release, err = srv.globalStore.HoldFences(context.Background(), []state.Fence{{Name: vol.FenceSSODirectoryRead}})
					} else {
						release, err = fsutil.LockFile(filepath.Join(srv.configDir, "sso-lifecycle.json"))
					}
					if err == nil {
						time.Sleep(320 * time.Millisecond)
						release()
					}
					select {
					case <-stopContend:
						return
					case <-time.After(30 * time.Millisecond):
					}
				}
			}()

			var uncertain atomic.Int64
			var retries503 atomic.Int64
			var missingRetryAfter atomic.Int64
			var applied atomic.Int64
			errCh := make(chan error, burstCount)

			var wg sync.WaitGroup
			for i := range burstCount {
				wg.Go(func() {
					sub := fmt.Sprintf("burst-sub-%03d", i)
					eventID := fmt.Sprintf("burst-evt-%s-%03d", mode, i)
					var payload map[string]any
					if mode == "tables" {
						payload = orgUser(sub, orgIDs[i], true)
					} else {
						payload = scimUser(sub, fmt.Sprintf("burst%03d", i), true)
					}
					payload["meta"] = map[string]any{"version": `W/"1"`}
					body, err := json.Marshal(payload)
					if err != nil {
						errCh <- err
						return
					}

					deadline := time.Now().Add(doneWithin)
					for attempt := 1; time.Now().Before(deadline); attempt++ {
						req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL, bytes.NewReader(body))
						if err != nil {
							errCh <- err
							return
						}
						req.Header.Set("Content-Type", "application/scim+json")
						h, err := syncauth.Sign([]byte(testSyncKey), time.Now().UTC(), "user.created", eventID, body)
						if err != nil {
							errCh <- err
							return
						}
						h.Apply(req)

						resp, err := client.Do(req)
						if err != nil {
							// Transport timeout or connection drop = uncertain in KyIdentity.
							uncertain.Add(1)
							errCh <- fmt.Errorf("%s attempt %d transport error (uncertain): %w", eventID, attempt, err)
							return
						}
						rawBody, _ := io.ReadAll(resp.Body)
						resp.Body.Close()

						switch resp.StatusCode {
						case http.StatusOK:
							applied.Add(1)
							return
						case http.StatusServiceUnavailable:
							// Retryable in KyIdentity (uncertain=false).
							retries503.Add(1)
							if resp.Header.Get("Retry-After") == "" {
								missingRetryAfter.Add(1)
							}
							time.Sleep(50 * time.Millisecond)
						default:
							// Any 500 or unexpected status = uncertain/failure.
							if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout {
								uncertain.Add(1)
							}
							errCh <- fmt.Errorf("%s attempt %d status %d: %s", eventID, attempt, resp.StatusCode, string(rawBody))
							return
						}
					}
					errCh <- fmt.Errorf("%s did not converge within %s", eventID, doneWithin)
				})
			}

			wg.Wait()
			close(stopContend)
			<-contendDone
			close(errCh)

			for err := range errCh {
				t.Error(err)
			}
			if got := uncertain.Load(); got != 0 {
				t.Fatalf("uncertain deliveries = %d, want 0", got)
			}
			if got := missingRetryAfter.Load(); got != 0 {
				t.Fatalf("503 responses missing Retry-After = %d", got)
			}
			if got := retries503.Load(); got == 0 {
				t.Fatal("expected at least one 503 retry under injected contention")
			}
			if got := applied.Load(); got != burstCount {
				t.Fatalf("applied = %d, want %d", got, burstCount)
			}
			for i := range burstCount {
				sub := fmt.Sprintf("burst-sub-%03d", i)
				if _, known, err := srv.ssoLifecycle.Directory(issuer, sub); err != nil || !known {
					t.Fatalf("subject %s missing after burst convergence: known=%v err=%v", sub, known, err)
				}
			}
		})
	}
}

// TestSyncWebhookErasedHeldLockAnswers503AndNoWrite proves that user.erased
// acquires both its org fence and global directory fence before writing any
// subject_orgs binding, purge row, directory row, or replay record.
func TestSyncWebhookErasedHeldLockAnswers503AndNoWrite(t *testing.T) {
	assertNoPurgeRow := func(t *testing.T, srv *Server, org, subject string) {
		t.Helper()
		_, err := tenancy.ReadPurgeStatus(context.Background(), srv.tenancy, tenancy.PurgeScope{Org: org, Subject: subject})
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unexpected purge row for %s/%s: err=%v", org, subject, err)
		}
	}

	t.Run("files", func(t *testing.T) {
		setSyncFenceBudgetForTest(t, 150*time.Millisecond)
		srv := newDirectoryTestServer(t)
		makeMultiTenant(t, srv)
		issuer := srv.ssoStore.Load().IssuerURL

		release, err := fsutil.LockFile(filepath.Join(srv.configDir, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer release()

		start := time.Now()
		rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.erased", "erased-held-file-1", 1, orgUser("sub-erased-file", orgA, false))
		elapsed := time.Since(start)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("missing Retry-After header on 503")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("elapsed = %v, want bounded near %v", elapsed, syncFenceBudget)
		}
		release()
		assertNoDirectoryWrite(t, srv, issuer, "sub-erased-file", "erased-held-file-1", true)
		assertNoPurgeRow(t, srv, orgA, "sub-erased-file")
	})

	t.Run("tables", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		for _, tc := range []struct {
			name  string
			fence string
		}{
			{name: "org", fence: vol.FenceOrg + orgA},
			{name: "sso-lifecycle", fence: vol.FenceSSOLifecycle},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fx, _ := newOrgFixture(t)
				setSyncFenceBudgetForTest(t, 200*time.Millisecond)
				srv := fx.srv
				mountServerDocuments(t, srv)
				issuer := srv.ssoStore.Load().IssuerURL
				sub := "sub-erased-" + tc.name
				eventID := "erased-held-" + tc.name

				_, release, err := srv.globalStore.HoldFences(context.Background(), []state.Fence{{Name: tc.fence}})
				if err != nil {
					t.Fatal(err)
				}
				defer release()

				start := time.Now()
				rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.erased", eventID, 1, orgUser(sub, orgA, false))
				elapsed := time.Since(start)

				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("fence %s: status = %d (%s), want 503", tc.name, rec.Code, rec.Body.String())
				}
				if rec.Header().Get("Retry-After") == "" {
					t.Fatalf("fence %s: missing Retry-After header on 503", tc.name)
				}
				if elapsed > 2*time.Second {
					t.Fatalf("fence %s: elapsed = %v, want bounded near %v", tc.name, elapsed, syncFenceBudget)
				}
				release()
				assertNoDirectoryWrite(t, srv, issuer, sub, eventID, true)
				assertNoPurgeRow(t, srv, orgA, sub)
			})
		}
	})
}

// TestSyncWebhookSecurityEventBypassesCreateBurst proves that even when all
// routine sync slots are saturated by a create/update burst, security events
// (user.mfa_reset, user.deleted, admin role removals, and multi-tenant staff
// demotions) still proceed immediately on the reserved slot.
func TestSyncWebhookSecurityEventBypassesCreateBurst(t *testing.T) {
	t.Run("single-tenant", func(t *testing.T) {
		setSyncFenceBudgetForTest(t, 120*time.Millisecond)
		srv := newDirectoryTestServer(t)
		issuer := srv.ssoStore.Load().IssuerURL

		// Seed a regular user and two admins (so demoting one is allowed by
		// the last-active-admin guard) while slots are free.
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "prio-seed", 1, scimUser("sub-prio", "priouser", true))); got != "applied" {
			t.Fatalf("seed user.created = %q, want applied", got)
		}
		admin1 := scimUser("sub-admin-1", "adminone", true)
		admin1["roles"] = []map[string]any{{"value": "kypost.admin"}}
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "prio-seed-admin-1", 1, admin1)); got != "applied" {
			t.Fatalf("seed admin1 = %q, want applied", got)
		}
		admin2 := scimUser("sub-admin-2", "admintwo", true)
		admin2["roles"] = []map[string]any{{"value": "kypost.admin"}}
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "prio-seed-admin-2", 1, admin2)); got != "applied" {
			t.Fatalf("seed admin2 = %q, want applied", got)
		}

		// Saturate all routine slots (cap-1) and matching total slots, leaving the
		// single reserved security slot free.
		nRoutine := cap(srv.syncRoutineSlots)
		for range nRoutine {
			srv.syncRoutineSlots <- struct{}{}
			srv.syncWebhookSlots <- struct{}{}
		}
		defer func() {
			for range nRoutine {
				<-srv.syncWebhookSlots
				<-srv.syncRoutineSlots
			}
		}()

		// Routine create and routine non-admin update must answer 503 with Retry-After.
		recCreate := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.created", "prio-blocked-create", 1, scimUser("sub-blocked", "blocked", true))
		if recCreate.Code != http.StatusServiceUnavailable {
			t.Fatalf("routine create under saturated burst: status = %d (%s), want 503", recCreate.Code, recCreate.Body.String())
		}
		if recCreate.Header().Get("Retry-After") == "" {
			t.Fatal("routine create 503 missing Retry-After")
		}
		recUpdate := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.updated", "prio-blocked-update", 2, scimUser("sub-prio", "priouser", true))
		if recUpdate.Code != http.StatusServiceUnavailable {
			t.Fatalf("routine non-admin update under saturated burst: status = %d (%s), want 503", recUpdate.Code, recUpdate.Body.String())
		}

		// Active update removing kypost.admin from an existing administrator
		// must bypass routine slots and demote via the reserved security slot.
		demote := scimUser("sub-admin-1", "adminone", true)
		demote["roles"] = []map[string]any{}
		if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.updated", "prio-demote-admin-1", 2, demote)); got != "applied" {
			t.Fatalf("admin role removal under saturated burst = %q, want applied", got)
		}
		gotAdmin, err := srv.users.GetBySSOSubIssuer(issuer, "sub-admin-1")
		if err != nil || gotAdmin.Role != users.RoleUser {
			t.Fatalf("post-demotion user = %+v (err=%v), want RoleUser", gotAdmin, err)
		}

		// Security events (mfa_reset and deleted) still execute immediately on the reserved slot.
		if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.mfa_reset", "prio-mfa-reset", 3, scimUser("sub-prio", "priouser", true))); got != "applied" {
			t.Fatalf("security mfa_reset under saturated burst = %q, want applied", got)
		}
		if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.deleted", "prio-delete", 4, scimUser("sub-prio", "priouser", false))); got != "applied" {
			t.Fatalf("security user.deleted under saturated burst = %q, want applied", got)
		}
	})

	t.Run("multi-tenant-staff-demotion", func(t *testing.T) {
		setSyncFenceBudgetForTest(t, 120*time.Millisecond)
		srv := newDirectoryTestServer(t)
		makeMultiTenant(t, srv)
		issuer := srv.ssoStore.Load().IssuerURL

		staff1 := orgUser("sub-staff-1", srv.staffOrg, true)
		staff1["roles"] = []map[string]any{{"value": "kypost.admin"}}
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "prio-staff-seed-1", 1, staff1)); got != "applied" {
			t.Fatalf("seed staff1 = %q, want applied", got)
		}
		staff2 := orgUser("sub-staff-2", srv.staffOrg, true)
		staff2["roles"] = []map[string]any{{"value": "kypost.admin"}}
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "prio-staff-seed-2", 1, staff2)); got != "applied" {
			t.Fatalf("seed staff2 = %q, want applied", got)
		}

		nRoutine := cap(srv.syncRoutineSlots)
		for range nRoutine {
			srv.syncRoutineSlots <- struct{}{}
			srv.syncWebhookSlots <- struct{}{}
		}
		defer func() {
			for range nRoutine {
				<-srv.syncWebhookSlots
				<-srv.syncRoutineSlots
			}
		}()

		// Active staff-org update removing kypost.admin will be turned inactive
		// by bindDirectoryOrg and must use the reserved security slot.
		demoteStaff := orgUser("sub-staff-1", srv.staffOrg, true)
		demoteStaff["roles"] = []map[string]any{}
		if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.updated", "prio-staff-demote-1", 2, demoteStaff)); got != "applied" {
			t.Fatalf("staff demotion under saturated burst = %q, want applied", got)
		}
		gotStaff, err := srv.users.GetBySSOSubIssuer(issuer, "sub-staff-1")
		if err != nil || gotStaff.Active {
			t.Fatalf("post-demotion staff user = %+v (err=%v), want Active=false", gotStaff, err)
		}
	})
}

// TestSyncWebhookCreateDisabledInterleaveLeavesNoActiveMailboxOrAccount proves
// that releasing the sync slot and org fence before post-commit provisionInline
// is safe when a user.disabled commits for the same subject in the gap:
// reconcileNativeSubject re-reads live directory state under its own fences,
// refuses to provision, leaves no active mailbox or credentials, and stays
// idempotent with the deferred repairPass worker.
func TestSyncWebhookCreateDisabledInterleaveLeavesNoActiveMailboxOrAccount(t *testing.T) {
	for _, mode := range []string{"files", "tables"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "tables" {
				dbbackend.RequirePostgres(t)
			}
			fx, _ := newOrgFixture(t)
			srv := fx.srv
			if mode == "tables" {
				mountServerDocuments(t, srv)
			}
			issuer := srv.ssoStore.Load().IssuerURL
			sub := "sub-interleave-" + mode

			interleaved := false
			srv.beforeSyncProvisionInline = func(eventID string) {
				if eventID != "ev-interleave-create" {
					return
				}
				interleaved = true
				rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.updated", "ev-interleave-disable", 2, orgUser(sub, orgA, false))
				if got := directoryStatus(t, rec); got != "applied" {
					t.Errorf("interleaved disable (user.updated active=false) = %q (code=%d body=%s), want applied", got, rec.Code, rec.Body.String())
				}
			}
			t.Cleanup(func() { srv.beforeSyncProvisionInline = nil })

			rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.created", "ev-interleave-create", 1, orgUser(sub, orgA, true))
			if rec.Code != http.StatusOK {
				t.Fatalf("user.created status = %d (%s), want 200", rec.Code, rec.Body.String())
			}
			if !interleaved {
				t.Fatal("beforeSyncProvisionInline hook did not run")
			}

			// Deferred worker pass must also remain an idempotent no-op for the disabled subject.
			srv.repairPass(context.Background(), issuer)

			dirState, known, err := srv.ssoLifecycle.Directory(issuer, sub)
			if err != nil || !known || dirState.Revision != 2 || dirState.Active {
				t.Fatalf("directory state = %+v (known=%v err=%v), want rev=2 active=false", dirState, known, err)
			}
			if u, err := srv.users.GetBySSOSubIssuer(issuer, sub); !errors.Is(err, users.ErrNotFound) {
				t.Fatalf("disabled subject must not have a published account or credentials: user=%+v err=%v", u, err)
			}
			if a, reserved, err := srv.ssoLifecycle.NativeAssignment(issuer, sub); err != nil || reserved {
				t.Fatalf("disabled subject must not have an active mailbox assignment: reserved=%v a=%+v err=%v", reserved, a, err)
			}
		})
	}
}

// TestSyncWebhookHeldPairingMutexAnswers503WithRetryAfter proves that on the
// bounded sync-webhook path, holding s.pairingMu (as native registration does)
// causes user.mfa_reset and user.disabled webhooks to return 503 + Retry-After
// within syncFenceBudget without revoking the user's active sessions, bumping
// the session revocation fence (revokedAt), or removing device credentials, and
// that retrying once pairingMu releases applies the event and revokes all of them.
func TestSyncWebhookHeldPairingMutexAnswers503WithRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventType string
		active    bool
	}{
		{name: "mfa_reset", eventType: "user.mfa_reset", active: true},
		{name: "disabled", eventType: "user.updated", active: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setSyncFenceBudgetForTest(t, time.Minute) // only the refused request below gets a short one
			srv := newDirectoryTestServer(t)
			issuer := srv.ssoStore.Load().IssuerURL
			sub := "sub-pairing-mu-" + tc.name

			seed := scimUser(sub, "pairingmu"+tc.name, true)
			if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "seed-"+tc.name, 1, seed)); got != "applied" {
				t.Fatalf("seed user = %q, want applied", got)
			}
			seededUser, err := srv.users.GetBySSOSubIssuer(issuer, sub)
			if err != nil {
				t.Fatalf("lookup seeded user: %v", err)
			}
			deviceID, _ := pairNativeDevice(t, srv, seededUser.ID, "pairing-mu-device-"+tc.name)
			store, err := srv.userStore(seededUser.ID)
			if err != nil {
				t.Fatalf("open user store: %v", err)
			}
			subBefore, err := store.GetOrCreateSubscriberID()
			if err != nil {
				t.Fatalf("subscriber id before: %v", err)
			}
			tok := "sess-pairing-mu-" + tc.name
			srv.sessMu.Lock()
			srv.sessions[tok] = Session{
				UserID:    seededUser.ID,
				IssuedAt:  time.Now(),
				ExpiresAt: time.Now().Add(time.Hour),
			}
			revokedAtBefore := srv.revokedAt[seededUser.ID]
			srv.sessMu.Unlock()
			revMarkBefore, err := srv.revocationMark(context.Background())
			if err != nil {
				t.Fatalf("revocationMark before: %v", err)
			}

			srv.pairingMu.Lock()
			released := false
			defer func() {
				if !released {
					srv.pairingMu.Unlock()
				}
			}()

			setSyncFenceBudgetForTest(t, 150*time.Millisecond)
			start := time.Now()
			rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, tc.eventType, "held-pairing-mu-"+tc.name, 2, scimUser(sub, "pairingmu"+tc.name, tc.active))
			elapsed := time.Since(start)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("missing Retry-After header on 503")
			}
			if elapsed > 2*time.Second {
				t.Fatalf("elapsed = %v, want bounded near %v", elapsed, syncFenceBudget)
			}

			// The bounded 503 must leave the session, revocation fence, and device credentials unchanged.
			srv.sessMu.RLock()
			_, stillPresent := srv.sessions[tok]
			revokedAtAfter503 := srv.revokedAt[seededUser.ID]
			srv.sessMu.RUnlock()
			if !stillPresent {
				t.Fatal("503 on held pairingMu prematurely revoked user session")
			}
			if revokedAtAfter503 != revokedAtBefore {
				t.Fatalf("503 on held pairingMu bumped revokedAt: before=%d after=%d", revokedAtBefore, revokedAtAfter503)
			}
			if revoked, err := srv.revokedSince(context.Background(), seededUser.ID, revMarkBefore); err != nil || revoked {
				t.Fatalf("503 on held pairingMu advanced revocation fence: revoked=%v err=%v", revoked, err)
			}
			if _, ok, err := store.GetNativeDevice(deviceID); err != nil || !ok {
				t.Fatalf("503 on held pairingMu removed device credential: ok=%v err=%v", ok, err)
			}
			if subAfter503, err := store.GetOrCreateSubscriberID(); err != nil || subAfter503 != subBefore {
				t.Fatalf("503 on held pairingMu rotated subscriber id: before=%q after=%q err=%v", subBefore, subAfter503, err)
			}

			srv.pairingMu.Unlock()
			released = true

			setSyncFenceBudgetForTest(t, time.Minute)
			retry := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, tc.eventType, "retry-pairing-mu-"+tc.name, 2, scimUser(sub, "pairingmu"+tc.name, tc.active))
			if got := directoryStatus(t, retry); got != "applied" {
				t.Fatalf("retry after pairingMu unlock = %q (code=%d body=%s), want applied", got, retry.Code, retry.Body.String())
			}

			// Once the retry succeeds, the session, revocation fence, and device credentials must all be revoked.
			srv.sessMu.RLock()
			_, afterRetry := srv.sessions[tok]
			revokedAtAfterRetry := srv.revokedAt[seededUser.ID]
			srv.sessMu.RUnlock()
			if afterRetry {
				t.Fatal("user session survived successful revocation retry")
			}
			if revokedAtAfterRetry <= revokedAtBefore {
				t.Fatalf("revokedAt did not advance after retry: before=%d after=%d", revokedAtBefore, revokedAtAfterRetry)
			}
			if revoked, err := srv.revokedSince(context.Background(), seededUser.ID, revMarkBefore); err != nil || !revoked {
				t.Fatalf("revocation fence did not advance after retry: revoked=%v err=%v", revoked, err)
			}
			if _, ok, err := store.GetNativeDevice(deviceID); err != nil || ok {
				t.Fatalf("device credential survived retry: ok=%v err=%v", ok, err)
			}
			if subAfterRetry, err := store.GetOrCreateSubscriberID(); err != nil || subAfterRetry == subBefore {
				t.Fatalf("subscriber id did not rotate after retry: before=%q after=%q err=%v", subBefore, subAfterRetry, err)
			}
		})
	}
}

// TestSyncWebhookHeldSharedPairingLockAnswers503WithRetryAfter proves that in
// shared/PostgreSQL mode, when local s.pairingMu is acquired and the
// cross-replica holdUserPairing lock times out against syncFenceBudget, the
// bounded sync-webhook returns 503 + Retry-After with the shared session,
// revocation fence, and device credentials all unchanged, and revokes them once
// the cross-replica lock releases and the sender retries.
func TestSyncWebhookHeldSharedPairingLockAnswers503WithRetryAfter(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for _, tc := range []struct {
		name      string
		eventType string
		active    bool
	}{
		{name: "mfa_reset", eventType: "user.mfa_reset", active: true},
		{name: "disabled", eventType: "user.updated", active: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setSyncFenceBudgetForTest(t, time.Minute) // only the refused request below gets a short one
			srv := newDirectoryTestServer(t)
			srv.UseSharedState(srv.globalStore)
			issuer := srv.ssoStore.Load().IssuerURL
			sub := "sub-shared-pairing-" + tc.name

			seed := scimUser(sub, "sharedpair"+tc.name, true)
			if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "seed-shared-"+tc.name, 1, seed)); got != "applied" {
				t.Fatalf("seed user = %q, want applied", got)
			}
			seededUser, err := srv.users.GetBySSOSubIssuer(issuer, sub)
			if err != nil {
				t.Fatalf("lookup seeded user: %v", err)
			}
			deviceID, _ := pairNativeDevice(t, srv, seededUser.ID, "shared-pairing-device-"+tc.name)
			store, err := srv.userStore(seededUser.ID)
			if err != nil {
				t.Fatalf("open user store: %v", err)
			}
			subBefore, err := store.GetOrCreateSubscriberID()
			if err != nil {
				t.Fatalf("subscriber id before: %v", err)
			}
			tok := "sess-shared-pairing-" + tc.name
			if err := srv.putSharedSession(context.Background(), tok, Session{
				UserID:    seededUser.ID,
				IssuedAt:  time.Now(),
				ExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatalf("seed shared session: %v", err)
			}
			revGenBefore, err := srv.shared.RevocationGen(context.Background(), seededUser.ID)
			if err != nil {
				t.Fatalf("RevocationGen before: %v", err)
			}
			revMarkBefore, err := srv.revocationMark(context.Background())
			if err != nil {
				t.Fatalf("revocationMark before: %v", err)
			}

			// Hold only the cross-replica pairing advisory lock so local pairingMu
			// is acquired first and holdUserPairing times out inside the budget.
			releasePairing, err := srv.shared.Hold(context.Background(), "pairing:"+seededUser.ID)
			if err != nil {
				t.Fatalf("hold cross-replica pairing lock: %v", err)
			}
			released := false
			defer func() {
				if !released {
					releasePairing()
				}
			}()

			setSyncFenceBudgetForTest(t, 150*time.Millisecond)
			start := time.Now()
			rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, tc.eventType, "held-shared-pairing-"+tc.name, 2, scimUser(sub, "sharedpair"+tc.name, tc.active))
			elapsed := time.Since(start)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("missing Retry-After header on 503")
			}
			if elapsed > 2*time.Second {
				t.Fatalf("elapsed = %v, want bounded near %v", elapsed, syncFenceBudget)
			}

			// The bounded 503 must leave the shared session, revocation fence, and device credentials unchanged.
			if _, stillPresent, err := srv.lookupSession(context.Background(), tok); err != nil || !stillPresent {
				t.Fatalf("503 on held cross-replica pairing lock prematurely revoked shared session: present=%v err=%v", stillPresent, err)
			}
			if revGenAfter503, err := srv.shared.RevocationGen(context.Background(), seededUser.ID); err != nil || revGenAfter503 != revGenBefore {
				t.Fatalf("503 on held cross-replica pairing lock bumped RevocationGen: before=%d after=%d err=%v", revGenBefore, revGenAfter503, err)
			}
			if revoked, err := srv.revokedSince(context.Background(), seededUser.ID, revMarkBefore); err != nil || revoked {
				t.Fatalf("503 on held cross-replica pairing lock advanced revocation fence: revoked=%v err=%v", revoked, err)
			}
			if _, ok, err := store.GetNativeDevice(deviceID); err != nil || !ok {
				t.Fatalf("503 on held cross-replica pairing lock removed device credential: ok=%v err=%v", ok, err)
			}
			if subAfter503, err := store.GetOrCreateSubscriberID(); err != nil || subAfter503 != subBefore {
				t.Fatalf("503 on held cross-replica pairing lock rotated subscriber id: before=%q after=%q err=%v", subBefore, subAfter503, err)
			}

			releasePairing()
			released = true

			setSyncFenceBudgetForTest(t, time.Minute)
			retry := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, tc.eventType, "retry-shared-pairing-"+tc.name, 2, scimUser(sub, "sharedpair"+tc.name, tc.active))
			if got := directoryStatus(t, retry); got != "applied" {
				t.Fatalf("retry after cross-replica pairing unlock = %q (code=%d body=%s), want applied", got, retry.Code, retry.Body.String())
			}

			// Once the retry succeeds, the shared session, revocation fence, and device credentials must all be revoked.
			if _, afterRetry, err := srv.lookupSession(context.Background(), tok); err != nil || afterRetry {
				t.Fatalf("shared session survived successful revocation retry: present=%v err=%v", afterRetry, err)
			}
			if revGenAfterRetry, err := srv.shared.RevocationGen(context.Background(), seededUser.ID); err != nil || revGenAfterRetry <= revGenBefore {
				t.Fatalf("RevocationGen did not advance after retry: before=%d after=%d err=%v", revGenBefore, revGenAfterRetry, err)
			}
			if revoked, err := srv.revokedSince(context.Background(), seededUser.ID, revMarkBefore); err != nil || !revoked {
				t.Fatalf("revocation fence did not advance after retry: revoked=%v err=%v", revoked, err)
			}
			if _, ok, err := store.GetNativeDevice(deviceID); err != nil || ok {
				t.Fatalf("device credential survived retry: ok=%v err=%v", ok, err)
			}
			if subAfterRetry, err := store.GetOrCreateSubscriberID(); err != nil || subAfterRetry == subBefore {
				t.Fatalf("subscriber id did not rotate after retry: before=%q after=%q err=%v", subBefore, subAfterRetry, err)
			}
		})
	}
}

// PostgreSQL's own lock_timeout can end the wait for the pairing lock before the event's
// budget does. The event then still stops: it revokes nothing without the lock.
func TestBoundedRevocationNeedsThePairingLock(t *testing.T) {
	dbbackend.FreshDatabaseForTest(t) // its own: other tests' locks would use up the limit in the setup
	dbbackend.LockTimeoutForTest(t, 100*time.Millisecond)
	srv := newDirectoryTestServer(t)
	srv.UseSharedState(srv.globalStore)
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "seed", 1, scimUser("sub-lock", "lock", true))); got != "applied" {
		t.Fatal(got)
	}
	u, err := srv.users.GetBySSOSubIssuer(srv.ssoStore.Load().IssuerURL, "sub-lock")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := srv.putSharedSession(ctx, "tok", Session{UserID: u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	release, err := srv.shared.Hold(ctx, "pairing:"+u.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	start := time.Now()
	if err := srv.revokeUserCredentialsContext(vol.WithLockDeadline(ctx, start.Add(500*time.Millisecond)), u, "", false); !errors.Is(err, state.ErrFenceWait) {
		t.Errorf("without the lock: %v", err)
	}
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Errorf("gave up after %s, the event has 500 ms", d)
	}
	if _, present, err := srv.lookupSession(ctx, "tok"); err != nil || !present {
		t.Errorf("revoked without the lock: %v %v", present, err)
	}
}

// A replica whose database refuses the time limits is not ready.
func TestReadyzWithRefusedLimits(t *testing.T) {
	dbbackend.NoLimitsForTest(t)
	srv := newDirectoryTestServer(t)
	ready := func() int {
		srv.ready.checked = time.Time{}
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code
	}
	if got := ready(); got != http.StatusOK {
		t.Fatal("before the limits are asked for:", got)
	}
	defer dbbackend.EndLimits()
	if err := dbbackend.LimitSessions(t.Context()); !errors.Is(err, pgdialect.ErrLimits) {
		t.Fatal(err)
	}
	if got := ready(); got != http.StatusServiceUnavailable {
		t.Fatal("with every connection refused:", got)
	}
}
