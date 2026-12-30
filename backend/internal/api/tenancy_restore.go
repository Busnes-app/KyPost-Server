package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The multi-mode restore release (docs/superpowers/specs/2026-11-20-tenancy-design.md,
// "Delete everything" and "PR 6 as built", 6c). A restore empties the orgs cache
// (tenancy.FenceRestored) and leaves native mail held. While the hold stands, each poll
// reads every org from revision 0 and every erased subject, starting the purges they call
// for; once both succeed for this hold, restore_reads records it, and only then may staff
// release the hold.

// erasedPurgeError is an erased subject whose purge cannot start: a restore read is not
// recorded and the hold stays, the constant read (readErased) does not get past it. It names
// the entry by its revision, never by subject or org.
type erasedPurgeError struct {
	revision int64
	err      error
}

func (e *erasedPurgeError) Error() string {
	return fmt.Sprintf("erased subject at revision %d: purge cannot start: %v", e.revision, e.err)
}

func (e *erasedPurgeError) Unwrap() error { return e.err }

var errSuiteAnswerTooLong = errors.New("the answer is longer than 1 MiB")

// suiteCall is one request to KyIdentity with the app's client credentials, as suitedir's
// own: HTTPS only (loopback HTTP for tests), no redirects and a bounded answer.
func suiteCall(ctx context.Context, dir suitedir.Client, method string, path []string, query url.Values, body io.Reader, timeout time.Duration) (raw []byte, status int, err error) {
	base, err := url.Parse(strings.TrimRight(dir.Issuer, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		base.Scheme != "https" && (base.Scheme != "http" || !loopbackHost(base.Hostname())) {
		return nil, 0, suitedir.ErrInsecureIssuer
	}
	client := http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are refused")
	}}
	u := base.JoinPath(path...)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, 0, err
	}
	req.SetBasicAuth(dir.ClientID, dir.ClientSecret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err == nil && len(raw) > 1<<20 && resp.StatusCode == http.StatusOK {
		err = errSuiteAnswerTooLong
	}
	return raw, resp.StatusCode, err
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// restoreReads runs while a restore hold stands: a poll of every org from revision 0, then
// every erased subject, each starting the purge it calls for (a deleted org's by the purge
// runner, an erased member's here). Only when both succeed is the hold's epoch recorded;
// after that the ordinary incremental poll resumes. Once the hold is released, readErased
// goes on with the list.
//
// Without an epoch (heldEpoch could not read the hold) there is nothing to record the reads
// under: it reads nothing, and the next tick asks again.
func (s *Server) restoreReads(ctx context.Context, epoch string, now time.Time) error {
	if epoch == "" {
		return errors.New("the restore hold cannot be read")
	}
	if read, err := tenancy.RestoreRead(ctx, s.tenancy, epoch); err != nil {
		return err
	} else if read {
		return s.pollOrgs(ctx, now)
	}
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	if err := s.pollOrgsFrom(ctx, dir, 0, now); err != nil {
		return err
	}
	// suitedir ends a call at its page bound without an error: read until nothing is left.
	var stuck error
	for since := int64(0); ; {
		erased, next, err := dir.Erased(ctx, since)
		if err != nil {
			return err
		}
		if len(erased) == 0 {
			break
		}
		if _, err := s.eraseListed(ctx, erased, now); err != nil {
			if one := (*erasedPurgeError)(nil); !errors.As(err, &one) || ctx.Err() != nil {
				return err
			}
			stuck = cmp.Or(stuck, err)
		}
		since = next
	}
	if stuck != nil {
		return stuck
	}
	return tenancy.RecordRestoreRead(ctx, s.tenancy, epoch, now)
}

// purgedMailboxes is LifecycleStore.Purged. A single install has no purges.
func (s *Server) purgedMailboxes() (map[string]bool, error) {
	if s.tenancy == nil {
		return nil, nil
	}
	return tenancy.PurgedMailboxes(context.Background(), s.tenancy)
}

// heldEpoch is the restore hold's epoch, "" when no hold stands. An unreadable hold is
// still a hold: its reads cannot be recorded, so it is never released this way.
func (s *Server) heldEpoch() (epoch string, held bool) {
	if sso.RequireNativeRestoreReleased(s.stateDir) == nil {
		return "", false
	}
	epoch, _ = sso.NativeRestoreHoldEpoch(s.stateDir)
	return epoch, true
}

// restoreReleaseRefusal is why multi mode refuses to release the hold yet, "" when it may.
func (s *Server) restoreReleaseRefusal(ctx context.Context) (string, error) {
	const why = "KyIdentity has not been read in full since this restore: the hold stays until a poll of every org from revision 0 and the erased-subject list both succeed"
	epoch, held := s.heldEpoch()
	if !held || epoch == "" {
		return why, nil
	}
	read, err := tenancy.RestoreRead(ctx, s.tenancy, epoch)
	if err != nil {
		return "", err
	}
	if !read {
		return why, nil
	}
	return s.restoredLeft(ctx)
}

// restoredLeft reads the fences from the data itself: a marker written by hand, or by an
// older command, does not release what it did not fence. A missing or unusable marker is
// P3's to refuse, with its reasons. SQLite multi installs exist only in tests.
func (s *Server) restoredLeft(ctx context.Context) (string, error) {
	if !dbbackend.Postgres() {
		return "", nil
	}
	at := sso.NativeRestoreQualifiedAt(s.stateDir)
	if at.IsZero() {
		return "", nil
	}
	left, err := backup.RestoredLeft(ctx, at)
	if err != nil || len(left) == 0 {
		return "", err
	}
	return "P3: " + strings.Join(left, "; ") + ": stop every KyPost process and repeat fence-restored-database", nil
}
