package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// meSnapshot carries the extra read-only fields handleMe needs when loaded in
// the same PostgreSQL snapshot as currentUser.
type meSnapshot struct {
	hasSettings     bool
	settings        config.UserSettings
	settingsErr     error
	hasSubID        bool
	subscriberID    string
	hasFilePolicy   bool
	localDomains    []string
	outboundWarmup  bool
	outboundGranted bool
	filePolicyErr   error
}

// readFilePolicy gives me what sso.FilePolicy answers for a member of org, from documents and the
// organisation's row read in the same snapshot.
func (s *Server) readFilePolicy(me *meSnapshot, docs map[string][]byte, authorityPresent bool, org string, row tenancy.Org, now time.Time) {
	me.hasFilePolicy = true
	me.localDomains, me.filePolicyErr = sso.FilePolicyFromSnapshot(docs, authorityPresent)
	allowed := false
	if org != "" { // an account without one is asked no payment, as in sso.FilePolicy
		var err error
		allowed, err = s.orgGate().FilesAllowedAt(org, row, now)
		me.filePolicyErr = errors.Join(me.filePolicyErr, err)
	}
	me.outboundWarmup = sso.FilesWarmup(org, allowed)
	me.outboundGranted = row.Granted()
}

// meDetail is an optional request-scoped carrier populated by currentUser for
// handleMe so /api/auth/me reuses the live user, session, encryption setup,
// subscriber ID, and outbound file policy without duplicate lookups.
type meDetail struct {
	user         users.User
	sess         Session
	subscriberID string
	setup        encryptionSetup
	setupErr     error
	me           *meSnapshot
	// exportOver: this request ended an export-only session because its organisation is
	// active again, so an ordinary sign-in works.
	exportOver bool
}

type meDetailKey struct{}

func withMeDetail(ctx context.Context, d *meDetail) context.Context {
	return context.WithValue(ctx, meDetailKey{}, d)
}

func meDetailFromContext(ctx context.Context) *meDetail {
	d, _ := ctx.Value(meDetailKey{}).(*meDetail)
	return d
}

// authSnapshotPG holds the live PostgreSQL state read in one clean read-only
// transaction for currentUserDetail / handleMe.
type authSnapshotPG struct {
	sessionFound bool
	sess         Session
	ssoEpoch     uint64
	restoreHeld  bool

	userFound bool
	user      users.User
	userErr   error

	org tenancy.Org

	me *meSnapshot
}

func validPGAuthIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

// canBatchAuthPG reports whether this request can execute the coalesced
// multi-tenant PostgreSQL table-mode read-only snapshot.
func (s *Server) canBatchAuthPG() bool {
	return !s.disableAuthBatchPG &&
		dbbackend.Postgres() &&
		s.multiTenant() &&
		s.shared != nil && !s.shared.Closed() &&
		s.tenancy != nil &&
		s.stateDir != "" && s.configDir != "" &&
		users.TableMode(s.configDir) &&
		vol.OpenDocument(filepath.Join(s.stateDir, sso.NativeRestoreHoldFile)).IsTable() &&
		vol.OpenDocument(filepath.Join(s.configDir, sso.NativeDomainsFile)).IsTable()
}

// readAuthSnapshotPG reads session, sso_epoch, restore hold, account, org
// serving status — and, when wantMe is true, user settings, subscriber_id (when
// the user's state store is already open on this replica), and outbound file
// policy — in one clean READ ONLY pgx transaction (at most 2 batched round trips,
// zero session state changes and zero resetSQL).
func (s *Server) readAuthSnapshotPG(ctx context.Context, r *http.Request, token string, wantMe bool, wantFilePolicy bool) (authSnapshotPG, bool, error) {
	if !s.canBatchAuthPG() {
		return authSnapshotPG{}, false, nil
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return authSnapshotPG{}, true, err
	} else if shared {
		snap, err := s.readAuthSnapshotShared(ctx, token, wantMe, wantFilePolicy)
		return snap, true, err
	}
	sharedDir := s.shared.BaseDir()
	if sharedDir == "" {
		return authSnapshotPG{}, false, nil
	}
	stateSchema, _, err := dbbackend.SchemaName(filepath.Join(sharedDir, "state.db"))
	if err != nil || !validPGAuthIdent(stateSchema) {
		return authSnapshotPG{}, false, nil
	}
	volSchema, _, err := dbbackend.SchemaName(filepath.Join(s.stateDir, volumes.File))
	if err != nil || !validPGAuthIdent(volSchema) {
		return authSnapshotPG{}, false, nil
	}
	tenSchema, _, err := dbbackend.SchemaName(filepath.Join(s.stateDir, "tenancy.db"))
	if err != nil || !validPGAuthIdent(tenSchema) {
		return authSnapshotPG{}, false, nil
	}
	var authSchema, authRel string
	if wantMe && wantFilePolicy {
		authSchema, authRel, err = dbbackend.SchemaName(filepath.Join(s.configDir, sso.NativeAuthorityFile))
		if err != nil || !validPGAuthIdent(authSchema) {
			return authSnapshotPG{}, false, nil
		}
	}

	stateQ := `"` + stateSchema + `"`
	volQ := `"` + volSchema + `"`
	tenQ := `"` + tenSchema + `"`
	tokenHash := sessionHash(token)

	qctx, cancel := context.WithTimeout(ctx, sharedTimeout)
	defer cancel()

	var snap authSnapshotPG
	usedFallback := false
	err = dbbackend.WithCleanReadOnlyPGX(qctx, func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		// Batch 1: begin READ ONLY tx + session + sso_epoch + restore hold (+ file policy for /api/auth/me).
		var b1 pgx.Batch
		b1.Queue(`BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY`)
		b1.Queue(
			`SELECT s.data, COALESCE((SELECT value FROM `+stateQ+`.meta WHERE key = $1), '0') `+
				`FROM `+stateQ+`.sessions s `+
				`WHERE s.token_hash = $2 AND s.expires_at > floor(extract(epoch from statement_timestamp()) * 1000)::bigint`,
			"sso_epoch", tokenHash,
		)
		b1.Queue(`SELECT 1 FROM `+volQ+`.documents WHERE root = 'state' AND path = $1`, sso.NativeRestoreHoldFile)
		if wantMe && wantFilePolicy {
			b1.Queue(`SELECT path, body FROM `+volQ+`.documents WHERE root = 'config' AND path = ANY($1)`, sso.FilePolicySnapshotPaths)
			b1.Queue(`SELECT count(*) FROM kypost_catalog.stores WHERE path = $1 AND schema = $2`, authRel, authSchema)
		}

		br1 := conn.SendBatch(ctx, &b1)
		if _, err := br1.Exec(); err != nil {
			_ = br1.Close()
			return false, err
		}

		var sessData, epochStr string
		sessErr := br1.QueryRow().Scan(&sessData, &epochStr)
		if errors.Is(sessErr, pgx.ErrNoRows) {
			snap.sessionFound = false
		} else if sessErr != nil {
			_ = br1.Close()
			_, _ = conn.Exec(ctx, `ROLLBACK`)
			return false, sessErr
		} else {
			snap.sessionFound = true
			if err := json.Unmarshal([]byte(sessData), &snap.sess); err != nil {
				_ = br1.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
			epoch, err := strconv.ParseUint(epochStr, 10, 64)
			if err != nil {
				_ = br1.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
			snap.ssoEpoch = epoch
		}

		var holdOne int
		holdErr := br1.QueryRow().Scan(&holdOne)
		if holdErr == nil {
			snap.restoreHeld = true
		} else if !errors.Is(holdErr, pgx.ErrNoRows) {
			_ = br1.Close()
			_, _ = conn.Exec(ctx, `ROLLBACK`)
			return false, holdErr
		}

		var fpDocs map[string][]byte
		var fpAuthCount int
		if wantMe && wantFilePolicy {
			rows, err := br1.Query()
			if err != nil {
				_ = br1.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
			fpDocs = make(map[string][]byte, len(sso.FilePolicySnapshotPaths))
			for rows.Next() {
				var p string
				var body []byte
				if err := rows.Scan(&p, &body); err != nil {
					rows.Close()
					_ = br1.Close()
					_, _ = conn.Exec(ctx, `ROLLBACK`)
					return false, err
				}
				fpDocs[p] = body
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				_ = br1.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
			rows.Close()
			if err := br1.QueryRow().Scan(&fpAuthCount); err != nil {
				_ = br1.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
		}

		if err := br1.Close(); err != nil {
			_, _ = conn.Exec(ctx, `ROLLBACK`)
			return false, err
		}

		// Short-circuit if session is absent, restricted, or already expired.
		now := time.Now()
		if !snap.sessionFound || snap.sess.NativeSetupOnly || (snap.sess.ExportOnly && !exportOnlyRoutes[r.Pattern]) || s.sessionExpired(snap.sess, now) {
			if _, err := conn.Exec(ctx, `ROLLBACK`); err != nil {
				return false, err
			}
			return true, nil
		}

		// If the per-user state store is already warm on this replica, we can read
		// subscriber_id via simple protocol (never polluting pgx's prepared
		// statement cache with per-user schemas).
		// Taking userMu while holding this pooled connection cannot deadlock:
		// acquireUserStore (server_userscope.go:67-93) runs construct after
		// mu.Unlock() via per-key singleflight, so no pool connection or I/O is
		// ever opened while userMu is held (enforced by lock_order_test.go).
		var userStateSchema, userStateQ string
		if wantMe && snap.sess.UserID != "" {
			s.userMu.Lock()
			_, warm := s.userStores[snap.sess.UserID]
			s.userMu.Unlock()
			if warm {
				if us, _, err := dbbackend.SchemaName(filepath.Join(s.userStateDir(snap.sess.UserID), "state.db")); err == nil && validPGAuthIdent(us) {
					userStateSchema = us
					userStateQ = `"` + us + `"`
				}
			}
		}

		// Batch 2: account + org serving status (+ user settings + subscriber_id for /api/auth/me) + ROLLBACK.
		var b2 pgx.Batch
		b2.Queue(
			`SELECT a.id, a.username, a.issuer, a.subject, a.record, a.credential_generation, `+
				`o.status, o.enabled, o.export_revision = o.revision, `+tenancy.PolledAtSQL(tenQ+".")+`, `+
				`o.revision, o.external_send_revision, o.external_send, o.external_send_since, CAST(extract(epoch FROM clock_timestamp()) AS bigint) `+
				`FROM `+volQ+`.accounts a `+
				`LEFT JOIN `+tenQ+`.orgs o ON o.id = (convert_from(a.record, 'UTF8')::jsonb->>'orgId') `+
				`WHERE a.id = $1`,
			snap.sess.UserID,
		)
		var settingsRel string
		var querySettings bool
		if wantMe && snap.sess.UserID != "" {
			if rel, relErr := filepath.Rel(s.configDir, s.userSettingsPath(snap.sess.UserID)); relErr == nil && !strings.HasPrefix(rel, "..") {
				settingsRel = filepath.ToSlash(rel)
				querySettings = true
				b2.Queue(
					`SELECT d.body, d.owner, k.wrapped `+
						`FROM `+volQ+`.documents d `+
						`LEFT JOIN `+volQ+`.doc_keys k ON k.org_id = (SELECT convert_from(a.record, 'UTF8')::jsonb->>'orgId' FROM `+volQ+`.accounts a WHERE a.id = $1) `+
						`WHERE d.root = 'config' AND d.path = $2`,
					snap.sess.UserID, settingsRel,
				)
			}
		}
		if userStateQ == "" {
			b2.Queue(`ROLLBACK`)
		}

		br2 := conn.SendBatch(ctx, &b2)
		var id, name string
		var issuer, subject sql.NullString
		var record []byte
		var generation int64
		var orgStatus sql.NullString
		var orgEnabled sql.NullInt64
		var orgExport sql.NullBool
		var orgPolled sql.NullInt64
		var orgRevision, sendRevision, sendSince sql.NullInt64
		var sendState sql.NullString
		var dbNow int64
		accErr := br2.QueryRow().Scan(&id, &name, &issuer, &subject, &record, &generation, &orgStatus, &orgEnabled, &orgExport, &orgPolled, &orgRevision, &sendRevision, &sendState, &sendSince, &dbNow)
		switch {
		case errors.Is(accErr, pgx.ErrNoRows):
			snap.userFound = false
			snap.userErr = users.ErrNotFound
		case accErr != nil:
			_ = br2.Close()
			_, _ = conn.Exec(ctx, `ROLLBACK`)
			var pgErr *pgconn.PgError
			if errors.As(accErr, &pgErr) && pgErr.Code == "42P01" {
				// Fall back to the unbatched path when an auxiliary table (such as
				// tenancy.orgs during a degraded-cache test) is absent so staff-org
				// cache exemptions keep working identically.
				usedFallback = true
				return false, nil
			}
			return false, accErr
		default:
			u, decErr := users.DecodeAccountRowGeneration(id, name, issuer, subject, record, generation)
			if decErr != nil {
				snap.userFound = false
				snap.userErr = decErr
			} else {
				snap.userFound = true
				snap.user = u
			}
			if orgStatus.Valid {
				snap.org = tenancy.Org{
					Known:    true,
					Status:   orgStatus.String,
					Enabled:  orgEnabled.Int64 == 1,
					Export:   orgExport.Bool,
					PolledAt: time.Unix(orgPolled.Int64, 0),
				}
				snap.org.SetExternal(orgRevision.Int64, sendRevision.Int64, sendState.String, sendSince.Int64)
			}
		}

		if wantMe {
			me := &meSnapshot{}
			if wantFilePolicy {
				s.readFilePolicy(me, fpDocs, fpAuthCount > 0, snap.user.OrgID, snap.org, time.Unix(dbNow, 0))
			}
			if querySettings {
				var body, wrapped []byte
				var own sql.NullString
				setErr := br2.QueryRow().Scan(&body, &own, &wrapped)
				switch {
				case errors.Is(setErr, pgx.ErrNoRows):
					me.hasSettings = true
					me.settings = config.DefaultUserSettings()
				case setErr != nil:
					_ = br2.Close()
					_, _ = conn.Exec(ctx, `ROLLBACK`)
					return false, setErr
				default:
					if snap.userFound && own.Valid && own.String == snap.user.ID && len(wrapped) > 0 && config.ValidOrgID(snap.user.OrgID) {
						plain, err := vol.OpenDocument(s.userSettingsPath(snap.user.ID)).OpenTableUserBytes(body, wrapped, snap.user.ID, snap.user.OrgID)
						if err != nil {
							me.hasSettings = true
							me.settingsErr = err
						} else {
							me.hasSettings = true
							// Without the masked address table: GET /api/me shows none of them.
							me.settings, me.settingsErr = config.DecodeUserSettings(plain)
						}
					}
				}
			}
			snap.me = me
		}

		if userStateQ == "" {
			if _, err := br2.Exec(); err != nil {
				_ = br2.Close()
				_, _ = conn.Exec(ctx, `ROLLBACK`)
				return false, err
			}
			if err := br2.Close(); err != nil {
				return false, err
			}
			return true, nil
		}

		if err := br2.Close(); err != nil {
			_, _ = conn.Exec(ctx, `ROLLBACK`)
			return false, err
		}

		// Read warm per-user subscriber_id with simple protocol so per-user schemas
		// never populate pgx's server-side prepared-statement cache, and count the
		// schema against the connection's MaxSchemasPerConn budget.
		dbbackend.NoteConnSchema(conn, userStateSchema)
		var subID string
		subErr := conn.QueryRow(
			ctx,
			`SELECT value FROM `+userStateQ+`.meta WHERE key = 'subscriber_id'`,
			pgx.QueryExecModeSimpleProtocol,
		).Scan(&subID)
		if subErr == nil {
			snap.me.hasSubID = true
			snap.me.subscriberID = subID
		} else if errors.Is(subErr, pgx.ErrNoRows) {
			snap.me.hasSubID = true
			snap.me.subscriberID = ""
		} else {
			// If the user's state schema was dropped/unavailable after warm caching,
			// fall back cleanly to the unbatched path so auth is never broken.
			usedFallback = true
			_, _ = conn.Exec(ctx, `ROLLBACK`, pgx.QueryExecModeSimpleProtocol)
			return false, nil
		}
		if _, err := conn.Exec(ctx, `ROLLBACK`, pgx.QueryExecModeSimpleProtocol); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return authSnapshotPG{}, true, err
	}
	if usedFallback {
		return authSnapshotPG{}, false, nil
	}
	if snap.me != nil && snap.me.hasSubID && snap.userFound {
		s.userMu.Lock()
		if _, ok := s.userStores[snap.user.ID]; ok {
			s.userLastSeen[snap.user.ID] = time.Now()
		}
		s.userMu.Unlock()
	}
	return snap, true, nil
}

// evalOrgStatusPG matches Server.orgServe / Server.orgExportable for a
// pre-loaded tenancy.Org row.
func (s *Server) evalOrgStatusPG(orgID string, o tenancy.Org, exportOnly bool, now time.Time) error {
	if !s.multiTenant() {
		return nil
	}
	switch {
	case orgID == s.staffOrg && !exportOnly:
		return nil
	case orgID == s.staffOrg || orgID == "":
		return tenancy.ErrNotServed
	case exportOnly:
		return o.ExportErr(now)
	}
	return o.ServeErr(now)
}
