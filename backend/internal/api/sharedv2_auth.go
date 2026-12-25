package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// readAuthSnapshotShared is readAuthSnapshotPG on the shared_v2 layout (KyPost
// database redesign PR 3b, spec §3.1 row 1): the same snapshot in two round
// trips on fixed table names, prepared, with no schema discovery. The first
// batch resolves the session token to its scope, which also binds the
// transaction to it (sys_resolve_session), beside what needs no capability
// (sso_epoch, the restore hold and the file-policy documents); the second
// reads the session, account, org, settings and subscriber ID under that
// scope, then rolls back. An unknown or expired token is sessionFound false;
// the caller applies the session's own restrictions and expiry as it does to
// readAuthSnapshotPG's. No runtime path calls it until the cutover switches
// the auth path on the storage layout.
func (s *Server) readAuthSnapshotShared(ctx context.Context, token string, wantMe, wantFilePolicy bool) (authSnapshotPG, error) {
	var authRel string
	if wantMe && wantFilePolicy {
		_, rel, err := dbbackend.SchemaName(filepath.Join(s.configDir, sso.NativeAuthorityFile))
		if err != nil {
			return authSnapshotPG{}, err
		}
		authRel = rel
	}
	tokenHash := sessionHash(token)
	qctx, cancel := context.WithTimeout(ctx, sharedTimeout)
	defer cancel()

	proofExp, proof, err := dbbackend.SessionProof(tokenHash)
	if err != nil {
		return authSnapshotPG{}, err
	}
	var snap authSnapshotPG
	err = dbbackend.BootstrapConn(qctx, func(ctx context.Context, c *pgx.Conn) error {
		open := true
		defer func() {
			if open {
				_, _ = c.Exec(context.WithoutCancel(ctx), `ROLLBACK`)
			}
		}()
		var b1 pgx.Batch
		b1.Queue(dbbackend.BootstrapBegin)
		b1.Queue(`SELECT org_id, scope_id FROM kypost_state.sys_resolve_session($1, $2, $3)`, tokenHash, proofExp, proof)
		b1.Queue(`SELECT COALESCE((SELECT value FROM kypost_state.meta WHERE key = 'sso_epoch'), '0'),
 EXISTS (SELECT 1 FROM kypost_volumes.documents WHERE root = 'state' AND path = $1)`, sso.NativeRestoreHoldFile)
		if wantMe && wantFilePolicy {
			b1.Queue(`SELECT path, body FROM kypost_volumes.documents WHERE root = 'config' AND path = ANY($1)`, sso.FilePolicySnapshotPaths)
			b1.Queue(`SELECT count(*) FROM kypost_catalog.stores WHERE path = $1`, authRel)
		}
		br1 := c.SendBatch(ctx, &b1)
		var org, userID, epochStr string
		var fpDocs map[string][]byte
		var fpAuthCount int
		err := func() error {
			if _, err := br1.Exec(); err != nil {
				return err
			}
			rows, err := br1.Query()
			if err != nil {
				return err
			}
			if org, userID, _, err = dbbackend.ResolvedScope(rows); err != nil {
				return err
			}
			if err := br1.QueryRow().Scan(&epochStr, &snap.restoreHeld); err != nil {
				return err
			}
			if wantMe && wantFilePolicy {
				rows, _ := br1.Query()
				fpDocs = make(map[string][]byte, len(sso.FilePolicySnapshotPaths))
				for rows.Next() {
					var p string
					var body []byte
					if err := rows.Scan(&p, &body); err != nil {
						rows.Close()
						return err
					}
					fpDocs[p] = body
				}
				if err := rows.Err(); err != nil {
					return err
				}
				if err := br1.QueryRow().Scan(&fpAuthCount); err != nil {
					return err
				}
			}
			return br1.Close()
		}()
		if err != nil {
			_ = br1.Close()
			return err
		}
		if userID == "" {
			return nil // unknown or expired: sessionFound stays false
		}
		if snap.ssoEpoch, err = strconv.ParseUint(epochStr, 10, 64); err != nil {
			return err
		}

		var settingsRel string
		if wantMe {
			if rel, relErr := filepath.Rel(s.configDir, s.userSettingsPath(userID)); relErr == nil && !strings.HasPrefix(rel, "..") {
				settingsRel = filepath.ToSlash(rel)
			}
		}
		var b2 pgx.Batch
		b2.Queue(`SELECT data FROM kypost_state.sessions
 WHERE token_hash = $1 AND user_id = $2 AND expires_at > floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint`, tokenHash, userID)
		b2.Queue(`SELECT a.id, a.username, a.issuer, a.subject, a.record, a.credential_generation, o.status, o.enabled, `+tenancy.PolledAtSQL("kypost_tenancy.")+`,
 o.revision, o.external_send_revision, o.external_send, o.external_send_since, CAST(extract(epoch FROM clock_timestamp()) AS bigint),
 (SELECT sc.subscriber_id FROM kypost_user_state.scopes AS sc WHERE sc.org_id = $2 AND sc.scope_id = a.id)
 FROM kypost_volumes.accounts AS a
 LEFT JOIN kypost_tenancy.orgs AS o ON o.id = (convert_from(a.record, 'UTF8')::jsonb->>'orgId')
 WHERE a.id = $1`, userID, org)
		if settingsRel != "" {
			b2.Queue(`SELECT d.body, d.owner, k.wrapped FROM kypost_volumes.documents AS d
 LEFT JOIN kypost_volumes.doc_keys AS k ON k.org_id = $3
 WHERE d.root = 'config' AND d.path = $2 AND d.owner = $1`, userID, settingsRel, org)
		}
		b2.Queue(`ROLLBACK`)
		br2 := c.SendBatch(ctx, &b2)
		defer br2.Close()
		var sessData string
		switch err := br2.QueryRow().Scan(&sessData); {
		case errors.Is(err, pgx.ErrNoRows):
			// Expired between the two batches.
		case err != nil:
			return err
		default:
			snap.sessionFound = true
			if err := json.Unmarshal([]byte(sessData), &snap.sess); err != nil {
				return err
			}
		}

		var id, name string
		var issuer, subject, orgStatus, sendState, subID sql.NullString
		var record []byte
		var generation int64
		var orgEnabled, orgPolled, orgRevision, sendRevision, sendSince sql.NullInt64
		var dbNow int64
		switch err := br2.QueryRow().Scan(&id, &name, &issuer, &subject, &record, &generation, &orgStatus, &orgEnabled, &orgPolled, &orgRevision, &sendRevision, &sendState, &sendSince, &dbNow, &subID); {
		case errors.Is(err, pgx.ErrNoRows):
			snap.userErr = users.ErrNotFound
		case err != nil:
			return err
		default:
			switch u, decErr := users.DecodeAccountRowGeneration(id, name, issuer, subject, record, generation); {
			case decErr != nil:
				snap.userErr = decErr
			case u.OrgID != org:
				// The record must agree with the binding the session resolved through.
				snap.userErr = errors.New("account org disagrees with its binding")
			default:
				snap.userFound, snap.user = true, u
			}
			if orgStatus.Valid {
				snap.org = tenancy.Org{Known: true, Status: orgStatus.String, Enabled: orgEnabled.Int64 == 1, PolledAt: time.Unix(orgPolled.Int64, 0)}
				snap.org.SetExternal(orgRevision.Int64, sendRevision.Int64, sendState.String, sendSince.Int64)
			}
		}

		if wantMe {
			me := &meSnapshot{hasSubID: snap.userFound, subscriberID: subID.String}
			if wantFilePolicy {
				me.hasFilePolicy = true
				me.localDomains, me.filePolicyErr = sso.FilePolicyFromSnapshot(fpDocs, fpAuthCount > 0)
				allowed, err := s.orgGate().FilesAllowedAt(snap.user.OrgID, snap.org, time.Unix(dbNow, 0))
				me.outboundWarmup, me.filePolicyErr = sso.FilesWarmup(snap.user.OrgID, allowed), errors.Join(me.filePolicyErr, err)
			}
			if settingsRel != "" {
				var body, wrapped []byte
				var own sql.NullString
				switch err := br2.QueryRow().Scan(&body, &own, &wrapped); {
				case errors.Is(err, pgx.ErrNoRows):
					me.hasSettings, me.settings = true, config.DefaultUserSettings()
				case err != nil:
					return err
				default:
					if snap.userFound && len(wrapped) > 0 && config.ValidOrgID(snap.user.OrgID) {
						plain, err := vol.OpenDocument(s.userSettingsPath(snap.user.ID)).OpenTableUserBytes(body, wrapped, snap.user.ID, snap.user.OrgID)
						me.hasSettings = true
						if err != nil {
							me.settingsErr = err
						} else {
							me.settings, me.settingsErr = config.DecodeUserSettings(plain)
						}
					}
				}
			}
			snap.me = me
		}
		if _, err := br2.Exec(); err != nil {
			return err
		}
		open = false
		return nil
	})
	if err != nil {
		return authSnapshotPG{}, err
	}
	return snap, nil
}
