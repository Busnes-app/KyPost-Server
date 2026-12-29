package sso

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// resolveLoginQ resolves a sign-in identity and binds the given capability
// kind for it (kypost_volumes.sys_resolve_login), given a LoginProof.
const resolveLoginQ = `SELECT org_id, scope_id FROM kypost_volumes.sys_resolve_login($1, $2, '', $3, $4, $5)`

// admitOpenMailboxShared is admitOpenMailboxTablePG on the shared_v2 layout
// (KyPost database redesign PR 3b, spec §3.1 row 2). The per-user schemas'
// catalog, pg_class and content checks become the mailbox's kypost_mail row
// (active, owned by the account, at its limits, with its tokens) and its
// user-state scope (active, at the account's mail source); nothing is held
// between admissions (no Prepared handle, no heldAdmissions entry).
//
// hint is the account as the caller last read it: its sign-in identity
// selects the subject fence and is resolved (sys_resolve_login) to the scope
// to bind, which must be (hint.OrgID, userID). Under the lifecycle and
// subject fences the live account, authority and mailbox rows are then
// validated as the legacy path does before ROLLBACK, which goes out with the
// session's reset; a hint that no longer matches them fails closed.
// AdmitOpenMailbox calls it, serving shared_v2.
func (s *LifecycleStore) admitOpenMailboxShared(ctx context.Context, stateRoot, issuer string, hint users.User, mailboxID string) (NativeAssignment, error) {
	userID := hint.ID
	if s.offline || mailboxID != userID || issuer == "" || !fsutil.SafePathComponent(userID) || hint.SSOSub == "" || state.HasHeldFence(ctx) {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	rootMeta, fenceWait, err := getPGAdmitRootMeta(filepath.Dir(s.path), stateRoot)
	if err != nil {
		return NativeAssignment{}, err
	}
	subFenceKey, _, subFenceKind, err := state.FenceKey64(rootMeta.absStateRoot, vol.FenceSSOSubjectName(issuer, hint.SSOSub))
	if err != nil {
		return NativeAssignment{}, err
	}
	prepRelPath := filepath.ToSlash(filepath.Join("users", userID, "native-mailbox.json"))

	slots, err := pgAdmitSlots(dbbackend.PoolSize) // BootstrapConn's pool
	if err != nil {
		return NativeAssignment{}, err
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, pgAdmitSlotWait)
	freeSlot, err := slots.Take(waitCtx)
	cancelWait()
	if err != nil {
		if ctx.Err() == nil {
			dbbackend.MarkBusy(ctx)
			return NativeAssignment{}, fmt.Errorf("%w: %s", state.ErrFenceWait, rootMeta.fenceKind)
		}
		return NativeAssignment{}, err
	}
	defer freeSlot()

	mailboxExp, mailboxProof, err := dbbackend.LoginProof(hint.SSOIssuer, hint.SSOSub, "", dbbackend.ScopeMailbox)
	if err != nil {
		return NativeAssignment{}, err
	}
	scopeExp, scopeProof, err := dbbackend.LoginProof(hint.SSOIssuer, hint.SSOSub, "", dbbackend.ScopeState)
	if err != nil {
		return NativeAssignment{}, err
	}
	var admitted NativeAssignment
	err = dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
		open := true
		defer func() {
			if open {
				_, _ = c.Exec(context.WithoutCancel(ctx), `ROLLBACK`)
			}
		}()

		// 1. BEGIN, the fences and the resolver.
		wait, cancel := context.WithTimeout(ctx, fenceWait)
		defer cancel()
		var b1 pgx.Batch
		b1.Queue(dbbackend.BootstrapBegin)
		b1.Queue(`SELECT set_config('lock_timeout', $1, true)`, fmt.Sprintf("%dms", fenceWait.Milliseconds()))
		b1.Queue(`SELECT pg_advisory_xact_lock_shared($1), pg_advisory_xact_lock_shared($2)`, rootMeta.fenceKey, subFenceKey)
		// The resolver binds the account's primary mailbox (its ID is the
		// account's) for step 2's mailbox row.
		b1.Queue(resolveLoginQ, hint.SSOIssuer, hint.SSOSub, string(dbbackend.ScopeMailbox), mailboxExp, mailboxProof)
		br1 := c.SendBatch(wait, &b1)
		var org, scope string
		err := func() error {
			// The server flushes the batch's results only at its Sync, so a
			// fence wait past the deadline can surface on any earlier result.
			for range 2 {
				if _, err := br1.Exec(); err != nil {
					return mapFenceBatchErr(ctx, wait, rootMeta.fenceKind, err)
				}
			}
			if _, err := br1.Exec(); err != nil {
				return mapFenceBatchErr(ctx, wait, subFenceKind, err)
			}
			rows, err := br1.Query()
			if err != nil {
				return err
			}
			if org, scope, _, err = dbbackend.ResolvedScope(rows); err != nil {
				return err
			}
			return br1.Close()
		}()
		if err != nil {
			_ = br1.Close()
			return err
		}
		if org == "" || org != hint.OrgID || scope != userID {
			return ErrNativeProvisioning
		}

		// 2. The mailbox row under its capability, then the account,
		// authority and scope rows under the user's: the resolver again,
		// binding the scope. It refuses a transaction bound to another
		// (org, entity), and must resolve to the same one.
		var b2 pgx.Batch
		b2.Queue(`SELECT issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token
 FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`, org, mailboxID)
		b2.Queue(resolveLoginQ, hint.SSOIssuer, hint.SSOSub, string(dbbackend.ScopeState), scopeExp, scopeProof)
		b2.Queue(rootMeta.volAuthQ, NativeRestoreHoldFile, NativeDomainsFile, prepRelPath, issuer, userID)
		b2.Queue(`SELECT status, mail_source FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2`, org, userID)
		br2 := c.SendBatch(ctx, &b2)
		defer br2.Close()

		var box mailbox.Owner
		var boxLimits mailbox.Limits
		var boxStatus, namespace, refGen string
		boxFound := true
		switch err := br2.QueryRow().Scan(&box.Issuer, &box.Subject, &boxStatus, &boxLimits.MessageBytes, &boxLimits.PayloadBytes, &boxLimits.Records, &namespace, &refGen); {
		case errors.Is(err, pgx.ErrNoRows):
			boxFound = false
		case err != nil:
			return err
		}
		box.Mailbox = mailboxID
		rows, err := br2.Query()
		if err != nil {
			return err
		}
		if org2, scope2, ok, err := dbbackend.ResolvedScope(rows); err != nil {
			return err
		} else if !ok || org2 != org || scope2 != userID {
			return ErrNativeProvisioning
		}
		vrows, err := br2.Query()
		if err != nil {
			return err
		}
		var vals []any
		if vrows.Next() {
			if vals, err = vrows.Values(); err != nil {
				vrows.Close()
				return err
			}
		}
		vrows.Close()
		if err := vrows.Err(); err != nil {
			return err
		}
		var scopeStatus, mailSource string
		scopeFound := true
		switch err := br2.QueryRow().Scan(&scopeStatus, &mailSource); {
		case errors.Is(err, pgx.ErrNoRows):
			scopeFound = false
		case err != nil:
			return err
		}
		if err := br2.Close(); err != nil {
			return err
		}

		// 3. Validate under the fences, as the legacy path does.
		if vals == nil {
			return users.ErrNotFound
		}
		if len(vals) != 35 {
			return ErrNativeProvisioning
		}
		var accIssuer, accSub sql.NullString
		accID, _ := vals[0].(string)
		accName, _ := vals[1].(string)
		if v, ok := vals[2].(string); ok {
			accIssuer = sql.NullString{String: v, Valid: true}
		}
		if v, ok := vals[3].(string); ok {
			accSub = sql.NullString{String: v, Valid: true}
		}
		accRecord, _ := vals[4].([]byte)
		restoreHold, _ := vals[5].(bool)
		domainsBody, _ := vals[6].([]byte)
		authInitVal, _ := vals[10].(string)
		authVals := vals[11:35]
		u, err := users.DecodeAccountRow(accID, accName, accIssuer, accSub, accRecord)
		if err != nil {
			return err
		}
		if u.SSOSub != hint.SSOSub || u.SSOIssuer != hint.SSOIssuer || u.OrgID != org {
			return ErrNativeProvisioning
		}
		if u.NativeMailboxIssuer != issuer || u.NativeMailboxSource == "" || !u.Active || u.SSOLinkRevoked() {
			return ErrNativeProvisioning
		}
		stx := &sqliteTx{postgres: true, meta: authorityRows{}, pre: &subjectRows{issuer: issuer, subject: u.SSOSub}}
		if authInitVal != "" {
			stx.meta.add("meta", "initialized", authInitVal)
		}
		if authVals[0] != nil {
			stx.pre.dir = authVals[0:8]
		}
		if authVals[8] != nil {
			stx.pre.account = authVals[8:24]
		}
		snap, err := readAdmissionSnapshot(stx, issuer, u, mailboxID)
		if err != nil {
			return err
		}
		if restoreHold {
			return ErrNativeRestoreHold
		}
		a := snap.acct
		if !snap.acctOK || a.Owner != (mailbox.Owner{Issuer: u.NativeMailboxIssuer, Subject: u.SSOSub, Mailbox: u.ID}) || a.Source != u.NativeMailboxSource || a.StateRoot != rootMeta.absStateRoot {
			return ErrNativeProvisioning
		}
		if !boxFound || box != a.Owner || boxStatus != "active" || boxLimits != a.Limits || namespace == "" || refGen == "" {
			return mailbox.ErrPreparation
		}
		if !scopeFound || scopeStatus != "active" || mailSource != a.Source || mailbox.MailSource(box, namespace) != a.Source {
			return mailbox.ErrPreparation
		}
		if snap.role == users.RoleAdmin && !a.LegacyMixedUse {
			return ErrNativeAdministrator
		}
		domains, err := decodeNativeDomainSetCached(domainsBody)
		domain := AddressDomain(a.Address)
		if _, configured := domains.Domains[domain]; err != nil || domains.Issuer != issuer || !configured {
			return ErrNativeProvisioning
		}
		address, err := nativePrimary(*snap.dir.Resource, domain, u.OrgID != "")
		if err != nil || address != a.Address || a.Revision > snap.dir.Revision {
			return ErrNativeProvisioning
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if admitAfterValidationHook != nil {
			admitAfterValidationHook()
		}
		if err := pgdialect.RollbackAndReset(ctx, c); err != nil {
			return err
		}
		open = false
		admitted = a
		return nil
	})
	if err != nil {
		return NativeAssignment{}, err
	}
	return admitted, nil
}
