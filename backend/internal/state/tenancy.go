package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The multi-tenant install record (tenancy design K1) in the root meta table. A single-tenant
// install never has it: no record means single.
const (
	MetaTenancyMode = "tenancy_mode"
	MetaStaffOrgID  = "staff_org_id"
	// MetaHostedCardDAVCeilingEpoch records the Unix timestamp (UTC seconds) when
	// hosted CardDAV expiry enforcement was first activated on this install, so
	// legacy carddav-auth.json files without expiresAt anchor their 90-day grace
	// period to the upgrade rather than first request time.
	MetaHostedCardDAVCeilingEpoch = "hosted_carddav_ceiling_epoch"
)

// EnsureHostedCardDAVCeilingEpoch persists now (UTC Unix seconds) once via
// INSERT ... ON CONFLICT DO NOTHING if absent, and returns the immutable stored
// epoch. Single-tenant installs never call this.
func (s *Store) EnsureHostedCardDAVCeilingEpoch(ctx context.Context, now time.Time) (time.Time, error) {
	sec := now.UTC().Unix()
	if sec <= 0 {
		return time.Time{}, errors.New("state: invalid CardDAV ceiling epoch")
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING`,
		MetaHostedCardDAVCeilingEpoch, strconv.FormatInt(sec, 10),
	); err != nil {
		return time.Time{}, err
	}
	epoch, ok, err := s.HostedCardDAVCeilingEpoch(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, errors.New("state: CardDAV ceiling epoch missing after insert")
	}
	return epoch, nil
}

// HostedCardDAVCeilingEpoch returns the persisted hosted CardDAV ceiling epoch.
// Returns (zero, false, nil) when absent; malformed or non-positive values fail closed.
func (s *Store) HostedCardDAVCeilingEpoch(ctx context.Context) (time.Time, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, MetaHostedCardDAVCeilingEpoch).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || parsed <= 0 {
		return time.Time{}, false, fmt.Errorf("state: invalid %s value %q", MetaHostedCardDAVCeilingEpoch, raw)
	}
	return time.Unix(parsed, 0).UTC(), true, nil
}

// TenancyRecord returns the recorded mode and staff org, "" when absent.
func (s *Store) TenancyRecord() (mode, staffOrg string, err error) {
	if mode, err = metaString(s.db, MetaTenancyMode); err == nil {
		staffOrg, err = metaString(s.db, MetaStaffOrgID)
	}
	return mode, staffOrg, err
}

// RecordTenancy writes the record in one transaction, refusing to replace either key, so a
// record is only ever written whole and once.
func (s *Store) RecordTenancy(mode, staffOrg string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, kv := range [][2]string{{MetaTenancyMode, mode}, {MetaStaffOrgID, staffOrg}} {
		if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)`, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return tx.Commit()
}
