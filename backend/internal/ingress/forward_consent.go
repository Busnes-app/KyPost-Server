package ingress

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

const forwardConsentSchema = `
CREATE TABLE IF NOT EXISTS forward_destinations (
  owner TEXT NOT NULL, id TEXT NOT NULL, address TEXT NOT NULL, authority TEXT NOT NULL,
  revision BIGINT NOT NULL, token_hash TEXT NOT NULL, verify_by BIGINT NOT NULL, verified_until BIGINT NOT NULL,
  PRIMARY KEY(owner,id), UNIQUE(owner,address));
CREATE UNIQUE INDEX IF NOT EXISTS forward_challenge ON forward_destinations(token_hash) WHERE token_hash<>'';
CREATE TABLE IF NOT EXISTS forward_confirmation_admissions (owner TEXT NOT NULL, address_tag TEXT NOT NULL, requested BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS forward_confirmation_expiry ON forward_confirmation_admissions(requested);
CREATE TABLE IF NOT EXISTS forward_settings (
  owner TEXT PRIMARY KEY, destination TEXT NOT NULL, dest_revision BIGINT NOT NULL,
  enabled BIGINT NOT NULL, keep_copy BIGINT NOT NULL, revision BIGINT NOT NULL, changed BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS forward_audit (owner TEXT NOT NULL, destination TEXT NOT NULL, action TEXT NOT NULL, revision BIGINT NOT NULL, changed BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS forward_audit_expiry ON forward_audit(changed);`

var (
	ErrForwardDestination = errors.New("forwarding destination unavailable")
	ErrForwardChallenge   = errors.New("invalid forwarding confirmation")
	ErrForwardRevision    = errors.New("forwarding settings changed")
)

// ForwardConfirmation is passed to a trusted transport only after the hash of
// the token and its admission charge are durable. Never write Token to storage.
type ForwardConfirmation struct {
	DestinationID, Address, Token string
}

// CanonicalForwardAddress accepts one bare mailbox. Preserve local-part case;
// folding it could prove consent to a different mailbox on the remote server.
func CanonicalForwardAddress(address string) (string, error) {
	if len(address) > 254 || strings.ContainsAny(address, "\r\n\x00<>\"()") {
		return "", ErrForwardDestination
	}
	p, err := mail.ParseAddress(address)
	if err != nil || p.Address != address || p.Name != "" {
		return "", ErrForwardDestination
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok || len(local) > 64 || strings.ContainsFunc(local, func(c rune) bool { return c < 33 || c > 126 }) {
		return "", ErrForwardDestination
	}
	canonical, err := NormalizeMailBlock("domain", domain)
	if err != nil || len(local)+1+len(canonical) > 254 {
		return "", ErrForwardDestination
	}
	return local + "@" + canonical, nil
}

func forwardTokenHash(token string) string {
	if len(token) != base64.RawURLEncoding.EncodedLen(32) {
		return ""
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 32 {
		return ""
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

// RequestForwardConfirmation creates or rotates a challenge after the caller
// takes the admitted source and destination authority fence. stamp names that
// exact assignment pair, including the restore generation. An empty id adds a
// destination; otherwise the address must still be the stored address for id.
func (s *Store) RequestForwardConfirmation(ctx context.Context, owner, id, address, stamp string, tagKey []byte) (ForwardConfirmation, error) {
	var out ForwardConfirmation
	address, err := CanonicalForwardAddress(address)
	if err != nil || s.orgOf != nil || !identifier(owner) || !identifier(stamp) || len(tagKey) != 32 {
		return out, ErrForwardDestination
	}
	mac := hmac.New(sha256.New, tagKey)
	_, _ = mac.Write([]byte("kypost:forward-confirmation:1\x00" + strings.ToLower(address)))
	tag := hex.EncodeToString(mac.Sum(nil))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()
	var now int64
	if err := tx.QueryRowContext(ctx, `SELECT unixepoch()`).Scan(&now); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_confirmation_admissions WHERE requested<=?`, now-86400); err != nil {
		return out, err
	}
	var install, member, destination int
	if err := tx.QueryRowContext(ctx, `SELECT count(*),count(CASE WHEN owner=? THEN 1 END),count(CASE WHEN address_tag=? THEN 1 END) FROM forward_confirmation_admissions`, owner, tag).Scan(&install, &member, &destination); err != nil {
		return out, err
	}
	if install >= 60 || member >= 3 || destination >= 3 {
		return out, ErrCapacity
	}
	var entropy [32]byte
	_, _ = rand.Read(entropy[:])
	token := base64.RawURLEncoding.EncodeToString(entropy[:])
	hash := forwardTokenHash(token)
	var revision int64
	action := "request"
	if id == "" {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM forward_destinations WHERE owner=?`, owner).Scan(&n); err != nil {
			return out, err
		}
		if n >= 3 {
			return out, ErrCapacity
		}
		id = rand.Text()
		err = tx.QueryRowContext(ctx, `INSERT INTO forward_destinations(owner,id,address,authority,revision,token_hash,verify_by,verified_until)
		  VALUES (?,?,?,?,1,?,?,0) ON CONFLICT(owner,address) DO NOTHING RETURNING revision`, owner, id, address, stamp, hash, now+1800).Scan(&revision)
	} else {
		action = "resend"
		err = tx.QueryRowContext(ctx, `UPDATE forward_destinations SET revision=revision+1,authority=?,token_hash=?,verify_by=?,verified_until=0
		  WHERE owner=? AND id=? AND address=? AND verified_until<=? RETURNING revision`, stamp, hash, now+1800, owner, id, address, now).Scan(&revision)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrForwardDestination
	}
	if err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO forward_confirmation_admissions(owner,address_tag,requested) VALUES (?,?,?)`, owner, tag, now); err != nil {
		return out, err
	}
	if err := forwardAudit(ctx, tx, owner, id, action, revision, now); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return ForwardConfirmation{DestinationID: id, Address: address, Token: token}, nil
}

// ForwardChallenge describes the admitted subject the public confirmation POST
// must recheck under current authority. Looking it up doesn't consume it.
type ForwardChallenge struct {
	Owner, ID, Address, Authority string
	Revision                      int64
}

func (s *Store) ForwardChallenge(ctx context.Context, token string) (ForwardChallenge, error) {
	var c ForwardChallenge
	hash := forwardTokenHash(token)
	if hash == "" || s.orgOf != nil {
		return c, ErrForwardChallenge
	}
	err := s.db.QueryRowContext(ctx, `SELECT owner,id,address,authority,revision FROM forward_destinations
	  WHERE token_hash=? AND verify_by>unixepoch()`, hash).Scan(&c.Owner, &c.ID, &c.Address, &c.Authority, &c.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrForwardChallenge
	}
	return c, err
}

// ConfirmForwardDestination consumes exactly the re-admitted challenge without
// granting a forward. currentAuthority is independently recomputed under the
// authority fence and must still match the recorded assignment/restore stamp.
func (s *Store) ConfirmForwardDestination(ctx context.Context, token string, c ForwardChallenge, currentAuthority string) error {
	hash := forwardTokenHash(token)
	if hash == "" || c.Authority != currentAuthority || currentAuthority == "" || s.orgOf != nil {
		return ErrForwardChallenge
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var now int64
	err = tx.QueryRowContext(ctx, `UPDATE forward_destinations SET token_hash='',verify_by=0,verified_until=unixepoch()+7776000
	  WHERE owner=? AND id=? AND address=? AND authority=? AND revision=? AND token_hash=? AND verify_by>unixepoch()
	  RETURNING unixepoch()`, c.Owner, c.ID, c.Address, currentAuthority, c.Revision, hash).Scan(&now)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrForwardChallenge
	}
	if err != nil {
		return err
	}
	if err := forwardAudit(ctx, tx, c.Owner, c.ID, "confirm", c.Revision, now); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateForwardConsent is the separate revisioned activation or disablement.
// The authenticated handler must require fresh exact-action confirmation and
// acknowledgement for activation, and check policy under the same fence.
func (s *Store) UpdateForwardConsent(ctx context.Context, owner, destination, currentAuthority string, enabled, keepCopy bool, expectedRevision int64) error {
	if s.orgOf != nil || !identifier(owner) || expectedRevision < 0 {
		return ErrForwardDestination
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var current, now, destRevision int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT revision FROM forward_settings WHERE owner=?),0),unixepoch()`, owner).Scan(&current, &now); err != nil {
		return err
	}
	if current != expectedRevision {
		return ErrForwardRevision
	}
	action, active, keep := "disable", 0, 1
	if enabled {
		err := tx.QueryRowContext(ctx, `SELECT revision FROM forward_destinations WHERE owner=? AND id=? AND authority=? AND verified_until>?`, owner, destination, currentAuthority, now).Scan(&destRevision)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForwardDestination
		}
		if err != nil {
			return err
		}
		action, active = "activate", 1
		if !keepCopy {
			keep = 0
		}
	} else {
		destination = ""
	}
	revision := current + 1
	if _, err := tx.ExecContext(ctx, `INSERT INTO forward_settings(owner,destination,dest_revision,enabled,keep_copy,revision,changed)
	  VALUES (?,?,?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET destination=excluded.destination,dest_revision=excluded.dest_revision,
	  enabled=excluded.enabled,keep_copy=excluded.keep_copy,revision=excluded.revision,changed=excluded.changed`,
		owner, destination, destRevision, active, keep, revision, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_jobs WHERE owner=? AND revision>0 AND revision<>?`, owner, revision); err != nil {
		return err
	}
	if err := forwardAudit(ctx, tx, owner, destination, action, revision, now); err != nil {
		return err
	}
	return tx.Commit()
}

type ForwardDestination struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Verified bool   `json:"verified"`
}

type ForwardSettings struct {
	DestinationID string               `json:"destinationId"`
	Enabled       bool                 `json:"enabled"`
	KeepCopy      bool                 `json:"keepCopy"`
	Revision      int64                `json:"revision"`
	Destinations  []ForwardDestination `json:"destinations"`
}

func (s *Store) ForwardSettings(ctx context.Context, owner string) (ForwardSettings, error) {
	out := ForwardSettings{KeepCopy: true, Destinations: []ForwardDestination{}}
	if s.orgOf != nil || !identifier(owner) {
		return out, ErrForwardDestination
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.address,a.verified_until>unixepoch(),
	  COALESCE(f.destination,''),COALESCE(f.enabled,0),COALESCE(f.keep_copy,1),COALESCE(f.revision,0)
	  FROM (SELECT CAST(? AS TEXT) AS owner) u LEFT JOIN forward_settings f ON f.owner=u.owner
	  LEFT JOIN forward_destinations a ON a.owner=u.owner ORDER BY a.id`, owner)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, address sql.NullString
		var verified sql.NullBool
		if err := rows.Scan(&id, &address, &verified, &out.DestinationID, &out.Enabled, &out.KeepCopy, &out.Revision); err != nil {
			return out, err
		}
		if id.Valid {
			out.Destinations = append(out.Destinations, ForwardDestination{ID: id.String, Address: address.String, Verified: verified.Bool})
		}
	}
	return out, rows.Err()
}

func (s *Store) ForwardDestination(ctx context.Context, owner, id string) (string, error) {
	if s.orgOf != nil || !identifier(owner) || !identifier(id) {
		return "", ErrForwardDestination
	}
	var address string
	err := s.db.QueryRowContext(ctx, `SELECT address FROM forward_destinations WHERE owner=? AND id=?`, owner, id).Scan(&address)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrForwardDestination
	}
	return address, err
}

func (s *Store) RemoveForwardDestination(ctx context.Context, owner, id string) error {
	if s.orgOf != nil || !identifier(owner) || !identifier(id) {
		return ErrForwardDestination
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var revision, now int64
	err = tx.QueryRowContext(ctx, `DELETE FROM forward_destinations WHERE owner=? AND id=? RETURNING revision,unixepoch()`, owner, id).Scan(&revision, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrForwardDestination
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE forward_settings SET destination='',dest_revision=0,enabled=0,keep_copy=1,revision=revision+1,changed=?
	  WHERE owner=? AND destination=?`, now, owner, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM forward_jobs WHERE owner=? AND destination=?`, owner, id); err != nil {
		return err
	}
	if err = forwardAudit(ctx, tx, owner, id, "remove", revision, now); err != nil {
		return err
	}
	return tx.Commit()
}

var forwardOwnerTables = [...]string{
	"forward_destinations", "forward_settings", "forward_confirmation_admissions", "forward_audit", "forward_jobs", "forward_attempts", "forward_arrivals", "forward_receipts", "forward_redirect_arrivals", "forward_redirect_grants",
}

// PurgeForwardOwners erases what forwarding holds on owners, except the shared layout's audit:
// only a signed erasure deletes there (sys_purge_audits).
func (s *Store) PurgeForwardOwners(ctx context.Context, owners []string) error {
	if len(owners) == 0 {
		return nil
	}
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, owner := range owners {
		if !identifier(owner) {
			return ErrForwardDestination
		}
		for _, table := range forwardOwnerTables {
			if shared && table == "forward_audit" {
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE owner=?", owner); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) ForwardOwnerRows(ctx context.Context, owners []string) (int, error) {
	var total int
	for _, owner := range owners {
		if !identifier(owner) {
			return 0, ErrForwardDestination
		}
		for _, table := range forwardOwnerTables {
			var n int
			if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE owner=?", owner).Scan(&n); err != nil {
				return 0, err
			}
			total += n
		}
	}
	return total, nil
}

func forwardAudit(ctx context.Context, tx *sql.Tx, owner, destination, action string, revision, now int64) error {
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return err
	}
	if !shared { // there sys_expire_forward_audit does it
		if _, err := tx.ExecContext(ctx, `DELETE FROM forward_audit WHERE changed<=?`, now-90*86400); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO forward_audit(owner,destination,action,revision,changed) VALUES(?,?,?,?,?)`, owner, destination, action, revision, now)
	return err
}
