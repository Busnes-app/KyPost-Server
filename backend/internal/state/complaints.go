package state

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
)

type ComplaintOutcome uint8

const (
	ComplaintTransient ComplaintOutcome = iota
	ComplaintSuccess
	ComplaintPermanent
	complaintKeyUnavailable // local, repairable failure; no request reached the peer
)

type ComplaintSender func(context.Context, string, Complaint) ComplaintOutcome

type Complaint struct {
	Delivery  string `json:"deliveryId"`
	Recipient string `json:"recipient"`
	Alias     string `json:"complaintAliasId"`
}

func (c Complaint) valid() bool {
	_, err := hex.DecodeString(c.Alias)
	return err == nil && len(c.Alias) == 32 && strings.ToLower(c.Alias) == c.Alias && receipt.ValidDeliveryID(c.Delivery) && c.Recipient != ""
}

func applyComplaint(ctx context.Context, tx *sql.Tx, cell string, c Complaint, now int64) (DirectDelivery, error) {
	var empty DirectDelivery
	if cell == "" || !c.valid() {
		return empty, ErrDirectFeedback
	}
	id := "direct:" + c.Delivery
	if dbbackend.Postgres() {
		if err := pgdialect.LockWriteKey(ctx, tx, pgdialect.SESMessage.Key(id)); err != nil {
			return empty, err
		}
	}
	d, err := directDelivery(ctx, tx, c.Delivery)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, ErrDirectFeedback
	}
	if err != nil {
		return empty, err
	}
	if d.Recipient != c.Recipient || d.At <= now-sesWindow {
		return empty, ErrDirectFeedback
	}
	if err = lockSESAccount(ctx, tx, d.UserID); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE ses_messages SET recipients=1 WHERE message_id=?", id); err != nil {
		return empty, err
	}
	_, err = recordPrincipalEvent(ctx, tx, "krotri:"+c.Delivery, d.UserID, id, SESComplaint, d.Recipient, cell+":"+c.Alias, now)
	return d, err
}

func (s *Store) ReceiveComplaint(ctx context.Context, cell string, c Complaint) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now, err := reportNow(ctx, tx)
	if err != nil {
		return err
	}
	d, err := applyComplaint(ctx, tx, cell, c, now.Unix())
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_, _, err = s.EvaluateSESPause(ctx, d.UserID, d.OrgID, now.Unix())
	return err
}

type complaintClaim struct {
	Cell, Actor, Nonce, Intent, Dest, Token, Ciphertext string
	Created                                             int64
	Attempts                                            int
}
type complaintInput struct {
	Dest string
	Complaint
}

// Keys are independently provisioned, never derived from a permanent seed.
// Keep the previous epoch until every claim has reached its 29-day cutoff.
func (c complaintClaim) key(dir string) ([]byte, []byte, error) {
	id := strconv.FormatInt(c.Created/(30*86400), 10)
	raw, err := os.ReadFile(filepath.Join(dir, "complaints", "intent_input.key"))
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	var keys map[string]string
	if err = json.Unmarshal(raw, &keys); err != nil {
		return nil, nil, err
	}
	key, err := base64.StdEncoding.DecodeString(keys[id])
	if err != nil || len(key) != 32 {
		return nil, nil, errors.New("missing complaint epoch key")
	}
	aad, err := json.Marshal([]string{"kypost-krotri-input-v1", id, c.Cell, c.Intent, c.Actor, c.Nonce})
	return key, aad, err
}

func (c complaintClaim) seal(dir string, input Complaint) (string, error) {
	key, aad, err := c.key(dir)
	if err != nil {
		return "", err
	}
	defer clear(key)
	raw, err := json.Marshal(complaintInput{c.Dest, input})
	if err != nil {
		return "", err
	}
	enc, err := cryptutil.SealAssociated(raw, key, aad)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(enc)
	if len(b) > 1024 {
		return "", ErrDirectFeedback
	}
	return string(b), err
}

func (c complaintClaim) open(dir string) (Complaint, ComplaintOutcome) {
	var input complaintInput
	var enc cryptutil.EncryptedPayload
	if len(c.Ciphertext) > 1024 || json.Unmarshal([]byte(c.Ciphertext), &enc) != nil {
		return Complaint{}, ComplaintPermanent
	}
	key, aad, err := c.key(dir)
	if err != nil {
		// A keyring mount or epoch provisioning outage can be repaired.
		return Complaint{}, complaintKeyUnavailable
	}
	defer clear(key)
	b, err := cryptutil.OpenAssociated(enc, key, aad)
	if err != nil || json.Unmarshal(b, &input) != nil || input.Dest != c.Dest || !input.valid() {
		return Complaint{}, ComplaintPermanent
	}
	return input.Complaint, ComplaintSuccess
}

func (s *Store) queueComplaint(ctx context.Context, tx *sql.Tx, r ReportRequest, intent string, p receipt.Payload, now int64) (string, DirectDelivery, error) {
	var d DirectDelivery
	schema, _, err := dbbackend.SchemaName(filepath.Join(s.baseDir, "volumes.db"))
	if err != nil {
		return "", d, err
	}
	c := Complaint{Delivery: p.DeliveryID, Recipient: p.Recipient}
	err = tx.QueryRowContext(ctx, `UPDATE `+dbbackend.QuoteIdent(schema)+`.accounts SET complaint_alias_id=coalesce(complaint_alias_id,?) WHERE id=? RETURNING complaint_alias_id`, randomReportID(), r.Actor).Scan(&c.Alias)
	if err != nil {
		return "", d, err
	}
	if p.SourceCell == r.Cell {
		if d, err = applyComplaint(ctx, tx, r.Cell, c, now); err != nil {
			return "", d, err
		}
		_, err = tx.ExecContext(ctx, "UPDATE spam_report_intents SET krotri_state='done' WHERE intent_id=?", intent)
		return "done", d, err
	}
	claim := complaintClaim{Cell: r.Cell, Actor: r.Actor, Nonce: r.Nonce, Intent: intent, Dest: p.SourceCell, Created: now}
	ciphertext, err := claim.seal(r.SecretDir, c)
	if err != nil {
		return "", d, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE spam_report_intents SET krotri_state='in_flight',krotri_dest_cell=?,
 krotri_input_ciphertext=?,krotri_created_at=?,krotri_next_attempt_at=? WHERE intent_id=?`, p.SourceCell, ciphertext, now, now, intent)
	return "in_flight", d, err
}

func (s *Store) ComplaintPeer(ctx context.Context, pin string) (string, error) {
	var cell string
	err := s.db.QueryRowContext(ctx, "SELECT cell FROM peer_complaint_pins WHERE spki=?", pin).Scan(&cell)
	return cell, err
}
func (s *Store) ComplaintEndpoint(ctx context.Context, cell string) (string, error) {
	var endpoint string
	err := s.db.QueryRowContext(ctx, "SELECT endpoint FROM peer_complaint_pins WHERE cell=?", cell).Scan(&endpoint)
	return endpoint, err
}

const complaintCutoff = 29 * 86400

func (s *Store) claimComplaints(ctx context.Context, enabled bool) ([]complaintClaim, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = reportLock(ctx, tx, false, "kypost-krotri-dispatch"); err != nil {
		return nil, err
	}
	clock, err := reportNow(ctx, tx)
	if err != nil {
		return nil, err
	}
	now := clock.Unix()
	if _, err = tx.ExecContext(ctx, "DELETE FROM krotri_inflight_leases WHERE lease_until<=?", now); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE spam_report_intents SET krotri_state='expired_undelivered',krotri_input_ciphertext=NULL,krotri_claim_token=NULL,krotri_lease_until=NULL
 WHERE krotri_state='in_flight' AND krotri_created_at<=? AND coalesce(krotri_lease_until,0)<=?`, now-complaintCutoff, now)
	if err != nil {
		return nil, err
	}
	expired, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if !enabled {
		if err = tx.Commit(); err == nil && expired > 0 {
			slog.Error("cell complaints expired undelivered", "count", expired)
		}
		return nil, err
	}
	q := `SELECT cell_id,actor_account_id,nonce,intent_id,krotri_dest_cell,coalesce(krotri_input_ciphertext,''),krotri_created_at,krotri_attempts
 FROM spam_report_intents i WHERE krotri_state='in_flight' AND krotri_next_attempt_at<=? AND coalesce(krotri_lease_until,0)<=?
 AND NOT EXISTS(SELECT 1 FROM krotri_dest_circuits c WHERE c.dest_cell=i.krotri_dest_cell AND (open_until>? OR half_open_probe_until>?))
 AND (SELECT count(*) FROM krotri_inflight_leases l WHERE l.dest_cell=i.krotri_dest_cell)<4
 ORDER BY krotri_next_attempt_at LIMIT 20`
	if dbbackend.Postgres() {
		q += " FOR UPDATE SKIP LOCKED"
	}
	rows, err := tx.QueryContext(ctx, q, now, now, now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var due, claims []complaintClaim
	for rows.Next() {
		var c complaintClaim
		if err = rows.Scan(&c.Cell, &c.Actor, &c.Nonce, &c.Intent, &c.Dest, &c.Ciphertext, &c.Created, &c.Attempts); err != nil {
			return nil, err
		}
		due = append(due, c)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range due {
		var total, dest int
		if err = tx.QueryRowContext(ctx, "SELECT count(*),count(CASE WHEN dest_cell=? THEN 1 END) FROM krotri_inflight_leases", c.Dest).Scan(&total, &dest); err != nil {
			return nil, err
		}
		if total >= 8 {
			break
		}
		if dest >= 4 {
			continue
		}
		c.Token = randomReportID()
		if _, err = tx.ExecContext(ctx, "INSERT INTO krotri_dest_circuits(dest_cell) VALUES(?) ON CONFLICT DO NOTHING", c.Dest); err != nil {
			return nil, err
		}
		var failures int
		var probe int64
		if err = tx.QueryRowContext(ctx, "SELECT consecutive_failures,coalesce(half_open_probe_until,0) FROM krotri_dest_circuits WHERE dest_cell=?", c.Dest).Scan(&failures, &probe); err != nil {
			return nil, err
		}
		if failures >= 5 {
			if probe > now {
				continue
			}
			if _, err = tx.ExecContext(ctx, "UPDATE krotri_dest_circuits SET half_open_probe_token=?,half_open_probe_until=? WHERE dest_cell=?", c.Token, now+60, c.Dest); err != nil {
				return nil, err
			}
		}
		if _, err = tx.ExecContext(ctx, "UPDATE spam_report_intents SET krotri_claim_token=?,krotri_lease_until=? WHERE intent_id=?", c.Token, now+60, c.Intent); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO krotri_inflight_leases VALUES(?,?,?,?)", c.Token, c.Dest, now+60, c.Intent); err != nil {
			return nil, err
		}
		claims = append(claims, c)
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if expired > 0 {
		slog.Error("cell complaints expired undelivered", "count", expired)
	}
	return claims, nil
}

func (s *Store) finishComplaint(ctx context.Context, c complaintClaim, outcome ComplaintOutcome) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = reportLock(ctx, tx, false, "kypost-krotri-dispatch"); err != nil {
		return err
	}
	clock, err := reportNow(ctx, tx)
	if err != nil {
		return err
	}
	now := clock.Unix()
	where := " WHERE intent_id=? AND krotri_claim_token=? AND krotri_lease_until>unixepoch()"
	if dbbackend.Postgres() {
		where = " WHERE intent_id=? AND krotri_claim_token=? AND krotri_lease_until>extract(epoch from clock_timestamp())"
	}
	var res sql.Result
	if outcome == ComplaintSuccess || outcome == ComplaintPermanent {
		terminal := "done"
		if outcome == ComplaintPermanent {
			terminal = "expired_undelivered"
		}
		res, err = tx.ExecContext(ctx, "UPDATE spam_report_intents SET krotri_state=?,krotri_input_ciphertext=NULL,krotri_claim_token=NULL,krotri_lease_until=NULL,krotri_next_attempt_at=NULL"+where, terminal, c.Intent, c.Token)
	} else {
		delay := 60 + rand.Int64N(min(int64(3600), 60<<min(c.Attempts, 6))-59)
		res, err = tx.ExecContext(ctx, "UPDATE spam_report_intents SET krotri_attempts=krotri_attempts+1,krotri_next_attempt_at=?,krotri_claim_token=NULL,krotri_lease_until=NULL"+where, now+delay, c.Intent, c.Token)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM krotri_inflight_leases WHERE token=?", c.Token); err != nil {
		return err
	}
	switch outcome {
	case ComplaintPermanent, complaintKeyUnavailable:
		// Release only our own probe. Invalid input says nothing about peer health.
		_, err = tx.ExecContext(ctx, `UPDATE krotri_dest_circuits SET half_open_probe_token=NULL,half_open_probe_until=NULL
  WHERE dest_cell=? AND half_open_probe_token=?`, c.Dest, c.Token)
	case ComplaintSuccess:
		_, err = tx.ExecContext(ctx, `UPDATE krotri_dest_circuits SET consecutive_failures=0,open_until=0,half_open_probe_token=NULL,half_open_probe_until=NULL
  WHERE dest_cell=? AND (half_open_probe_token IS NULL OR half_open_probe_token=?)`, c.Dest, c.Token)
	default:
		_, err = tx.ExecContext(ctx, `UPDATE krotri_dest_circuits SET consecutive_failures=consecutive_failures+1,
  open_until=CASE WHEN consecutive_failures>=4 THEN ? ELSE open_until END,half_open_probe_token=NULL,half_open_probe_until=NULL
  WHERE dest_cell=? AND (half_open_probe_token IS NULL OR half_open_probe_token=?)`, now+300, c.Dest, c.Token)
	}
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	switch outcome {
	case ComplaintPermanent:
		slog.Error("cell complaint permanently undeliverable")
	case complaintKeyUnavailable:
		slog.Error("cell complaint deferred until epoch key is available")
	}
	return nil
}

func (s *Store) DispatchComplaints(ctx context.Context, dir string, send ComplaintSender) error {
	deadline := time.Now().Add(40 * time.Second)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	claims, err := s.claimComplaints(ctx, send != nil)
	if err != nil {
		return err
	}
	done := make(chan error, len(claims))
	for _, claim := range claims {
		go func() {
			input, outcome := claim.open(dir)
			if outcome == ComplaintSuccess {
				// Leave time for fenced completion even if the peer times out.
				wire, stop := context.WithDeadline(ctx, deadline.Add(-5*time.Second))
				outcome = ComplaintTransient
				if wire.Err() == nil {
					outcome = send(wire, claim.Dest, input)
				}
				stop()
			}
			done <- s.finishComplaint(ctx, claim, outcome)
		}()
	}
	for range claims {
		err = errors.Join(err, <-done)
	}
	return err
}
