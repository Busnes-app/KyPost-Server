package state

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// This is a conservative cell-wide budget, not proof of a provider's actual IP.
// Dedicated egress per cell or a shared gateway ledger is required for that claim.
var ErrExternalCellBudget = errors.New("outside sending budget is full; the message stays queued and will be retried")

// ErrExternalCellTooLarge refuses a message that could never fit the cell budget.
var ErrExternalCellTooLarge = errors.New("this message has more outside recipients than the cell's daily outside sending budget; send it to fewer outside recipients")

type ExternalCellBudget struct {
	Scope     string `json:"scope"`
	Limit     int    `json:"limit"`
	Used      int    `json:"used"`
	Remaining int    `json:"remaining"`
	Threshold int    `json:"threshold"`
	Available bool   `json:"available"`
	Alert     int    `json:"-"`
	HoldUntil int64  `json:"holdUntil,omitempty"`
}

const externalCellDDL = `CREATE TABLE IF NOT EXISTS external_cell_send_ledger(id TEXT PRIMARY KEY, at BIGINT NOT NULL, recipients BIGINT NOT NULL);
 CREATE INDEX IF NOT EXISTS external_cell_send_at ON external_cell_send_ledger(at);`

// Old ledger entries have no destination classification. Count every recent
// recipient once before any new admission; overcounting is safer than a reset.
const sqliteExternalCellSchema = externalCellDDL + `
 INSERT INTO external_cell_send_ledger(id,at,recipients)
 SELECT 'legacy:'||id,at,recipients FROM send_ledger WHERE recipients>0 AND at>unixepoch()-86400
 AND NOT EXISTS(SELECT 1 FROM meta WHERE key='external_cell_budget_seeded')
 ON CONFLICT(id) DO NOTHING;
 INSERT INTO meta(key,value) SELECT 'external_cell_budget_seeded','1' WHERE EXISTS(SELECT 1 FROM send_ledger) ON CONFLICT(key) DO NOTHING;`
const pgExternalCellSchema = externalCellDDL + `
 INSERT INTO external_cell_send_ledger(id,at,recipients)
 SELECT 'legacy:'||id,at,recipients FROM send_ledger WHERE recipients>0 AND at>CAST(extract(epoch FROM clock_timestamp()) AS bigint)-86400
 AND NOT EXISTS(SELECT 1 FROM meta WHERE key='external_cell_budget_seeded')
 ON CONFLICT(id) DO NOTHING;
 INSERT INTO meta(key,value) SELECT 'external_cell_budget_seeded','1' WHERE EXISTS(SELECT 1 FROM send_ledger) ON CONFLICT(key) DO NOTHING;`

// externalBudget words used against what ordinary mail may use: limit without reserve.
func externalBudget(used, limit, reserve int) ExternalCellBudget {
	limit -= reserve
	b := ExternalCellBudget{Scope: "cell", Used: used, Limit: limit, Remaining: max(limit-used, 0), Available: true}
	if used >= limit {
		b.Threshold = 100
	} else if int64(used)*100 >= int64(limit)*80 {
		b.Threshold = 80
	}
	return b
}

func seedExternalCell(ctx context.Context, tx *sql.Tx, now int64) error {
	seeded, err := metaString(tx, "external_cell_budget_seeded")
	if err != nil {
		return err
	}
	if seeded == "1" {
		return nil
	}
	if seeded != "" {
		return errors.New("outside sending budget initialization damaged")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO external_cell_send_ledger(id,at,recipients) SELECT 'legacy:'||id,at,recipients FROM send_ledger WHERE recipients>0 AND at>? ON CONFLICT(id) DO NOTHING`, now-sendDay); err != nil {
		return err
	}
	return setMeta(tx, "external_cell_budget_seeded", "1")
}

// EnsureExternalCellBudget runs before a new hosted quota charge. Empty stores
// stay empty for copy/restore; first native admission initializes them atomically.
func (s *Store) EnsureExternalCellBudget(ctx context.Context, ordinary time.Time) error {
	if s == nil {
		return errors.New("outside sending budget unavailable")
	}
	seeded, err := metaUint(ctx, s.db, "external_cell_budget_seeded")
	if err != nil {
		return err
	}
	if seeded == 1 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := ordinary.Unix()
	if dbbackend.Postgres() {
		if err := tx.QueryRowContext(ctx, `SELECT CAST(extract(epoch FROM clock_timestamp()) AS bigint)`).Scan(&now); err != nil {
			return err
		}
	}
	if err := seedExternalCell(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SpendExternalCell runs under the existing global writer gate, across orgs
// and replicas. Charge before a durable transport claim; retries retain the
// same immutable delivery ID. A hold changes no outbox attempt or deadline. reserve is the part of
// limit this message must leave alone.
func (s *Store) SpendExternalCell(ctx context.Context, id string, recipients, limit, reserve int, ordinary time.Time) (ExternalCellBudget, error) {
	if s == nil || id == "" || recipients < 0 || limit <= 0 || reserve < 0 || reserve >= limit {
		return ExternalCellBudget{}, errors.New("outside sending budget unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ExternalCellBudget{}, err
	}
	defer func() { _ = tx.Rollback() }()
	now := ordinary.Unix()
	if dbbackend.Postgres() {
		if err := tx.QueryRowContext(ctx, `SELECT CAST(extract(epoch FROM clock_timestamp()) AS bigint)`).Scan(&now); err != nil {
			return ExternalCellBudget{}, err
		}
	}
	until, err := externalCellRestoreUntil(tx)
	if err != nil {
		return ExternalCellBudget{}, err
	}
	if now < until {
		return ExternalCellBudget{Scope: "cell", Limit: limit, HoldUntil: until}, ErrExternalCellBudget
	}
	if err := seedExternalCell(ctx, tx, now); err != nil {
		return ExternalCellBudget{}, err
	}
	// Both ledgers count one day; this pass keeps every other writer out. SweepSES says why a
	// domain's count needs both clocks.
	if _, err := tx.ExecContext(ctx, `DELETE FROM external_cell_send_ledger WHERE at<=?`, now-sendDay); err != nil {
		return ExternalCellBudget{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM domain_send_ledger WHERE at<=?`, min(now, ordinary.Unix())-sendDay); err != nil {
		return ExternalCellBudget{}, err
	}
	var used int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(recipients),0) FROM external_cell_send_ledger`).Scan(&used); err != nil {
		return ExternalCellBudget{}, err
	}
	var prior int
	err = tx.QueryRowContext(ctx, `SELECT recipients FROM external_cell_send_ledger WHERE id=?`, id).Scan(&prior)
	charged := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ExternalCellBudget{}, err
	}
	if charged && prior != recipients {
		return ExternalCellBudget{}, errors.New("outside sending budget delivery changed")
	}
	usedBefore := used
	refused := used > limit || !charged && recipients > limit-reserve-used
	if !charged && !refused && recipients > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO external_cell_send_ledger(id,at,recipients) VALUES(?,?,?)`, id, now, recipients); err != nil {
			return ExternalCellBudget{}, err
		}
		used += recipients
	}
	b := externalBudget(used, limit, reserve)
	previous, err := metaString(tx, "external_cell_budget_alert")
	if err != nil {
		return ExternalCellBudget{}, err
	}
	before := 0
	if previous != "" {
		before, err = strconv.Atoi(previous)
		if err != nil {
			return ExternalCellBudget{}, err
		}
	}
	if before != 0 && before != 80 && before != 100 {
		return ExternalCellBudget{}, errors.New("outside sending budget alert state damaged")
	}
	before = min(before, externalBudget(usedBefore, limit, reserve).Threshold)
	if b.Threshold > before {
		b.Alert = b.Threshold
	}
	if err := setMeta(tx, "external_cell_budget_alert", strconv.Itoa(b.Threshold)); err != nil {
		return ExternalCellBudget{}, err
	}
	if err := tx.Commit(); err != nil {
		return ExternalCellBudget{}, err
	}
	if refused {
		return b, ErrExternalCellBudget
	}
	return b, nil
}

func (s *Store) ExternalCellUsage(ctx context.Context, limit, reserve int, ordinary time.Time) (ExternalCellBudget, error) {
	if s == nil || limit <= 0 || reserve < 0 || reserve >= limit {
		return ExternalCellBudget{}, errors.New("outside sending budget unavailable")
	}
	now, err := s.SendNow(ctx, ordinary)
	if err != nil {
		return ExternalCellBudget{}, err
	}
	until, err := externalCellRestoreUntil(s.db)
	if err != nil {
		return ExternalCellBudget{}, err
	}
	if now.Unix() < until {
		return ExternalCellBudget{Scope: "cell", Limit: limit, HoldUntil: until}, nil
	}
	seeded, err := metaString(s.db, "external_cell_budget_seeded")
	if err != nil {
		return ExternalCellBudget{}, err
	}
	if seeded == "" {
		var rows bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM send_ledger) OR EXISTS(SELECT 1 FROM external_cell_send_ledger)`).Scan(&rows); err != nil {
			return ExternalCellBudget{}, err
		}
		if !rows {
			return externalBudget(0, limit, reserve), nil
		}
	}
	if seeded != "1" {
		return ExternalCellBudget{}, errors.New("outside sending budget not initialized")
	}
	var used int
	if err := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(recipients),0) FROM external_cell_send_ledger WHERE at>?`, now.Unix()-sendDay).Scan(&used); err != nil {
		return ExternalCellBudget{}, err
	}
	return externalBudget(used, limit, reserve), nil
}
