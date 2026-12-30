package ingress

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// CloudflarePilotGateway is the local one-message pickup namespace.
const CloudflarePilotGateway = "cloudflare-worker"

const mailBlocksSchema = `
CREATE TABLE IF NOT EXISTS mail_blocks (org TEXT NOT NULL, account TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('address','domain')), value TEXT NOT NULL,
  PRIMARY KEY(org,account,id), UNIQUE(org,account,kind,value));
CREATE TABLE IF NOT EXISTS mail_block_days (org TEXT NOT NULL, account TEXT NOT NULL, day BIGINT NOT NULL, count BIGINT NOT NULL, PRIMARY KEY(org,account,day));
CREATE INDEX IF NOT EXISTS mail_block_days_expiry ON mail_block_days(day);
CREATE TABLE IF NOT EXISTS mail_block_rcpts (gateway TEXT NOT NULL, id TEXT NOT NULL, recipient TEXT NOT NULL, PRIMARY KEY(gateway,id,recipient),
  FOREIGN KEY(gateway,id) REFERENCES deliveries(gateway,id) ON DELETE CASCADE);`

func migrateMailBlocks(db openingDB, pg bool) error {
	var n int
	if err := db.QueryRow(pick(pg,
		"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mail_block_rcpts'",
		"SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='mail_block_rcpts'")).Scan(&n); err != nil || n == 1 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(mailBlocksSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// MailBlockScope is derived from an admitted identity, not an input selector.
// An empty account means the org list, and an empty org the single install.
type MailBlockScope struct{ Org, Account string }

func (s MailBlockScope) valid() bool { return s.Org != "" || s.Account != "" }

type MailBlock struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type MailBlockDay struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}

var ErrMailBlockNotFound = errors.New("sender block not found")
var ErrMailBlockExists = errors.New("sender block already exists")

func listMailBlocks(ctx context.Context, tx *sql.Tx, scope MailBlockScope) ([]MailBlock, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,kind,value FROM mail_blocks WHERE org=? AND account=? ORDER BY kind,value`, scope.Org, scope.Account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blocks := []MailBlock{}
	for rows.Next() {
		var b MailBlock
		if err := rows.Scan(&b.ID, &b.Kind, &b.Value); err != nil {
			return nil, err
		}
		value, err := NormalizeMailBlock(b.Kind, b.Value)
		if err != nil || b.Value != value {
			return nil, ErrBlockInvalid
		}
		blocks = append(blocks, b)
	}
	return blocks, rows.Err()
}

func (s *Store) MailBlocks(ctx context.Context, scope MailBlockScope) ([]MailBlock, []MailBlockDay, error) {
	if !scope.valid() {
		return nil, nil, ErrBlockInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	blocks, err := listMailBlocks(ctx, tx, scope)
	if err != nil || scope.Account == "" {
		return blocks, nil, err
	}
	var today int64
	if err := tx.QueryRowContext(ctx, "SELECT unixepoch()/86400").Scan(&today); err != nil {
		return nil, nil, err
	}
	const days = 30
	first := today - days + 1
	buckets := make([]MailBlockDay, days)
	for i := range buckets {
		buckets[i].Date = time.Unix((first+int64(i))*86400, 0).UTC().Format(time.DateOnly)
	}
	rows, err := tx.QueryContext(ctx, "SELECT day,count FROM mail_block_days WHERE org=? AND account=? AND day BETWEEN ? AND ?", scope.Org, scope.Account, first, today)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var day, n int64
		if err := rows.Scan(&day, &n); err != nil {
			return nil, nil, err
		}
		buckets[day-first].Count = n
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return blocks, buckets, nil
}

func (s *Store) PutMailBlock(ctx context.Context, scope MailBlockScope, kind, value string) (MailBlock, error) {
	value, err := NormalizeMailBlock(kind, value)
	if err != nil || !scope.valid() {
		return MailBlock{}, ErrBlockInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MailBlock{}, err
	}
	defer func() { _ = tx.Rollback() }()
	block, err := putMailBlock(ctx, tx, scope, kind, value)
	if err != nil {
		return MailBlock{}, err
	}
	return block, tx.Commit()
}

func putMailBlock(ctx context.Context, tx *sql.Tx, scope MailBlockScope, kind, value string) (MailBlock, error) {
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM mail_blocks WHERE org=? AND account=?", scope.Org, scope.Account).Scan(&n); err != nil {
		return MailBlock{}, err
	}
	limit := 500
	if scope.Account == "" {
		limit = 2000
	}
	if n >= limit {
		return MailBlock{}, ErrBlockFull
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])
	res, err := tx.ExecContext(ctx, `INSERT INTO mail_blocks(org,account,id,kind,value) VALUES(?,?,?,?,?) ON CONFLICT(org,account,kind,value) DO NOTHING`, scope.Org, scope.Account, id, kind, value)
	if err != nil {
		return MailBlock{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return MailBlock{}, err
	} else if n != 1 {
		return MailBlock{}, ErrMailBlockExists
	}
	return MailBlock{ID: id, Kind: kind, Value: value}, nil
}

type mailBlockExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Store) RemoveMailBlock(ctx context.Context, scope MailBlockScope, id string) error {
	return removeMailBlock(ctx, s.db, scope, id)
}

func removeMailBlock(ctx context.Context, db mailBlockExecutor, scope MailBlockScope, id string) error {
	if !scope.valid() {
		return ErrBlockInvalid
	}
	if len(id) != 32 {
		return ErrMailBlockNotFound
	}
	res, err := db.ExecContext(ctx, `DELETE FROM mail_blocks WHERE org=? AND account=? AND id=?`, scope.Org, scope.Account, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrMailBlockNotFound
	}
	return nil
}

// BlockedMailboxes reads the union of the admitted account and org scopes.
// Callers supply no account for a shared mailbox.
func (s *Store) BlockedMailboxes(ctx context.Context, scopes map[string]MailBlockScope, sender string, raw []byte) (map[string]MailBlockScope, error) {
	var matches map[senderMatch]bool
	tx, err := s.db.BeginTx(pgdialect.ReadsOnly(ctx), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	type decision struct{ match, needsHeader bool }
	read := map[MailBlockScope]decision{}
	blocked := map[string]MailBlockScope{}
	for id, scope := range scopes {
		needsHeader := false
		for _, scope := range [...]MailBlockScope{scope, {Org: scope.Org}} {
			if !scope.valid() {
				continue
			}
			d, ok := read[scope]
			if !ok {
				list, err := listMailBlocks(ctx, tx, scope)
				if err != nil {
					return nil, err
				}
				if matches == nil && len(list) > 0 {
					matches = senderMatches(sender, raw)
				}
				for _, b := range list {
					d.match = d.match || matches[senderMatch{b.Kind, b.Value}]
				}
				d.needsHeader = raw == nil && len(list) > 0
				read[scope] = d
			}
			needsHeader = needsHeader || d.needsHeader
			if d.match {
				blocked[id] = scopes[id]
			}
		}
		if _, found := blocked[id]; !found && needsHeader {
			return nil, errors.New("original From unavailable for block check; keep this delivery in quarantine")
		}
	}
	return blocked, nil
}

// RecordMailBlockDrop records one personal/org sender-block drop outside the ingress
// delivery queue (used by same-cell native-to-native local delivery).
func (s *Store) RecordMailBlockDrop(ctx context.Context, scope MailBlockScope) error {
	if scope.Account == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var today int64
	if err := tx.QueryRowContext(ctx, "SELECT unixepoch()/86400").Scan(&today); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail_block_days WHERE day<?`, today-29); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO mail_block_days(org,account,day,count) VALUES(?,?,?,1)
		ON CONFLICT(org,account,day) DO UPDATE SET count=mail_block_days.count+1`, scope.Org, scope.Account, today); err != nil {
		return err
	}
	return tx.Commit()
}

func blockReplayToken(digest, address string) string {
	sum := sha256.Sum256([]byte(digest + "\x00" + address))
	return "#" + hex.EncodeToString(sum[:])
}

func (t tombstone) matchesSender(sender string) bool {
	return t.sender == sender || t.sender == blockReplayToken(t.digest, sender)
}

func (t tombstone) matchesRecipient(recipient string) bool {
	return slices.Contains(t.recipients, recipient) || slices.Contains(t.recipients, blockReplayToken(t.digest, recipient))
}

func settleMailBlocks(ctx context.Context, tx *sql.Tx, gateway, id, digest string, bindings []Binding, drops map[string]MailBlockScope) error {
	for _, b := range bindings {
		if _, found := drops[b.Mailbox]; !found {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mail_block_rcpts(gateway,id,recipient) VALUES(?,?,?)`, gateway, id, blockReplayToken(digest, b.Address)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM bindings WHERE gateway=? AND id=? AND address=?`, gateway, id, b.Address); err != nil {
			return err
		}
	}
	var today int64
	if err := tx.QueryRowContext(ctx, "SELECT unixepoch()/86400").Scan(&today); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail_block_days WHERE day<?`, today-29); err != nil {
		return err
	}
	for idMailbox, scope := range drops {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sealed WHERE gateway=? AND id=? AND mailbox=?`, gateway, id, idMailbox); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM copy_receipts WHERE gateway=? AND id=? AND mailbox=?`, gateway, id, idMailbox); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM delivery_orgs WHERE gateway=? AND id=? AND mailbox=?`, gateway, id, idMailbox); err != nil {
			return err
		}
		if scope.Account != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO mail_block_days(org,account,day,count) VALUES(?,?,?,1)
				ON CONFLICT(org,account,day) DO UPDATE SET count=mail_block_days.count+1`, scope.Org, scope.Account, today); err != nil {
				return err
			}
		}
	}
	return nil
}

// PurgeMailBlockScope erases an org's entire scope or a single immutable account. The shared
// layout's audit is not in it: only a signed erasure deletes there (sys_purge_audits).
func (s *Store) PurgeMailBlockScope(ctx context.Context, scope MailBlockScope) error {
	if !scope.valid() {
		return ErrBlockInvalid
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
	for _, table := range []string{"mail_blocks", "mail_block_days", "org_block_requests", "org_block_audit"} {
		if shared && table == "org_block_audit" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE org=? AND (account=? OR ?='')", scope.Org, scope.Account, scope.Account); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MailBlockRows checks that erasure removed policy settings and their counts.
func (s *Store) MailBlockRows(ctx context.Context, scope MailBlockScope) (int, error) {
	if !scope.valid() {
		return 0, ErrBlockInvalid
	}
	const scopeFilter = ` WHERE org=? AND (account=? OR ?='')`
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM mail_blocks`+scopeFilter+`)+(SELECT count(*) FROM mail_block_days`+scopeFilter+`)`+
		`+(SELECT count(*) FROM org_block_requests`+scopeFilter+`)+(SELECT count(*) FROM org_block_audit`+scopeFilter+`)`,
		scope.Org, scope.Account, scope.Account, scope.Org, scope.Account, scope.Account,
		scope.Org, scope.Account, scope.Account, scope.Org, scope.Account, scope.Account).Scan(&n)
	return n, err
}

// PruneMailBlockDays also runs when no new message is blocked.
func (s *Store) PruneMailBlockDays(ctx context.Context) error {
	now := time.Now().Unix()
	if now-s.prunedBlocksAt.Load() < int64(time.Hour/time.Second) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail_block_days WHERE day<unixepoch()/86400-29`); err != nil {
		return err
	}
	if err := pruneOrgBlockRequests(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.prunedBlocksAt.Store(now)
	return nil
}
