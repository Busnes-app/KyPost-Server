package state

// The masked and disposable addresses of a hosted account (docs/API.md), one row each. Until
// MoveMaskedAddresses has run for an account its sealed settings hold them; afterwards these
// rows count and the settings' list is only what an older release would go back to. All writes
// come under the account's settings lock (config.LockUserSettings).

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// metaMaskedMoved is set in the transaction that moved the account's masked addresses here.
const metaMaskedMoved = "masked_addresses_moved"

// errNoMaskedTable: this database keeps masked addresses in the settings.
var errNoMaskedTable = errors.New("state: masked addresses need the shared layout")

func init() { config.SetMaskedTable(maskedTable) }

// maskedNeverMoved has the accounts this process found without a mark, so that settings which
// don't name the table cost a look into it only once. Only an older release takes the name out
// again, and it never runs beside this one (docs/OPERATIONS.md), so not while this map lives.
var maskedNeverMoved sync.Map

// maskedTable is config.LoadUserSettings' reader. Settings that don't name the table although
// the mark is there were rewritten by an older release: until the two lists are merged
// (MoveMaskedAddresses), mail sees what the merge will give.
func maskedTable(ctx context.Context, userID string, kept []config.MaskedAddress, named bool) ([]config.MaskedAddress, error) {
	path := filepath.Join(config.UserDir(config.StateDir(), userID), "state.db")
	if !named {
		if _, never := maskedNeverMoved.Load(path); never {
			return kept, nil
		}
	}
	org, id, shared, err := dbbackend.Tenant(ctx, path)
	if !named && errors.Is(err, dbbackend.ErrNotFound) {
		return kept, nil // no organization yet or any more, so no rows either
	}
	if err != nil {
		return nil, err
	}
	if !shared {
		if named {
			return nil, errNoMaskedTable
		}
		return kept, nil
	}
	// Not OpenShared, whose check of the scope's status is one more round trip on each message.
	s := &Store{shared: &dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: id}}
	rows, err := s.maskedRows(ctx)
	switch {
	case err != nil:
		return nil, err
	case !rows.moved: // or stopped between the settings' word and the rows
		if !named {
			maskedNeverMoved.Store(path, nil)
		}
		return kept, nil
	case named:
		return rows.list, nil
	}
	for i, m := range rows.list {
		if k := slices.IndexFunc(kept, func(o config.MaskedAddress) bool { return o.Address == m.Address }); k < 0 {
			kept = append(kept, m)
		} else if kept[k].State != "deleted" && (m.State == "deleted" || m.State == "paused" && rows.changed[i] > 0) {
			kept[k].State = m.State // as in MoveMaskedAddresses
		}
	}
	return kept, nil
}

// maskedRows are an account's rows as stored: notes sealed, changed 0 for one as it was moved.
type maskedRows struct {
	list    []config.MaskedAddress
	notes   [][]byte
	changed []int64
	moved   bool
}

// MaskedAddresses returns the account's masked addresses with their notes, oldest first. moved
// is false while its settings still hold them.
func (s *Store) MaskedAddresses(ctx context.Context) (list []config.MaskedAddress, moved bool, err error) {
	if s.shared == nil {
		return nil, false, errNoMaskedTable
	}
	rows, err := s.maskedRows(ctx)
	list = rows.list
	for i, sealed := range rows.notes {
		if len(sealed) == 0 || err != nil {
			continue
		}
		var note []byte
		note, err = vol.OpenOrg(ctx, config.StateDir(), "", "", s.org(), s.maskedNoteAAD(list[i].Address), sealed)
		list[i].Note = string(note)
	}
	if err != nil {
		return nil, false, err
	}
	return list, rows.moved, nil
}

// maskedRows reads the mark and the rows with one query, so both are of one moment.
func (s *Store) maskedRows(ctx context.Context) (out maskedRows, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT a.address, a.note, a.state, a.created_at, a.expires_at, a.changed_at
 FROM kypost_user_state.scope_meta AS m
 LEFT JOIN kypost_user_state.masked_addresses AS a ON a.org_id = m.org_id AND a.scope_id = m.scope_id
 WHERE m.org_id = $1 AND m.scope_id = $2 AND m.key = $3 ORDER BY a.created_at, a.address`, s.org(), s.sid(), metaMaskedMoved)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var address, state *string
			var note []byte
			var created, expires, changed *int64
			if err := rows.Scan(&address, &note, &state, &created, &expires, &changed); err != nil {
				return err
			}
			out.moved = true
			if address != nil { // the mark alone: moved, and none
				out.list = append(out.list, config.MaskedAddress{Address: *address, State: *state, CreatedAt: *created, ExpiresAt: *expires})
				out.notes, out.changed = append(out.notes, note), append(out.changed, *changed)
			}
		}
		return rows.Err()
	})
	return out, err
}

// MoveMaskedAddresses makes the table count for this account: list, its settings' own, and the
// mark in one transaction. Repeating it is safe. When the mark is there already, an older
// release wrote the settings since, so list is newer: its rows win, but nothing deleted in
// either comes back, an address paused here after the move stays paused, and addresses only the
// table has stay.
func (s *Store) MoveMaskedAddresses(ctx context.Context, list []config.MaskedAddress) error {
	if s.shared == nil {
		return errNoMaskedTable
	}
	maskedNeverMoved.Delete(filepath.Join(config.UserDir(config.StateDir(), s.sid()), "state.db"))
	notes, err := s.sealMaskedNotes(ctx, list)
	if err != nil {
		return err
	}
	return s.stx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		mark, err := pgMeta{ctx, tx, s}.get(metaMaskedMoved)
		if err != nil {
			return err
		}
		now, changed := time.Now().Unix(), int64(0)
		if mark != "" {
			changed = now
		}
		for i, m := range list {
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.masked_addresses AS a
 (org_id, scope_id, address, note, state, created_at, expires_at, changed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
 ON CONFLICT (org_id, scope_id, address) DO UPDATE SET note = excluded.note, changed_at = excluded.changed_at,
 state = CASE WHEN excluded.state <> 'deleted' AND (a.state = 'deleted' OR a.state = 'paused' AND a.changed_at > 0)
 THEN a.state ELSE excluded.state END`,
				s.org(), s.sid(), m.Address, notes[i], m.State, m.CreatedAt, m.ExpiresAt, changed); err != nil {
				return err
			}
		}
		if mark != "" {
			return nil
		}
		return pgMeta{ctx, tx, s}.set(metaMaskedMoved, time.Unix(now, 0).UTC().Format(time.RFC3339))
	})
}

// SaveMaskedAddresses writes what differs between before, the list as loaded, and after, in one
// transaction. It refuses (vol.ErrStale) and writes nothing when a row it would change is no
// longer as before had it.
func (s *Store) SaveMaskedAddresses(ctx context.Context, before, after []config.MaskedAddress) error {
	if s.shared == nil {
		return errNoMaskedTable
	}
	find := func(list []config.MaskedAddress, address string) int {
		return slices.IndexFunc(list, func(m config.MaskedAddress) bool { return m.Address == address })
	}
	var added, changed, removed []config.MaskedAddress
	was := map[string]string{}
	for _, m := range before {
		was[m.Address] = m.State
		if find(after, m.Address) < 0 {
			removed = append(removed, m)
		}
	}
	for _, m := range after {
		if i := find(before, m.Address); i < 0 {
			added = append(added, m)
		} else if before[i] != m {
			changed = append(changed, m)
		}
	}
	if len(added)+len(changed)+len(removed) == 0 {
		return nil
	}
	// Before the transaction: the key is read on another connection.
	addedNotes, err := s.sealMaskedNotes(ctx, added)
	if err != nil {
		return err
	}
	changedNotes, err := s.sealMaskedNotes(ctx, changed)
	if err != nil {
		return err
	}
	return s.stx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		one := func(q string, args ...any) error {
			tag, err := tx.Exec(ctx, q, append([]any{s.org(), s.sid()}, args...)...)
			if err == nil && tag.RowsAffected() != 1 {
				err = vol.ErrStale
			}
			return err
		}
		now := time.Now().Unix()
		for _, m := range removed {
			if err := one(`DELETE FROM kypost_user_state.masked_addresses WHERE org_id = $1 AND scope_id = $2 AND address = $3 AND state = $4`,
				m.Address, m.State); err != nil {
				return err
			}
		}
		for i, m := range changed {
			if err := one(`UPDATE kypost_user_state.masked_addresses SET note = $3, state = $4, changed_at = $5
 WHERE org_id = $1 AND scope_id = $2 AND address = $6 AND state = $7`, changedNotes[i], m.State, now, m.Address, was[m.Address]); err != nil {
				return err
			}
		}
		for i, m := range added {
			if err := one(`INSERT INTO kypost_user_state.masked_addresses
 (org_id, scope_id, address, note, state, created_at, expires_at, changed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
				m.Address, addedNotes[i], m.State, m.CreatedAt, m.ExpiresAt, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// sealMaskedNotes seals each note under the organization's key, as the settings document that
// held it is. That key exists: the settings were written first.
func (s *Store) sealMaskedNotes(ctx context.Context, list []config.MaskedAddress) ([][]byte, error) {
	out := make([][]byte, len(list))
	for i, m := range list {
		if out[i] = []byte{}; m.Note == "" {
			continue
		}
		var err error
		if out[i], err = vol.SealOrg(ctx, config.StateDir(), "", "", s.org(), s.maskedNoteAAD(m.Address), []byte(m.Note)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// maskedNoteAAD binds a note to its account and address.
func (s *Store) maskedNoteAAD(address string) []byte {
	b, _ := json.Marshal([]string{"kypost:masked-note:1", s.org(), s.sid(), address})
	return b
}
