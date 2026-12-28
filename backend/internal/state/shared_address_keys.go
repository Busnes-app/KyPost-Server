package state

// The keys of an account's hidden addresses (docs/API.md, "Keys of hidden addresses"). Hosted
// accounts only, so they exist on the shared layout alone: its table is append-only but for
// which record is published, and erased with the scope.

import (
	"bytes"
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// MaxAddressKeys is how many records an account can ever have. Webmail's MAX_ANSWER counts on it.
const MaxAddressKeys = 10_000

var (
	// ErrAddressKeyConflict: the address has a record of this version and secret with other keys.
	ErrAddressKeyConflict = errors.New("state: the address has another key of this version and secret")
	ErrAddressKeyLimit    = errors.New("state: no more address keys for this account")
	ErrAddressKeyRate     = errors.New("state: too many address keys today")
	// ErrNoAddressKeys: this database keeps none.
	ErrNoAddressKeys = errors.New("state: address keys need the shared layout")
)

// AddressKey is one record: the certificates of one address and the ring member (Secret, by
// fingerprint) they were calculated from. Fingerprints are upper-case hex.
type AddressKey struct {
	Seq              int64 // set by the store
	Address, Version string
	Secret           string
	V4, V4Subkey     string
	V6, V6Subkey     string
	V4Certificate    []byte
	V6Certificate    []byte
	Published        bool // set by the store
}

// PublishAddressKey records k, if it isn't yet, and makes it its address's only published key.
// An account gets at most perDay new records in 24 hours. The caller has checked k, and that the
// address belongs to this account.
func (s *Store) PublishAddressKey(ctx context.Context, k AddressKey, perDay int64) error {
	if s.shared == nil {
		return ErrNoAddressKeys
	}
	return s.stx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		have := AddressKey{Address: k.Address, Version: k.Version, Secret: k.Secret}
		err := tx.QueryRow(ctx, `SELECT seq, v4_fp, v4_subkey, v6_fp, v6_subkey, v4_cert, v6_cert, published FROM kypost_user_state.address_keys
 WHERE org_id = $1 AND scope_id = $2 AND address = $3 AND version = $4 AND secret_fp = $5`, s.org(), s.sid(), k.Address, k.Version, k.Secret).
			Scan(&have.Seq, &have.V4, &have.V4Subkey, &have.V6, &have.V6Subkey, &have.V4Certificate, &have.V6Certificate, &have.Published)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			var total, today, last int64
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE created_at > EXTRACT(EPOCH FROM statement_timestamp()) - 86400), COALESCE(max(seq), 0)
 FROM kypost_user_state.address_keys WHERE org_id = $1 AND scope_id = $2`, s.org(), s.sid()).Scan(&total, &today, &last); err != nil {
				return err
			}
			switch {
			case total >= MaxAddressKeys:
				return ErrAddressKeyLimit
			case today >= perDay:
				return ErrAddressKeyRate
			}
			have.Seq = last + 1
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.address_keys
 (org_id, scope_id, seq, address, version, secret_fp, v4_fp, v4_subkey, v6_fp, v6_subkey, v4_cert, v6_cert)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, s.org(), s.sid(), have.Seq, k.Address, k.Version, k.Secret,
				k.V4, k.V4Subkey, k.V6, k.V6Subkey, k.V4Certificate, k.V6Certificate); err != nil {
				return err
			}
		case err != nil:
			return err
		case have.V4 != k.V4 || have.V4Subkey != k.V4Subkey || have.V6 != k.V6 || have.V6Subkey != k.V6Subkey ||
			!bytes.Equal(have.V4Certificate, k.V4Certificate) || !bytes.Equal(have.V6Certificate, k.V6Certificate):
			return ErrAddressKeyConflict
		case have.Published:
			return nil
		}
		// The old one goes first: the index allows one published key at a time.
		if _, err := tx.Exec(ctx, `UPDATE kypost_user_state.address_keys SET published = FALSE
 WHERE org_id = $1 AND scope_id = $2 AND address = $3 AND published`, s.org(), s.sid(), k.Address); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE kypost_user_state.address_keys SET published = TRUE
 WHERE org_id = $1 AND scope_id = $2 AND seq = $3`, s.org(), s.sid(), have.Seq)
		return err
	})
}

// AddressKeys returns up to limit records after the one with number after, oldest first. The
// certificates, some 20 KB a record, are left out unless asked for.
func (s *Store) AddressKeys(ctx context.Context, after int64, limit int, certificates bool) ([]AddressKey, error) {
	if s.shared == nil {
		return nil, nil
	}
	columns := `''::BYTEA, ''::BYTEA`
	if certificates {
		columns = `v4_cert, v6_cert`
	}
	return s.addressKeys(ctx, `SELECT seq, address, version, secret_fp, v4_fp, v4_subkey, v6_fp, v6_subkey, `+columns+`, published
 FROM kypost_user_state.address_keys WHERE org_id = $1 AND scope_id = $2 AND seq > $3 ORDER BY seq LIMIT $4`, after, limit)
}

// PublishedAddressKey is the key senders get for address now; ok is false when it has none.
func (s *Store) PublishedAddressKey(ctx context.Context, address string) (k AddressKey, ok bool, err error) {
	if s.shared == nil {
		return k, false, nil
	}
	keys, err := s.addressKeys(ctx, `SELECT seq, address, version, secret_fp, v4_fp, v4_subkey, v6_fp, v6_subkey, v4_cert, v6_cert, published
 FROM kypost_user_state.address_keys WHERE org_id = $1 AND scope_id = $2 AND address = $3 AND published`, address)
	if err != nil || len(keys) == 0 {
		return k, false, err
	}
	return keys[0], true, nil
}

func (s *Store) addressKeys(ctx context.Context, q string, args ...any) (out []AddressKey, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, q, append([]any{s.org(), s.sid()}, args...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (k AddressKey, err error) {
			return k, r.Scan(&k.Seq, &k.Address, &k.Version, &k.Secret, &k.V4, &k.V4Subkey, &k.V6, &k.V6Subkey, &k.V4Certificate, &k.V6Certificate, &k.Published)
		})
		return err
	})
	return out, err
}

// DeleteAddressKeys removes every record, for an account that deletes its OpenPGP key.
func (s *Store) DeleteAddressKeys(ctx context.Context) error {
	if s.shared == nil {
		return nil
	}
	return s.stx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM kypost_user_state.address_keys WHERE org_id = $1 AND scope_id = $2`, s.org(), s.sid())
		return err
	})
}
