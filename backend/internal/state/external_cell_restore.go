package state

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

const externalCellRestoreKey = "external_cell_restore_until"

func externalCellRestoreUntil(q queryer) (int64, error) {
	raw, err := metaString(q, externalCellRestoreKey)
	if err != nil || raw == "" {
		return 0, err
	}
	until, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || until <= 0 {
		return 0, errors.New("outside sending restore fence damaged")
	}
	return until, nil
}

// A snapshot cannot account for deliveries made after it was taken.
func FenceRestoredExternalCellBudget(stateDir string) (err error) {
	path, err := filepath.Abs(filepath.Join(stateDir, "state.db"))
	if err != nil {
		return err
	}
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("outside sending restore state is not a regular database")
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	mode, err := metaString(db, MetaTenancyMode)
	if err != nil || mode == "" || mode == "single" {
		return err
	}
	if mode != "multi" {
		return errors.New("outside sending restore tenancy is unknown")
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	prior, err := externalCellRestoreUntil(tx)
	if err != nil {
		return err
	}
	until := max(prior, time.Now().Add(24*time.Hour).Unix())
	if err := setMeta(tx, externalCellRestoreKey, strconv.FormatInt(until, 10)); err != nil {
		return err
	}
	return tx.Commit()
}
