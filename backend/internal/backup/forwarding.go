package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const (
	ingressBackupPath  = "receiving/ingress.db"
	forwardProfileName = "forwarding.json"
)

func snapshotIngress(ctx context.Context, live, scratch string) ([]byte, error) {
	stage, err := os.MkdirTemp(scratch, "ingress-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	dest := filepath.Join(stage, "ingress.db")
	if err := snapshotMailDB(ctx, live, dest); err != nil {
		return nil, err
	}
	f, err := os.Open(dest)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, recoveryclient.MaxCapsuleFileBytes+1))
}

func snapshotMailDB(ctx context.Context, live, dest string) error {
	if err := state.SnapshotDBToFile(ctx, live, dest); err != nil {
		return err
	}
	if filepath.Base(live) == "ingress.db" {
		return fenceIngressSnapshot(ctx, dest)
	}
	return nil
}

// Only call on a private SQLite snapshot, never the live receiving store.
// DELETE journaling and secure_delete keep removed payloads out of the bytes
// sent to the capsule or restic, including free cells and overflow pages.
func fenceIngressSnapshot(ctx context.Context, path string) (err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular ingress snapshot: %s", path)
	}
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	location := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite", location.String()+"?mode=rw&_pragma=journal_mode(DELETE)&_pragma=secure_delete(ON)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fenceSnapshotForwarding(ctx, tx); err != nil {
		return err
	}
	var tables int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='calendar_keys'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 1 {
		if err := ingress.ForgetCalendarKeys(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func fenceSnapshotForwarding(ctx context.Context, tx *sql.Tx) error {
	var tables int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN
		('forward_jobs','forward_arrivals','forward_destinations','forward_settings','forward_attempts')`).Scan(&tables); err != nil || tables == 0 {
		return err
	}
	if tables != 5 {
		return errors.New("incomplete forwarding schema in ingress snapshot")
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('forward_redirect_grants','forward_redirect_arrivals')`).Scan(&tables); err != nil {
		return err
	}
	if tables == 1 {
		return errors.New("incomplete redirect schema in ingress snapshot")
	}
	return fenceForwarding(ctx, tx, tables == 2)
}

// fenceForwarding removes every queued forward and every confirmed target. redirects says
// whether the database has the redirect tables; a capsule can be older.
func fenceForwarding(ctx context.Context, tx *sql.Tx, redirects bool) error {
	stmts := []string{
		`DELETE FROM forward_jobs`,
		`DELETE FROM forward_arrivals`,
		`UPDATE forward_destinations SET token_hash='',verify_by=0,verified_until=0,authority=''
		 WHERE token_hash<>'' OR verify_by<>0 OR verified_until<>0 OR authority<>''`,
		`UPDATE forward_settings SET enabled=0,revision=revision+1,changed=unixepoch() WHERE enabled<>0`,
		`UPDATE forward_attempts SET outcome='uncertain' WHERE outcome='begun'`,
	}
	if redirects {
		stmts = append(stmts, `DELETE FROM forward_redirect_grants`, `DELETE FROM forward_redirect_arrivals`)
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func fenceRestoredForwarding(dir string) error {
	if err := fenceIngressSnapshot(context.Background(), filepath.Join(dir, "state", ingressBackupPath)); err != nil {
		return err
	}
	profile := filepath.Join(dir, "private", forwardProfileName)
	info, err := os.Lstat(profile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("restored forwarding profile is not a regular file")
	}
	if err := os.Remove(profile); err != nil {
		return err
	}
	return fsutil.SyncDir(filepath.Dir(profile))
}
