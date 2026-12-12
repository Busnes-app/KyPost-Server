//go:build linux

package mailbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// ConvergeLimits brings a published mailbox to new limits; a crash between
// the database and the preparation file is completed by the next run, and a
// different target after that crash still converges.
func TestConvergeLimitsCrashAndRetarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	owner, old := preparationOwner(), preparationLimits()
	source, err := PrepareAccount(root, owner, "one@example.test", old)
	must(t, err)
	dir := filepath.Join(root, "users", owner.Mailbox)
	raised := Limits{2 << 20, 64 << 20, 1000}
	crash := errors.New("crash")
	convergeStep = func() error { return crash }
	if _, err := ConvergeLimits(ctx, dir, owner, raised); !errors.Is(err, crash) {
		t.Fatalf("crash not reached: %v", err)
	}
	convergeStep = func() error { return nil }
	if _, err := ValidatePreparedAccount(root, owner, "one@example.test", raised); !errors.Is(err, ErrPreparation) {
		t.Fatalf("half-converged mailbox validated: %v", err)
	}
	for _, target := range []Limits{raised, {2 << 20, 128 << 20, 1000}} {
		for want := true; ; want = false {
			wrote, err := ConvergeLimits(ctx, dir, owner, target)
			must(t, err)
			if wrote != want {
				t.Fatalf("%+v: wrote=%v, want %v", target, wrote, want)
			}
			if !want {
				break
			}
		}
		if got, err := ValidatePreparedAccount(root, owner, "one@example.test", target); err != nil || got != source {
			t.Fatalf("converged mailbox refused: %v", err)
		}
		s, err := OpenExisting(filepath.Join(dir, "mailbox"), owner, target, source)
		must(t, err)
		must(t, s.Close())
	}
	foreign := owner
	foreign.Subject = "other"
	if _, err := ConvergeLimits(ctx, dir, foreign, raised); !errors.Is(err, ErrPreparation) {
		t.Fatalf("foreign owner: %v", err)
	}
	if wrote, err := ConvergeLimits(ctx, filepath.Join(root, "users", "never"), Owner{owner.Issuer, owner.Subject, "never"}, raised); wrote || err != nil {
		t.Fatalf("unpublished mailbox: %v %v", wrote, err)
	}
}

// A quota lowered below what a mailbox stores refuses new mail at the quota
// and keeps the mailbox open, readable and its mail deletable.
func TestQuotaRefusesAtLimitAndLoweringKeepsMail(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	msg := "Subject: x\r\n\r\n" + strings.Repeat("x", 100) + "\r\n"
	size := int64(len(msg))
	limits := Limits{MessageBytes: size, PayloadBytes: 2 * size, Records: 100}
	s := openTest(t, dir, testOwner, limits)
	for range 2 {
		if _, err := s.Append(ctx, "INBOX", strings.NewReader(msg), false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Append(ctx, "INBOX", strings.NewReader(msg), false); !errors.Is(err, ErrCapacity) {
		t.Fatalf("at the quota: %v", err)
	}
	u, err := ReadUsage(dir)
	if err != nil || u != (Usage{Bytes: 2 * size, Records: 2}) || u.Fits(limits, 1) || !u.Fits(Limits{size, 3 * size, 100}, size) || u.Fits(Limits{size, 3 * size, 2}, 1) {
		t.Fatalf("usage %+v %v", u, err)
	}
	must(t, s.Close())
	lowered := Limits{MessageBytes: size, PayloadBytes: size, Records: 100}
	db, err := openSQLite(filepath.Join(dir, "mailbox.db"), "mode=rw")
	must(t, err)
	_, err = db.Exec("UPDATE identity SET payload_bytes=?", lowered.PayloadBytes)
	must(t, err)
	must(t, db.Close())
	s = openTest(t, dir, testOwner, lowered)
	defer s.Close()
	page, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(page) != 2 {
		t.Fatalf("over-quota mailbox unreadable: %d %v", len(page), err)
	}
	if _, err := s.Append(ctx, "INBOX", strings.NewReader("Subject: y\r\n\r\ny\r\n"), false); !errors.Is(err, ErrCapacity) {
		t.Fatalf("over quota accepted mail: %v", err)
	}
	must(t, s.Delete(ctx, "INBOX", page[0].ID))
	must(t, s.Delete(ctx, "INBOX", page[1].ID))
	if _, err := s.Append(ctx, "INBOX", strings.NewReader("Subject: y\r\n\r\ny\r\n"), false); err != nil {
		t.Fatalf("freed mailbox refused mail: %v", err)
	}
}

// ReadUsageMany agrees with ReadUsage for every live mailbox on PostgreSQL and omits
// missing, purged or non-mailbox paths so callers fall back and fail closed per mailbox.
func TestReadUsageManyMatchesReadUsage(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dir1 := filepath.Join(root, "users", "u1", "mailbox")
	dir2 := filepath.Join(root, "users", "u2", "mailbox")
	dirPurged := filepath.Join(root, "users", "u3", "mailbox")
	dirMissing := filepath.Join(root, "users", "missing", "mailbox")
	limits := Limits{MessageBytes: 1 << 20, PayloadBytes: 10 << 20, Records: 1000}

	s1 := openTest(t, dir1, Owner{Issuer: "https://id.example", Subject: "s1", Mailbox: "u1"}, limits)
	msg1 := "Subject: one\r\n\r\n" + strings.Repeat("a", 120) + "\r\n"
	_, err := s1.Append(ctx, "INBOX", strings.NewReader(msg1), false)
	must(t, err)
	must(t, s1.Close())

	s2 := openTest(t, dir2, Owner{Issuer: "https://id.example", Subject: "s2", Mailbox: "u2"}, limits)
	msg2 := "Subject: two\r\n\r\n" + strings.Repeat("b", 350) + "\r\n"
	_, err = s2.Append(ctx, "INBOX", strings.NewReader(msg2), false)
	must(t, err)
	_, err = s2.Append(ctx, "Drafts", strings.NewReader(msg1), true)
	must(t, err)
	must(t, s2.Close())

	s3 := openTest(t, dirPurged, Owner{Issuer: "https://id.example", Subject: "s3", Mailbox: "u3"}, limits)
	must(t, s3.Close())
	if dbbackend.Postgres() {
		must(t, dbbackend.TombstoneDir(ctx, filepath.Join(root, "users", "u3")))
	}

	got, err := ReadUsageMany(ctx, []string{dir1, dir2, dir1, dirPurged, dirMissing})
	must(t, err)
	if !dbbackend.Postgres() {
		if got != nil {
			t.Fatalf("SQLite ReadUsageMany = %+v, want nil", got)
		}
		return
	}
	for _, dir := range []string{dir1, dir2} {
		want, err := ReadUsage(dir)
		must(t, err)
		u, ok := got[dir]
		if !ok || u != want {
			t.Fatalf("%s: ReadUsageMany=%+v (ok=%v), ReadUsage=%+v", dir, u, ok, want)
		}
	}
	for _, omitted := range []string{dirPurged, dirMissing} {
		if _, ok := got[omitted]; ok {
			t.Fatalf("omitted path %s unexpectedly returned by ReadUsageMany", omitted)
		}
	}
}

// ReadUsageMany runs each bounded schema batch in its own read-only transaction so
// PostgreSQL relation locks never accumulate past max_locks_per_transaction across large
// multi-org chunks.
func TestReadUsageManyBoundsLocksPerTransaction(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()

	pool, err := dbbackend.Pool("", true)
	must(t, err)
	defer func() { _ = pool.Close() }()
	var rawMaxLocks string
	must(t, pool.QueryRowContext(ctx, `SHOW max_locks_per_transaction`).Scan(&rawMaxLocks))
	maxLocks, err := strconv.Atoi(rawMaxLocks)
	must(t, err)
	if maxLocks <= 0 {
		t.Fatalf("unexpected max_locks_per_transaction=%q", rawMaxLocks)
	}

	// Exceed max_locks_per_transaction in mailbox count alone (>2x in relation locks).
	count := maxLocks + 16
	root := t.TempDir()
	limits := Limits{MessageBytes: 1 << 20, PayloadBytes: 10 << 20, Records: 1000}
	dirs := make([]string, count)
	want := make(map[string]Usage, count)
	for i := range count {
		id := fmt.Sprintf("u%04d", i)
		dir := filepath.Join(root, "users", id, "mailbox")
		s := openTest(t, dir, Owner{Issuer: "https://id.example", Subject: id, Mailbox: id}, limits)
		msg := fmt.Sprintf("Subject: m%d\r\n\r\n%s\r\n", i, strings.Repeat("x", 100+i*3))
		_, err := s.Append(ctx, "INBOX", strings.NewReader(msg), false)
		must(t, err)
		must(t, s.Close())
		dirs[i] = dir
		want[dir] = Usage{Bytes: int64(len(msg)), Records: 1}
	}

	var peakLocks, batches int
	readUsageBatchHook = func(ctx context.Context, tx *sql.Tx) error {
		var locks int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'relation'`).Scan(&locks); err != nil {
			return err
		}
		batches++
		if locks > peakLocks {
			peakLocks = locks
		}
		return nil
	}
	t.Cleanup(func() { readUsageBatchHook = nil })

	got, err := ReadUsageMany(ctx, dirs)
	must(t, err)
	if len(got) != count {
		t.Fatalf("ReadUsageMany returned %d entries, want %d", len(got), count)
	}
	for _, dir := range dirs {
		if got[dir] != want[dir] {
			t.Fatalf("%s: got %+v, want %+v", dir, got[dir], want[dir])
		}
	}
	t.Logf("ReadUsageMany scale: mailboxes=%d batches=%d peak_relation_locks=%d max_locks_per_transaction=%d", count, batches, peakLocks, maxLocks)
	if batches < 2 {
		t.Fatalf("expected multiple batch transactions for %d mailboxes, got %d", count, batches)
	}
	if peakLocks >= maxLocks {
		t.Fatalf("peak relation locks per transaction = %d >= max_locks_per_transaction (%d); locks accumulated across batches", peakLocks, maxLocks)
	}
	if peakLocks >= count {
		t.Fatalf("peak relation locks per transaction = %d >= mailbox count (%d); locks were not released per batch", peakLocks, count)
	}
}
