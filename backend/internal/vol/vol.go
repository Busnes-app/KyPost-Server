// Package vol is the multi-host volume seam (docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md,
// "The documents table"): one interface over a store's files, chosen once at open. File is
// today's fsutil calls; Table is volumes.db's documents table, selected by table mode.
package vol

import (
	"context"
	"errors"
	"math"
	"strings"
	"unicode/utf8"
)

// Vol reads and writes documents by root-relative, slash-separated path. A revision is the
// one a Read returned; 0 means absent. Read of an absent document is fs.ErrNotExist.
type Vol interface {
	Read(ctx context.Context, path string) (body []byte, rev int64, err error)
	// Write stores body if the document is still at rev and returns its new revision.
	Write(ctx context.Context, path string, body []byte, rev int64) (int64, error)
	// Remove deletes the document if it is still at rev (> 0).
	Remove(ctx context.Context, path string, rev int64) error
	// List returns every document path under the directory prefix, sorted.
	List(ctx context.Context, prefix string) ([]string, error)
}

// Bounds. The owner approved 64 MiB for table documents on 2026-11-23.
// Offline migration must refuse larger files; ordinary file stores keep their limits.
const (
	MaxPath    = 512
	MaxBody    = 64 << 20
	maxRetries = 5
)

var (
	// ErrPath is a path the boundary refuses: absolute, empty, an empty, "." or ".."
	// segment, a NUL or backslash, invalid UTF-8, or over MaxPath bytes.
	ErrPath = errors.New("vol: invalid document path")
	// ErrTooLarge is a body over MaxBody, or over the limit of a Document.ReadWithin.
	ErrTooLarge = errors.New("vol: document too large")
	// ErrStale is a write whose revision is no longer the document's.
	ErrStale = errors.New("vol: stale revision")
	// ErrBusy is Update giving up after maxRetries stale writes; callers answer 503.
	ErrBusy = errors.New("vol: document busy, retry later")

	errNegative = errors.New("vol: negative revision")
)

// CheckPath validates a document path before any I/O. Errors never repeat the path, which
// carries user and mailbox IDs.
func CheckPath(p string) error {
	if p == "" || len(p) > MaxPath || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\\") {
		return ErrPath
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrPath
		}
	}
	return nil
}

func checkWrite(path string, body []byte, rev int64) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if len(body) > MaxBody {
		return ErrTooLarge
	}
	if rev < 0 {
		return errNegative
	}
	return nil
}

// headBytes is how much of a file over the caller's limit is read all the same.
const headBytes = 4 << 10

type readLimitKey struct{}

// readLimit is the largest body the caller of a Read wants (Document.ReadWithin).
func readLimit(ctx context.Context) int64 {
	if limit, ok := ctx.Value(readLimitKey{}).(int64); ok {
		return limit
	}
	return math.MaxInt64
}

// storedLimit is the largest stored form of a body of limit bytes: a sealed one is base64
// inside a small envelope.
func storedLimit(limit int64) int64 {
	if limit > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return limit + limit/3 + 1<<10
}
