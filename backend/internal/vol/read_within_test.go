package vol_test

import (
	"bytes"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// A document over the caller's limit isn't loaded, and its revision is known all the same,
// so the next write replaces it. The limit counts the body, not its sealed form.
func TestReadWithin(t *testing.T) {
	const limit = 100 << 10
	run := func(t *testing.T, head int, open func() *vol.Document) {
		t.Helper()
		d := open()
		if _, err := d.ReadWithin(ctx, limit); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("an absent document: %v", err)
		}
		for _, size := range []int{limit, limit + 1, 2 * limit} {
			if err := open().Replace(bytes.Repeat([]byte{'x'}, size)); err != nil {
				t.Fatal(err)
			}
			body, err := d.ReadWithin(ctx, limit)
			if size <= limit {
				if err != nil || len(body) != size {
					t.Fatalf("%d bytes: read %d, %v", size, len(body), err)
				}
				continue
			}
			if !errors.Is(err, vol.ErrTooLarge) || len(body) != head {
				t.Fatalf("%d bytes: read %d, %v", size, len(body), err)
			}
		}
		if body, err := open().Read(); err != nil || len(body) != 2*limit {
			t.Fatalf("a read without a limit: %d bytes, %v", len(body), err)
		}
		if err := d.Write([]byte("small")); err != nil {
			t.Fatalf("the write after a refused read: %v", err)
		}
		if body, err := open().ReadWithin(ctx, limit); err != nil || string(body) != "small" {
			t.Fatalf("read %q, %v", body, err)
		}
	}
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "mailcache.json")
		run(t, 4<<10, func() *vol.Document { return vol.OpenDocument(path) })
	})
	mounted := func(t *testing.T, table vol.Vol, path string) func() *vol.Document {
		t.Helper()
		root := t.TempDir()
		release, err := vol.Mount(root, table)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		return func() *vol.Document { return vol.OpenDocument(filepath.Join(root, path)) }
	}
	table, _, db := twoTables(t, "state")
	t.Run("sealed", func(t *testing.T) { run(t, 0, mounted(t, table, "users/u/mailcache.json")) })
	t.Run("without an owner", func(t *testing.T) { run(t, 0, mounted(t, table, "server/large.json")) })
	t.Run("the owner is checked first", func(t *testing.T) {
		open := mounted(t, table, "users/u-a/mailcache.json")
		if err := open().Replace(bytes.Repeat([]byte{'x'}, 2*limit)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE documents SET owner = 'u-b' WHERE path = 'users/u-a/mailcache.json'`); err != nil {
			t.Fatal(err)
		}
		if _, err := open().ReadWithin(ctx, limit); err == nil || errors.Is(err, vol.ErrTooLarge) {
			t.Fatalf("somebody else's document answered with its size: %v", err)
		}
	})
}
