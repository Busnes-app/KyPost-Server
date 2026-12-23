package vol_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

const orgA, orgB = "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01", "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a02"

func bodyKey(t *testing.T, cell, org, mailbox string) string {
	t.Helper()
	id, err := vol.NewObjectID()
	if err != nil {
		t.Fatal(err)
	}
	return vol.BodyPrefix(vol.DefaultAppPrefix, cell, org, mailbox) + id
}

func rawObject(t *testing.T, c *s3.Client, key string) []byte {
	t.Helper()
	rc, _, err := c.Get(context.Background(), key, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The bucket holds ciphertext only, and the body reads back.
func TestObjectSealsBodies(t *testing.T) {
	cell := objecttest.Cell()
	o, c := objecttest.New(t, cell)
	ctx := context.Background()
	body := bytes.Repeat([]byte("Subject: secret quarterly plan\r\n\r\nattachment bytes "), 4096)
	key := bodyKey(t, cell, orgA, "mb1")
	if _, err := o.Write(ctx, key, body, 0); err != nil {
		t.Fatal(err)
	}
	stored := rawObject(t, c, key)
	if bytes.Contains(stored, []byte("secret quarterly plan")) || bytes.Contains(stored, []byte("attachment bytes")) {
		t.Fatal("the bucket holds plaintext")
	}
	if len(stored) != len(body)+29 {
		t.Fatalf("sealed size %d, want %d", len(stored), len(body)+29)
	}
	got, rev, err := o.Read(ctx, key)
	if err != nil || rev != 1 || !bytes.Equal(got, body) {
		t.Fatalf("read back: rev %d err %v equal %v", rev, err, bytes.Equal(got, body))
	}
	if _, _, err := o.Read(ctx, bodyKey(t, cell, orgA, "mb1")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing object: %v", err)
	}
}

// Ciphertext copied to another org's, mailbox's or cell's key never opens, and neither does
// a tampered or truncated object.
func TestObjectRefusesCopiedOrTamperedCiphertext(t *testing.T) {
	cell, other := objecttest.Cell(), objecttest.Cell()
	o, c := objecttest.New(t, cell, other)
	ctx := context.Background()
	key := bodyKey(t, cell, orgA, "mb1")
	if _, err := o.Write(ctx, key, []byte("Subject: hi\r\n\r\nbody"), 0); err != nil {
		t.Fatal(err)
	}
	sealed := rawObject(t, c, key)
	id := key[strings.LastIndexByte(key, '/')+1:]
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	for name, copy := range map[string]struct {
		key   string
		bytes []byte
	}{
		"other org":     {vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgB, "mb1") + id, sealed},
		"other mailbox": {vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, "mb2") + id, sealed},
		"other cell":    {vol.BodyPrefix(vol.DefaultAppPrefix, other, orgA, "mb1") + id, sealed},
		"tampered":      {bodyKey(t, cell, orgA, "mb1"), tampered},
		"truncated":     {bodyKey(t, cell, orgA, "mb1"), sealed[:len(sealed)-1]},
	} {
		if _, err := c.Put(ctx, copy.key, bytes.NewReader(copy.bytes), int64(len(copy.bytes))); err != nil {
			t.Fatal(err)
		}
		if got, _, err := o.Read(ctx, copy.key); err == nil || got != nil {
			t.Errorf("%s: opened (%q, %v)", name, got, err)
		}
	}
}

// A key in a cell this deployment does not serve is refused before any request.
func TestObjectRefusesOtherCells(t *testing.T) {
	cell := objecttest.Cell()
	o, _ := objecttest.New(t, cell)
	ctx := context.Background()
	foreign := bodyKey(t, objecttest.Cell(), orgA, "mb1")
	if _, err := o.Write(ctx, foreign, []byte("x"), 0); !errors.Is(err, vol.ErrCell) {
		t.Fatalf("write: %v", err)
	}
	if _, _, err := o.Read(ctx, foreign); !errors.Is(err, vol.ErrCell) {
		t.Fatalf("read: %v", err)
	}
	if err := o.Remove(ctx, foreign, 1); !errors.Is(err, vol.ErrCell) {
		t.Fatalf("remove: %v", err)
	}
	if err := o.RemoveAll(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, objecttest.Cell(), orgA)); !errors.Is(err, vol.ErrCell) {
		t.Fatalf("remove all: %v", err)
	}
	for _, bad := range []string{"bodies/" + orgA + "/mb1/x", "kypost/cells/" + cell + "/bodies/" + orgA + "/x", "kypost/cells/" + cell + "/other/" + orgA + "/mb1/x"} {
		if _, err := o.Write(ctx, bad, []byte("x"), 0); !errors.Is(err, vol.ErrPath) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := o.List(ctx, "kypost/cells/"+cell+"/"); !errors.Is(err, vol.ErrPath) {
		t.Fatalf("list outside an org: %v", err)
	}
}

// Writes are at revision 0 only; a write over an existing key (which fresh random keys never
// make) keeps the old bytes as a version of the versioned bucket.
func TestObjectWriteOnce(t *testing.T) {
	cell := objecttest.Cell()
	o, c := objecttest.New(t, cell)
	ctx := context.Background()
	key := bodyKey(t, cell, orgA, "mb1")
	if _, err := o.Write(ctx, key, []byte("z"), 1); !errors.Is(err, vol.ErrWriteOnce) {
		t.Fatalf("overwrite: %v", err)
	}
	for _, b := range []string{"first", "second"} {
		if _, err := o.Write(ctx, key, []byte(b), 0); err != nil {
			t.Fatal(err)
		}
	}
	page, err := c.ListObjectVersions(ctx, key, s3.VersionCursor{})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("versions %v %v", page.Objects, err)
	}
}

// RemoveAll empties a mailbox prefix, then an org prefix, and leaves the neighbours.
func TestObjectRemoveAll(t *testing.T) {
	cell := objecttest.Cell()
	o, _ := objecttest.New(t, cell)
	ctx := context.Background()
	for _, k := range []string{bodyKey(t, cell, orgA, "mb1"), bodyKey(t, cell, orgA, "mb1"), bodyKey(t, cell, orgA, "mb2"), bodyKey(t, cell, orgB, "mb1")} {
		if _, err := o.Write(ctx, k, []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
	}
	count := func(prefix string) int {
		keys, err := o.List(ctx, prefix)
		if err != nil {
			t.Fatal(err)
		}
		return len(keys)
	}
	if n := count(vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA)); n != 3 {
		t.Fatalf("org A holds %d", n)
	}
	if err := o.RemoveAll(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, "mb1")); err != nil {
		t.Fatal(err)
	}
	if count(vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, "mb1")) != 0 || count(vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA, "mb2")) != 1 {
		t.Fatal("mailbox purge")
	}
	if err := o.RemoveAll(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA)); err != nil {
		t.Fatal(err)
	}
	if count(vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA)) != 0 || count(vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgB)) != 1 {
		t.Fatal("org purge")
	}
}

func TestObjectDeleteKeepsOriginalVersion(t *testing.T) {
	for name, newBucket := range map[string]func(*testing.T, string) (*vol.Object, *s3.Client){
		"fake":  func(t *testing.T, cell string) (*vol.Object, *s3.Client) { return objecttest.NewFake(t, true, cell) },
		"minio": func(t *testing.T, cell string) (*vol.Object, *s3.Client) { return objecttest.New(t, cell) },
	} {
		t.Run(name, func(t *testing.T) {
			cell := objecttest.Cell()
			o, c := newBucket(t, cell)
			ctx := context.Background()
			for _, remove := range []func(string) error{
				func(k string) error { return o.Remove(ctx, k, 1) },
				func(string) error { return o.RemoveAll(ctx, o.BodyPrefix(cell, orgA, "mb1")) },
			} {
				key := bodyKey(t, cell, orgA, "mb1")
				if _, err := o.Write(ctx, key, []byte("stored body"), 0); err != nil {
					t.Fatal(err)
				}
				if err := remove(key); err != nil {
					t.Fatal(err)
				}
				if _, _, err := o.Read(ctx, key); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("current read after delete: %v", err)
				}
				assertMarkerAndVersion(t, c, key)
			}
		})
	}
}

func assertMarkerAndVersion(t *testing.T, c *s3.Client, prefix string) {
	t.Helper()
	page, err := c.ListObjectVersions(context.Background(), prefix, s3.VersionCursor{})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("want exactly one marker and one retained version, got %+v (%v)", page.Objects, err)
	}
	if page.Objects[0].DeleteMarker == page.Objects[1].DeleteMarker {
		t.Fatalf("want a marker and a body version, got %+v", page.Objects)
	}
	for _, v := range page.Objects {
		if v.IsLatest != v.DeleteMarker || v.VersionID == "" || v.VersionID == "null" {
			t.Fatalf("unexpected version after delete: %+v", v)
		}
	}
}

// The start probe leaves only a retained version under a marker in the versioned fixture.
// It fails on an unversioned bucket and on wrong credentials.
func TestObjectProbe(t *testing.T) {
	cell := objecttest.Cell()
	o, c := objecttest.New(t, cell)
	if err := o.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertMarkerAndVersion(t, c, vol.DefaultAppPrefix+"/cells/"+cell+"/probe/")
	t.Setenv("KY_TEST_S3_BUCKET", os.Getenv("KY_TEST_S3_PLAIN_BUCKET"))
	plain, _ := objecttest.New(t, cell)
	if err := plain.Probe(context.Background()); !errors.Is(err, vol.ErrUnversioned) {
		t.Fatalf("unversioned bucket: %v", err)
	}
	t.Setenv("KY_TEST_S3_SECRET_KEY", "wrong-secret")
	bad, _ := objecttest.New(t, cell)
	err := bad.Probe(context.Background())
	if err == nil || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatalf("wrong secret: %v", err)
	}
}

// On a provider that ignores If-None-Match (Hetzner, versioned) the probe passes, and an
// unversioned one fails it closed. Runs anywhere.
func TestObjectProbeNeedsVersioningNotConditionalWrites(t *testing.T) {
	versioned, _ := objecttest.NewFake(t, true, "cell-a")
	if err := versioned.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	plain, _ := objecttest.NewFake(t, false, "cell-a")
	if err := plain.Probe(context.Background()); !errors.Is(err, vol.ErrUnversioned) {
		t.Fatal(err)
	}
}

// A thread key is bound to its version, org and mailbox but not to the cell, and needs a
// body path and a version of at least 1.
func TestObjectThreadKey(t *testing.T) {
	ctx := context.Background()
	o, _ := objecttest.NewFake(t, false, "c1")
	o2, _ := objecttest.NewFake(t, false, "c2")
	path := func(cell, org, mailbox string) string {
		return vol.BodyPrefix(vol.DefaultAppPrefix, cell, org, mailbox) + "thread"
	}
	k1, err := o.ThreadKey(ctx, path("c1", orgA, "mb1"), 1)
	if err != nil || len(k1) != 32 {
		t.Fatalf("key %x err %v", k1, err)
	}
	same, err := o2.ThreadKey(ctx, path("c2", orgA, "mb1"), 1)
	if err != nil || !bytes.Equal(same, k1) {
		t.Fatalf("another cell changed the key: %v", err)
	}
	for _, other := range []struct {
		p   string
		ver int
	}{{path("c1", orgA, "mb1"), 2}, {path("c1", orgA, "mb2"), 1}, {path("c1", orgB, "mb1"), 1}} {
		k, err := o.ThreadKey(ctx, other.p, other.ver)
		if err != nil || bytes.Equal(k, k1) {
			t.Fatalf("%s v%d: same key or err %v", other.p, other.ver, err)
		}
	}
	if _, err := o.ThreadKey(ctx, path("c1", orgA, "mb1"), 0); err == nil {
		t.Fatal("version 0 has a key")
	}
	if _, err := o.ThreadKey(ctx, path("c2", orgA, "mb1"), 1); !errors.Is(err, vol.ErrCell) {
		t.Fatalf("another cell's path: %v", err)
	}
}

// The bucket's restore mark never goes down, also when storage carries out a write after a
// later one: a restore between the two would pass for a current database.
func TestALateRestoreMarkLowersNothing(t *testing.T) {
	for name, open := range map[string]func(*testing.T) (*vol.Object, *s3.Client){
		"minio": func(t *testing.T) (*vol.Object, *s3.Client) { return objecttest.New(t, "c1") },
		"fake":  func(t *testing.T) (*vol.Object, *s3.Client) { return objecttest.NewFake(t, true, "c1") },
	} {
		t.Run(name, func(t *testing.T) {
			o, c := open(t)
			ctx := t.Context()
			id, err := vol.NewObjectID()
			if err != nil {
				t.Fatal(err)
			}
			prefix := vol.DefaultAppPrefix + "/restore/" + id + "/"
			is := func(want int64, objects int) {
				t.Helper()
				mark, err := o.RestoreMark(ctx, id)
				page, listErr := c.ListObjects(ctx, prefix, "")
				if err != nil || listErr != nil || mark != want || len(page.Objects) != objects {
					t.Fatalf("mark %d in %d objects, want %d in %d: %v %v", mark, len(page.Objects), want, objects, err, listErr)
				}
			}
			is(0, 0)
			for _, mark := range []int64{999, 1000, 1300, 1300} { // one digit more, and a repeated write
				if err := o.SetRestoreMark(ctx, id, mark); err != nil {
					t.Fatal(err)
				}
				is(mark, 1)
			}
			if _, err := c.Put(ctx, prefix+"1000", strings.NewReader("1000"), 4); err != nil {
				t.Fatal(err)
			}
			is(1300, 2)
			if err := o.SetRestoreMark(ctx, id, 1600); err != nil {
				t.Fatal(err)
			}
			is(1600, 1)
			if other, err := o.RestoreMark(ctx, id+"0"); err != nil || other != 0 {
				t.Fatal("another database's mark:", other, err)
			}
		})
	}
}
