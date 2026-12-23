package objecttest

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Fake is an in-memory S3 bucket that ignores If-None-Match, as Hetzner Object Storage does on
// a versioned bucket. versioned keeps every PUT as a version and turns a plain DELETE into a
// delete marker; otherwise a PUT replaces and a DELETE removes. The app may not delete versions.
func Fake(t testing.TB, versioned bool) *s3.Client {
	t.Helper()
	return newFakeClient(t, newFake(t, versioned))
}

// FakeServer is the same bucket, "b", for a process that builds its own client.
func FakeServer(t testing.TB, versioned bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(newFake(t, versioned))
	t.Cleanup(srv.Close)
	return srv
}

func newFake(t testing.TB, versioned bool) *fake {
	return &fake{t: t, versioned: versioned, keys: map[string][]fakeVersion{}}
}

func newFakeClient(t testing.TB, handler http.Handler) *s3.Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	c, err := s3.New(s3.Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// NewFake is an Object serving cells over a Fake, with Key as its key source.
func NewFake(t testing.TB, versioned bool, cells ...string) (*vol.Object, *s3.Client) {
	t.Helper()
	c := Fake(t, versioned)
	o, err := vol.NewObject(c, vol.DefaultAppPrefix, cells, Key)
	if err != nil {
		t.Fatal(err)
	}
	return o, c
}

type fakeVersion struct {
	id     string
	body   []byte
	marker bool
}

type fake struct {
	t         testing.TB
	mu        sync.Mutex
	versioned bool
	next      int
	keys      map[string][]fakeVersion // oldest first
}

type fakeEntry struct {
	XMLName   xml.Name
	Key       string
	VersionID string `xml:"VersionId,omitempty"`
	IsLatest  bool   `xml:",omitempty"`
	Size      *int64 `xml:",omitempty"`
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/b"), "/")
	q := r.URL.Query()
	vs := f.keys[key]
	switch {
	case r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		v := fakeVersion{id: "null", body: body}
		if f.versioned {
			f.next++
			v.id = fmt.Sprint(f.next)
			w.Header().Set("X-Amz-Version-Id", v.id)
			f.keys[key] = append(vs, v)
		} else {
			f.keys[key] = []fakeVersion{v}
		}
		w.Header().Set("ETag", `"x"`)
	case (r.Method == http.MethodDelete && q.Has("versionId")) || (r.Method == http.MethodPost && q.Has("delete")):
		f.t.Error("hosted delete must not target versions or use a bulk delete request")
		w.WriteHeader(http.StatusForbidden)
	case r.Method == http.MethodDelete && f.versioned:
		f.next++
		id := fmt.Sprint(f.next)
		f.keys[key] = append(vs, fakeVersion{id: id, marker: true})
		w.Header().Set("X-Amz-Version-Id", id)
		w.Header().Set("X-Amz-Delete-Marker", "true")
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete:
		delete(f.keys, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && key == "":
		f.list(w, q.Get("prefix"), q.Has("versions"))
	case r.Method == http.MethodGet && len(vs) > 0 && !vs[len(vs)-1].marker:
		body := vs[len(vs)-1].body
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// list answers ListObjectsV2 or, with versions, ListObjectVersions (newest first per key).
func (f *fake) list(w http.ResponseWriter, prefix string, versions bool) {
	var keys []string
	for k := range f.keys {
		if strings.HasPrefix(k, prefix) && len(f.keys[k]) > 0 {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var out []fakeEntry
	for _, k := range keys {
		vs := f.keys[k]
		if !versions {
			if latest := vs[len(vs)-1]; !latest.marker {
				size := int64(len(latest.body))
				out = append(out, fakeEntry{XMLName: xml.Name{Local: "Contents"}, Key: k, Size: &size})
			}
			continue
		}
		for i := len(vs) - 1; i >= 0; i-- {
			e := fakeEntry{XMLName: xml.Name{Local: "Version"}, Key: k, VersionID: vs[i].id, IsLatest: i == len(vs)-1}
			if vs[i].marker {
				e.XMLName.Local = "DeleteMarker"
			} else {
				size := int64(len(vs[i].body))
				e.Size = &size
			}
			out = append(out, e)
		}
	}
	root := "ListBucketResult"
	if versions {
		root = "ListVersionsResult"
	}
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName     xml.Name
		IsTruncated bool
		Entries     []fakeEntry
	}{xml.Name{Local: root}, false, out})
}
