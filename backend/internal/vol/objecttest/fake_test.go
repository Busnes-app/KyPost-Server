package objecttest

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"testing"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func TestFailedProbeCleanupLeavesDeleteMarker(t *testing.T) {
	const cell = "cell-a"
	f := &fake{t: t, versioned: true, keys: map[string][]fakeVersion{}}
	c := newFakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && !r.URL.Query().Has("versions") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.ServeHTTP(w, r)
	}))
	o, err := vol.NewObject(c, vol.DefaultAppPrefix, []string{cell}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := o.Probe(ctx); err == nil || errors.Is(err, vol.ErrUnversioned) {
		t.Fatalf("probe should fail reading back the object: %v", err)
	}
	page, err := c.ListObjectVersions(ctx, vol.DefaultAppPrefix+"/cells/"+cell+"/probe/", s3.VersionCursor{})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("want a marker and the original probe version, got %+v (%v)", page.Objects, err)
	}
	for _, v := range page.Objects {
		if v.IsLatest != v.DeleteMarker {
			t.Fatalf("unexpected probe version: %+v", v)
		}
	}
}

func TestPurgeRefusesListOutsidePrefix(t *testing.T) {
	const cell = "cell-a"
	f := &fake{t: t, versioned: true, keys: map[string][]fakeVersion{}}
	foreign := vol.BodyPrefix(vol.DefaultAppPrefix, cell, "other-org", "mailbox") + "body"
	c := newFakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Has("list-type") {
			_ = xml.NewEncoder(w).Encode(struct {
				XMLName     xml.Name `xml:"ListBucketResult"`
				IsTruncated bool
				Contents    fakeEntry
			}{Contents: fakeEntry{Key: foreign, Size: new(int64)}})
			return
		}
		f.ServeHTTP(w, r)
	}))
	o, err := vol.NewObject(c, vol.DefaultAppPrefix, []string{cell}, Key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := o.Write(ctx, foreign, []byte("neighbour"), 0); err != nil {
		t.Fatal(err)
	}
	if err := o.RemoveAll(ctx, o.BodyPrefix(cell, "purged-org")); err == nil {
		t.Errorf("want a cross-prefix refusal, got %v", err)
	}
	if body, _, err := o.Read(ctx, foreign); string(body) != "neighbour" || err != nil {
		t.Fatalf("purge touched a different org's body: %v", err)
	}
}
