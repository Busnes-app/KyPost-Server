package mailcache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// staleDocuments loses every race: each write finds another writer's version.
type staleDocuments struct{ wrote []time.Time }

func (*staleDocuments) Read(context.Context, string) ([]byte, int64, error) {
	return []byte(`{}`), 1, nil
}
func (d *staleDocuments) Write(context.Context, string, []byte, int64) (int64, error) {
	d.wrote = append(d.wrote, time.Now())
	return 0, vol.ErrStale
}
func (*staleDocuments) Remove(context.Context, string, int64) error    { return vol.ErrStale }
func (*staleDocuments) List(context.Context, string) ([]string, error) { return nil, nil }

// A Sync that loses its race waits a little before each further try, and gives up after five.
func TestSyncPausesBetweenTries(t *testing.T) {
	dir := t.TempDir()
	docs := &staleDocuments{}
	release, err := vol.Mount(dir, docs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := s.Sync("INBOX", 1, []Overview{ov(1, "m", "unread")}, 0); !errors.Is(err, vol.ErrBusy) {
		t.Fatal(err)
	}
	if len(docs.wrote) != 5 {
		t.Fatal("tries", len(docs.wrote))
	}
	// Four random pauses: all of them under 1 ms together has odds below one in 10^8.
	if waited := docs.wrote[4].Sub(docs.wrote[0]); waited < time.Millisecond {
		t.Fatal("no pause between the tries", waited)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatal("waited too long", took)
	}
}

// Replicas that sync different folders of one account at once write one document. All of them
// get their answer, and none of the folders is lost.
func TestSyncsOfOneAccountAllLand(t *testing.T) {
	dir := tableDir(t)
	const replicas = 6
	var wg sync.WaitGroup
	errs := make([]error, replicas)
	start := make(chan struct{})
	for i := range replicas {
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			<-start
			_, errs[i] = s.Sync(fmt.Sprint("Folder", i), 1, []Overview{ov(1, "m", "unread")}, 0)
		})
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range replicas {
		if entries, _ := mustSnapshot(t, s, fmt.Sprint("Folder", i), 1); len(entries) != 1 {
			t.Fatal("folder", i, "was lost")
		}
	}
}
