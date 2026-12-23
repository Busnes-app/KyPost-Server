package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// watchedBucket is a bucket that can refuse every write, runs onPut during a write, and
// answers 403 for a denied path. As its own client's transport it holds reads until want are
// in flight together, or until their time limit ends, and records the most at once. It counts
// on the client's side: there a read that is tried again has left before the next one starts.
type watchedBucket struct {
	mu             sync.Mutex
	objects        map[string][]byte
	refuse         bool
	onPut          func()
	onGet          func()
	http           http.RoundTripper
	want           int
	reading, peak  int
	asked          map[string]bool // paths
	dead           bool            // breaks every read off
	denied         map[string]bool
	together       chan struct{}
	togetherClosed bool
}

func (b *watchedBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		refuse, onPut := b.refuse, b.onPut
		if !refuse {
			b.objects[r.URL.Path] = body
		}
		b.mu.Unlock()
		if onPut != nil {
			onPut()
		}
		if refuse {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("ETag", `"x"`)
		w.Header().Set("X-Amz-Version-Id", "1")
		return
	}
	b.mu.Lock()
	body, ok := b.objects[r.URL.Path]
	denied := b.denied[r.URL.Path]
	b.mu.Unlock()
	if denied {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func (b *watchedBucket) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet {
		return b.http.RoundTrip(r)
	}
	b.mu.Lock()
	b.reading++
	b.asked[r.URL.Path] = true
	dead, onGet := b.dead, b.onGet
	b.peak = max(b.peak, b.reading)
	if b.reading == b.want && !b.togetherClosed {
		close(b.together)
		b.togetherClosed = true
	}
	wait := b.together
	b.mu.Unlock()
	if onGet != nil {
		onGet()
	}
	defer func() {
		b.mu.Lock()
		b.reading--
		b.mu.Unlock()
	}()
	select {
	case <-wait:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	if dead {
		return nil, io.ErrUnexpectedEOF
	}
	time.Sleep(20 * time.Millisecond) // long enough for one read too many to show in peak
	return b.http.RoundTrip(r)
}

// watch starts counting reads afresh; the first ones wait until want are in flight together.
func (b *watchedBucket) watch(want int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.want, b.peak, b.asked, b.together, b.togetherClosed = want, 0, map[string]bool{}, make(chan struct{}), false
}

func (b *watchedBucket) set(refuse bool, onPut func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refuse, b.onPut = refuse, onPut
}

// watchedBodies installs a watchedBucket at the lowest threshold a hosted install accepts.
func watchedBodies(t *testing.T) *watchedBucket {
	t.Helper()
	b := &watchedBucket{objects: map[string][]byte{}, want: 2, asked: map[string]bool{}, together: make(chan struct{})}
	srv := httptest.NewTLSServer(b)
	t.Cleanup(srv.Close)
	client := srv.Client()
	b.http, client.Transport = client.Transport, b
	c, err := s3.New(s3.Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: client})
	must(t, err)
	o, err := vol.NewObject(c, vol.DefaultAppPrefix, []string{"cell-a"}, objecttest.Key)
	must(t, err)
	SetObjectBodies(func(Owner) (*vol.Object, BodyScope, error) { return o, BodyScope{Cell: "cell-a", Org: bodyOrg}, nil })
	SetObjectThreshold(8 << 10)
	t.Cleanup(func() { SetObjectBodies(nil); SetObjectThreshold(0) })
	return b
}

func inRow(t *testing.T, s *Store, id int64) bool {
	t.Helper()
	var n int64
	must(t, s.db.QueryRow("SELECT length(raw) FROM messages WHERE id=?", id).Scan(&n))
	return n > 0
}

// At the lowest threshold sealed mail, plain mail and a queued message's Sent copy all go to
// the bucket, the Sent copy sealed. While it refuses writes nothing is stored and nothing is lost: the store
// refuses, the outbox keeps the copy, and the retry stores it. A body stored
// before the threshold was lowered stays in its row and stays readable.
func TestLowObjectThresholdRefusalLosesNothing(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	b.watchFree()
	installTestSeal(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	plain := sealTestRaw(400) // about 11 KiB: over 8 KiB, far under the default

	SetObjectThreshold(0)
	old, err := s.Append(ctx, "Archive", bytes.NewReader(plain), false)
	must(t, err)
	SetObjectThreshold(8 << 10)

	job := outboxTestJob()
	job.Sent = append(job.Sent, bytes.Repeat([]byte("opaque sent line\r\n"), 600)...)
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))

	stores := map[string]func() (int64, error){
		"sealed": func() (int64, error) { return s.Import(ctx, testReceipt("low"), bytes.NewReader(plain)) },
		"plain":  func() (int64, error) { return s.Append(ctx, "Archive", bytes.NewReader(plain), false) },
		"outbox": func() (int64, error) { return s.FileOutboundSent(ctx, outboxMaster, outboxTestID) },
	}
	count := func() (n int) {
		must(t, s.db.QueryRow("SELECT count(*) FROM messages").Scan(&n))
		return n
	}
	rows := count()
	records, used := usage(t, s)
	b.set(true, nil)
	for name, store := range stores {
		if _, err := store(); err == nil {
			t.Errorf("%s: accepted without its body", name)
		}
	}
	if r, u := usage(t, s); count() != rows || r != records || u != used {
		t.Fatal("a refused body left a row or usage")
	}
	if ok, err := s.HasReceipt(ctx, "maddy", "low"); err != nil || ok {
		t.Fatalf("a refused delivery has a receipt: %v", err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
		t.Fatalf("the Sent copy is no longer owed: %v %v", pending, err)
	}
	b.set(false, nil)
	for name, store := range stores {
		id, err := store()
		if err != nil {
			t.Fatalf("%s: retry: %v", name, err)
		}
		if inRow(t, s, id) {
			t.Errorf("%s: body over the threshold stayed in its row", name)
		}
		folder, want := "Archive", plain
		if name != "plain" { // received mail and the account's own Sent copy
			folder, want = map[string]string{"sealed": "INBOX", "outbox": "Sent"}[name], nil
			assertSealed(t, s, t.TempDir(), folder, id)
		}
		got, err := s.Raw(ctx, folder, id)
		if err != nil || want != nil && !bytes.Equal(got, want) {
			t.Errorf("%s: read back: %v", name, err)
		}
	}
	if got, err := s.Raw(ctx, "Archive", old); err != nil || !inRow(t, s, old) || !bytes.Equal(got, plain) {
		t.Fatalf("body stored before the threshold was lowered: %v", err)
	}
}

// The Sent copy uploads before the transaction that files it: another write to the mailbox
// commits while the bucket is still answering. An encrypted account's copy is sealed before
// that upload, and nothing else of it is uploaded.
func TestSentCopyUploadHoldsNoTransaction(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted %v", encrypted), func(t *testing.T) {
			ctx := context.Background()
			b := watchedBodies(t)
			if encrypted {
				installRealSeal(t)
			}
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			fileableSent(t, s)
			uploads := 0
			var during error
			b.set(false, func() {
				uploads++
				short, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				_, during = s.Append(short, "INBOX", bytes.NewReader(testRaw), false)
			})
			id, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
			if err != nil {
				t.Fatal(err)
			}
			if uploads != 1 || during != nil {
				t.Fatalf("%d uploads; a write during the upload: %v", uploads, during)
			}
			b.set(false, nil)
			b.watchFree()
			stored, err := s.Raw(ctx, "Sent", id)
			must(t, err)
			if inRow(t, s, id) || bytes.Contains(stored, []byte("opaque sent line")) == encrypted {
				t.Fatalf("in its row %v; readable %v", inRow(t, s, id), bytes.Contains(stored, []byte("opaque sent line")))
			}
		})
	}
}

// fileableSent queues a job whose Sent copy goes to the bucket and accepts its delivery.
func fileableSent(t *testing.T, s *Store) OutboundJob {
	t.Helper()
	ctx := context.Background()
	job := outboxTestJob()
	job.Sent = append(job.Sent, bytes.Repeat([]byte("opaque sent line\r\n"), 600)...)
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	return job
}

// The room a sealed copy grows into is judged before its upload. When another write takes
// it meanwhile, filing refuses, leaves no row and no upload, and files once there is room.
func TestSentCopyNeverOverfillsAfterItsUpload(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	installRealSeal(t)
	limits := Limits{MessageBytes: 128 << 10, PayloadBytes: 140 << 10, Records: 1000}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	job := fileableSent(t, s)
	// As if only the plain size had been free when it was queued.
	_, err := s.db.Exec("UPDATE outbox SET sent_bytes=?", len(job.Sent))
	must(t, err)
	var taken int64
	b.set(false, func() {
		b.set(false, nil)
		_, used := usage(t, s)
		filler := append([]byte("Subject: filler\r\n\r\n"), bytes.Repeat([]byte("x"), 1<<20)...)
		taken, err = s.Append(ctx, "INBOX", bytes.NewReader(filler[:limits.PayloadBytes-int64(used)]), false)
		must(t, err)
	})
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrCapacity) {
		t.Fatalf("filed into room another write had taken: %v", err)
	}
	if _, used := usage(t, s); int64(used) > limits.PayloadBytes {
		t.Fatalf("%d bytes used of %d", used, limits.PayloadBytes)
	}
	if list, err := s.List(ctx, "Sent", 0, 10); err != nil || len(list) != 0 {
		t.Fatalf("a refused copy left %d rows (%v)", len(list), err)
	}
	must(t, s.Delete(ctx, "INBOX", taken))
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); err != nil {
		t.Fatalf("with room again: %v", err)
	}
}

// Every read of many bodies has more than one object read in flight, and never over four.
func TestManyBodiesReadTogether(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	const n = 10
	var uids []int
	for i := range n {
		id, err := s.Append(ctx, "INBOX", strings.NewReader(fmt.Sprintf("From: a%d@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\nX-Mark: m%d\r\n\r\nneedle%d %s", i, i, i, strings.Repeat("filler ", 1500))), false)
		must(t, err)
		if inRow(t, s, id) {
			t.Fatal("body under the threshold")
		}
		uids = append(uids, int(id))
	}
	_, err := s.db.Exec("UPDATE messages SET seen=0")
	must(t, err)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	for name, read := range map[string]func() (int, error){
		"bodies": func() (int, error) {
			got, err := c.GetMessageBodies(ctx, "INBOX", append(uids, uids[0], 1<<30))
			for i, uid := range uids {
				if !strings.Contains(got[uid].Body, fmt.Sprintf("needle%d ", i)) {
					return 0, fmt.Errorf("message %d has another body", uid)
				}
			}
			return len(got), err
		},
		"headers": func() (int, error) {
			got, err := c.FetchHeaderFields(ctx, "INBOX", uids, "X-Mark")
			for i, uid := range uids {
				if len(got[uid]) != 1 || got[uid][0] != fmt.Sprintf("X-Mark: m%d", i) {
					return 0, fmt.Errorf("message %d: %q", uid, got[uid])
				}
			}
			return len(got), err
		},
		"unread": func() (int, error) { got, _, err := c.ListUnreadInbox(ctx, ""); return len(got), err },
		"search": func() (int, error) {
			got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 50, 0)
			return len(got), err
		},
	} {
		b.watch(2)
		if got, err := read(); err != nil || got != n {
			t.Errorf("%s: %d of %d messages: %v", name, got, n, err)
		}
		if b.peak < 2 || b.peak > 4 {
			t.Errorf("%s: %d object reads at once, want 2 to 4", name, b.peak)
		}
	}
}
