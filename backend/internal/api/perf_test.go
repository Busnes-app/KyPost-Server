package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func TestNativeMailClientRetentionSeparateFromIMAP(t *testing.T) {
	s := &Server{userMail: map[string]*serverMailEntry{}}

	// Insert 100 native clients (well above the 64 IMAP cap, below 8192 native cap).
	for i := range 100 {
		s.retainMailClient(fmt.Sprintf("native-%d", i), &serverMailEntry{
			client:    &fakeMailClient{},
			updatedAt: "native:src",
			native:    true,
		})
	}
	// Insert 70 IMAP clients (must cap IMAP entries at maxRetainedMailClients = 64).
	for i := range maxRetainedMailClients + 6 {
		s.retainMailClient(fmt.Sprintf("imap-%d", i), &serverMailEntry{
			client:    &fakeMailClient{},
			updatedAt: "imap",
			native:    false,
		})
	}

	nativeCount, imapCount := 0, 0
	for _, e := range s.userMail {
		if e.native {
			nativeCount++
		} else {
			imapCount++
		}
	}
	if nativeCount != 100 {
		t.Fatalf("native clients retained=%d, want 100", nativeCount)
	}
	if imapCount != maxRetainedMailClients {
		t.Fatalf("IMAP clients retained=%d, want %d", imapCount, maxRetainedMailClients)
	}
}

func TestRequestAdmissionCacheScopedToRequest(t *testing.T) {
	ctx1 := withRequestAdmissionCache(context.Background(), http.MethodGet)
	ctx2 := withRequestAdmissionCache(context.Background(), http.MethodGet)

	c1 := requestAdmissionCacheFrom(ctx1)
	if c1 == nil {
		t.Fatal("missing request admission cache on ctx1")
	}
	want := sso.NativeAssignment{Address: "alice@example.test", Source: "native:src"}
	c1.put("u1", "", want, true, time.Now())

	got, native, ok := requestAdmissionCacheFrom(ctx1).get("u1", "")
	if !ok || !native || got.Address != want.Address || got.Source != want.Source {
		t.Fatalf("ctx1 cache miss or mismatch: got=%+v native=%v ok=%v", got, native, ok)
	}
	if _, _, ok := requestAdmissionCacheFrom(ctx2).get("u1", ""); ok {
		t.Fatal("request admission cache leaked across distinct requests")
	}
	if requestAdmissionCacheFrom(context.Background()) != nil {
		t.Fatal("background context unexpectedly carried a request admission cache")
	}
}
