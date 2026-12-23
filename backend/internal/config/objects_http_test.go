package config

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// Sixteen parallel reads keep their connections for the next sixteen, each on its own.
func TestObjectHTTPKeepsConnections(t *testing.T) {
	var opened atomic.Int32
	arrived := make(chan struct{}, 16)
	release := make(chan struct{}, 32) // never blocks when a request fails
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("%s: a stalled read would hold up every other", r.Proto)
		}
		arrived <- struct{}{}
		<-release
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := objectHTTP()
	// Only the trusted root changes: what the client offers the server stays its own.
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil { // GODEBUG=http2client=0
		tr.TLSClientConfig = new(tls.Config)
	}
	tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for range 2 {
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				resp, err := c.Get(srv.URL)
				if err != nil {
					t.Error(err)
					arrived <- struct{}{} // do not wait for a request that failed
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			})
		}
		for range 16 {
			<-arrived
		}
		for range 16 {
			release <- struct{}{}
		}
		wg.Wait()
	}
	if n := opened.Load(); n != 16 {
		t.Fatalf("%d connections for two rounds of 16 reads, want 16", n)
	}
}
