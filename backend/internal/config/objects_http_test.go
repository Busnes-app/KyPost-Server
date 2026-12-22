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
	release := make(chan struct{})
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
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	for range 2 {
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				resp, err := c.Get(srv.URL)
				if err != nil {
					t.Error(err)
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
