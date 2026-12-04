package mailmsg

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDirectEgressNeverFallsBackFromUnavailableSource(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// The destination is loopback; the documentation-only source is not assigned.
	conn, err := directDial(ctx, "tcp", listener.Addr().String(), "192.0.2.123")
	if conn != nil {
		conn.Close()
		t.Fatal("unavailable source silently fell back to the host default")
	}
	if err == nil {
		t.Fatal("missing source was reported as connected")
	}
	conn, err = directDial(context.Background(), "tcp", listener.Addr().String(), "")
	if err != nil {
		t.Fatal("control: local sink unavailable", err)
	}
	conn.Close()
}
