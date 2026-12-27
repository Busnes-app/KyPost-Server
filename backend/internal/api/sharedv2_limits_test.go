package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// A database that can't be read when the worker starts is logged and tried again.
func TestMailboxLimitsOutliveAFailedStart(t *testing.T) {
	dbbackend.SetURLForTest(t, "postgres://kypost@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	logs := &syncBuffer{}
	logger, err := logging.NewWithOutput(logs)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{nativeMail: true, logger: logger, stateDir: t.TempDir()}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.StartMailboxLimits(ctx); close(done) }()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(logs.take(), "configured mailbox limits not applied"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the failed read was not logged")
		}
	}
	select {
	case <-done:
		t.Fatal("the worker ended at the first failed read")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	<-done
}
