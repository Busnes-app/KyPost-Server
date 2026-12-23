package ingress

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A message whose acceptance is stored, but whose commit brought no answer, is accepted: told
// "later", its server would send it again under another ID.
func TestAcceptedWithoutAnAnswer(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	route := Route{Address: "alice@example.test", Issuer: "https://id.test", Subject: "alice", Mailbox: "m1", Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}
	for _, err := range []error{s.SetRoute(t.Context(), route), s.Bind(t.Context(), "maddy", "d1", "a@outside.test", route.Address)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	arm(1)
	if err := s.Accept(t.Context(), "maddy", "d1", "a@outside.test", strings.NewReader("Subject: s\r\n\r\nbody\r\n")); err != nil {
		t.Errorf("stored, and answered with %v", err)
	}
	if cut() != 1 {
		t.Fatalf("%d commits lost their answer, want 1", cut())
	}
	if d, err := s.Get(t.Context(), "maddy", "d1"); err != nil || d.State != "pending" || !strings.Contains(string(d.Raw), "body") {
		t.Fatalf("%q %q %v", d.State, d.Raw, err)
	}
}
