package ingress

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
)

func TestForwardQueueEncryptedFirstAccept(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const sender = "source@outside.test"
	const recipient = "alice@example.test"
	const marker = "distinct-forwarding-ciphertext-marker"
	raw := []byte("From: " + sender + "\r\n\r\nOriginal local bytes.\r\n")
	forward := []byte("From: " + sender + "\r\n\r\n" + marker + "\r\n")
	key := bytes.Repeat([]byte{91}, 32)
	target := activateTestForward(t, s, "alice", "target@external.test", "current-authority", key).DestinationID
	if err := s.SetRoute(ctx, proofRoute(recipient, "alice", 1)); err != nil {
		t.Fatal(err)
	}
	gcm, err := forwardGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(gateway, id, destination string) ForwardJob {
		t.Helper()
		job, err := SealForwardJob(ForwardScope{Cell: "install", Owner: "alice", Mailbox: "alice", Gateway: gateway, Delivery: id, Destination: destination, Revision: 1}, key, forward)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	count := func(id string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM forward_jobs WHERE delivery=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	accept := func(gateway, id string, verdict ScanVerdict, jobs ...ForwardJob) {
		t.Helper()
		var err error
		if gateway == LocalSMTPGateway {
			err = s.BindNativeSMTP(ctx, id, sender, recipient, "alice")
		} else {
			err = s.Bind(ctx, gateway, id, sender, recipient)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AcceptSettling(ctx, gateway, id, sender, raw, nil, nil, nil, verdict, jobs...); err != nil {
			t.Fatal(err)
		}
	}
	const gateway = LocalSMTPGateway
	job := prepare(gateway, "first", target)
	accept(gateway, "first", ScanClean, job)
	accept(gateway, "first", ScanClean, prepare(gateway, "first", "added-after-replay"))
	if n := count("first"); n != 1 {
		t.Fatalf("replay changed forwarding jobs: %d", n)
	}
	var ciphertext []byte
	var ttl int64
	if err := s.db.QueryRowContext(ctx, `SELECT payload,expires-unixepoch() FROM forward_jobs WHERE gateway=? AND delivery=? AND mailbox=? AND destination=?`, gateway, "first", "alice", target).Scan(&ciphertext, &ttl); err != nil {
		t.Fatal(err)
	}
	if ttl < 870 || ttl > 900 || bytes.Contains(ciphertext, []byte(marker)) {
		t.Fatal("job is not an expiring ciphertext")
	}
	if !s.postgres {
		dirHasNo(t, root, marker)
	}
	open := func(scope ForwardScope, data []byte) ([]byte, error) {
		t.Helper()
		associated, err := scope.associated()
		if err != nil {
			t.Fatal(err)
		}
		return gcm.Open(nil, nil, data, associated)
	}
	if out, err := open(job.scope, ciphertext); err != nil || !bytes.Equal(out, forward) {
		t.Fatal("correctly scoped recipient payload could not be opened")
	}
	for _, change := range []func(*ForwardScope){
		func(s *ForwardScope) { s.Cell = "other" },
		func(s *ForwardScope) { s.Org = "other" },
		func(s *ForwardScope) { s.Owner = "other" },
		func(s *ForwardScope) { s.Mailbox = "other" },
		func(s *ForwardScope) { s.Gateway = "other" },
		func(s *ForwardScope) { s.Delivery = "other" },
		func(s *ForwardScope) { s.Destination = "other" },
		func(s *ForwardScope) { s.Revision++ },
	} {
		other := job.scope
		change(&other)
		if _, err := open(other, ciphertext); err == nil {
			t.Fatalf("ciphertext opened under a changed scope: %+v", other)
		}
	}
	accept(gateway, "no-verdict", ScanUnknown, prepare(gateway, "no-verdict", target))
	accept(gateway, "no-verdict", ScanClean, prepare(gateway, "no-verdict", target))
	accept("other", "other-gateway", ScanClean, prepare("other", "other-gateway", target))
	for _, id := range []string{"no-verdict", "other-gateway"} {
		if n := count(id); n != 0 {
			t.Fatalf("ineligible receipt %q has %d jobs", id, n)
		}
	}
	for i := 0; i < 7; i++ {
		id := fmt.Sprintf("member-fill-%d", i)
		accept(gateway, id, ScanClean, prepare(gateway, id, target))
		if n := count(id); n != 1 {
			t.Fatalf("allowed receipt %q has %d jobs", id, n)
		}
	}
	accept(gateway, "full-owner", ScanClean, prepare(gateway, "full-owner", target))
	if n := count("full-owner"); n != 0 {
		t.Fatalf("over-budget receipt gained %d jobs", n)
	}
	if d, err := s.Get(ctx, gateway, "full-owner"); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("over-budget forwarding lost the normal local fallback: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE forward_jobs SET expires=unixepoch() WHERE delivery='first'`); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneForwardJobs(ctx); err != nil || count("first") != 0 || count("member-fill-0") != 1 {
		t.Fatalf("expiry failed to remove only the expired ciphertext: %v", err)
	}
	if d, err := s.Get(ctx, gateway, "first"); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("expiry changed the original, still-owed receipt: %v", err)
	}

	fault := pick(s.postgres,
		`CREATE TRIGGER fail_queue BEFORE INSERT ON forward_jobs WHEN NEW.delivery='with-fault' BEGIN SELECT RAISE(ABORT,'queue unavailable'); END`,
		`ALTER TABLE forward_jobs ADD CONSTRAINT fail_queue CHECK(delivery<>'with-fault')`)
	if _, err := s.db.ExecContext(ctx, fault); err != nil {
		t.Fatal(err)
	}
	accept(gateway, "with-fault", ScanClean, prepare(gateway, "with-fault", target))
	if n := count("with-fault"); n != 0 {
		t.Fatalf("queue failure left ciphertext behind: %d jobs", n)
	}
	if d, err := s.Get(ctx, gateway, "with-fault"); err != nil || d.State != "pending" || !bytes.Equal(d.Raw, raw) {
		t.Fatalf("a queue write fault lost the original receipt: %v", err)
	}
}
