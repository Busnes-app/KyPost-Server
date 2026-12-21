package app

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// Each candidate moves the buckets at or over it to object storage: bodies under the 64 KiB
// floor bill as the floor, requests scale with the share of messages moved, and the disk
// fills with what stays.
func TestModelThresholds(t *testing.T) {
	var h bodyHistogram
	for i := range h {
		if i > 0 {
			h[i].FromBytes = histogramBounds[i-1]
		}
	}
	h[0].Messages, h[0].Bytes = 10, 40_000   // under 8 KiB
	h[3].Messages, h[3].Bytes = 2, 100_000   // 32 to 64 KiB
	h[4].Messages, h[4].Bytes = 1, 100_000   // 64 to 128 KiB
	h[6].Messages, h[6].Bytes = 1, 1_000_000 // 256 KiB and up
	got := modelThresholds(h, 14, 28)
	if len(got) != len(histogramBounds) {
		t.Fatalf("%d candidates", len(got))
	}
	for _, c := range []struct {
		threshold                 int64
		db, objects, billable     int64
		movedMessages             int64
		puts, gets, days75, share float64
	}{
		{8 << 10, 40_000, 1_200_000, 2*65536 + 1_100_000, 4, 4, 8, 75e9 / (86400 * 40_000), 12.0 / 750},
		{32 << 10, 40_000, 1_200_000, 2*65536 + 1_100_000, 4, 4, 8, 75e9 / (86400 * 40_000), 12.0 / 750},
		{64 << 10, 140_000, 1_100_000, 1_100_000, 2, 2, 4, 75e9 / (86400 * 140_000), 6.0 / 750},
		{256 << 10, 240_000, 1_000_000, 1_000_000, 1, 1, 2, 75e9 / (86400 * 240_000), 3.0 / 750},
	} {
		var m *thresholdModel
		for i := range got {
			if got[i].ThresholdBytes == c.threshold {
				m = &got[i]
			}
		}
		if m == nil {
			t.Fatalf("no candidate %d", c.threshold)
		}
		near := func(a, b float64) bool { return math.Abs(a-b) <= 1e-9*math.Max(1, math.Abs(b)) }
		if m.DatabaseBytes != c.db || m.ObjectBytes != c.objects || m.BillableBytes != c.billable ||
			!near(m.ObjectMessageShare, float64(c.movedMessages)/14) || !near(m.ObjectByteShare, float64(c.objects)/1_240_000) ||
			!near(m.PutsPerSecond, c.puts) || !near(m.GetsPerSecond, c.gets) || !near(m.RequestCapShare, c.share) ||
			m.DaysUntilFull["75GB"] == nil || !near(*m.DaysUntilFull["75GB"], c.days75) || !near(*m.DaysUntilFull["160GB"], c.days75*160/75) {
			t.Errorf("%d: %+v", c.threshold, *m)
		}
	}
	// Nothing left in the database never fills it; an empty corpus models nothing.
	var big bodyHistogram
	big[6] = sizeBucket{FromBytes: 256 << 10, Messages: 1, Bytes: 300_000}
	if d := modelThresholds(big, 1, 1)[0].DaysUntilFull; len(d) != 2 || d["75GB"] != nil {
		t.Errorf("all in objects: %v", d)
	}
	if m := modelThresholds(bodyHistogram{}, 1, 1)[0]; m.ObjectMessageShare != 0 || len(m.DaysUntilFull) != 0 {
		t.Errorf("empty corpus: %+v", m)
	}
}

// The command reads every published mailbox schema (inline bodies and object bodies, not
// expunged ones), labels the corpus, prints no identifier, and refuses a catalog over its
// schema bound.
func TestBodySizeHistogram(t *testing.T) {
	dbbackend.RequirePostgres(t)
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("CONFIG_DIR", filepath.Join(root, "config"))
	dbbackend.FreshDatabaseForTest(t)
	cell := objecttest.Cell()
	o, _ := objecttest.NewFake(t, true, cell)
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return o, mailbox.BodyScope{Cell: cell, Org: receivingOrgA}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })

	ctx := context.Background()
	sized := func(n int) []byte {
		return append([]byte("From: a@outside.test\r\nTo: b@example.test\r\nSubject: s\r\n\r\n"), bytes.Repeat([]byte("x"), n)...)
	}
	limits := mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100}
	ids := []string{"7f3a9c1e5b2d4f60", "0c4e8a2f6d1b3e59"}
	for i, id := range ids {
		dir := filepath.Join(stateDir, "users", id, "mailbox")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s, err := mailbox.Open(dir, mailbox.Owner{Issuer: bodyIssuer, Subject: "sub-" + id, Mailbox: id}, limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		sizes := []int{1 << 10, 20 << 10, 200 << 10} // under 8 KiB, 16 to 32 KiB, an object
		if i == 1 {
			sizes = []int{40 << 10, 20 << 10} // 32 to 64 KiB, and one expunged below
		}
		for _, n := range sizes {
			mid, err := s.Append(ctx, "INBOX", bytes.NewReader(sized(n)), false)
			if err != nil {
				t.Fatal(err)
			}
			if i == 1 && n == 20<<10 {
				if err := s.Delete(ctx, "INBOX", mid); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	h, schemas, err := measureBodySizes(ctx, 10, defaultHistogramTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if schemas != 2 {
		t.Fatalf("read %d schemas", schemas)
	}
	for b, want := range map[int]int64{0: 1, 1: 0, 2: 1, 3: 1, 4: 0, 5: 1, 6: 0} {
		if h[b].Messages != want {
			t.Errorf("bucket %d holds %d, want %d: %+v", b, h[b].Messages, want, h)
		}
	}
	if h[5].Bytes < 200<<10 {
		t.Errorf("the object body counted %d bytes", h[5].Bytes)
	}

	var out bytes.Buffer
	if err := runBodySizeHistogram([]string{"-corpus", "synthetic", "-mail-rate", "5", "-read-rate", "20"}, &out); err != nil {
		t.Fatal(err)
	}
	var r histogramReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Corpus != "synthetic" || r.Messages != 4 || r.Schemas != 2 || len(r.Candidates) != len(histogramBounds) {
		t.Fatalf("report: %s", out.String())
	}
	stores, err := dbbackend.Stores(ctx)
	if err != nil {
		t.Fatal(err)
	}
	leaks := append([]string{receivingOrgA, bodyIssuer, "sub-", "users/"}, ids...)
	for _, s := range stores {
		leaks = append(leaks, s.Schema)
	}
	for _, l := range leaks {
		if strings.Contains(out.String(), l) {
			t.Errorf("the report names %q", l)
		}
	}

	err = runBodySizeHistogram([]string{"-corpus", "real", "-mail-rate", "5", "-read-rate", "20", "-max-schemas", "1"}, &out)
	if err == nil || !strings.Contains(err.Error(), "over -max-schemas 1") {
		t.Fatalf("over the bound: %v", err)
	}

	// A mailbox deleted between the listing and the read fails the run, naming counts only.
	histogramListed = func() {
		tx, err := dbbackend.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "DELETE FROM kypost_catalog.stores WHERE path=?", "state/users/"+ids[0]+"/mailbox/mailbox.db"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { histogramListed = nil })
	_, _, err = measureBodySizes(ctx, 10, defaultHistogramTimeout)
	if err == nil || !strings.Contains(err.Error(), "1 of the 2 mailbox schemas") || !strings.Contains(err.Error(), "run it again") {
		t.Fatalf("a schema gone before its read: %v", err)
	}
	for _, l := range leaks {
		if strings.Contains(err.Error(), l) {
			t.Errorf("the refusal names %q", l)
		}
	}

	// A mailbox table dropped after the listing fails with a fixed message and its SQLSTATE:
	// never the driver's text, which names the schema, and no report.
	var dropped string
	for _, s := range stores {
		if s.Path == "state/users/"+ids[1]+"/mailbox/mailbox.db" {
			dropped = s.Schema
		}
	}
	if dropped == "" {
		t.Fatal("no schema for the second mailbox")
	}
	histogramListed = func() {
		tx, err := dbbackend.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "DROP TABLE "+dbbackend.QuoteIdent(dropped)+".messages CASCADE"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	err = runBodySizeHistogram([]string{"-corpus", "synthetic", "-mail-rate", "5", "-read-rate", "20"}, &out)
	if err == nil || err.Error() != "body-size-histogram: the measurement failed while reading a mailbox (SQLSTATE 42P01); run it again" || out.Len() != 0 {
		t.Fatalf("a table gone before its read: %v, printed %q", err, out.String())
	}
	for _, l := range append(leaks, "messages", "kypost_f_") {
		if strings.Contains(err.Error(), l) {
			t.Errorf("the failure names %q", l)
		}
	}
}

// Every malformed flag is refused before any database connection: on SQLite too, where a
// valid command line would be refused for its backend instead.
func TestBodySizeHistogramFlags(t *testing.T) {
	ok := []string{"-corpus", "real", "-mail-rate", "5", "-read-rate", "20"}
	with := func(extra ...string) []string { return append(append([]string{}, ok...), extra...) }
	for _, args := range [][]string{
		{"-mail-rate", "5", "-read-rate", "20"},
		{"-corpus", "staging", "-mail-rate", "5", "-read-rate", "20"},
		{"-corpus", "real", "-mail-rate", "0", "-read-rate", "20"},
		with("-max-schemas", "0"),
		with("-statement-timeout", "999us"),
		with("-statement-timeout", "0s"),
		with("-statement-timeout", "-1s"),
		with("-mail-rate", "NaN"),
		with("-mail-rate", "Inf"),
		with("-mail-rate", "+Inf"),
		with("-mail-rate", "1e400"),
		with("-mail-rate", "100001"),
		with("-read-rate", "NaN"),
		with("-read-rate", "Inf"),
		with("-read-rate", "-1"),
		with("-read-rate", "100001"),
		with("stray"),
	} {
		var out bytes.Buffer
		if err := runBodySizeHistogram(args, &out); err == nil || err.Error() != histogramUsage {
			t.Errorf("%q: %v", args, err)
		}
	}
}
