package ingress

import (
	"testing"
	"time"
)

func TestPostgresSchemaBytesCacheHitAndCeilingBypass(t *testing.T) {
	s := &Store{
		postgres:      true,
		physicalLimit: 1000,
	}
	now := time.Now().UnixNano()
	s.schemaBytesVal.Store(400)
	s.schemaBytesAdded.Store(100)
	s.schemaBytesAt.Store(now)

	// 400 + 100 = 500 < 750 (75% of 1000): must serve cached estimate without DB.
	got, err := s.physicalBytes(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 500 {
		t.Fatalf("cached physicalBytes=%d, want 500", got)
	}

	// Adding 200 more -> 700, still below 750.
	s.schemaBytesAdded.Add(200)
	got, err = s.physicalBytes(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 700 {
		t.Fatalf("updated cached physicalBytes=%d, want 700", got)
	}
}
