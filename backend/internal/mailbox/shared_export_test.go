package mailbox

import (
	"context"
	"testing"
)

// Hooks for the external shared_v2 tests (shared_test.go), which import the
// fixed stores and so cannot live in this package.

// WatchSearchFetchesForTest records every search body fetch until the
// returned func is called.
func WatchSearchFetchesForTest() (fetches *[][]int64, stop func()) {
	fetches = new([][]int64)
	searchFetched = func(ids []int64) { *fetches = append(*fetches, append([]int64(nil), ids...)) }
	return fetches, func() { searchFetched = nil }
}

const SearchBatchBytes = searchBatchBytes

func (s *Store) LabelsForTest(ctx context.Context) ([]string, error) { return s.labels(ctx) }

func (s *Store) EditLabelForTest(ctx context.Context, id int64, label string, add bool) error {
	return s.editFlags(ctx, "", id, nil, label, add)
}

func (s *Store) SetSeenForTest(ctx context.Context, folder string, id int64, seen bool) error {
	return s.editFlags(ctx, folder, id, &seen, "", false)
}

const SharedListLiveSQL = sharedListLive

var (
	OutboxTestJob    = outboxTestJob
	IndependentJob   = independentJob
	OutboxMaster     = outboxMaster
	OutboxGeneration = outboxGeneration
)

const OutboxTestID = outboxTestID

var LargeRaw = largeRaw

// FakeObjectBodiesForTest installs a fake object store for every store
// opened after it; keys lists one mailbox's objects.
func FakeObjectBodiesForTest(t *testing.T) (keys func(mailbox string) []string) {
	f := objectBodiesOnHetzner(t)
	return func(mbx string) []string { return f.keys(t, Owner{Mailbox: mbx}) }
}

func (s *Store) LegacyHandleForTest() error { return s.db.PingContext(context.Background()) }

// SetApplyVerdictHookForTest installs a hook inside applyVerdictTx/applyVerdictShared
// right before writing import_verdicts and returns a cleanup function.
func SetApplyVerdictHookForTest(fn func(ctx context.Context, exec func(string) error) error) func() {
	prev := applyVerdictTestHook
	applyVerdictTestHook = fn
	return func() { applyVerdictTestHook = prev }
}
