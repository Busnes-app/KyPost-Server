package mailbox

import (
	"context"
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
