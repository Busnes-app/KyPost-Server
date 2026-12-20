package mailbox

import (
	"context"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Hooks for the external shared_v2 tests (shared_test.go), which import the
// fixed stores and so cannot live in this package.

func (s *Store) RawManyForTest(ctx context.Context, folder string, ids []int64) (map[int64][]byte, error) {
	return s.rawMany(ctx, folder, ids, mailmsg.MaxInboundMessageBytes)
}

func (s *Store) LabelsForTest(ctx context.Context) ([]string, error) { return s.labels(ctx) }

func (s *Store) SetSeenForTest(ctx context.Context, folder string, id int64, seen bool) error {
	return s.editFlags(ctx, folder, id, &seen, "", false)
}

const SharedListLiveSQL = sharedListLive
