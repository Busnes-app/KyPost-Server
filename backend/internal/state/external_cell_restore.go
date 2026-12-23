package state

import (
	"errors"
	"strconv"
)

// ExternalCellRestoreKey is the meta key of the outside sending hold after a restore.
const ExternalCellRestoreKey = "external_cell_restore_until"

func externalCellRestoreUntil(q queryer) (int64, error) {
	raw, err := metaString(q, ExternalCellRestoreKey)
	if err != nil || raw == "" {
		return 0, err
	}
	until, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || until <= 0 {
		return 0, errors.New("outside sending restore fence damaged")
	}
	return until, nil
}
