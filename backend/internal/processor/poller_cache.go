package processor

import "github.com/Busnes-app/kypost-server/backend/internal/dbbackend"

// maxRetainedPollerResources bounds each cache of SQLite state handles and
// file-backed native mailbox clients. On PostgreSQL, native mailbox clients
// hold zero dedicated connections and use maxRetainedPostgresNativeClients.
// External IMAP sessions use their separate cache and explicit Close.
const (
	maxRetainedPollerResources         = 64
	maxRetainedPostgresNativeClients   = 8192
)

func nativePollerClientLimit() int {
	if dbbackend.Postgres() {
		return maxRetainedPostgresNativeClients
	}
	return maxRetainedPollerResources
}

// retainPollerResource requires userMu. Do not Close an evicted resource:
// maintenance and polling can still hold it after releasing that mutex.
// ponytail: arbitrary eviction is enough for scans; no recency bookkeeping.
func retainPollerResource[T any](cache map[string]T, key string, value T) {
	retainPollerResourceLimit(cache, key, value, maxRetainedPollerResources)
}

func retainPollerResourceLimit[T any](cache map[string]T, key string, value T, limit int) {
	if _, exists := cache[key]; !exists && len(cache) >= limit {
		for old := range cache {
			delete(cache, old)
			break
		}
	}
	cache[key] = value
}
