package api

import (
	"errors"
	"sync"
	"time"
)

const (
	// issuedSSOStateTTL matches the state cookie's MaxAge, keyringFlowTTL for a keyring sign-in.
	issuedSSOStateTTL = 5 * time.Minute
	// issuedSSOStateCap bounds the ledger: past it new starts are refused, never an
	// in-flight one evicted.
	issuedSSOStateCap = 20_000
)

var (
	// errSSOAddressBusy: one address already holds its share of in-flight sign-ins (429).
	errSSOAddressBusy = errors.New("too many sign-ins in flight from this address")
	// errSSOPendingFull: the ledger is full (503 with Retry-After).
	errSSOPendingFull = errors.New("too many sign-ins in flight")
)

type issuedSSO struct {
	client string // the ephemeral iphash bucket of the starting address; memory only
	at     time.Time
	until  time.Time
	issuedState
}

// issuedState is what a state's row holds.
type issuedState struct {
	// Fence is revocationMark+1 as read before the person was sent to the provider, so that a
	// revocation while they are there refuses the sign-in. Since is the rest of that proofFence.
	// A state that a version before them issued has only one or neither, and isn't accepted.
	Fence uint64 `json:"fence,omitempty"`
	Since int64  `json:"since,omitempty"`
}

func issuedStateOf(fence proofStamp) issuedState {
	return issuedState{Fence: fence.Revocations + 1, Since: fence.Since}
}

// proofFence is what issuedStateOf was given; ok is false when a part is missing.
func (i issuedState) proofFence() (fence proofStamp, ok bool) {
	return proofStamp{Revocations: i.Fence - 1, Since: i.Since}, i.Fence != 0 && i.Since != 0
}

// issuedSSOStates holds the states handleSSOLogin issued after charging the
// sign-in meter, so the callback redeeming one is not charged a second time, and with them
// when the sign-in began. The cookie carrying a state is the client's to write, so only this
// record proves a state was paid for, and none signs anybody in without it. Each is
// redeemable once.
//
// It is also what bounds a start: at most perClient in flight per address and
// issuedSSOStateCap in all, refused when over instead of evicting another
// address's in-flight sign-in. reserve checks both caps and takes the slot under
// one lock, so concurrent starts cannot pass them; the slot is then either turned
// into the issued state (commit) or given back (release). A reservation nobody
// settles (a panic between the two) expires with the TTL like a state. The
// per-address count is in memory, keyed by the rotating iphash bucket, and never
// written to the shared table.
//
// ponytail: per replica. On PostgreSQL a state redeemed on another replica stays
// counted here until its TTL, so one replica admits at most perClient starts per
// address per issuedSSOStateTTL.
type issuedSSOStates struct {
	mu sync.Mutex
	at map[string]issuedSSO
	// held are reservations not yet issued, apart from at so no caller-supplied
	// state can name one.
	held      map[uint64]issuedSSO
	seq       uint64
	counts    map[string]int
	swept     time.Time
	perClient int // 0 is issuedSSOStateCap
	// shared, when set (UseSharedState), holds the states as auth_challenges rows, so a
	// callback on another replica redeems the state this one issued, once.
	shared sharedRows
}

// ssoReservation is a slot reserve took, for commit or release.
type ssoReservation uint64

// reserve admits client for one more sign-in now and takes its slot, in one step.
func (s *issuedSSOStates) reserve(client string, now time.Time) (ssoReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at == nil {
		s.at, s.held, s.counts = map[string]issuedSSO{}, map[uint64]issuedSSO{}, map[string]int{}
	}
	limit := s.perClient
	if limit <= 0 {
		limit = issuedSSOStateCap
	}
	full := s.counts[client] >= limit || s.lenLocked() >= issuedSSOStateCap
	// Expired entries go at most once a second, or every 100ms while a cap binds.
	if gap := now.Sub(s.swept); gap >= time.Second || (full && gap >= 100*time.Millisecond) {
		s.swept = now
		for k, e := range s.at {
			if now.After(e.until) {
				s.dropLocked(k, e)
			}
		}
		for k, e := range s.held {
			if now.Sub(e.at) > issuedSSOStateTTL {
				delete(s.held, k)
				s.uncountLocked(e.client)
			}
		}
	}
	switch {
	case s.counts[client] >= limit:
		return 0, errSSOAddressBusy
	case s.lenLocked() >= issuedSSOStateCap:
		return 0, errSSOPendingFull
	}
	s.seq++
	s.held[s.seq] = issuedSSO{client: client, at: now}
	s.counts[client]++
	return ssoReservation(s.seq), nil
}

// errSSOSlotGone: the start took longer than a sign-in may, so its slot has expired.
var errSSOSlotGone = errors.New("the sign-in's reservation expired")

// commit records state as issued until now+ttl in the slot r reserved. On an error nobody can
// finish that sign-in, and the caller must not send the person to the provider.
func (s *issuedSSOStates) commit(r ssoReservation, state string, issued issuedState, now time.Time, ttl time.Duration) error {
	if s.shared != nil {
		// Only the state and its fence: no address and no address hash leaves this replica.
		if err := putRow(s.shared, "sso-state", state, "", issued, now.Add(ttl), false); err != nil {
			s.release(r)
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.held[uint64(r)]
	if !ok {
		return errSSOSlotGone
	}
	delete(s.held, uint64(r))
	s.at[state] = issuedSSO{client: e.client, at: now, until: now.Add(ttl), issuedState: issued}
	return nil
}

// release gives back the slot r reserved, for a start that issued no state.
func (s *issuedSSOStates) release(r ssoReservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.held[uint64(r)]; ok {
		delete(s.held, uint64(r))
		s.uncountLocked(e.client)
	}
}

func (s *issuedSSOStates) lenLocked() int { return len(s.at) + len(s.held) }

func (s *issuedSSOStates) uncountLocked(client string) {
	if s.counts[client]--; s.counts[client] <= 0 {
		delete(s.counts, client)
	}
}

func (s *issuedSSOStates) dropLocked(state string, e issuedSSO) {
	delete(s.at, state)
	s.uncountLocked(e.client)
}

// take reports whether state was issued and is unexpired, with what it holds, and forgets it.
func (s *issuedSSOStates) take(state string, now time.Time) (issued issuedState, ok bool) {
	s.mu.Lock()
	e, ok := s.at[state]
	if ok {
		s.dropLocked(state, e)
	}
	s.mu.Unlock()
	if s.shared != nil {
		var row issuedState
		ok = editRow(s.shared, "sso-state", state, func(v *issuedState, found bool) (rowEdit, bool) {
			if row = *v; found {
				return rowDrop, true
			}
			return rowKeep, false
		})
		return row, ok
	}
	return e.issuedState, ok && !now.After(e.until)
}
