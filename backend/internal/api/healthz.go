package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	suitehealth "github.com/Busnes-app/ky-primitives/health"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const (
	recipientKeysUnreadSetting = "recipient_keys_unread_at"
	// recipientKeysUnreadEvery is how often a failure is stored at most.
	recipientKeysUnreadEvery = time.Minute
	// recipientKeysUnreadFor is how long a stored failure shows: 15 minutes, longer than the
	// monitor needs to see it twice, and what a later failure may have gone unstored.
	recipientKeysUnreadFor = 15*time.Minute + recipientKeysUnreadEvery
)

var recipientKeysUnread = suitehealth.DeclareReason("state_unreadable")

// markRecipientKeysUnread tells the operator, through /healthz of every replica, that a
// send was refused because an address's or account's state can't be read. The log names
// the account; this names nobody. A request that was given up is no such failure.
func (s *Server) markRecipientKeysUnread(err error) {
	if err == nil || errors.Is(err, context.Canceled) || s.globalStore == nil {
		return
	}
	now := time.Now().Unix()
	if last := s.keysUnreadMarked.Load(); now-last < int64(recipientKeysUnreadEvery/time.Second) || !s.keysUnreadMarked.CompareAndSwap(last, now) {
		return
	}
	if err := s.globalStore.SetSetting(recipientKeysUnreadSetting, strconv.FormatInt(now, 10)); err != nil {
		s.keysUnreadMarked.Store(0)
		s.logger.Error("the recipient key alert could not be stored", "error", err.Error())
	}
}

func (s *Server) recipientKeysHealth(context.Context) error {
	if s.globalStore == nil {
		return nil
	}
	v, err := s.globalStore.Setting(recipientKeysUnreadSetting)
	if errors.Is(err, state.ErrNotFound) {
		return nil
	}
	at, parseErr := strconv.ParseInt(v, 10, 64)
	if err != nil || parseErr != nil || time.Since(time.Unix(at, 0)) < recipientKeysUnreadFor {
		return suitehealth.Degrade(recipientKeysUnread)
	}
	return nil
}

// suiteHealthHandler reports the existing API and daemon health as one coarse check, and
// recipient keys that can't be read as degraded.
func (s *Server) suiteHealthHandler() http.Handler {
	return suitehealth.Handler("kypost", s.logger.Suite(), suitehealth.Check{
		Name: "service",
		Run: func(context.Context) error {
			if !s.mergedHealthStatus().Healthy {
				return errors.New("service unavailable")
			}
			return nil
		},
	}, suitehealth.Check{Name: "recipient_keys", Run: s.recipientKeysHealth})
}
