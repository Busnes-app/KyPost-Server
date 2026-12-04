package state

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestHostedNativeRetryCountsInCurrentHour(t *testing.T) {
	s := newScheduledStore(t)
	ctx, now := context.Background(), time.Now().Unix()
	limit := OrgSendLimit{OrgID: "11111111-1111-4111-8111-111111111111", Members: []string{"u"}, MessagesPerHour: 1000, RecipientsPerDay: 1000,
		ExternalRecipients: 1, ExternalMessagesPerHour: 10, ExternalRecipientsPerDay: 50}
	old := now - 2*sendHour
	if _, err := s.AdmitOrgSend(ctx, "native:old", "u", 1, 20, 100, limit, old); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if _, err := s.AdmitOrgSend(ctx, fmt.Sprintf("native:new-%d", i), "u", 1, 20, 100, limit, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AdmitOrgSend(ctx, "native:old", "u", 1, 20, 100, limit, now); !errors.Is(err, ErrSendQuota) {
		t.Fatalf("backlog bypassed current hourly ceiling: %v", err)
	}
	var at int64
	if err := s.db.QueryRow(`SELECT at FROM send_ledger WHERE id='native:old'`).Scan(&at); err != nil || at != old {
		t.Fatal("refused retry lost its prior daily charge", at, err)
	}
	if _, err := s.db.Exec(`UPDATE send_ledger SET at=? WHERE id='native:new-0'`, now-sendHour-1); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.AdmitOrgSend(ctx, "native:old", "u", 1, 20, 100, limit, now); err != nil {
			t.Fatal(err)
		}
	}
	messages, recipients, err := s.OrgSendUsage(ctx, []string{"u"}, now)
	if err != nil || messages != 10 || recipients != 11 {
		t.Fatal("retry was free hourly or charged twice daily", messages, recipients, err)
	}
	if _, err := s.AdmitOrgSend(ctx, "native:over", "u", 1, 20, 100, limit, now); !errors.Is(err, ErrSendQuota) {
		t.Fatal("refreshed retry was not counted", err)
	}
}

func TestSingleNativeIDKeepsExistingReplayBehavior(t *testing.T) {
	s := newScheduledStore(t)
	ctx, now := context.Background(), time.Now().Unix()
	if _, err := s.AdmitSend(ctx, "native:single", "u", 1, 1, 1, now-2*sendHour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdmitSend(ctx, "native:single", "u", 1, 1, 1, now); err != nil {
		t.Fatal(err)
	}
	messages, recipients, err := s.OrgSendUsage(ctx, []string{"u"}, now)
	if err != nil || messages != 0 || recipients != 1 {
		t.Fatal(messages, recipients, err)
	}
}
