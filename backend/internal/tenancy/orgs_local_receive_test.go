package tenancy

import (
	"context"
	"errors"
	"net/textproto"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

func TestGateReceiveLocal(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const (
		issuer   = "https://id.example.test"
		staffOrg = "11111111-1111-4111-8111-111111111111"
		orgOK    = "22222222-2222-4222-8222-222222222222"
		orgDel   = "33333333-3333-4333-8333-333333333333"
		orgSusp  = "44444444-4444-4444-8444-444444444444"
		orgOther = "55555555-5555-4555-8555-555555555555"
	)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	gate := &Gate{DB: db, StaffOrg: staffOrg, Cells: []string{"eu-central-1"}, Now: func() time.Time { return now }}

	for _, entry := range []struct {
		id, status, region string
		enabled            bool
	}{
		{orgOK, suitedir.OrgActive, "eu-central-1", true},
		{orgDel, suitedir.OrgDeletionScheduled, "eu-central-1", true},
		{orgSusp, suitedir.OrgSuspended, "eu-central-1", true},
		{orgOther, suitedir.OrgActive, "us-east-1", true},
	} {
		if err := ApplyOrg(ctx, db, suitedir.Org{
			ID:         entry.id,
			Status:     entry.status,
			HomeRegion: entry.region,
			Revision:   1,
			Enabled:    entry.enabled,
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := MarkPolled(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	for sub, org := range map[string]string{
		"sub-staff": staffOrg,
		"sub-ok":    orgOK,
		"sub-del":   orgDel,
		"sub-susp":  orgSusp,
		"sub-other": orgOther,
	} {
		if err := BindSubject(ctx, db, issuer, sub, org); err != nil {
			t.Fatal(err)
		}
	}

	// Grant 100 bytes headroom to orgOK.
	seq, _, err := NextStorageSeq(ctx, db, orgOK)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOK, seq, Grant{Ceiling: 100, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// Served org within pool succeeds, binds recipient org on ctx, and reserves bytes.
	gotCtx, release, err := gate.ReceiveLocal(ctx, issuer, "sub-ok", 60)
	if err != nil {
		t.Fatalf("served org within pool: %v", err)
	}
	if pgdialect.OrgFrom(gotCtx) != orgOK {
		t.Fatalf("ReceiveLocal org context = %q, want %q", pgdialect.OrgFrom(gotCtx), orgOK)
	}
	// A released reservation frees the bytes, so a retried delivery is not charged twice.
	release()
	if g, err := StorageGrant(ctx, db, orgOK); err != nil || g.Used != 0 || g.Admitted != 0 {
		t.Fatalf("after release: grant=%+v err=%v, want 0 used and admitted", g, err)
	}
	if _, _, err := gate.ReceiveLocal(ctx, issuer, "sub-ok", 60); err != nil {
		t.Fatalf("re-reserve after release: %v", err)
	}
	// Staff org bypasses cache and pool while still binding staff org on ctx.
	staffCtx, _, err := gate.ReceiveLocal(ctx, issuer, "sub-staff", 1<<30)
	if err != nil {
		t.Fatalf("staff org: %v", err)
	}
	if pgdialect.OrgFrom(staffCtx) != staffOrg {
		t.Fatalf("ReceiveLocal staff org context = %q, want %q", pgdialect.OrgFrom(staffCtx), staffOrg)
	}

	expectCode := func(t *testing.T, sub string, size int64, want int) {
		t.Helper()
		_, _, err := gate.ReceiveLocal(ctx, issuer, sub, size)
		var te *textproto.Error
		if !errors.As(err, &te) || te.Code != want {
			t.Fatalf("sub=%s size=%d: got %v, want SMTP %d", sub, size, err, want)
		}
	}

	// deletion_scheduled -> permanent 550.
	expectCode(t, "sub-del", 10, 550)
	// Foreign cell -> permanent 550.
	expectCode(t, "sub-other", 10, 550)
	// Suspended -> retryable 451.
	expectCode(t, "sub-susp", 10, 451)
	// Unbound subject -> retryable 451.
	expectCode(t, "sub-missing", 10, 451)
	// Pool overflow (60 already reserved out of 100, requesting 50 -> 110 > 100):
	// first overrun enters grace / temporary 452.
	expectCode(t, "sub-ok", 50, 452)

	// Hard pool refusal (past grace + 3-day temporary window) -> permanent 552.
	over := now.Add(-11 * 24 * time.Hour)
	seq2, _, err := NextStorageSeq(ctx, db, orgOK)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetGrant(ctx, db, orgOK, seq2, Grant{
		Used:      101,
		Admitted:  60,
		Ceiling:   100,
		Expires:   now.Add(time.Hour),
		PoolBytes: 100,
		OrgUsed:   101,
		OverSince: over,
	}); err != nil {
		t.Fatal(err)
	}
	expectCode(t, "sub-ok", 10, 552)
}
