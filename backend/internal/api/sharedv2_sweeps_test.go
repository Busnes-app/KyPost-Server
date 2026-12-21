package api

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The shared storage report sums each org's stored mail from one call plus
// its members' photos, and fails only the org whose members cannot be read.
func TestOrgUsagesSharedSumsEachOrg(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	limits := mailbox.NativeLimits(1 << 30)
	for _, b := range []struct{ org, id string }{{"orgA", "u1"}, {"orgA", "u2"}, {"orgB", "u3"}} {
		o := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-" + b.id, Mailbox: b.id}
		if err := mailbox.PrepareShared(ctx, b.org, o, limits, true); err != nil {
			t.Fatal(err)
		}
		s, err := mailbox.OpenShared(ctx, b.org, o, limits)
		if err != nil {
			t.Fatal(err)
		}
		r := mailbox.Receipt{Gateway: "gw", Delivery: "d-" + b.id, Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}}
		if _, err := s.Import(ctx, r, bytes.NewReader([]byte("Subject: s\r\n\r\nbody of "+b.id+"\r\n"))); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
	mailOf := func(org string) int64 {
		return e.Int(t, `SELECT sum(payload_bytes) FROM kypost_mail.mailboxes WHERE org_id = $1`, org)
	}
	srv := &Server{}
	photos := map[string]int64{"u1": 10, "u2": 20, "u3": 5, "bad": 0}
	mailboxesOf := func(id string) ([]sso.NativeMailbox, error) {
		if id == "bad" {
			return nil, errors.New("unreadable")
		}
		return []sso.NativeMailbox{{ID: id}}, nil
	}
	chunk := []tenancy.StorageReportOrg{{ID: "orgA", UserIDs: []string{"u1", "u2"}}, {ID: "orgB", UserIDs: []string{"u3"}}, {ID: "orgC", UserIDs: []string{"bad"}}}
	sums, failed, err := srv.orgUsagesShared(ctx, nil, chunk, photos, mailboxesOf)
	if err != nil {
		t.Fatal(err)
	}
	if sums["orgA"] != mailOf("orgA")+30 || sums["orgB"] != mailOf("orgB")+5 || mailOf("orgA") == 0 {
		t.Errorf("sums %v, want orgA %d and orgB %d", sums, mailOf("orgA")+30, mailOf("orgB")+5)
	}
	if _, ok := sums["orgC"]; ok || len(failed) != 1 || failed[0].ID != "orgC" {
		t.Errorf("unreadable org: sums %v, failed %v", sums, failed)
	}
}
