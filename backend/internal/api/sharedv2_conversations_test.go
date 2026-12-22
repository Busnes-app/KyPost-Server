package api

import (
	"bytes"
	"context"
	"slices"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// headersOnly hides a client's stored threading ids, so a listing reads
// header lines as it does on today's layout.
type headersOnly struct{ imapadapter.Client }

// A shared mailbox whose rows mix current tokens, an older version and
// version 0 groups exactly as its header lines do.
func TestThreadIDsGroupLikeHeaders(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	o, _ := objecttest.NewFake(t, false, "c1")
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return o, mailbox.BodyScope{Cell: "c1", Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
	owner := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-m", Mailbox: "m"}
	limits := mailbox.NativeLimits(1 << 30)
	if err := mailbox.PrepareShared(ctx, "orgA", owner, limits, true); err != nil {
		t.Fatal(err)
	}
	s, err := mailbox.OpenShared(ctx, "orgA", owner, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	add := func(headers string) {
		t.Helper()
		raw := "From: a@example.org\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n" + headers + "\r\n\r\nbody\r\n"
		if _, err := s.Append(ctx, "INBOX", bytes.NewReader([]byte(raw)), false); err != nil {
			t.Fatal(err)
		}
	}
	add("Subject: Plan\r\nMessage-ID: <a@Example.test>")
	add("Subject: Re: Plan\r\nMessage-ID: <b@x.test>\r\nIn-Reply-To: <a@example.TEST>")
	add("Subject: Lunch\r\nMessage-ID: <l@x.test>")
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	add("Subject: Re: Re: Plan\r\nMessage-ID: <c@x.test>\r\nReferences: <a@example.test> <b@X.TEST>")
	add("Subject: Re: Lunch\r\nIn-Reply-To: <l@x.test>")
	add("Subject: Invoice\r\nMessage-ID: <i@x.test>")
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET thread_key_ver = 0, thread_own = NULL, thread_refs = NULL WHERE mailbox_id = 'm' AND id IN (1, 5)`); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(DISTINCT thread_key_ver) FROM kypost_mail.messages WHERE mailbox_id = 'm'`); n != 3 {
		t.Fatalf("%d token versions, want 3 (0, 1 and 2)", n)
	}
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	group := func(client imapadapter.Client) [][]int {
		t.Helper()
		members, err := listThreadMembers(ctx, client, "INBOX", 50)
		if err != nil {
			t.Fatal(err)
		}
		out := groupedUIDs(groupFor(t, members))
		for _, g := range out {
			slices.Sort(g)
		}
		slices.SortFunc(out, func(a, b []int) int { return a[0] - b[0] })
		return out
	}
	tokens, headers := group(c), group(headersOnly{c})
	if !slices.EqualFunc(tokens, headers, slices.Equal) || !slices.EqualFunc(headers, [][]int{{1, 2, 4}, {3, 5}, {6}}, slices.Equal) {
		t.Fatalf("token groups %v, header groups %v", tokens, headers)
	}
}
