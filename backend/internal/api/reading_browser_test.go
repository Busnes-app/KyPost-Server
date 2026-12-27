//go:build linux

package api

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Optional real-Chromium proof of reading: a member stays in a shared mailbox and reads it,
// and answers from their own; in their own, an encrypted message and an encrypted draft
// found by search open with what is inside them. Compose holds the whole quote and draft. Same switch as the compose proofs.
func TestReadingBrowserProof(t *testing.T) {
	p := newComposeProof(t)
	s, ctx := p.srv, t.Context()
	p.equip(p.a)
	own, _ := p.equip(p.other)
	check(p.orgFixture, tenancy.SetMailboxMembers(ctx, s.tenancy, p.a.extra, []string{p.other.ID}))
	t.Cleanup(mailbox.InstallSeal(processor.IncomingSeal(s.users, s.stateDir, s.globalStore, func(ctx context.Context, box string) ([]string, error) {
		return tenancy.MailboxMembers(ctx, s.tenancy, box)
	})))
	// deliver stores one received, sealed message and returns the mailbox's address.
	deliver := func(owner orgMember, box, folder, subject, kind, text string) string {
		t.Helper()
		a, _, err := s.nativeMailboxAssignment(ctx, owner.ID, box)
		check(p.orgFixture, err)
		st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		check(p.orgFixture, err)
		defer st.Close()
		raw := "From: Ann <ann@outside.test>\r\nTo: " + a.Address + "\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\nContent-Type: " + kind + "\r\n\r\n" + text + "\r\n"
		id, err := st.Import(ctx, mailbox.Receipt{Gateway: "reading", Delivery: newID(p.orgFixture), Sender: "ann@outside.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, strings.NewReader(raw))
		check(p.orgFixture, err)
		if folder != "INBOX" {
			check(p.orgFixture, st.Move(ctx, "INBOX", id, folder))
		}
		return a.Address
	}
	shared := deliver(p.a, p.a.extra, "INBOX", "Team rota", "text/plain", "Bring the blue folder.")
	deliver(p.other, p.other.ID, "INBOX", "Saturday", "text/plain", "Meet at the old mill.")
	deliver(p.other, p.other.ID, "Drafts", "Half a letter", "text/html", "<div>Dear all,</div><div>one more thing.</div><ul><li>the mill</li></ul>")
	p.run("reading-proof.mjs", s.routes(), p.other, map[string]string{"Own": own, "Shared": shared, "SharedID": p.a.extra})
}
