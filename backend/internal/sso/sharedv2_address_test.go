package sso_test

import (
	"context"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// An address resolves only to the (org, mailbox) of an active address on an
// active, org-bound mailbox: plus tags fall back to the base only when the
// tagged address is not in the ledger, and every miss looks the same.
func TestNativeAddressOwnerShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	const iss = "https://identity.example.test"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ($1, 's1', 'orgA'), ($1, 's2', 'orgB')`, iss)
	for _, m := range []string{"u1", "u2", "u3"} { // u3's subject has no org binding
		sub := "s" + m[1:]
		exec(`INSERT INTO kypost_native_authority.directory (issuer, subject, revision, digest, active, event_id, resource) VALUES ($1, $2, 1, 'd', 1, 'ev', '{}')`, iss, sub)
		exec(`BEGIN`)
		exec(`SET LOCAL search_path = kypost_native_authority`)
		exec(`INSERT INTO kypost_native_authority.mailboxes (id, issuer, subject, kind, state, state_root, message_bytes, payload_bytes, records, source)
 VALUES ($1, $2, $3, 'primary', 'active', '/state', 1, 1, 1, '')`, m, iss, sub)
		exec(`INSERT INTO kypost_native_authority.accounts (issuer, subject, revision, digest, desired_active, status, primary_mailbox) VALUES ($1, $2, 1, 'd', 1, 'applied', $3)`, iss, sub, m)
		exec(`COMMIT`)
		exec(`INSERT INTO kypost_native_authority.addresses (address, mailbox, kind, state, generation) VALUES ($1, $2, 'primary', 'active', 1)`, m+"@example.test", m)
	}
	exec(`INSERT INTO kypost_native_authority.addresses (address, mailbox, kind, state, generation) VALUES
 ('off@example.test', 'u1', 'alias', 'disabled', 1), ('u1+held@example.test', 'u1', 'alias', 'reserved', 1)`)

	check := func(name, address, org, mailbox string) {
		t.Helper()
		gotOrg, gotMailbox, ok, err := sso.NativeAddressOwnerShared(ctx, address)
		if err != nil || ok != (org != "") || gotOrg != org || gotMailbox != mailbox {
			t.Errorf("%s %q: (%q, %q, %t, %v), want (%q, %q)", name, address, gotOrg, gotMailbox, ok, err, org, mailbox)
		}
	}
	check("primary", "u1@example.test", "orgA", "u1")
	check("case and space", " U1@Example.TEST ", "orgA", "u1")
	check("another org", "u2@example.test", "orgB", "u2")
	check("plus tag", "u1+news@example.test", "orgA", "u1")
	check("unknown", "nobody@example.test", "", "")
	check("empty", "", "", "")
	check("disabled alias", "off@example.test", "", "")
	check("tag on a disabled alias", "off+x@example.test", "", "")
	check("held tagged address refuses, not its base", "u1+held@example.test", "", "")
	check("unbound owner", "u3@example.test", "", "")

	exec(`UPDATE kypost_native_authority.mailboxes SET state = 'disabled' WHERE id = 'u2'`)
	check("disabled mailbox", "u2@example.test", "", "")
}
