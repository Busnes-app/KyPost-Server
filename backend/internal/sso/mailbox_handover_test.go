package sso

import (
	"context"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

// A hand-over row must name an extra mailbox of the ledger and an account besides the founder.
// Anything else refuses the whole ledger, and the mailbox itself on every read.
func TestHandOverRows(t *testing.T) {
	ctx := context.Background()
	row := func(id, value string) string {
		return "INSERT INTO meta(key, value) VALUES('handover:" + id + "', '" + value + "')"
	}
	to := func(subject string) string { return `["` + nativeIssuer + `","` + subject + `"]` }
	for name, tc := range map[string]struct {
		id, value string
		readable  bool
	}{
		"another account": {"BOX", to("two"), true},
		"the founder":     {"BOX", to("one"), false},
		"no account":      {"BOX", to("nobody"), false},
		"not a pair":      {"BOX", `["one"]`, false},
		"not JSON":        {"BOX", `two`, false},
		"no mailbox":      {"mbx-none", to("two"), false},
		"a primary":       {"PRIMARY", to("two"), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAddressFixture(t, "one", "two")
			box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
			if err != nil {
				t.Fatal(err)
			}
			id := strings.NewReplacer("BOX", box.ID, "PRIMARY", f.ids["one"]).Replace(tc.id)
			if err := ssotest.DamageAuthority(f.config, row(id, tc.value)); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := f.life.historicalAuthority(); (err == nil) != tc.readable {
				t.Fatal("the whole ledger", err)
			}
			a, ok, err := f.life.NativeMailboxAssignment(box.ID)
			if tc.readable {
				if err != nil || !ok || a.UserID() != f.ids["two"] || a.Owner.Subject != "one" || a.Address != "box@example.test" {
					t.Fatalf("the handed-over mailbox: %+v %v", a, err)
				}
				// It counts for its new owner and no longer for its founder.
				for subject, want := range map[string]int{"one": 1, "two": 2} {
					if got, err := f.life.NativePurgeMailboxes(ctx, []PurgeOwner{{Issuer: nativeIssuer, Subject: subject}}); err != nil || len(got) != want {
						t.Fatalf("%s owns %v: %v", subject, got, err)
					}
				}
			} else if tc.id == "BOX" && tc.value != to("one") && ok && err == nil {
				t.Fatalf("a damaged hand-over read as %+v", a)
			}
		})
	}
}
