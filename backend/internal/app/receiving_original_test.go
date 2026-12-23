//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// The runbook's way back: the operator gets the readable original of a copy sealed later, with
// the message ID typed twice, and nothing for a message that was never replaced.
func TestReceivingOriginalBringsACopyBack(t *testing.T) {
	r, created := receivingFixture(t)
	cell := objecttest.Cell()
	objects, _ := objecttest.NewFake(t, true, cell)
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return objects, mailbox.BodyScope{Cell: cell, Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
	a, found, err := r.life.NativeMailboxAssignment(created[0].ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	raw := []byte("From: one@example.test\r\nSubject: kept\r\n\r\nreadable\r\n")
	var ids []string
	for _, body := range [][]byte{raw, append(raw[:len(raw):len(raw)], "never replaced\r\n"...)} {
		id, err := store.Append(context.Background(), "Sent", bytes.NewReader(body), false)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	client, err := mailbox.NewClient(store, a.Address)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	id, _ := strconv.ParseInt(ids[0], 10, 64)
	if err := client.ReplaceStoredCopy(context.Background(), "Sent", id, hex.EncodeToString(sum[:]), []byte("Subject: ...\r\n\r\nsealed\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = quarantineCLI(t, r) // the environment an operator's shell has
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runReceivingOriginal(args, &out)
		return out.String(), err
	}
	if got, err := run(created[0].ID, ids[0], "--confirm", ids[0]); err != nil || got != string(raw) {
		t.Fatalf("original %q (%v)", got, err)
	}
	for _, args := range [][]string{{created[0].ID, ids[1], "--confirm", ids[1]}, {created[0].ID, ids[0]}, {created[0].ID, ids[0], "--confirm", ids[1]}, {"nobody", ids[0], "--confirm", ids[0]}, {"../x", ids[0], "--confirm", ids[0]}} {
		if got, err := run(args...); err == nil || got != "" {
			t.Errorf("%s: %q, want a refusal", strings.Join(args, " "), got)
		}
	}
}
