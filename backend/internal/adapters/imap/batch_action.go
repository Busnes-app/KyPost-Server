package imap

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	goimap "github.com/BrianLeishman/go-imap"
)

// ApplyInboxActions applies one action to many messages in one folder with one
// command per UID set, not per message: 20 deletes were 42 round trips (a
// SELECT and a UID MOVE each). It returns one error per id, in order. A failed
// set command fails every message in it.
func (c *APIClient) ApplyInboxActions(ctx context.Context, ids []string, action, mailbox, targetMailbox string) []error {
	errs := make([]error, len(ids))
	byUID := map[int][]int{} // uid -> positions in ids
	var uids []int
	for i, id := range ids {
		uid, err := strconv.Atoi(strings.TrimSpace(id))
		if err != nil || uid <= 0 {
			errs[i] = fmt.Errorf("invalid message id %q", id)
			continue
		}
		if byUID[uid] == nil {
			uids = append(uids, uid)
		}
		byUID[uid] = append(byUID[uid], i)
	}
	if len(uids) == 0 {
		return errs
	}
	fail := func(set []int, err error) {
		for _, uid := range set {
			for _, i := range byUID[uid] {
				errs[i] = err
			}
		}
	}
	if err := c.applyToUIDs(ctx, uids, strings.ToLower(strings.TrimSpace(action)), strings.TrimSpace(mailbox), strings.TrimSpace(targetMailbox), fail); err != nil {
		fail(uids, err)
	}
	return errs
}

// uidSet renders UIDs as an IMAP sequence set: "3,7,9".
func uidSet(uids []int) string {
	parts := make([]string, len(uids))
	for i, uid := range uids {
		parts[i] = strconv.Itoa(uid)
	}
	return strings.Join(parts, ",")
}

// applyToUIDs returns an error for the whole set, or reports partial failures
// (archive's per-year moves) through fail.
func (c *APIClient) applyToUIDs(ctx context.Context, uids []int, action, mailbox, targetMailbox string, fail func([]int, error)) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	// Both selection helpers use SELECT, not EXAMINE. Re-select the source
	// read-write even when this connection previously examined it.
	d, err := c.ensureConnectedLocked()
	if err != nil {
		return err
	}
	if err := c.selectMailboxLocked(d, mailbox); err != nil {
		return err
	}
	// targetMailbox reaches UID MOVE (and CREATE), so it is a protocol sink in
	// its own right and is not covered by the select above.
	if err := validateOptionalMailboxName(targetMailbox); err != nil {
		return err
	}
	set := uidSet(uids)
	quoted := func(folder string) string { return `"` + goimap.AddSlashes.Replace(folder) + `"` }
	move := func(set, folder string) error {
		_, err := d.Exec("UID MOVE "+set+" "+quoted(folder), false, goimap.RetryCount, nil)
		return err
	}
	store := func(flags string) error {
		_, err := d.Exec("UID STORE "+set+" "+flags, false, goimap.RetryCount, nil)
		return err
	}
	// moveToSpecial routes to the folder the SERVER says serves this purpose
	// (RFC 6154 attribute, else conventional name), creating it only when the
	// account has none.
	moveToSpecial := func(use string) error {
		folder, err := c.specialFolderLocked(d, use)
		if err != nil {
			return err
		}
		return move(set, folder)
	}

	switch action {
	case "read":
		if err := store(`+FLAGS (\Seen)`); err != nil {
			return fmt.Errorf("imap mark seen uid %s: %w", set, err)
		}
	case "unread":
		if err := store(`-FLAGS (\Seen)`); err != nil {
			return fmt.Errorf("imap mark unseen uid %s: %w", set, err)
		}
	case "flag":
		if err := store(`+FLAGS (\Flagged)`); err != nil {
			return fmt.Errorf("imap flag uid %s: %w", set, err)
		}
	case "unflag":
		if err := store(`-FLAGS (\Flagged)`); err != nil {
			return fmt.Errorf("imap unflag uid %s: %w", set, err)
		}
	case "archive":
		// Each message goes under its own year (Date header, else arrival) in
		// the account's archive folder, spelled with the server's delimiter.
		// One overview fetch dates the whole set; a failed fetch files it
		// under this year, as before.
		emails, _ := d.GetOverviews(uids...)
		byYear := map[int][]int{}
		for _, uid := range uids {
			year := time.Now().Year()
			if e := emails[uid]; e != nil {
				ts := e.Sent
				if ts.IsZero() {
					ts = e.Received
				}
				if !ts.IsZero() {
					year = ts.UTC().Year()
				}
			}
			byYear[year] = append(byYear[year], uid)
		}
		years := make([]int, 0, len(byYear))
		for year := range byYear {
			years = append(years, year)
		}
		sort.Ints(years)
		for _, year := range years {
			group := byYear[year]
			folder, err := c.childOfSpecialFolderLocked(d, useArchive, strconv.Itoa(year))
			if err != nil {
				fail(group, fmt.Errorf("imap move uid %s to yearly archive: %w", uidSet(group), err))
				continue
			}
			if err := move(uidSet(group), folder); err != nil {
				fail(group, fmt.Errorf("imap move uid %s to %q: %w", uidSet(group), folder, err))
			}
		}
	case "spam":
		if err := moveToSpecial(useJunk); err != nil {
			return fmt.Errorf("imap move uid %s to the junk folder: %w", set, err)
		}
	case "delete":
		// Already in the trash? Asked with the non-creating lookup: an
		// account with no trash folder should not acquire one because
		// something asked a question about it.
		trash, ok := "", false
		if mailbox != "" {
			trash, ok = c.existingSpecialFolderLocked(d, useTrash)
		}
		if ok && strings.EqualFold(mailbox, trash) {
			// Delete in Trash is permanent. \Deleted alone leaves the message
			// on any server that does not expunge by itself; only these UIDs
			// are expunged, because a mailbox-wide EXPUNGE also removes what
			// other clients marked.
			ok, err := supportsUIDExpunge(d)
			if err != nil {
				return fmt.Errorf("imap capability: %w", err)
			}
			if !ok {
				return errors.New("this mail server cannot permanently delete one message (no UIDPLUS); empty Trash with your mail provider")
			}
			if err := store(`+FLAGS (\Deleted)`); err != nil {
				return fmt.Errorf("imap delete uid %s from Trash: %w", set, err)
			}
			if err := uidExpunge(d, set); err != nil {
				return fmt.Errorf("imap expunge uid %s from Trash: %w", set, err)
			}
			return nil
		}
		if err := moveToSpecial(useTrash); err != nil {
			return fmt.Errorf("imap move uid %s to the trash folder: %w", set, err)
		}
	case "move":
		if targetMailbox == "" {
			return errors.New("target mailbox is required")
		}
		if strings.EqualFold(mailbox, targetMailbox) {
			return nil
		}
		if err := ensureFolderThenRun(d, targetMailbox, func(folder string) error { return move(set, folder) }); err != nil {
			return fmt.Errorf("imap move uid %s to %q: %w", set, targetMailbox, err)
		}
	default:
		return fmt.Errorf("unsupported inbox action %q", action)
	}
	return nil
}
