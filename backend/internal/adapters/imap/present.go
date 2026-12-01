package imap

import (
	"context"
	"fmt"
	"slices"
	"strings"

	goimap "github.com/BrianLeishman/go-imap"
)

// PresentUIDs returns which of uids are still in folder, ascending. A device
// holds mail below its sync window that no delta or snapshot speaks for; this
// is how it learns which of those rows were deleted or moved elsewhere.
func PresentUIDs(ctx context.Context, c Client, folder string, uids []int) ([]int, error) {
	if p, ok := c.(interface {
		PresentUIDs(ctx context.Context, folder string, uids []int) ([]int, error)
	}); ok {
		return p.PresentUIDs(ctx, folder, uids)
	}
	// ponytail: one indexed lookup per UID (native). Add a batched store query
	// if native devices hold enough paged mail for this to show.
	out := []int{}
	for _, uid := range uids {
		_, found, err := OverviewByID(ctx, c, folder, uid)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, uid)
		}
	}
	slices.Sort(out)
	return out, nil
}

// PresentUIDs is one UID SEARCH over exactly the asked UIDs: no FETCH, and an
// expunged UID simply does not match.
func (c *APIClient) PresentUIDs(ctx context.Context, mailbox string, uids []int) ([]int, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(uids) == 0 {
		return []int{}, nil
	}
	d, err := c.ensureConnectedLocked()
	if err != nil {
		return nil, err
	}
	if err := c.selectMailboxLocked(d, strings.TrimSpace(mailbox)); err != nil {
		return nil, err
	}
	found, err := d.SearchUIDs(goimap.Search().UID(uidSetCriteria(uids)))
	if err != nil {
		return nil, fmt.Errorf("imap search present uids: %w", err)
	}
	// Answer only for what was asked, whatever the server returned.
	found = slices.DeleteFunc(found, func(uid int) bool { return !slices.Contains(uids, uid) })
	slices.Sort(found)
	return slices.Compact(found), nil
}
