package imap

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// SnoozedFolder holds snoozed mail until it wakes.
const SnoozedFolder = "Snoozed"

// ErrNoMessageID is returned for a message without exactly one valid Message-ID.
var ErrNoMessageID = errors.New("message has no single valid Message-ID")

// MessageIDOf returns the Message-ID of uid in folder.
func MessageIDOf(ctx context.Context, c Client, folder string, uid int) (string, error) {
	got, err := c.FetchHeaderFields(ctx, folder, []int{uid}, "Message-ID")
	if err != nil {
		return "", err
	}
	lines, ok := got[uid]
	if !ok {
		return "", ErrNoMessageID
	}
	id := singleMessageID(lines)
	if id == "" {
		return "", ErrNoMessageID
	}
	return id, nil
}

// MessageIDRefs maps Message-ID to UID for the newest n messages in folder.
// A Message-ID shared by several messages maps to the newest. complete is
// false when some listed message's headers could not be fetched: a Message-ID
// missing from refs is then unknown, not absent.
func MessageIDRefs(ctx context.Context, c Client, folder string, n int) (refs map[string]int, complete bool, err error) {
	overviews, err := c.ListOverviews(ctx, folder, n)
	if err != nil {
		return nil, false, err
	}
	pending := make([]int, 0, len(overviews))
	for _, ov := range overviews {
		pending = append(pending, ov.UID)
	}
	refs = map[string]int{}
	// A batch stops at its byte budget; fetch the rest until a call makes no progress.
	for len(pending) > 0 {
		got := map[int]bool{}
		if err := EachHeader(ctx, c, folder, pending, func(uid int, lines []string) {
			got[uid] = true
			if id := singleMessageID(lines); id != "" && uid > refs[id] {
				refs[id] = uid
			}
		}, "Message-ID"); err != nil {
			return nil, false, err
		}
		if len(got) == 0 {
			return refs, false, nil
		}
		pending = slices.DeleteFunc(pending, func(uid int) bool { return got[uid] })
	}
	return refs, true, nil
}

// OverviewByID returns the overview of uid in folder, or false when it is gone.
func OverviewByID(ctx context.Context, c Client, folder string, uid int) (Overview, bool, error) {
	page, _, err := c.ListOverviewsBefore(ctx, folder, uid+1, 1)
	if err != nil || len(page) == 0 || page[0].UID != uid {
		return Overview{}, false, err
	}
	return page[0], true, nil
}

// EachBody hands fn the content of each of uids that could be read, in their order, until fn
// returns false. A client that can (both of ours) reads them one after the other or a few at a
// time, so a page of large messages is never in memory together. fn must not use c.
func EachBody(ctx context.Context, c Client, folder string, uids []int, fn func(uid int, content MessageContent) bool) error {
	if each, ok := c.(interface {
		EachMessageBody(ctx context.Context, folder string, uids []int, fn func(uid int, content MessageContent) bool) error
	}); ok {
		return each.EachMessageBody(ctx, folder, uids, fn)
	}
	contents, err := c.GetMessageBodies(ctx, folder, uids)
	if err != nil {
		return err
	}
	for _, uid := range uids {
		if content, ok := contents[uid]; ok && !fn(uid, content) {
			break
		}
	}
	return nil
}

// EachHeader hands fn the named header lines of each of uids that could be read, in their
// order. The native client reads them one after the other or a few at a time, so the headers
// of a page are never in memory together when fn keeps little of them. fn must not use c.
func EachHeader(ctx context.Context, c Client, folder string, uids []int, fn func(uid int, lines []string), fields ...string) error {
	if each, ok := c.(interface {
		EachHeader(ctx context.Context, folder string, uids []int, fn func(uid int, lines []string), fields ...string) error
	}); ok {
		return each.EachHeader(ctx, folder, uids, fn, fields...)
	}
	got, err := c.FetchHeaderFields(ctx, folder, uids, fields...)
	if err != nil {
		return err
	}
	for _, uid := range uids {
		if lines, ok := got[uid]; ok {
			delete(got, uid)
			fn(uid, lines)
		}
	}
	return nil
}

func singleMessageID(lines []string) string {
	values := HeaderMap(lines)["Message-Id"]
	if len(values) != 1 {
		return ""
	}
	ids := mailmsg.MessageIDs(values[0])
	if len(ids) != 1 {
		return ""
	}
	return strings.Clone(ids[0]) // not the whole line with it
}
