package mailbox

import (
	"context"
	"errors"
	"slices"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// SearchPoint is where the next run of a search goes on. It names places in one folder of one
// mailbox and grants nothing; whoever hands it out binds it to the person, the mailbox and the
// search. The zero value is the beginning.
type SearchPoint struct {
	After int64   `json:"a"`           // the mailbox's change up to which newer mail was looked at
	Below int64   `json:"b"`           // from this ID on, everything was; 1: the whole folder
	Again []int64 `json:"r,omitempty"` // but these, whose text could not be read
	Ahead bool    `json:"h,omitempty"` // messages below Below were found too
}

// maxSearchAgain bounds Again. ponytail: past it the point stays where it is, so a folder with
// more texts that cannot be read, and are not known as lost, is searched from there each time.
const maxSearchAgain = 50

// maxSearchGone ends a run at the page of changes that fills Gone; the next goes on from there.
var maxSearchGone = 1000

func (p SearchPoint) valid() bool {
	return p.After >= 0 && p.Below >= 0 && len(p.Again) <= maxSearchAgain
}

// SearchRun is what one run of a search found.
type SearchRun struct {
	Found     []imapadapter.Overview // newest first
	Lost      []int64                // messages whose text is lost: searching again does not help, bringing the objects back does
	TooLarge  []int64                // messages whose text alone is more than a search may read: they are never searched
	Gone      []int64                // changed since the point the run began at, and no longer matches of this folder
	Continued bool                   // the run went on from its point; if not, it began anew
	Next      *SearchPoint           // nil once every message was looked at
}

// SearchFrom is SearchMessages in runs: one that cannot look at everything, or fills its limit,
// says where the next goes on. No message is left out: what arrived, was moved in or changed
// since the first run is looked at first, then what is older than the last message looked at,
// then the messages whose text could not be read, and at last what changed meanwhile: the
// runs together end with what one search at the end of the last would find. One that changed
// since it was found can be found again. A run that fails with anything but
// imapadapter.ErrIncomplete is repeated from the point it began at.
func (c *Client) SearchFrom(ctx context.Context, folder, field, query string, limit int, from SearchPoint) (SearchRun, error) {
	from.Again = slices.Clone(from.Again)
	walk := &searchWalk{at: from, follow: true, continued: from.Below > 0}
	found, err := c.search(ctx, folder, field, query, limit, walk)
	slices.SortFunc(found, func(a, b imapadapter.Overview) int { return b.UID - a.UID })
	run := SearchRun{Found: found, Lost: walk.lost, TooLarge: walk.tooLarge, Gone: walk.gone, Continued: walk.continued}
	if (err == nil || errors.Is(err, imapadapter.ErrIncomplete)) && (!walk.ended || walk.held || len(walk.at.Again) > 0) {
		run.Next = &walk.at
	}
	return run, err
}

// searchWalk is one run's way through a folder.
type searchWalk struct {
	at        SearchPoint
	follow    bool // keep the point, for a next run
	continued bool
	texts     bool // the run has searched a text
	held      bool // a message was passed without a look at its text: the point stays before it
	ended     bool // the run came to the end of the folder
	recheck   bool // the messages looked at now may have been found before
	found     []imapadapter.Overview
	lost      []int64
	tooLarge  []int64
	gone      []int64 // never one that is in found
}

func (w *searchWalk) add(o imapadapter.Overview) {
	w.forget(int64(o.UID))
	w.gone = without(w.gone, int64(o.UID))
	w.found = append(w.found, o)
	w.at.Ahead = w.at.Ahead || w.held
}

// miss notes a message that is no match, or no longer one.
func (w *searchWalk) miss(id int64) {
	w.forget(id)
	if w.continued && w.recheck && !slices.Contains(w.gone, id) {
		w.gone = append(w.gone, id)
	}
}

// forget takes back what this run said of a message.
func (w *searchWalk) forget(id int64) {
	w.found = slices.DeleteFunc(w.found, func(o imapadapter.Overview) bool { return int64(o.UID) == id })
	w.lost, w.tooLarge = without(w.lost, id), without(w.tooLarge, id)
}

func without(ids []int64, id int64) []int64 {
	return slices.DeleteFunc(ids, func(other int64) bool { return other == id })
}

func (w *searchWalk) read(id int64) {
	w.at.Again = without(w.at.Again, id)
}

// unread keeps a message whose text could not be read for later, behind the others.
func (w *searchWalk) unread(id int64) {
	w.read(id)
	if len(w.at.Again) == maxSearchAgain {
		w.held = true
	} else if w.follow {
		w.at.Again = append(w.at.Again, id)
	}
}

// stopAt ends a run at a message whose text took the rest of its time or budget. The next run
// begins with it, or passes it if this one began with it: each run gets further. alone: the text
// is over the budget by itself, so no later run can search it either.
func (w *searchWalk) stopAt(id int64, done func(id int64), alone bool, err error) error {
	if !w.texts {
		if alone {
			w.read(id)
			w.miss(id)
			w.tooLarge = append(w.tooLarge, id)
		} else {
			w.unread(id)
		}
		w.pass(id, done)
	}
	return err
}

func (w *searchWalk) pass(id int64, done func(id int64)) {
	if !w.held {
		done(id)
	}
}

// listIDs returns the live messages among ids in folder, at most one page of them.
func (s *Store) listIDs(ctx context.Context, folder string, ids []int64) (map[int64]Message, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var messages []Message
	var err error
	if s.shared != nil {
		messages, err = s.listShared(ctx, sharedListLive+` AND id = ANY ($4)`, folder, ids)
	} else {
		args := []any{folder}
		for _, id := range ids {
			args = append(args, id)
		}
		messages, err = s.listed(s.db.QueryContext(ctx, listColumns+` AND id IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, args...))
		s.openSubjects(ctx, messages)
	}
	here := make(map[int64]Message, len(messages))
	for _, m := range messages {
		here[m.ID] = m
	}
	return here, err
}

// walkSearch hands look the messages of one run, and moves the walk's point past those that
// look is done with.
func (s *Store) walkSearch(ctx context.Context, folder string, w *searchWalk, look func([]Message, func(int64)) (bool, error)) (full bool, err error) {
	again := slices.Clone(w.at.Again) // of earlier runs
	if w.continued {
		full, err = s.walkChanges(ctx, folder, w, look)
		if errors.Is(err, ErrCursor) {
			// Not a point of this mailbox as it is now, so neither is what the run said so far.
			*w = searchWalk{follow: w.follow, texts: w.texts}
		} else if full || err != nil {
			return full, err
		}
	}
	if w.follow && !w.continued {
		_, high, err := s.Changes(ctx, 0, 1)
		if err != nil {
			return false, err
		}
		w.at, again = SearchPoint{After: high}, nil
	}
	for below := w.at.Below; ; {
		messages, err := s.List(ctx, folder, below, 200)
		if err != nil {
			return false, err
		}
		if len(messages) == 0 {
			break
		}
		if full, err = look(messages, func(id int64) { w.at.Below = id }); full || err != nil {
			return full, err
		}
		below = messages[len(messages)-1].ID
	}
	if !w.held {
		w.at.Below = 1
	}
	again = slices.DeleteFunc(again, func(id int64) bool { return !slices.Contains(w.at.Again, id) })
	if len(again) > 0 {
		here, err := s.listIDs(ctx, folder, again)
		if err != nil {
			return false, err
		}
		var messages []Message
		for _, id := range again {
			if m, ok := here[id]; ok {
				messages = append(messages, m)
			} // else it left the folder, which its change tells
		}
		w.recheck = true
		full, err = look(messages, func(int64) {})
		w.recheck = false
		if full || err != nil {
			return full, err
		}
	}
	if !w.follow || w.held {
		return false, nil
	}
	return s.walkChanges(ctx, folder, w, look) // since the run began
}

// walkChanges looks at what changed, up to now, in the part of the folder that was looked at.
func (s *Store) walkChanges(ctx context.Context, folder string, w *searchWalk, look func([]Message, func(int64)) (bool, error)) (full bool, err error) {
	w.recheck = true
	defer func() { w.recheck = false }()
	for after := w.at.After; ; {
		changes, high, err := s.Changes(ctx, after, 200)
		if err != nil {
			return false, err
		}
		if len(changes) == 0 {
			if !w.held {
				w.at.After = high
			}
			return false, nil
		}
		// A message counts from its first change on this page: all of them are older than the look.
		first := map[int64]int64{}
		var ids []int64
		for _, change := range changes {
			// The changes of an erased message no longer name its folder.
			if _, ok := first[change.ID]; !ok && (change.Folder == folder || change.Folder == "") {
				first[change.ID] = change.Revision
				ids = append(ids, change.ID)
			}
		}
		here, err := s.listIDs(ctx, folder, ids)
		if err != nil {
			return false, err
		}
		var newer []Message
		for _, id := range ids {
			if m, ok := here[id]; !ok {
				w.read(id)
				w.miss(id)
			} else if id >= w.at.Below {
				newer = append(newer, m)
			} else if w.at.Ahead { // still ahead, where it is found again if it matches
				w.miss(id)
			}
		}
		if full, err = look(newer, func(id int64) { w.at.After = first[id] }); full || err != nil {
			return full, err
		}
		after = changes[len(changes)-1].Revision
		if !w.held {
			w.at.After = after
		}
		if len(w.gone) >= maxSearchGone {
			return true, nil
		}
	}
}
