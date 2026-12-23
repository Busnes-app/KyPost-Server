package dbbackend

import (
	"context"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// oweFor ends what no longer can be done, such as a claim in a mailbox deleted since. It is a
// day, and shorter than marks are kept: giving back may need the claim's mark.
const oweFor = pgdialect.MarksKept - time.Hour

type debt struct {
	work  func(context.Context) error
	until time.Time
}

var owed = struct {
	sync.Mutex
	debts []debt
	every time.Duration // the pause between two tries; tests shorten it
}{every: 5 * time.Second}

// Owe runs work, and again every few seconds until it returns nil, for a day at most. It gives
// back a claim after which nothing was done, while the database is away for longer than a
// request can wait. work must be safe to repeat and touch only this very claim, however late it
// runs. It is held in memory: a process that ends first leaves the claim as a crash does.
func Owe(work func(context.Context) error) {
	if tryOwed(work) == nil {
		return
	}
	owed.Lock()
	defer owed.Unlock()
	owed.debts = append(owed.debts, debt{work, time.Now().Add(oweFor)})
	if len(owed.debts) == 1 {
		go payOwed()
	}
}

func tryOwed(work func(context.Context) error) error {
	// Not the caller's context: its end may be why the claim is given back.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return work(ctx)
}

// payOwed runs while anything is owed.
func payOwed() {
	for {
		owed.Lock()
		pause := owed.every
		owed.Unlock()
		time.Sleep(pause)
		owed.Lock()
		debts := owed.debts
		owed.Unlock()
		var left []debt
		for _, d := range debts {
			if tryOwed(d.work) != nil && time.Now().Before(d.until) {
				left = append(left, d)
			}
		}
		owed.Lock()
		owed.debts = append(left, owed.debts[len(debts):]...) // and what came meanwhile
		done := len(owed.debts) == 0
		owed.Unlock()
		if done {
			return
		}
	}
}
