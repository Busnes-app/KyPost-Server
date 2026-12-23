package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

const originalUsage = "usage: receiving original <mailbox> <message> --confirm <message>"

// runReceivingOriginal writes the readable original of an own copy that was sealed later
// (KYPOST_SEAL_STORED_COPIES) to output, while it is kept as a deleted body. Like
// receiving quarantine it runs as the runtime user, who holds the storage keys anyway, and
// asks for the message ID again. It changes nothing; its log line names IDs only.
func runReceivingOriginal(args []string, output io.Writer) (result error) {
	target, status := "", "read"
	defer func() {
		if result != nil {
			status = "refused"
		}
		slog.Info("stored copy original", "actor", "cli:"+strconv.Itoa(os.Geteuid()), "task_id", "stored-copies", "action", "original", "target", target, "result", status)
	}()
	if len(args) != 4 || args[2] != "--confirm" || args[3] != args[1] || !fsutil.SafePathComponent(args[0]) {
		return errors.New(originalUsage)
	}
	id, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || id <= 0 {
		return errors.New(originalUsage)
	}
	target = args[0] + "/" + args[1]
	info, err := os.Stat(config.StateDir())
	if err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("run as the owner of %s: docker compose exec --user kypost kypost-server kypost-server receiving original <mailbox> <message> --confirm <message>", config.StateDir())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := openReceivingRuntime(ctx, false)
	if err != nil {
		return err
	}
	defer r.close()
	a, found, err := r.life.NativeMailboxAssignment(args[0])
	if err != nil {
		return err
	}
	if !found {
		return errors.New("no such mailbox")
	}
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		return err
	}
	defer store.Close()
	raw, err := store.DeletedOriginal(ctx, id)
	if errors.Is(err, mailbox.ErrNotFound) {
		return errors.New("no original is kept for this message: it was never replaced, or more than 30 days ago")
	}
	if err != nil {
		return err
	}
	_, err = output.Write(raw)
	return err
}
