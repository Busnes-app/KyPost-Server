//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func TestNativeOutboundSafetyAdmissionAndRecovery(t *testing.T) {
	for _, mode := range []string{"clean", "spam", "files", "unavailable", "unavailable-spam", "autoreply"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			sender, u, job := outboundFixture(t)
			job.Deliveries[0].Recipients = []string{"recipient@outside.test"}
			raw := bytes.ReplaceAll(job.Deliveries[0].Raw, []byte("recipient@example.test"), []byte("recipient@outside.test"))
			raw = bytes.ReplaceAll(raw, []byte("message"), []byte("PRIVATE-BODY-NEVER-LOG"))
			if mode == "files" {
				raw = bytes.Replace(raw, []byte("\r\n\r\n"), []byte("\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nbody\r\n--x\r\nContent-Disposition: attachment; filename=\"PRIVATE-NAME.pdf\"\r\n\r\nfile\r\n--x--\r\n"), 1)
			}
			job.Deliveries[0].Raw = raw
			store, err := state.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			sender.Safety = store
			var logs bytes.Buffer
			sender.Logger, err = logging.NewWithOutput(&logs)
			if err != nil {
				t.Fatal(err)
			}
			var engineDown atomic.Bool
			var scans atomic.Int32
			engineDown.Store(strings.HasPrefix(mode, "unavailable") || mode == "autoreply")
			spam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				scans.Add(1)
				if engineDown.Load() {
					w.WriteHeader(503)
					return
				}
				if strings.Contains(mode, "spam") || mode == "autoreply" {
					_, _ = io.WriteString(w, `{"score":1000,"action":"reject","is_skipped":true,"symbols":{"GTUBE":{}}}`)
				} else {
					_, _ = io.WriteString(w, `{"score":0,"action":"no action","is_skipped":false,"symbols":{}}`)
				}
			}))
			defer spam.Close()
			t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
			t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", spam.URL+"/checkv2")
			t.Setenv("KYPOST_OUTBOUND_SPAM_STRIKES", "1")
			sends := 0
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { sends++; return "", nil })
			defer mailmsg.SetRelayTransportForTest(nil)
			id := map[string]string{"clean": "22222222-2222-4222-8222-222222222221", "spam": "22222222-2222-4222-8222-222222222222", "files": "22222222-2222-4222-8222-222222222223", "unavailable": "22222222-2222-4222-8222-222222222224", "unavailable-spam": "22222222-2222-4222-8222-222222222225", "autoreply": "22222222-2222-4222-8222-222222222226"}[mode]
			if mode == "autoreply" {
				// An outside sender picks an out-of-office reply's subject: refused, never a strike.
				job.AutoReply = true
				if err = sender.Queue(ctx, u.ID, id, job); err != nil {
					t.Fatal(err)
				}
				engineDown.Store(false)
				if err = sender.Recover(ctx, u.ID, id); !errors.Is(err, outboundscan.ErrSpam) || sends != 0 {
					t.Fatalf("auto-reply retry: %v sends=%d", err, sends)
				}
				if statuses, _, err := sender.Status(ctx, u.ID, id); err != nil || statuses[0].State != "quarantined" {
					t.Fatalf("auto-reply not quarantined: %+v %v", statuses, err)
				}
				if _, err = sender.Send(ctx, u.ID, strings.Replace(id, "22222222-2222", "44444444-4444", 1), job); !errors.Is(err, outboundscan.ErrSpam) {
					t.Fatalf("auto-reply send: %v", err)
				}
				if err = store.SendRefusal(ctx, u.ID, "", nil, time.Now().Unix()); err != nil {
					t.Fatalf("auto-reply refusal struck the account: %v", err)
				}
				return
			}
			// Another account's job, queued before the mailbox passed on, isn't scanned and is no
			// strike against its new owner.
			another := job
			another.Account = "the former owner"
			if err := sender.CheckSafety(ctx, u.ID, id, another); !errors.Is(err, ErrNativeOutboundStale) || scans.Load() != 0 {
				t.Fatalf("another account's job: %v scans=%d", err, scans.Load())
			}
			result, err := sender.Send(ctx, u.ID, id, job)
			switch mode {
			case "clean":
				if err != nil || !result.Accepted || sends != 1 {
					t.Fatalf("clean: %+v %v sends=%d", result, err, sends)
				}
				// Send checked the job once; a recheck of the same bytes reuses it.
				if err = sender.CheckSafety(ctx, u.ID, id, job); err != nil || scans.Load() != 1 {
					t.Fatalf("clean recheck: %v scans=%d", err, scans.Load())
				}
			case "spam", "files":
				want := outboundscan.ErrSpam
				if mode == "files" {
					want = outboundscan.ErrFiles
				}
				if !errors.Is(err, want) || sends != 0 {
					t.Fatalf("refusal: %+v %v sends=%d", result, err, sends)
				}
				if _, _, err = sender.Status(ctx, u.ID, id); err == nil {
					t.Fatal("refused message entered outbox")
				}
				err = store.SendRefusal(ctx, u.ID, "", nil, time.Now().Unix())
				if paused := errors.Is(err, state.ErrSendPaused); paused != (mode == "spam") {
					t.Fatalf("strike pause=%t for %s: %v", paused, mode, err)
				}
			case "unavailable", "unavailable-spam":
				if !errors.Is(err, outboundscan.ErrPending) || sends != 0 {
					t.Fatalf("down: %+v %v sends=%d", result, err, sends)
				}
				statuses, _, err := sender.Status(ctx, u.ID, id)
				if err != nil || statuses[0].State != "queued" {
					t.Fatalf("not safely queued: %+v %v", statuses, err)
				}
				if err = sender.Recover(ctx, u.ID, id); !errors.Is(err, outboundscan.ErrPending) || sends != 0 {
					t.Fatalf("down recovery sent: %v sends=%d", err, sends)
				}
				// Scheduled dispatch uses Queue: nil means "handed to the outbox", never a resend.
				later := strings.Replace(id, "22222222-2222", "33333333-3333", 1)
				if err = sender.Queue(ctx, u.ID, later, job); err != nil || sends != 0 {
					t.Fatalf("down Queue: %v sends=%d", err, sends)
				}
				if statuses, _, err := sender.Status(ctx, u.ID, later); err != nil || statuses[0].State != "queued" {
					t.Fatalf("down Queue not held in the outbox: %+v %v", statuses, err)
				}
				engineDown.Store(false)
				if mode == "unavailable-spam" {
					if err = sender.Recover(ctx, u.ID, id); !errors.Is(err, outboundscan.ErrSpam) || sends != 0 {
						t.Fatalf("rejected retry: %v sends=%d", err, sends)
					}
					statuses, _, err = sender.Status(ctx, u.ID, id)
					if err != nil || statuses[0].State != "quarantined" {
						t.Fatalf("rejected retry not quarantined: %+v %v", statuses, err)
					}
				} else if err = sender.Recover(ctx, u.ID, id); err != nil || sends != 1 {
					t.Fatalf("recovered: %v sends=%d", err, sends)
				}
			}
			for _, secret := range []string{"PRIVATE-BODY-NEVER-LOG", "PRIVATE-NAME", "recipient@outside.test", "retained"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatalf("correspondence in logs: %s", secret)
				}
			}
		})
	}
}
