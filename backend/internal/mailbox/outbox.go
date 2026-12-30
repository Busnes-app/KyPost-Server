package mailbox

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/mail"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

var ErrOutbound = errors.New("native outbox unavailable or conflicting; preserve queued mail and reconcile ownership, relay and delivery evidence")

// OutboundJob contains immutable, already-authorized wire deliveries and a
// separately prepared Sent copy. Even signed-only wire MIME is encrypted on
// disk. This is server custody, not end-to-end confidentiality.
type OutboundJob struct {
	Independent        bool `json:",omitempty"`
	From               string
	RelayGeneration    string
	Deliveries         []OutboundDelivery
	Sent               []byte
	MaterialGeneration uint64
	DeviceID           string
	DeviceWitness      string
	NativeSendEpoch    uint64
	PGPRevision        uint64
	PGPFingerprint     string
	DirectoryRevision  int64
	// FromGeneration is the From address's ledger generation at queue time;
	// 0 only on jobs queued before per-address generations.
	FromGeneration     int64
	RequiresEnrollment bool
	ExpiresAt          int64
	// AutoReply marks a server-built out-of-office reply, whose subject an
	// outside sender chooses: a spam verdict refuses it but is no strike.
	AutoReply bool `json:",omitempty"`
	// Account is the account that queued the job. "" is a job from before a mailbox could
	// pass on: its founder's.
	Account string `json:",omitempty"`
	// System marks a server-generated suite notification for Feedback-ID.
	System bool `json:",omitempty"`
	// Calendar is set on a KyCalendar message (docs/calendar-sealed-send-v2.md 3a): who the
	// organizer's browser took the guest for. It is checked before each delivery, and an end
	// puts no notice into the sender's Inbox.
	Calendar string `json:",omitempty"`
	// CalendarKind is what such a message is to its guest (state.CalendarNew and the others). It
	// decides what the message is charged for.
	CalendarKind string `json:",omitempty"`
	// CalendarPart marks other mail that KyPost built with a calendar part: a booking's, or an
	// answer sent from webmail.
	CalendarPart bool `json:",omitempty"`
	// Supersedes names older jobs of this mailbox that end unsent in the transaction that
	// stores this one. Any of them being sent right now refuses it (ErrOutboundBusy).
	Supersedes []string `json:"-"`
	// Ended is set once the Sent copy was given up (endOwnCopy): Sent is gone, and
	// what the account must still be told is kept until it has been.
	Ended *endedCopy `json:",omitempty"`
	// Told is when the account was told that nobody got this, while Sent can't be in Drafts
	// (ReturnOutbound), and later when the last of Days was counted (countDay). Listed says
	// that TellUnsent told it.
	Told   int64 `json:",omitempty"`
	Days   int   `json:",omitempty"`
	Listed bool  `json:",omitempty"`
	// intent is set only on a compacted job (see compactOutbound): the
	// SHA-256 of its original intent. Such a job has no MIME, recipients,
	// Sent copy or frozen authority left, and is never claimable.
	intent []byte
}

// ServerWritten is the closed list of mail that may go unencrypted to a recipient with a
// key when it is queued: automatic replies alone, whose writer (processor) encrypts them
// itself. Before each attempt they are asked for the key like any other mail. Only server code
// sets AutoReply, never a request field. Calendar mail, KyPulse alerts and System are not on the list.
func (j OutboundJob) ServerWritten() bool { return j.AutoReply }

// outboundReceipt replaces a finished job's sealed intent. Receipt leads the
// JSON, so a sealed OutboundJob (which starts with "From") never matches
// outboundReceiptPrefix. Sent is the filed Sent copy's messages.digest, if any.
type outboundReceipt struct {
	Receipt         int
	Independent     bool `json:",omitempty"`
	From            string
	RelayGeneration string
	Deliveries      int
	Intent          []byte
	Sent            string
	Ended           *endedCopy `json:",omitempty"`
}

var outboundReceiptPrefix = []byte(`{"Receipt":1,`)

// LocalDeliveryGeneration is the sentinel RelayGeneration used for pure same-cell
// native-to-native outbox jobs that require no external SMTP relay configuration.
const LocalDeliveryGeneration = "00000000-0000-0000-0000-000000000000"

// LocalDeliveryGateway is the reserved mailbox receipt gateway ID for same-cell
// native-to-native local handoffs.
const LocalDeliveryGateway = "native-local"

type OutboundDelivery struct {
	Recipients []string
	Raw        []byte
	Local      bool `json:",omitempty"`
	// InterCell retains the relay slot's known suite destination across retries.
	InterCell bool `json:",omitempty"`
	// Class is the job's Calendar, lent to the send rule with the one delivery it judges.
	Class string `json:"-"`
}
type OutboundStatus struct {
	Sequence    int    `json:"sequence"`
	State       string `json:"state"`
	Attempts    int    `json:"attempts"`
	NextAttempt int64  `json:"nextAttempt"`
}

const maxOutboundBytes = 128 << 20

// MaxOutbound is how many bytes the messages of one job may have together.
const MaxOutbound = 64 << 20

func outboundID(id string) bool { return len(id) == 36 && fsutil.SafePathComponent(id) }

func (s *Store) outboundKey(master []byte, id string) ([]byte, error) {
	if len(master) != 32 || !outboundID(id) {
		return nil, ErrOutbound
	}
	// Domain separation reuses the retained relay master key; immutable mailbox
	// namespace and job ID prevent copying ciphertext between owners/jobs.
	binding, err := json.Marshal([]any{"kypost:outbox:v1", s.owner, s.namespace, id})
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, master, nil, string(binding), 32)
}

func (s *Store) validateOutbound(job OutboundJob) error {
	from, err := mail.ParseAddress(job.From)
	if err != nil || from.Address != job.From || strings.ContainsAny(job.From, "\r\n\x00") || !outboundID(job.RelayGeneration) || len(job.Deliveries) == 0 || len(job.Deliveries) > 100 || len(job.DeviceID) > 512 || len(job.DeviceWitness) > 64 || len(job.PGPFingerprint) > 128 || job.DirectoryRevision < 0 || job.FromGeneration < 0 || job.ExpiresAt < 0 || !strings.Contains(job.From, "@") {
		return ErrOutbound
	}
	if job.Ended != nil && len(job.Sent) > 0 {
		return ErrOutbound
	}
	total := len(job.Sent)
	if int64(total) > s.limits.MessageBytes {
		return mailmsg.ErrMessageTooLarge
	}
	if len(job.Sent) > 0 {
		if _, _, err := rawMetadata(job.Sent); err != nil {
			return ErrOutbound
		}
	}
	recipients := map[string]bool{}
	for _, delivery := range job.Deliveries {
		if (job.Independent || delivery.Local || delivery.InterCell) && len(delivery.Recipients) != 1 {
			return ErrOutbound
		}
		if len(delivery.Recipients) == 0 || len(delivery.Recipients) > 100 || int64(len(delivery.Raw)) > s.limits.MessageBytes {
			return ErrOutbound
		}
		normalized, err := mailmsg.NormalizeSMTPMessage(delivery.Raw)
		if err != nil || !bytes.Equal(normalized, delivery.Raw) {
			return ErrOutbound
		}
		msg, err := mail.ReadMessage(bytes.NewReader(delivery.Raw))
		if err != nil {
			return ErrOutbound
		}
		headerFrom, err := mail.ParseAddress(msg.Header.Get("From"))
		h := textproto.MIMEHeader(msg.Header)
		if err != nil || headerFrom.Address != job.From || len(h.Values("From")) != 1 || len(h.Values("Bcc")) != 0 || len(h.Values("Resent-Bcc")) != 0 || len(h.Values("Resent-From")) != 0 || len(h.Values("Resent-Sender")) != 0 {
			return ErrOutbound
		}
		if sender := h.Values("Sender"); len(sender) > 0 {
			a, err := mail.ParseAddress(sender[0])
			if len(sender) != 1 || err != nil || a.Address != job.From {
				return ErrOutbound
			}
		}
		for _, recipient := range delivery.Recipients {
			a, err := mail.ParseAddress(recipient)
			canonical := strings.ToLower(recipient)
			if err != nil || a.Address != recipient || strings.ContainsAny(recipient, "\r\n\x00") || recipients[canonical] || len(recipients) >= 100 {
				return ErrOutbound
			}
			recipients[canonical] = true
		}
		total += len(delivery.Raw)
	}
	if total > MaxOutbound {
		return mailmsg.ErrMessageTooLarge
	}
	return nil
}

// QueueOutbound must run inside the caller's current authority fence. It commits
// every delivery and reserves Sent capacity before any network I/O. Exact
// idempotent replay retains all states; differing intent is never adopted.
func (s *Store) QueueOutbound(ctx context.Context, master []byte, id string, job OutboundJob) error {
	return SendingPass(ctx, func(ctx context.Context) error { return s.queueOutbound(ctx, master, id, job) })
}

func (s *Store) queueOutbound(ctx context.Context, master []byte, id string, job OutboundJob) error {
	if err := s.validateOutbound(job); err != nil {
		return err
	}
	if size, err := OutboundSize(job); err != nil {
		return err
	} else if err := roomToRead(ctx, size); err != nil {
		return err
	}
	sealed, err := s.sealOutbound(master, id, job)
	if err != nil {
		return err
	}
	if s.shared != nil {
		err = s.queueOutboundShared(ctx, master, id, job, sealed)
	} else {
		err = s.queueOutboundFile(ctx, master, id, job, sealed)
	}
	if err == nil {
		s.holdJob(ctx, id, sealed, int64(len(sealed)), job)
	}
	return err
}

func (s *Store) queueOutboundFile(ctx context.Context, master []byte, id string, job OutboundJob, sealed []byte) error {
	release, err := s.clearOutboundIdle()
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox WHERE id=?", id).Scan(&exists); err != nil {
		return err
	}
	if exists != 0 {
		prior, _, _, err := s.readOutbound(ctx, tx, master, id)
		if err != nil {
			return err
		}
		if !sameOutbound(prior, job) {
			return ErrConflict
		}
		return tx.Commit()
	}
	var used, count int64
	if err = tx.QueryRowContext(ctx, "SELECT records,payload_bytes FROM usage WHERE id=1").Scan(&count, &used); err != nil {
		return err
	}
	if err := s.supersedeOutbound(ctx, tx, master, job.Supersedes); err != nil {
		return err
	}
	reserved, sentBytes, err := s.outboundFits(ctx, Usage{Records: count, Bytes: used}, job, sealed)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO outbox(id,ciphertext,sent_bytes,sent_reserved) VALUES(?,?,?,?)", id, sealed, sentBytes, reserved); err != nil {
		return err
	}
	if job.Independent {
		if _, err = tx.ExecContext(ctx, "INSERT INTO outbox_independent(job) VALUES(?)", id); err != nil {
			return err
		}
	}
	for sequence := range job.Deliveries {
		if _, err = tx.ExecContext(ctx, "INSERT INTO outbox_deliveries(job,sequence,state) VALUES(?,?,'queued')", id, sequence); err != nil {
			return err
		}
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.notifyPoolCommit(ctx)
	return nil
}

// sealOutbound validates job and seals it for id, as it is stored.
func (s *Store) sealOutbound(master []byte, id string, job OutboundJob) ([]byte, error) {
	if err := s.validateOutbound(job); err != nil {
		return nil, err
	}
	key, err := s.outboundKey(master, id)
	if err != nil {
		return nil, err
	}
	return sealJob(key, job)
}

// queuedIntent is the digest of what QueueOutbound was given for j, which a job keeps when it
// gives up its content.
func (j OutboundJob) queuedIntent() ([]byte, error) {
	if j.intent != nil {
		return j.intent, nil
	}
	if j.Ended != nil {
		return j.Ended.Intent, nil
	}
	return intentDigest(j)
}

// sameOutbound reports whether a replayed QueueOutbound carries prior's exact intent.
func sameOutbound(prior, job OutboundJob) bool {
	old, err := prior.queuedIntent()
	if err != nil {
		return false
	}
	digest, err := intentDigest(job)
	return err == nil && bytes.Equal(old, digest)
}

// outboundFits checks a new job against the mailbox's usage and the drive and
// pool reserves, returning its Sent reservation (0 or 1). The Sent copy is
// counted here, before sending, so filing it after the relay accepted the mail
// (FileOutboundSent) never has to be refused.
func (s *Store) outboundFits(ctx context.Context, used Usage, job OutboundJob, sealed []byte) (int, int64, error) {
	reserved := 0
	if len(job.Sent) > 0 {
		reserved = 1
	}
	n := int64(len(job.Sent))
	free := s.limits.PayloadBytes - used.Bytes - int64(len(sealed))
	if used.Records+int64(1+len(job.Deliveries)+reserved) > int64(s.limits.Records) || n > free {
		return 0, 0, ErrCapacity
	}
	// Hold the sealed upper bound where there is room for it. Without that room the
	// plain size decides, so a send is refused only where a plain copy would be.
	if room := min(s.sealedBound(len(job.Sent)), free); room > n && s.admitBytes(ctx, int64(len(sealed))+room) == nil {
		return reserved, room, nil
	}
	return reserved, n, s.admitBytes(ctx, int64(len(sealed))+n)
}

// admitBytes asks the drive reserve and the org's pool for n more bytes.
func (s *Store) admitBytes(ctx context.Context, n int64) error {
	if err := s.checkReserve(n, false); err != nil {
		return err
	}
	return s.checkPool(ctx, n, false)
}

// sealedBound is the most an n-byte Sent copy can take once filed: its sealed
// upper bound within the message limit, never less than n; 0 without a copy.
func (s *Store) sealedBound(n int) int64 {
	if n == 0 {
		return 0
	}
	return max(min(sealGrowth(n), s.limits.MessageBytes), int64(n))
}

// heldForSent reports whether held is a room sentReservation could have kept for
// an n-byte Sent copy: the plain size up to its sealed bound.
func heldForSent(held int64, n int) bool {
	if n == 0 {
		return held == 0
	}
	return held >= int64(n) && held <= max(sealGrowth(n), int64(n))
}

// copyRoom is how large the filed copy of an n-byte Sent may be: what its job
// held, or up to its sealed bound where the mailbox, the drive reserve and the
// org's pool have the difference now. Filing therefore never exceeds any of them.
func (s *Store) copyRoom(ctx context.Context, n int, held, used int64) int64 {
	room := min(s.sealedBound(n), held+max(s.limits.PayloadBytes-used, 0))
	if room > held && s.admitBytes(ctx, room-held) == nil {
		return room
	}
	return held
}

// outboxRow is one job as checkOutbound reads it, loaded by either layout:
// the row (of a ciphertext over largeOpen only its head), its filed Sent copy's
// digest (nil without one), its independence marker count and its deliveries
// in sequence order.
type outboxRow struct {
	raw                           []byte
	size, sentBytes, sentReserved int64
	sentID                        sql.NullInt64
	sentDigest                    *string
	independent                   int
	deliveries                    []outboxDelivery
}

type outboxDelivery struct {
	OutboundStatus
	claim string
}

func (s *Store) readOutbound(ctx context.Context, tx *sql.Tx, master []byte, id string) (OutboundJob, []OutboundStatus, int64, error) {
	return s.loadOutbound(ctx, master, id, func() (outboxRow, error) { return readOutboxRow(ctx, tx, id) }, func(size int64, yield func([]byte) error) error {
		for at := int64(1); at <= size; at += outboxPiece {
			var p []byte
			if err := tx.QueryRowContext(ctx, "SELECT substr(ciphertext,CAST(? AS integer),CAST(? AS integer)) FROM outbox WHERE id=?", at, outboxPiece, id).Scan(&p); err != nil {
				return err
			}
			if err := yield(p); err != nil {
				return err
			}
		}
		return nil
	})
}

// outboxPiece is how much of a large job is read at once.
const outboxPiece = 1 << 20

// loadOutbound opens and checks the job that row reads, a large one piece by piece and once in a
// pass (Sending). A job that is sealed again between the two queries is read once more.
func (s *Store) loadOutbound(ctx context.Context, master []byte, id string, row func() (outboxRow, error), pieces func(size int64, yield func([]byte) error) error) (OutboundJob, []OutboundStatus, int64, error) {
	key, err := s.outboundKey(master, id)
	if err != nil {
		return OutboundJob{}, nil, 0, err
	}
	var before []byte
	for {
		r, err := row()
		if err != nil {
			return OutboundJob{}, nil, 0, err
		}
		if held := s.heldJob(ctx, id, r.raw, r.size); held != nil {
			return checkOutbound(*held, r)
		}
		var plain []byte
		if r.size <= largeOpen {
			plain, err = OpenLargeJSON(key, r.size, func(yield func([]byte) error) error { return yield(r.raw) })
		} else if err = roomToRead(ctx, r.size); err == nil {
			plain, err = OpenLargeJSON(key, r.size, func(yield func([]byte) error) error { return pieces(r.size, yield) })
		}
		if errors.Is(err, ErrOutbound) && r.size > largeOpen && !bytes.Equal(r.raw, before) {
			before = r.raw
			continue
		}
		if err != nil {
			return OutboundJob{}, nil, 0, err
		}
		job, err := s.openOutbound(plain, r)
		if err != nil {
			return OutboundJob{}, nil, 0, err
		}
		s.holdJob(ctx, id, r.raw, r.size, job)
		return checkOutbound(job, r)
	}
}

// readOutboxRow is the row of job id and its deliveries.
func readOutboxRow(ctx context.Context, tx *sql.Tx, id string) (r outboxRow, err error) {
	if tx.QueryRowContext(ctx, "SELECT CASE WHEN length(ciphertext)<=? THEN ciphertext ELSE substr(ciphertext,1,?) END,length(ciphertext),sent_bytes,sent_reserved,sent_id FROM outbox WHERE id=?", largeOpen, envelopeHead, id).Scan(&r.raw, &r.size, &r.sentBytes, &r.sentReserved, &r.sentID) != nil {
		return r, ErrOutbound
	}
	if r.sentID.Valid {
		var digest string
		if tx.QueryRowContext(ctx, "SELECT digest FROM messages WHERE id=?", r.sentID.Int64).Scan(&digest) == nil {
			r.sentDigest = &digest
		}
	}
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_independent WHERE job=?", id).Scan(&r.independent) != nil {
		return r, ErrOutbound
	}
	rows, err := tx.QueryContext(ctx, "SELECT sequence,state,attempts,next_attempt,claim FROM outbox_deliveries WHERE job=? ORDER BY sequence", id)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() && len(r.deliveries) <= 100 {
		var d outboxDelivery
		if err = rows.Scan(&d.Sequence, &d.State, &d.Attempts, &d.NextAttempt, &d.claim); err != nil {
			return r, err
		}
		r.deliveries = append(r.deliveries, d)
	}
	if rows.Err() != nil {
		return r, ErrOutbound
	}
	return r, nil
}

// openOutbound is the job in plain, whole or compacted; r is the row it was in.
func (s *Store) openOutbound(plain []byte, r outboxRow) (OutboundJob, error) {
	if bytes.HasPrefix(plain, outboundReceiptPrefix) {
		sentBytes, sentReserved, sentID := r.sentBytes, r.sentReserved, r.sentID
		filed := r.filed
		var r outboundReceipt
		if json.Unmarshal(plain, &r) != nil {
			return OutboundJob{}, ErrOutbound
		}
		from, err := mail.ParseAddress(r.From)
		// A receipt has no reservation left but an owed notice's record; it names its
		// filed Sent copy, if any.
		if r.Receipt != 1 || err != nil || from.Address != r.From || !strings.Contains(r.From, "@") || !outboundID(r.RelayGeneration) || r.Deliveries < 1 || r.Deliveries > 100 || len(r.Intent) != sha256.Size || sentBytes != 0 || sentReserved != r.Ended.reserves() || sentID.Valid != (r.Sent != "") || (sentID.Valid && !filed(r.Sent)) {
			return OutboundJob{}, ErrOutbound
		}
		return OutboundJob{Independent: r.Independent, From: r.From, RelayGeneration: r.RelayGeneration, Deliveries: make([]OutboundDelivery, r.Deliveries), Ended: r.Ended, intent: r.Intent}, nil
	}
	job, err := parseJob(plain)
	if err != nil || s.validateOutbound(job) != nil {
		return OutboundJob{}, ErrOutbound
	}
	return job, nil
}

// filed reports whether the Sent copy that r names is the one with digest.
func (r outboxRow) filed(digest string) bool { return r.sentDigest != nil && *r.sentDigest == digest }

// checkOutbound checks job against its row: its reservation, its filed Sent copy and every
// delivery's state.
func checkOutbound(job OutboundJob, r outboxRow) (OutboundJob, []OutboundStatus, int64, error) {
	sentBytes, sentReserved, sentID := r.sentBytes, r.sentReserved, r.sentID
	if job.intent != nil { // openOutbound checked the rest of a receipt
	} else if sentID.Valid {
		if sentBytes != 0 || sentReserved != 0 || len(job.Sent) == 0 || !r.filed(hashIncoming(job.Sent)) {
			return OutboundJob{}, nil, 0, ErrOutbound
		}
	} else if !heldForSent(sentBytes, len(job.Sent)) || (len(job.Sent) > 0 && sentReserved != 1) || (len(job.Sent) == 0 && sentReserved != job.Ended.reserves()) {
		return OutboundJob{}, nil, 0, ErrOutbound
	}
	if job.Independent && r.independent != 1 {
		return OutboundJob{}, nil, 0, ErrOutbound
	}
	statuses := []OutboundStatus{}
	for _, d := range r.deliveries {
		status, claim := d.OutboundStatus, d.claim
		if status.Sequence != len(statuses) || status.Attempts < 0 || status.Attempts > 6 || status.NextAttempt < 0 || (status.State == "queued" && (status.Attempts != 0 || claim != "")) || (status.State != "queued" && status.State != "quarantined" && (!outboundID(claim) || status.Attempts == 0)) {
			return OutboundJob{}, nil, 0, ErrOutbound
		}
		switch status.State {
		case "accepted", "failed":
		case "queued", "submitting", "retryable", "uncertain", "quarantined":
			if job.intent != nil {
				return OutboundJob{}, nil, 0, ErrOutbound
			}
		default:
			return OutboundJob{}, nil, 0, ErrOutbound
		}
		statuses = append(statuses, status)
	}
	if len(statuses) != len(job.Deliveries) {
		return OutboundJob{}, nil, 0, ErrOutbound
	}
	return job, statuses, sentID.Int64, nil
}

// ReadOutbound reads a whole or compacted job. A compacted job carries only
// From, RelayGeneration and one empty OutboundDelivery per delivery.
func (s *Store) ReadOutbound(ctx context.Context, master []byte, id string) (job OutboundJob, statuses []OutboundStatus, sent int64, err error) {
	err = SendingPass(ctx, func(ctx context.Context) error {
		job, statuses, sent, err = s.readOutboundOnce(ctx, master, id)
		return err
	})
	return job, statuses, sent, err
}

func (s *Store) readOutboundOnce(ctx context.Context, master []byte, id string) (OutboundJob, []OutboundStatus, int64, error) {
	if s.shared != nil {
		return s.readOutboundShared(ctx, master, id)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OutboundJob{}, nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	job, statuses, sent, err := s.readOutbound(ctx, tx, master, id)
	if err != nil {
		return OutboundJob{}, nil, 0, err
	}
	return job, statuses, sent, tx.Commit()
}

// OutboundProgress says how far job id got: "" when it isn't in the outbox, "failed" when every
// delivery failed for good, "uncertain" when one may have gone out or not and the outbox won't
// try it again (quarantined, or its attempt never ended), "submitting" while an attempt runs,
// and "queued" otherwise: accepted, or still the outbox's to finish. open says that the outbox
// may still deliver something. Unlike ReadOutbound's, the error never stands for a job that isn't there.
func (s *Store) OutboundProgress(ctx context.Context, id string) (progress string, open bool, err error) {
	if s.shared != nil {
		return s.outboundProgressShared(ctx, id)
	}
	err = s.db.QueryRowContext(ctx, outboundProgress("unixepoch()")+"outbox_deliveries WHERE job=?", id).Scan(&progress, &open)
	return progress, open, err
}

// outboundProgress is the start of OutboundProgress's query, with now as the database's clock. A
// delivery being submitted has the time of its claim in next_attempt; one from before that was
// kept has 0, and its server is long gone.
func outboundProgress(now string) string {
	running := "state='submitting' AND next_attempt>" + now + "-" + strconv.Itoa(int(submittingGrace/time.Second))
	return `SELECT CASE WHEN count(*)=0 THEN ''
	 WHEN count(CASE WHEN state IN ('uncertain','quarantined') OR state='submitting' AND NOT (` + running + `) THEN 1 END)>0 THEN 'uncertain'
	 WHEN count(CASE WHEN state='submitting' THEN 1 END)>0 THEN 'submitting'
	 WHEN count(CASE WHEN state<>'failed' THEN 1 END)=0 THEN 'failed' ELSE 'queued' END,
	 count(CASE WHEN state IN ('queued','retryable') OR ` + running + ` THEN 1 END)>0 FROM `
}

// ClaimOutbound runs under current domain/directory/users/key/device/alias
// authority. Its durable claim is the authorization boundary; release all
// authority locks before network I/O. A submitting/crashed job is never reclaimed
// on lease expiry. Historical backup evidence is not authority to call this. A claim that comes
// back with an error may be stored: nothing was sent, so give it back (ReleaseOutbound).
func (s *Store) ClaimOutbound(ctx context.Context, master []byte, id string, sequence int, generation string) (delivery OutboundDelivery, claim string, err error) {
	err = SendingPass(ctx, func(ctx context.Context) error {
		delivery, claim, err = s.claimOutbound(ctx, master, id, sequence, generation)
		return err
	})
	return delivery, claim, err
}

func (s *Store) claimOutbound(ctx context.Context, master []byte, id string, sequence int, generation string) (OutboundDelivery, string, error) {
	if s.shared != nil {
		return s.claimOutboundShared(ctx, master, id, sequence, generation)
	}
	// Nothing is sent yet: a claim that is stored and looks failed would never be sent at all.
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return OutboundDelivery{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	job, statuses, _, err := s.readOutbound(ctx, tx, master, id)
	if errors.Is(err, imapadapter.ErrOpenBusy) {
		return OutboundDelivery{}, "", err
	}
	if err != nil || sequence < 0 || sequence >= len(statuses) || job.RelayGeneration != generation || job.intent != nil {
		return OutboundDelivery{}, "", ErrOutbound
	}
	status := statuses[sequence]
	if (status.State != "queued" && status.State != "retryable") || status.Attempts >= 6 {
		return OutboundDelivery{}, "", ErrOutbound
	}
	claim, own, err := newClaim(ctx)
	if err != nil {
		return OutboundDelivery{}, "", err
	}
	// next_attempt: see outboundProgress
	result, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET state='submitting',claim=?,"+claimAttempts+",next_attempt=unixepoch() WHERE job=? AND sequence=? AND (next_attempt<=unixepoch() OR substr(claim,9)=?)", claim, id, sequence, own)
	if err != nil {
		return OutboundDelivery{}, "", err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return OutboundDelivery{}, "", err
	} else if changed != 1 {
		return OutboundDelivery{}, "", ErrOutbound
	}
	return job.Deliveries[sequence], claim, tx.Commit() // with an error, claim may be stored
}

// releasePause keeps a delivery that was given back from being claimed again at once.
const releasePause = "30"

// ReleaseOutbound takes back an attempt after which nothing was sent: the claim, and its count
// among the six. nil also when the claim is no longer held, so it is safe to repeat: an
// error always says that the database didn't answer.
func (s *Store) ReleaseOutbound(ctx context.Context, id string, sequence int, claim string) error {
	if !outboundID(id) || !outboundID(claim) {
		return ErrOutbound
	}
	if s.shared != nil {
		return s.releaseOutboundShared(ctx, id, sequence, claim)
	}
	release, err := s.clearOutboundIdle()
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET "+releaseSet+",next_attempt=unixepoch()+"+releasePause+" WHERE job=? AND sequence=? AND claim=? AND state='submitting'", id, sequence, claim); err != nil {
		return err
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// DeferOutbound keeps what is still to be sent of a message from being due again before pause has
// passed. It never brings an attempt forward, and counts none.
func (s *Store) DeferOutbound(ctx context.Context, id string, pause time.Duration) error {
	seconds := int64(pause / time.Second)
	if !outboundID(id) || seconds < 1 {
		return ErrOutbound
	}
	if s.shared != nil {
		return s.deferOutboundShared(ctx, id, seconds)
	}
	release, err := s.clearOutboundIdle()
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET next_attempt=unixepoch()+? WHERE job=? AND state IN ('queued','retryable') AND next_attempt<unixepoch()+?", seconds, id, seconds); err != nil {
		return err
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// releaseSet restores the state before the claim. A delivery tried before keeps a claim: any but
// a queued one needs it (checkOutbound), and only a submitting one is held by it. One that the
// server stopped on before keeps that count (newClaim).
const releaseSet = "state=CASE WHEN attempts=1 AND claim NOT LIKE 'taken-%' THEN 'queued' ELSE 'retryable' END,claim=CASE WHEN claim LIKE 'taken-%' THEN 'start-'||substr(claim,7) WHEN attempts=1 THEN '' ELSE claim END,attempts=CASE WHEN attempts=1 AND claim LIKE 'taken-%' THEN 1 ELSE attempts-1 END"

// CompleteOutbound fences late/duplicate completions by the immutable attempt
// token. Generic failures are conservatively uncertain. Only definite 4xx can
// retry automatically, with six total attempts and bounded backoff. A definite
// outcome may finish the job, which is then compacted with master. ErrOutbound says that the
// claim is no longer held; after any other error the same completion is safe to repeat.
func (s *Store) CompleteOutbound(ctx context.Context, master []byte, id string, sequence int, claim string, submission error) error {
	return s.completeOutbound(ctx, master, id, sequence, claim, submission, "")
}

func (s *Store) completeOutbound(ctx context.Context, master []byte, id string, sequence int, claim string, submission error, feedbackID string) error {
	if !outboundID(id) || !outboundID(claim) {
		return ErrOutbound
	}
	// The outcome is recorded in any case; without memory to read the job it stays whole.
	ctx, done := Sending(ctx)
	defer done()
	if s.shared != nil {
		return s.completeOutboundShared(ctx, master, id, sequence, claim, submission, feedbackID)
	}
	release, err := s.clearOutboundIdle()
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var state, token string
	var attempts int
	err = tx.QueryRowContext(ctx, "SELECT state,claim,attempts FROM outbox_deliveries WHERE job=? AND sequence=?", id, sequence).Scan(&state, &token, &attempts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err != nil || state != "submitting" || token != claim || attempts < 1 || attempts > 6 {
		return ErrOutbound
	}
	outcome, retryDelay := outboundOutcome(submission, attempts)
	var retryAt int64
	if outcome == "retryable" && !s.table {
		retryAt = time.Now().Add(time.Duration(retryDelay) * time.Second).Unix()
	}
	nextAttempt := "?"
	if s.table && outcome == "retryable" {
		nextAttempt = "unixepoch()+?"
		retryAt = retryDelay
	}
	if outcome == "uncertain" {
		nextAttempt = "next_attempt+?" // still the time of its claim, see unconfirmedLimit
	}
	if _, err = tx.ExecContext(ctx, "UPDATE outbox_deliveries SET state=?,next_attempt="+nextAttempt+" WHERE job=? AND sequence=?", outcome, retryAt, id, sequence); err != nil {
		return err
	}
	if outcome == "accepted" && feedbackID != "" {
		if _, err := tx.ExecContext(ctx, "INSERT INTO outbox_feedback(job,sequence,id) VALUES(?,?,?)", id, sequence, feedbackID); err != nil {
			return err
		}
	}
	if outcome == "accepted" || outcome == "failed" {
		s.compactOutbound(ctx, tx, master, id)
	}
	if err := touchOutboxStamp(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// outboundOutcome maps a submission's result on its attempts-th attempt to
// the delivery's state and, when retryable, its backoff in seconds.
func outboundOutcome(submission error, attempts int) (string, int64) {
	if submission == nil || errors.Is(submission, mailmsg.ErrSMTPAcceptedThenFailed) {
		return "accepted", 0
	}
	var response *textproto.Error
	if errors.Is(submission, mailmsg.ErrSMTPAcceptanceUncertain) || !errors.As(submission, &response) || response.Code < 400 || response.Code > 599 {
		return "uncertain", 0
	}
	if response.Code < 500 && attempts < 6 {
		return "retryable", int64(30 * (1 << (attempts - 1)))
	}
	return "failed", 0
}

// compactOutbound replaces a finished job's sealed intent with a sealed
// receipt, so mail nobody can see or resend stops filling the quota. Finished
// means every delivery is accepted or failed and the Sent copy is filed (or
// there never was one). failed counts: it is a definite relay refusal (5xx, or
// the sixth 4xx) that is never retried, so its MIME has no further use.
// queued, submitting, retryable, uncertain and quarantined jobs stay whole for
// delivery or reconciliation. The receipt keeps the intent digest, so exact
// replay still succeeds and a different intent is still refused, and the Sent
// digest that readOutbound checks. A job whose account must still hear who was
// refused stays whole until then, marked for UnfinishedOutbound (owesRefusal).
// Any failure keeps the job whole: it never blocks the outcome or Sent filing it follows.
func (s *Store) compactOutbound(ctx context.Context, tx *sql.Tx, master []byte, id string) {
	var pending bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM outbox_feedback WHERE job=?)", id).Scan(&pending); err != nil || pending {
		return
	}
	job, statuses, sent, err := s.readOutbound(ctx, tx, master, id)
	if err != nil || job.intent != nil {
		return
	}
	if sealed := s.outboundReceipt(master, id, job, statuses, sent); sealed != nil {
		if owesRefusal(job, statuses) {
			_, _ = tx.ExecContext(ctx, "UPDATE outbox_deliveries SET next_attempt=? WHERE job=? AND state='failed' AND next_attempt=0", owedFailed, id)
			return
		}
		_, _ = tx.ExecContext(ctx, "UPDATE outbox SET ciphertext=? WHERE id=?", sealed, id)
	}
}

// outboundReceipt seals the receipt that replaces a finished job's intent
// (see compactOutbound), or returns nil while the job is not finished.
func (s *Store) outboundReceipt(master []byte, id string, job OutboundJob, statuses []OutboundStatus, sent int64) []byte {
	if len(job.Sent) > 0 && sent == 0 {
		return nil
	}
	for _, status := range statuses {
		if status.State != "accepted" && status.State != "failed" {
			return nil
		}
	}
	intent, err := job.queuedIntent()
	if err != nil {
		return nil
	}
	receipt := outboundReceipt{Receipt: 1, Independent: job.Independent, From: job.From, RelayGeneration: job.RelayGeneration, Deliveries: len(job.Deliveries), Intent: intent}
	if job.Ended.reserves() == 1 {
		receipt.Ended = job.Ended
	}
	if sent > 0 {
		receipt.Sent = hashIncoming(job.Sent)
	}
	plain, err := json.Marshal(receipt)
	key, keyErr := s.outboundKey(master, id)
	if err != nil || keyErr != nil {
		return nil
	}
	envelope, err := cryptutil.Seal(plain, key)
	if err != nil {
		return nil
	}
	sealed, err := json.Marshal(envelope)
	if err != nil {
		return nil
	}
	return sealed
}

// FileOutboundSent commits the reserved exact copy and receipt together. Retry
// returns the original ID even after move/deletion and never submits SMTP. A copy
// that cannot be kept sealed is retried for ownCopyKeepFor, then ends (endOwnCopy).
func (s *Store) FileOutboundSent(ctx context.Context, master []byte, id string) (sent int64, err error) {
	if !ownCopyDue(s.namespace, id) {
		return 0, ErrOwnCopyUnsealable
	}
	ctx, done := Sending(ctx)
	defer done()
	if err := SendingBack(ctx); err != nil { // sealing the copy takes as much as sending it did
		return 0, err
	}
	file := s.fileOutboundSent
	if s.shared != nil {
		file = s.fileOutboundSentShared
	}
	try := func(ctx context.Context) error {
		sent, err = file(ctx, master, id)
		return err
	}
	_ = SendingPass(ctx, try)
	if errors.Is(err, errOwnCopyEnds) {
		// The content goes now; the notice it leaves owed is tried at once.
		if err = s.endOwnCopy(ctx, master, id, errors.Is(err, ErrSealTooLarge)); err == nil {
			_ = SendingPass(ctx, try)
		}
	}
	switch {
	case err == nil, errors.Is(err, ErrOwnCopyNotKept):
		ownCopyRetries.Delete(s.namespace + "/" + id)
	case errors.Is(err, ErrOwnCopyUnsealable), errors.Is(err, ErrSealTooLarge), errors.Is(err, errNoticeOwed):
		s.pauseOwnCopy(id)
	}
	return sent, err
}

func (s *Store) fileOutboundSent(ctx context.Context, master []byte, id string) (int64, error) {
	ready, err := s.prepareSent(ctx, master, id)
	if err != nil {
		return 0, err
	}
	defer ready.release(ctx, s)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	job, statuses, sent, err := s.readOutbound(ctx, tx, master, id)
	if err != nil {
		return 0, err
	}
	if sent > 0 {
		return sent, tx.Commit()
	}
	if job.Ended.reserves() == 1 {
		return 0, s.fileCopyNotice(ctx, tx, master, id, job, statuses)
	}
	_, at, err := sentCopy(job, statuses)
	if err != nil {
		return 0, err
	}
	var used int64
	if err = tx.QueryRowContext(ctx, "SELECT payload_bytes FROM usage WHERE id=1").Scan(&used); err != nil {
		return 0, err
	}
	if err = ready.matches(job, used, s.limits.PayloadBytes); err != nil {
		return 0, err
	}
	headers, _, err := rawMetadata(ready.raw)
	if err != nil {
		return 0, ErrOutbound
	}
	if err = tx.QueryRowContext(ctx, `INSERT INTO messages(folder,raw,digest,sender,subject,sent_to,cc,bcc,at_utc,seen,draft) VALUES('Sent',?,?,?,?,?,?,?,?,1,0) RETURNING id`, ready.stored, hashIncoming(job.Sent), headers.Get("From"), headers.Get("Subject"), headers.Get("To"), headers.Get("Cc"), headers.Get("Bcc"), at.Format(time.RFC3339)).Scan(&sent); err != nil {
		return 0, err
	}
	if err = ready.pending.name(ctx, tx, sent); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE outbox SET sent_id=?,sent_bytes=0,sent_reserved=0 WHERE id=?", sent, id); err != nil {
		return 0, err
	}
	if err = change(ctx, tx, sent, "Sent", false); err != nil {
		return 0, err
	}
	s.compactOutbound(ctx, tx, master, id)
	if err = commitBody(tx, ready.pending); err != nil {
		return 0, err
	}
	if ready.extra() > 0 {
		// Bytes the queueing did not count: a storage report taken since copyRoom
		// asked the pool for them saw them in no table yet.
		s.notifyPoolCommit(ctx)
	}
	return sent, nil
}

// fileCopyNotice stores the notice an ended Sent copy left owed and settles the
// debt in the same transaction, so it arrives once: never lost, never twice. It
// answers ErrOwnCopyNotKept once stored, errNoticeOwed while there is no room.
func (s *Store) fileCopyNotice(ctx context.Context, tx *sql.Tx, master []byte, id string, job OutboundJob, statuses []OutboundStatus) error {
	raw := job.Ended.notice(time.Now())
	var used int64
	if err := tx.QueryRowContext(ctx, "SELECT payload_bytes FROM usage WHERE id=1").Scan(&used); err != nil {
		return err
	}
	if err := s.noticeFits(ctx, used, raw); err != nil {
		return err
	}
	headers, at, err := rawMetadata(raw)
	if err != nil {
		return ErrOutbound
	}
	var message int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO messages(folder,raw,digest,sender,subject,sent_to,cc,bcc,at_utc,seen,draft,labels) VALUES('INBOX',?,?,?,?,?,'','',?,0,0,?) RETURNING id`,
		raw, hashIncoming(raw), headers.Get("From"), headers.Get("Subject"), headers.Get("To"), at.Format(time.RFC3339), noticeLabels(0)).Scan(&message); err != nil {
		return err
	}
	if err := change(ctx, tx, message, "INBOX", false); err != nil {
		return err
	}
	sealed, err := s.settledJob(master, id, job, statuses)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE outbox SET ciphertext=?,sent_reserved=0 WHERE id=?", sealed, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.notifyPoolCommit(ctx)
	return ErrOwnCopyNotKept
}

// endOwnCopy gives up job id's unfiled Sent copy: its content and reservation go,
// and with them everything else readable once the deliveries are done
// (compactOutbound). What stays is the notice owed to the account.
func (s *Store) endOwnCopy(ctx context.Context, master []byte, id string, noRoom bool) error {
	return SendingPass(ctx, func(ctx context.Context) error {
		if s.shared != nil {
			return s.endOwnCopyShared(ctx, master, id, noRoom)
		}
		return s.endOwnCopyFile(ctx, master, id, noRoom)
	})
}

func (s *Store) endOwnCopyFile(ctx context.Context, master []byte, id string, noRoom bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	job, _, sent, err := s.readOutbound(ctx, tx, master, id)
	if err != nil || sent > 0 || len(job.Sent) == 0 {
		return err
	}
	sealed, err := s.endedJob(master, id, job, noRoom)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE outbox SET ciphertext=?,sent_bytes=0 WHERE id=?", sealed, id); err != nil {
		return err
	}
	s.compactOutbound(ctx, tx, master, id)
	return tx.Commit()
}

// readySent is a Sent copy as its row will keep it, made by prepareSent.
type readySent struct {
	plain       [sha256.Size]byte // of the job's copy it was made from
	raw, stored []byte
	sealed      bool
	pending     *pendingBody
	held        int64 // what the job held for it
	releaseKey  func()
	cut         bool // its largest files were left out, for want of room
	never       bool // and no room in the mailbox would be enough
}

// prepareSent seals job id's Sent copy and uploads it if it belongs in object storage,
// before the transaction that files it, so neither the seal nor a slow bucket holds the
// mailbox's lock or a database connection. Sealed first: no readable byte of an encrypted
// account's copy reaches the bucket, and no stored row ever holds one. It is sealed anew on
// every attempt. The key hold and the upload stay until release, after the commit. nil
// means there is nothing to seal: the copy is filed already, or a notice is owed for it.
func (s *Store) prepareSent(ctx context.Context, master []byte, id string) (*readySent, error) {
	job, statuses, sent, err := s.ReadOutbound(ctx, master, id)
	if err != nil || sent > 0 || job.NoticeOwed() {
		return nil, err
	}
	if _, _, err := sentCopy(job, statuses); err != nil {
		return nil, err
	}
	return s.prepareCopy(ctx, id, job)
}

// prepareCopy is prepareSent for a job whose copy is known to be needed.
func (s *Store) prepareCopy(ctx context.Context, id string, job OutboundJob) (*readySent, error) {
	held, used, created, err := s.sentHeld(ctx, id)
	if err != nil {
		return nil, err
	}
	room := s.copyRoom(ctx, len(job.Sent), held, used)
	never := room == s.sealedBound(len(job.Sent)) // more room in the mailbox changes nothing
	sealed, raw, releaseKey, dropped, err := s.sealOwnCopy(ctx, job.Sent, room)
	if err != nil {
		if never && errors.Is(err, ErrSealTooLarge) {
			err = errors.Join(errNeverWhole, err)
		}
		return nil, ownCopyFailed(created, err)
	}
	stored, pending, err := s.stash(ctx, raw, false)
	if err != nil {
		releaseKey()
		return nil, err
	}
	return &readySent{plain: sha256.Sum256(job.Sent), raw: raw, stored: stored, sealed: sealed, pending: pending, held: held, releaseKey: releaseKey, cut: len(dropped) > 0, never: never && len(dropped) > 0}, nil
}

// OutboundQueuedAt is when job id was queued.
func (s *Store) OutboundQueuedAt(ctx context.Context, id string) (time.Time, error) {
	_, _, created, err := s.sentHeld(ctx, id)
	return time.Unix(created, 0), err
}

// sentHeld is what job id holds for its Sent copy, what the mailbox uses, and when the
// job was queued (Unix seconds).
func (s *Store) sentHeld(ctx context.Context, id string) (held, used, created int64, err error) {
	if s.shared != nil {
		return s.sentHeldShared(ctx, id)
	}
	err = s.db.QueryRowContext(ctx, "SELECT o.sent_bytes,u.payload_bytes,o.created_at FROM outbox o, usage u WHERE o.id=? AND u.id=1", id).Scan(&held, &used, &created)
	return held, used, created, err
}

// extra is how far the copy grew past what its job held.
func (r *readySent) extra() int64 { return int64(len(r.raw)) - r.held }

// matches checks, in the filing transaction, that job still holds the copy r was made
// from and that what it grew by still fits a mailbox using used bytes of limit; else a
// later attempt prepares it again.
func (r *readySent) matches(job OutboundJob, used, limit int64) error {
	if r == nil || r.plain != sha256.Sum256(job.Sent) {
		return ErrOutbound
	}
	if r.extra() > 0 && used+r.extra() > limit {
		return ErrCapacity
	}
	return nil
}

// release drops an upload no row names and ends the key hold.
func (r *readySent) release(ctx context.Context, s *Store) {
	if r != nil {
		s.release(ctx, r.pending)
		r.releaseKey()
	}
}

// sentCopy checks that job's Sent copy may be filed (some delivery was
// accepted) and returns its headers and date.
func sentCopy(job OutboundJob, statuses []OutboundStatus) (mail.Header, time.Time, error) {
	accepted := false
	for _, status := range statuses {
		accepted = accepted || status.State == "accepted"
	}
	if !accepted || len(job.Sent) == 0 {
		return nil, time.Time{}, ErrOutbound
	}
	headers, at, err := rawMetadata(job.Sent)
	if err != nil {
		return nil, time.Time{}, ErrOutbound
	}
	return headers, at, nil
}

// ValidateOutboundSnapshot reads a frozen backup database without migrating it.
// It checks historical ciphertext/owner/receipt/quota consistency only. It never
// claims a job or converts restored evidence into current sending permission.
func ValidateOutboundSnapshot(ctx context.Context, path string, master []byte, relay mailmsg.DomainRelay) (bool, error) {
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return false, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	location := url.URL{Scheme: "file", Path: absolute}
	db, err := sql.Open("sqlite", location.String()+"?mode=ro")
	if err != nil {
		return false, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var exists int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('outbox','outbox_deliveries')").Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	} // Older native databases had no queue.
	if exists != 2 {
		return true, ErrOutbound
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM outbox").Scan(&count); err != nil {
		return false, err
	}
	var orphaned int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_foreign_key_check WHERE "table" IN ('outbox','outbox_deliveries','outbox_independent','outbox_feedback')`).Scan(&orphaned); err != nil || orphaned != 0 {
		return true, ErrOutbound
	}
	var deliveries int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM outbox_deliveries").Scan(&deliveries); err != nil {
		return true, ErrOutbound
	}
	if count == 0 {
		if deliveries != 0 {
			return true, ErrOutbound
		}
		return false, nil
	}
	s := &Store{db: db}
	if relay.Validate() != nil || len(master) != 32 {
		return true, ErrOutbound
	}
	if err = db.QueryRowContext(ctx, "SELECT issuer,subject,mailbox,message_bytes,payload_bytes,records FROM identity WHERE id=1").Scan(&s.owner.Issuer, &s.owner.Subject, &s.owner.Mailbox, &s.limits.MessageBytes, &s.limits.PayloadBytes, &s.limits.Records); err != nil {
		return true, ErrOutbound
	}
	if s.owner.Issuer != relay.Issuer || count > s.limits.Records || db.QueryRowContext(ctx, "SELECT token FROM namespace WHERE id=1").Scan(&s.namespace) != nil || s.namespace == "" {
		return true, ErrOutbound
	}
	// Usage above a lowered quota is valid: the mailbox only refuses new mail. A snapshot
	// older than MH11 has no bodies table, and so no moved bodies.
	moved := "0"
	var hasBodies int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='bodies'").Scan(&hasBodies); err != nil {
		return true, err
	}
	if hasBodies == 1 {
		moved = "(SELECT coalesce(sum(size),0) FROM bodies)"
	}
	var records, used, wantRecords, wantUsed int64
	if err = db.QueryRowContext(ctx, `SELECT
 (SELECT records FROM usage WHERE id=1),(SELECT payload_bytes FROM usage WHERE id=1),
 (SELECT count(*) FROM messages)+(SELECT count(*)+coalesce(sum(sent_reserved),0) FROM outbox)+(SELECT count(*) FROM outbox_deliveries),
 (SELECT coalesce(sum(length(raw)),0) FROM messages)+`+moved+`+(SELECT coalesce(sum(length(ciphertext)+sent_bytes),0) FROM outbox)`).Scan(&records, &used, &wantRecords, &wantUsed); err != nil || records != wantRecords || used != wantUsed || records > int64(s.limits.Records) {
		return true, ErrOutbound
	}
	rows, err := db.QueryContext(ctx, "SELECT id FROM outbox ORDER BY id")
	if err != nil {
		return true, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			_ = rows.Close()
			return true, err
		}
		if !outboundID(id) || len(ids) >= s.limits.Records {
			_ = rows.Close()
			return true, ErrOutbound
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return true, err
	}
	var hasFeedback int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='outbox_feedback'").Scan(&hasFeedback); err != nil {
		return true, err
	}
	for _, id := range ids {
		if hasFeedback != 0 {
			if _, err := s.PendingOutboundFeedback(ctx, id); err != nil {
				return true, err
			}
		}
		job, statuses, sent, err := s.ReadOutbound(ctx, master, id)
		if err != nil {
			return true, err
		}
		_, domain, _ := strings.Cut(job.From, "@")
		if !relay.Historical(strings.ToLower(domain)) {
			return true, ErrOutbound
		}
		accepted := false
		for _, status := range statuses {
			accepted = accepted || status.State == "accepted"
		}
		if sent != 0 && !accepted {
			return true, ErrOutbound
		}
	}
	return true, nil
}

// QueuedOutboundFrom lists the From address of every job with a queued or
// retryable delivery. Submitting and uncertain attempts never count.
func (s *Store) QueuedOutboundFrom(ctx context.Context, master []byte) ([]string, error) {
	var ids []string
	var err error
	if s.shared != nil {
		ids, err = s.queuedOutboundShared(ctx)
	} else {
		ids, err = queuedOutbound(ctx, s.db)
	}
	if err != nil {
		return nil, err
	}
	from := make([]string, 0, len(ids))
	for _, id := range ids {
		job, _, _, err := s.ReadOutbound(ctx, master, id)
		if err != nil {
			return nil, err
		}
		from = append(from, job.From)
	}
	return from, nil
}

func queuedOutbound(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT DISTINCT job FROM outbox_deliveries WHERE state IN ('queued','retryable') ORDER BY job")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// QuarantineOutbound retains unclaimed intent after authority/configuration
// changes. It never recalls an already-authorized in-flight submission.
func (s *Store) QuarantineOutbound(ctx context.Context, id string, sequence int) error {
	if !outboundID(id) || sequence < 0 {
		return ErrOutbound
	}
	if s.shared != nil {
		return s.quarantineOutboundShared(ctx, id, sequence)
	}
	result, err := s.db.ExecContext(ctx, "UPDATE outbox_deliveries SET "+quarantineSet+" WHERE job=? AND sequence=? AND state IN ('queued','retryable','quarantined')", id, sequence)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrOutbound
	}
	return nil
}

// ExpireOutbound ends a job whose ExpiresAt has passed and compacts it, so no MIME or
// recipients remain: KyCalendar's sealed sends (docs/calendar-sealed-send.md). Every
// delivery not yet accepted or failed becomes failed, whatever its state: queued, retryable,
// held, quarantined or uncertain. A delivery still submitting is left to its claim until
// submittingGrace after expiry; the submission's own deadline is the expiry. done is true
// once the job is compacted or never existed. Jobs without ExpiresAt, or with a Sent copy,
// are never touched. end is how the first delivery had ended before this, read in the same
// transaction: accepted, failed, uncertain (also a submission that never ended), or "" when it
// never went out.
func (s *Store) ExpireOutbound(ctx context.Context, master []byte, id string, now time.Time) (end string, done bool, err error) {
	if !outboundID(id) {
		return "", false, ErrOutbound
	}
	err = SendingPass(ctx, func(ctx context.Context) error {
		if s.shared != nil {
			end, done, err = s.expireOutboundShared(ctx, master, id, now)
		} else {
			end, done, err = s.expireOutboundFile(ctx, master, id, now)
		}
		return err
	})
	return end, done, err
}

func (s *Store) expireOutboundFile(ctx context.Context, master []byte, id string, now time.Time) (end string, done bool, err error) {
	release, err := s.clearOutboundIdle()
	if err != nil {
		return "", false, err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?)", id).Scan(&exists); err != nil || !exists {
		return "", err == nil, err
	}
	job, statuses, _, err := s.readOutbound(ctx, tx, master, id)
	if err != nil {
		return "", false, err
	}
	if job.intent != nil {
		return deliveryEnd(statuses), true, nil
	}
	ending, wait, err := expiryEnding(job, statuses, now)
	if err != nil || wait {
		return "", false, err
	}
	// A failed delivery carries a claim and an attempt (readOutbound); one never tried gets a
	// fresh claim that no submission holds.
	claim, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", false, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE outbox_deliveries SET state='failed',next_attempt=0,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END,claim=CASE WHEN claim='' THEN ? ELSE claim END WHERE job=? AND state IN ("+ending+")", claim, id); err != nil {
		return "", false, err
	}
	s.compactOutbound(ctx, tx, master, id)
	if err = tx.Commit(); err != nil {
		return "", false, err
	}
	job, _, _, err = s.ReadOutbound(ctx, master, id)
	return deliveryEnd(statuses), err == nil && job.intent != nil, err
}

// HasOutbound reports whether job id is stored, finished or not.
func (s *Store) HasOutbound(ctx context.Context, id string) (exists bool, err error) {
	if !outboundID(id) {
		return false, ErrOutbound
	}
	if s.shared != nil {
		return s.hasOutboundShared(ctx, id)
	}
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?)", id).Scan(&exists)
	return exists, err
}

// supersedeOutbound ends the unsent deliveries of older jobs. A job that is gone or has ended is
// left as it is.
func (s *Store) supersedeOutbound(ctx context.Context, tx *sql.Tx, master []byte, ids []string) error {
	for _, id := range ids {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?)", id).Scan(&exists); err != nil {
			return err
		} else if !exists {
			continue
		}
		_, statuses, _, err := s.readOutbound(ctx, tx, master, id)
		if err != nil {
			return err
		}
		if submitting(statuses) {
			return ErrOutboundBusy
		}
		claim, err := fsutil.NewUUIDv4() // no submission holds it; a failed delivery carries one
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET state='failed',next_attempt=0,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END,claim=CASE WHEN claim='' THEN ? ELSE claim END WHERE job=? AND state IN ('queued','retryable','quarantined')", claim, id); err != nil {
			return err
		}
		s.compactOutbound(ctx, tx, master, id)
	}
	return nil
}

// ErrOutboundBusy: an older job that the new one supersedes is being sent right now.
var ErrOutboundBusy = errors.New("an older message is being sent")

// deliveryEnd is how the first of statuses ended, "" when it never went out.
func deliveryEnd(statuses []OutboundStatus) string {
	if len(statuses) == 0 {
		return ""
	}
	switch st := statuses[0].State; st {
	case "accepted", "failed", "uncertain":
		return st
	case "submitting":
		return "uncertain"
	}
	return ""
}

func submitting(statuses []OutboundStatus) bool {
	return slices.ContainsFunc(statuses, func(st OutboundStatus) bool { return st.State == "submitting" })
}

// expiryEnding lists, as SQL, the delivery states an expired job's ending
// fails; wait reports a submission still within its grace.
func expiryEnding(job OutboundJob, statuses []OutboundStatus, now time.Time) (ending string, wait bool, err error) {
	if job.ExpiresAt == 0 || len(job.Sent) > 0 || now.Unix() < job.ExpiresAt {
		return "", false, ErrOutbound
	}
	ending = "'queued','retryable','quarantined','uncertain'"
	if now.Unix() >= job.ExpiresAt+int64(submittingGrace/time.Second) {
		ending += ",'submitting'"
	} else if submitting(statuses) {
		return "", true, nil
	}
	return ending, false, nil
}

// submittingGrace is longer than any submission takes: how long after expiry one may still
// finish, and after which one that never ended is taken for dead (outboundProgress).
const submittingGrace = 15 * time.Minute

// HasPendingOutbound is a scheduling hint for a ledger-selected mailbox directory.
// It grants no storage or send authority, never writes mailbox.db and creates no
// schema; an empty answer may come from the idle mark (outbox_idle.go). Errors
// must take the normal validated discovery path, never be treated as an empty queue.
// A concurrent enqueue after a false answer is discovered on the next pass.
func HasPendingOutbound(ctx context.Context, dir string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	path := filepath.Join(dir, "mailbox.db")
	now := time.Now()
	if pg, err := dbbackend.Held(path); err != nil {
		return false, err
	} else if pg {
		// No file to mark idle: the query is the answer.
		db, err := openReadOnly(path)
		if err != nil {
			return false, err
		}
		defer func() { _ = db.Close() }()
		var pending bool
		if vol.OpenDocument(filepath.Join(dir, preparationFile)).IsTable() {
			err = db.QueryRowContext(ctx, "SELECT EXISTS ("+tablePendingOutboundSQL+")", 1).Scan(&pending)
		} else {
			err = db.QueryRowContext(ctx, "SELECT EXISTS ("+pendingOutboundSQL+")", now.Unix(), 1).Scan(&pending)
		}
		return pending, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if idleMarked(dir, info, now) {
		return false, nil
	}
	// A busy lock is a writer mid-transaction: answer without marking.
	release, lockErr := lockOutboundIdle(dir, syscall.LOCK_EX|syscall.LOCK_NB)
	if lockErr == nil {
		defer release()
	}
	db, err := openReadOnly(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	var pending bool
	var next int64
	err = db.QueryRowContext(ctx, "SELECT EXISTS ("+pendingOutboundSQL+"), (SELECT coalesce(min(next_attempt),0) FROM outbox_deliveries WHERE state IN ('queued','retryable') AND next_attempt>?)", now.Unix(), 1, now.Unix()).Scan(&pending, &next)
	if err == nil && !pending && lockErr == nil {
		if again, statErr := os.Stat(path); statErr == nil && os.SameFile(info, again) {
			markOutboundIdle(dir, info, now, next)
		}
	}
	return pending, err
}

// touchOutboxStamp advances the mailbox's PostgreSQL catalog stamp inside the
// caller's outbox transaction so stamp-gated outbox discovery wakes on any
// replica after QueueOutbound or CompleteOutbound commits.
func touchOutboxStamp(ctx context.Context, tx *sql.Tx) error {
	if !dbbackend.Postgres() {
		return nil
	}
	_, err := tx.ExecContext(ctx, "UPDATE kypost_catalog.stores SET stamp = stamp + 1 WHERE schema = current_schema()")
	return err
}

// OutboundProbe is HasPendingOutboundMany's per-mailbox scheduling hint.
// Due reports work ready for recovery now; Active reports any unfinished row
// (including future retryable or in-flight submitting deliveries) so callers
// only quiet-skip mailboxes proven empty until their catalog stamp changes.
type OutboundProbe struct {
	Due    bool
	Active bool
	// Unfinished is UnfinishedOutbound's hint: something may be told to the account.
	Unfinished bool
	Schema     string
}

// outboundProbeBatchSize bounds the PostgreSQL schemas inspected in one
// HasPendingOutboundMany read-only transaction. Each schema locks outbox,
// outbox_deliveries, outbox_feedback and their primary keys (6 locks), keeping
// every transaction below PostgreSQL's default max_locks_per_transaction (64).
const outboundProbeBatchSize = 8

// HasPendingOutboundMany is HasPendingOutbound batched across many PostgreSQL
// mailbox directories. It returns a map of dir -> OutboundProbe for every
// verified mailbox schema it could inspect; omitted directories (SQLite,
// missing, pending, purged or failed batches) must fall back to
// HasPendingOutbound or normal discovery. Like HasPendingOutbound, it is a
// read-only scheduling hint.
func HasPendingOutboundMany(ctx context.Context, dirs []string) (map[string]OutboundProbe, error) {
	if !dbbackend.Postgres() || len(dirs) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(dirs))
	byPath := make(map[string]string, len(dirs))
	for _, d := range dirs {
		p := filepath.Join(d, "mailbox.db")
		if _, dup := byPath[p]; dup {
			continue
		}
		paths = append(paths, p)
		byPath[p] = d
	}
	nowUnix := time.Now().Unix()
	out := make(map[string]OutboundProbe, len(paths))
	var firstErr error
	for len(paths) > 0 {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		batchPaths := paths[:min(len(paths), outboundProbeBatchSize)]
		paths = paths[len(batchPaths):]
		err := dbbackend.ReadOnlySchemas(ctx, batchPaths, Kind, func(tx *sql.Tx, schemas map[string]string) error {
			type entry struct {
				dir    string
				schema string
				table  bool
			}
			entries := make([]entry, 0, len(schemas))
			for _, p := range batchPaths {
				if s, ok := schemas[p]; ok {
					d := byPath[p]
					entries = append(entries, entry{
						dir:    d,
						schema: s,
						table:  vol.OpenDocument(filepath.Join(d, preparationFile)).IsTable(),
					})
				}
			}
			if len(entries) == 0 {
				return nil
			}
			var b strings.Builder
			for i, e := range entries {
				if i > 0 {
					b.WriteString(" UNION ALL ")
				}
				q := dbbackend.QuoteIdent(e.schema)
				nowExpr := strconv.FormatInt(nowUnix, 10)
				if e.table {
					nowExpr = "floor(extract(epoch from statement_timestamp()))::bigint"
				}
				b.WriteString("SELECT ")
				b.WriteString(strconv.Itoa(i))
				b.WriteString(", EXISTS (SELECT 1 FROM ")
				b.WriteString(q)
				b.WriteString(".outbox o JOIN ")
				b.WriteString(q)
				b.WriteString(".outbox_deliveries d ON d.job=o.id WHERE (d.state IN ('queued','retryable') AND d.next_attempt<=")
				b.WriteString(nowExpr)
				b.WriteString(") OR (d.state='accepted' AND d.claim NOT LIKE " + endedMarks + " AND (o.sent_reserved=1 OR EXISTS (SELECT 1 FROM ")
				b.WriteString(q)
				b.WriteString(".outbox_feedback f WHERE f.job=d.job AND f.sequence=d.sequence)))), EXISTS (SELECT 1 FROM ")
				b.WriteString(q)
				b.WriteString(".outbox o JOIN ")
				b.WriteString(q)
				b.WriteString(".outbox_deliveries d ON d.job=o.id WHERE d.state IN ('queued','retryable','submitting') OR (d.state='accepted' AND d.claim NOT LIKE " + endedMarks + " AND (o.sent_reserved=1 OR EXISTS (SELECT 1 FROM ")
				b.WriteString(q)
				b.WriteString(".outbox_feedback f WHERE f.job=d.job AND f.sequence=d.sequence)))), EXISTS (SELECT 1 FROM ")
				b.WriteString(q)
				b.WriteString(".outbox o JOIN ")
				b.WriteString(q)
				b.WriteString(".outbox_deliveries d ON d.job=o.id WHERE ")
				b.WriteString(strings.ReplaceAll(unfinishedWhere, "?", strconv.FormatInt(nowUnix, 10)))
				b.WriteString(")")
			}
			rows, err := tx.QueryContext(ctx, b.String())
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var idx int
				var due, active, unfinished bool
				if err := rows.Scan(&idx, &due, &active, &unfinished); err != nil {
					return err
				}
				if idx >= 0 && idx < len(entries) {
					out[entries[idx].dir] = OutboundProbe{Due: due, Active: active, Unfinished: unfinished, Schema: entries[idx].schema}
				}
			}
			return rows.Err()
		})
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

const pendingOutboundSelect = `SELECT DISTINCT o.id,o.created_at FROM outbox o JOIN outbox_deliveries d ON d.job=o.id
 WHERE (d.state IN ('queued','retryable') AND d.next_attempt<=`
const pendingOutboundRest = ` AND (EXISTS (SELECT 1 FROM outbox_independent i WHERE i.job=o.id) OR d.sequence=0 OR EXISTS (SELECT 1 FROM outbox_deliveries p WHERE p.job=o.id AND p.sequence=0 AND p.state='accepted'))) OR (d.state='accepted' AND d.claim NOT LIKE ` + endedMarks + ` AND (o.sent_reserved=1 OR EXISTS(SELECT 1 FROM outbox_feedback f WHERE f.job=d.job AND f.sequence=d.sequence)))
 ORDER BY o.created_at,o.id LIMIT ?`
const pendingOutboundSQL = pendingOutboundSelect + "?" + pendingOutboundRest
const tablePendingOutboundSQL = pendingOutboundSelect + "unixepoch()" + pendingOutboundRest

// PendingOutbound finds bounded local work in oldest-first order. Crashed or
// uncertain submissions are deliberately excluded; Sent retry is independent.
// Discovery is not authorization: callers must revalidate before claiming.
func (s *Store) PendingOutbound(ctx context.Context, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrOutbound
	}
	if s.shared != nil {
		return s.pendingOutboundShared(ctx, limit)
	}
	query, args := pendingOutboundSQL, []any{time.Now().Unix(), limit}
	if s.table {
		query, args = tablePendingOutboundSQL, []any{limit}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var id string
		var at int64
		if err = rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		if !outboundID(id) || at <= 0 {
			return nil, ErrOutbound
		}
		result = append(result, id)
	}
	return result, rows.Err()
}
