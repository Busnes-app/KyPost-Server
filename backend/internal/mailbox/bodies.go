package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Message bodies in object storage, multi mode only
// (docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md, "MH11 object storage,
// amended"). A body at or over the threshold (ObjectThreshold, or KYPOST_BODY_OBJECT_THRESHOLD
// in a multi process) is written to the bucket before its row commits; the row keeps raw empty
// and a bodies row names the object.

// ObjectThreshold is the smallest body that goes to object storage (spec default).
const ObjectThreshold = 128 << 10

// objectThreshold is the threshold in force: ObjectThreshold, or the process's
// KYPOST_BODY_OBJECT_THRESHOLD (SetObjectThreshold).
var objectThreshold = ObjectThreshold

// SetObjectThreshold sets the smallest body later stores write to object storage; 0 restores
// ObjectThreshold. Like SetObjectBodies, only a multi process calls it, before any store opens.
func SetObjectThreshold(n int) {
	if n <= 0 {
		n = ObjectThreshold
	}
	objectThreshold = n
}

// BodyRetention keeps an expunged or unnamed object, so a database restored to any time in
// the last 14 days (its recovery window) finds every body it names. The day more is the
// margin: a time is noted before its commit, in whole seconds, and clocks can step. The bucket
// keeps the hidden version for config.ObjectVersionDays more. kypost_mail.sys_retire_mailbox_rows
// has the same number.
const BodyRetention = 15 * 24 * time.Hour

// BodyScope places a mailbox: the cell and org its objects live under.
type BodyScope struct{ Cell, Org string }

// objectBodies places each runtime store a multi process opens (SetObjectBodies, from the
// org's cell and doc_keys data key). Single mode never sets it, so its stores keep every body
// in raw. A mailbox it cannot place refuses to open.
var objectBodies func(Owner) (*vol.Object, BodyScope, error)

// SetObjectBodies installs place for every store opened from now on; nil removes it. Only a
// multi process calls it, before any store opens (app.useObjectBodies).
func SetObjectBodies(place func(Owner) (*vol.Object, BodyScope, error)) { objectBodies = place }

var errBody = errors.New("mailbox body failed its size or digest check")

// errUnavailable wraps every failure to read a stored body from object storage, errBody
// included: that one message cannot be read now, the mailbox itself can.
var errUnavailable = errors.New("mailbox body unavailable")

// Reading a body over largeBody holds one of largeReads: at most four such reads run at once
// in the process, so many people opening large mail together hold no more than about 200 MiB
// in flight (each up to 25 MiB, sealed and opened).
const largeBody = 1 << 20

var largeReads = make(chan struct{}, 4)

// bodyCommitHook runs between writing an object and committing the row that names it
// (tests: a crash there).
var bodyCommitHook func() error

func (s *Store) placeBodies() error {
	if objectBodies == nil {
		return nil
	}
	objects, scope, err := objectBodies(s.owner)
	if err != nil {
		return err
	}
	if objects == nil {
		return errors.New("mailbox object storage is not configured")
	}
	s.objects, s.bodyPrefix = objects, objects.BodyPrefix(scope.Cell, scope.Org, s.owner.Mailbox)
	return nil
}

// pendingBody is an object written for a row that has not committed.
type pendingBody struct {
	object     string
	size       int64
	sum        [32]byte
	committing bool
}

// stash writes a large body to object storage, before its transaction so no lock waits on
// the upload, and returns what the row keeps in raw: the body itself, or empty. always
// stores it there whatever its size (a keyless owner's mail, atRest).
func (s *Store) stash(ctx context.Context, raw []byte, always bool) ([]byte, *pendingBody, error) {
	if s.objects == nil || len(raw) < objectThreshold && !always {
		return raw, nil, nil
	}
	id, err := vol.NewObjectID()
	if err != nil {
		return nil, nil, err
	}
	if _, err := s.objects.Write(ctx, s.bodyPrefix+id, raw, 0); err != nil {
		return nil, nil, fmt.Errorf("mailbox body not stored: %w", err)
	}
	return []byte{}, &pendingBody{object: id, size: int64(len(raw)), sum: sha256.Sum256(raw)}, nil
}

// sealedSubject marks a subject column sealed under the org data key: a keyless owner's
// mail in multi mode keeps no plaintext subject in its row (edge-seal design, "Accounts
// without a key"). A received subject may carry the same text; one that does not open is
// shown as stored.
const sealedSubject = "kyorg1:"

// SubjectSealed reports a subject as the client sees it that did not open.
func SubjectSealed(subject string) bool { return strings.HasPrefix(subject, sealedSubject) }

func (s *Store) subjectPath() string { return s.bodyPrefix + "subject" }

func (s *Store) sealSubject(ctx context.Context, subject string) (string, error) {
	b, err := s.objects.SealField(ctx, s.subjectPath(), []byte(subject))
	if err != nil {
		return "", err
	}
	return sealedSubject + base64.RawStdEncoding.EncodeToString(b), nil
}

// openSubject returns a stored subject column as the client sees it.
func (s *Store) openSubject(ctx context.Context, subject string) string {
	rest, ok := strings.CutPrefix(subject, sealedSubject)
	if !ok || s.objects == nil {
		return subject
	}
	b, err := base64.RawStdEncoding.DecodeString(rest)
	if err == nil {
		b, err = s.objects.OpenField(ctx, s.subjectPath(), b)
	}
	if err != nil {
		return subject
	}
	return string(b)
}

// openSubjects opens every sealed subject in messages using a single org-key
// lookup for the whole page, after any database cursor has closed.
func (s *Store) openSubjects(ctx context.Context, messages []Message) {
	if s.objects == nil {
		return
	}
	var opener func([]byte) ([]byte, error)
	initialized := false
	for i := range messages {
		rest, ok := strings.CutPrefix(messages[i].Subject, sealedSubject)
		if !ok {
			continue
		}
		if !initialized {
			initialized = true
			var err error
			opener, err = s.objects.FieldOpener(ctx, s.subjectPath())
			if err != nil {
				return
			}
		}
		b, err := base64.RawStdEncoding.DecodeString(rest)
		if err == nil {
			b, err = opener(b)
		}
		if err == nil {
			messages[i].Subject = string(b)
		}
	}
}

// name records message id's object in tx.
func (p *pendingBody) name(ctx context.Context, tx *sql.Tx, id int64) error {
	if p == nil {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO bodies(message_id,object,size,sha256) VALUES(?,?,?,?)", id, p.object, p.size, p.sum[:])
	return err
}

// commitBody commits a transaction that names the objects of bodies. From here the outcome may be
// unknown even on error, so an object is the orphan sweep's to judge, never deleted here.
func commitBody(tx *sql.Tx, bodies ...*pendingBody) error {
	if err := committing(bodies...); err != nil {
		return err
	}
	return tx.Commit()
}

// release deletes an object whose row was never committed: a refusal, a duplicate or a
// replayed delivery. A crash before it leaves an orphan the sweep removes.
func (s *Store) release(ctx context.Context, p *pendingBody) {
	if p != nil && !p.committing {
		_ = s.objects.Remove(context.WithoutCancel(ctx), s.bodyPrefix+p.object, 1)
	}
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// body returns message id's bytes: raw, or the object its bodies row names, checked against
// the row's size and SHA-256. A missing or failing object is an error, never empty mail.
func (s *Store) body(ctx context.Context, q rowQuerier, id int64, raw []byte, limit int64) ([]byte, error) {
	if s.objects == nil || len(raw) > 0 {
		return raw, nil
	}
	b, err := bodyObject(ctx, q, id)
	if err != nil {
		return nil, err
	}
	return s.resolve(ctx, b, limit)
}

// bodyObject returns which object holds message id's body.
func bodyObject(ctx context.Context, q rowQuerier, id int64) (storedBody, error) {
	b := storedBody{id: id}
	err := q.QueryRowContext(ctx, "SELECT object,size,sha256 FROM bodies WHERE message_id=?", id).Scan(&b.object, &b.size, &b.sum)
	if errors.Is(err, sql.ErrNoRows) {
		// Every stored message has bytes, so an empty raw without a bodies row is a moved
		// body expunged or replaced since raw was read: report it gone, never empty mail.
		err = ErrNotFound
	}
	return b, err
}

// readBefore marks the context of a transaction whose bodies were read before it.
type readBefore struct{}

// readFirst reads the object of message id, and of its encrypted replacement if it has one,
// for a transaction that needs their bytes: under the context it returns readObject answers
// from memory and never asks object storage, so no transaction or lock waits on it. A row
// that names another object by then fails the read, and the caller tries again.
func (s *Store) readFirst(ctx context.Context, id int64) (context.Context, error) {
	if s.objects == nil {
		return ctx, nil
	}
	bodies, err := s.replaceableObjects(ctx, id)
	if err != nil {
		return nil, err
	}
	read := make(map[string][]byte, len(bodies))
	for _, b := range bodies {
		if b.size > StampedCopyLimit(s.limits.MessageBytes) {
			continue // refused by its row
		}
		if err := s.admitOpening(ctx, b.size); err != nil {
			return nil, err
		}
		if read[b.object], err = s.readObject(ctx, b.object, b.size, b.sum); err != nil {
			return nil, err
		}
	}
	return context.WithValue(ctx, readBefore{}, read), nil
}

func (s *Store) replaceableObjects(ctx context.Context, id int64) ([]storedBody, error) {
	if s.shared != nil {
		return s.replaceableObjectsShared(ctx, id)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT object,size,sha256 FROM bodies WHERE message_id=? OR message_id=(SELECT replacement_id FROM incoming_replacements WHERE source_id=?)", id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedBody
	for rows.Next() {
		var b storedBody
		if err := rows.Scan(&b.object, &b.size, &b.sum); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// maxUnanswered is how many reads a page lets a silent bucket leave unanswered before it
// asks for no more: each can take all of ReadBody's tries. A missing or damaged object is
// an answer and does not count.
const maxUnanswered = 4

// bucketSilent marks a context whose reads take bodies from the row only.
type bucketSilent struct{}

// patientKey marks a context that opens one message for a person who waits for it.
type patientKey struct{}

// Patient marks ctx as the opening of one message, whose body the bucket gets a third, longer
// try for if it is at most largeBody: such a read holds no transaction, connection, memory or
// turn while it waits. No list, search, export or sending may be marked: they read many.
func Patient(ctx context.Context) context.Context {
	return context.WithValue(ctx, patientKey{}, true)
}

// StorageSilent reports whether a read failed because the bucket did not answer in time or
// answered with a server error: the message is there and may open the next time.
func StorageSilent(err error) bool { return errors.Is(err, errUnavailable) && vol.NoAnswer(err) }

// readObject reads a body object and checks it against its row's size and SHA-256.
func (s *Store) readObject(ctx context.Context, object string, size int64, sum []byte) ([]byte, error) {
	if ctx.Value(bucketSilent{}) != nil {
		return nil, errUnavailable
	}
	if read, ok := ctx.Value(readBefore{}).(map[string][]byte); ok {
		if b, ok := read[object]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("%w: the message changed meanwhile", errUnavailable)
	}
	if size > largeBody {
		if err := largeTurn(ctx); err != nil {
			return nil, err
		}
		defer func() { <-largeReads }()
	}
	patient, _ := ctx.Value(patientKey{}).(bool)
	began := time.Now()
	b, err := s.objects.ReadBody(ctx, s.bodyPrefix+object, size, patient && size <= largeBody)
	if patient && time.Since(began) > openWait {
		waitEnded(ctx) // whoever asked may have lost access by now
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnavailable, err)
	}
	if h := sha256.Sum256(b); int64(len(b)) != size || !bytes.Equal(h[:], sum) {
		return nil, fmt.Errorf("%w: %w", errUnavailable, errBody)
	}
	return b, nil
}

// bodyResult is one body of several read together: its bytes, or its own error.
type bodyResult struct {
	raw []byte
	err error
}

// resolveMany resolves bodies, at most four object reads in flight (spec §3.1 #5). Each
// keeps its own error; one that is gone is left out.
func (s *Store) resolveMany(ctx context.Context, bodies []storedBody, limit int64) map[int64]bodyResult {
	out := make(map[int64]bodyResult, len(bodies))
	var mu sync.Mutex
	var g errgroup.Group
	g.SetLimit(4)
	for _, b := range bodies {
		g.Go(func() error {
			raw, err := s.resolve(ctx, b, copyReadLimit(limit, b.copyID))
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			out[b.id] = bodyResult{raw, err}
			return nil
		})
	}
	_ = g.Wait()
	return out
}

// pageBatchBytes bounds the bodies readAhead reads together.
const pageBatchBytes = 8 << 20

// errGrown is a body that was replaced by a larger one since its size was read.
var errGrown = errors.New("mailbox message has grown since its size was read")

// aloneSize stands for the size of a body that is read alone, however large it is.
const aloneSize = 1 << 40

// readAhead returns a reader of ids' bodies, asked for by index in ascending order with
// the bytes the caller's budget has left. With object storage it reads up to four ahead at
// once, so a page of bodies does not wait for one object after another, but never more than
// pageBatchBytes or that budget together: a larger body is read alone, when it is asked
// for. Each body keeps its own error. After maxUnanswered reads without an answer it still
// returns the bodies the rows hold. The shared layout reads the rows of those four in one
// query, and no further ahead: a message moved or deleted meanwhile is then not found.
// Today's layout without object storage reads one per call.
//
// A body read together with others is never larger than its size said: one that was replaced by
// a larger one since is read alone, when it is asked for. A marked request (opening.go) reads
// each body over largeOpen alone too: it has memory for one of them. A caller that counted the bodies
// itself gives their sizes, and gets errGrown for such a body.
func (s *Store) readAhead(ctx context.Context, folder string, ids []int64, limit int64, sizes map[int64]int64) (read func(i int, room int64) ([]byte, error)) {
	var ahead [maxUnanswered]bodyResult
	given := sizes != nil
	first, n, unanswered := 0, 0, 0
	one := func(ctx context.Context, i int) ([]byte, error) {
		counted := int64(math.MaxInt64)
		if given || n > 1 {
			counted = sizes[ids[i]]
		}
		return s.rawCounted(ctx, folder, ids[i], limit, counted)
	}
	// On the shared layout, the rows of the bodies read ahead.
	var rows map[int64]storedBody
	var refused map[int64]error
	if s.shared != nil {
		one = func(ctx context.Context, i int) ([]byte, error) {
			if n == 1 && !given {
				return s.rawShared(ctx, folder, ids[i], limit)
			}
			if err := refused[ids[i]]; err != nil {
				return nil, err
			}
			b, ok := rows[ids[i]]
			if !ok {
				return nil, ErrNotFound
			}
			return s.resolve(ctx, b, copyReadLimit(limit, b.copyID))
		}
	}
	read = func(i int, room int64) ([]byte, error) {
		if s.objects == nil && s.shared == nil {
			return one(ctx, i)
		}
		if sizes == nil && len(ids) > 1 {
			var err error
			if sizes, err = s.bodySizes(ctx, folder, ids); err != nil {
				return nil, err
			}
		}
		if i >= first+n {
			first, n = i, 1
			total, most := sizes[ids[i]], maxUnanswered-unanswered
			if most == 0 {
				ctx, most = context.WithValue(ctx, bucketSilent{}, true), len(ahead)
			}
			alone := int64(math.MaxInt64)
			if openRoom(ctx) < alone {
				alone = largeOpen
			}
			for n < most && i+n < len(ids) && total+sizes[ids[i+n]] <= min(room, pageBatchBytes) && max(sizes[ids[i]], sizes[ids[i+n]]) <= alone {
				total += sizes[ids[i+n]]
				n++
			}
			if s.shared != nil && (given || n > 1) {
				var err error
				if rows, refused, err = s.bodyRowsShared(ctx, folder, ids[i:i+n], limit, sizes); err != nil {
					first, n = 0, 0
					return nil, err
				}
			}
			var wg sync.WaitGroup
			for k := range n {
				wg.Go(func() { ahead[k].raw, ahead[k].err = one(ctx, first+k) })
			}
			wg.Wait()
			rows = nil
			grown := slices.IndexFunc(ahead[:n], func(r bodyResult) bool { return errors.Is(r.err, errGrown) })
			if grown >= 0 && !given {
				sizes[ids[i+grown]] = aloneSize
				clear(ahead[grown:])
				n = grown
			}
			for _, r := range ahead[:n] {
				if vol.NoAnswer(r.err) {
					unanswered++
				}
			}
			if n == 0 {
				return read(i, room)
			}
		}
		r := ahead[i-first]
		ahead[i-first] = bodyResult{} // held once: the caller's budget counts it from here
		return r.raw, r.err
	}
	return read
}

// bodySizes returns the stored size of each live message among ids in folder.
func (s *Store) bodySizes(ctx context.Context, folder string, ids []int64) (map[int64]int64, error) {
	if s.shared != nil {
		return s.bodySizesShared(ctx, folder, ids)
	}
	sizes := make(map[int64]int64, len(ids))
	if len(ids) == 0 {
		return sizes, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, folder)
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,length(raw)+coalesce((SELECT size FROM bodies WHERE message_id=messages.id),0) FROM messages WHERE folder=? AND raw IS NOT NULL AND id IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, size int64
		if err := rows.Scan(&id, &size); err != nil {
			return nil, err
		}
		sizes[id] = size
	}
	return sizes, rows.Err()
}

func (s *Store) epoch() string {
	return pick(s.postgres, "unixepoch()", "floor(extract(epoch from statement_timestamp()))::bigint")
}

// tombstone moves message id's object, if it has one, to body_tombstones in tx: an expunge
// never deletes the object, so a capsule taken before it still restores the body.
func (s *Store) tombstone(ctx context.Context, tx *sql.Tx, id int64) error {
	if s.objects == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO body_tombstones SELECT object,"+s.epoch()+" FROM bodies WHERE message_id=?", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM bodies WHERE message_id=?", id)
	return err
}

// SweepBodies deletes this mailbox's objects that a tombstone older than BodyRetention
// names, and those no row has named for BodyRetention since the sweep first saw them (a
// write whose row never committed, or a row a restore dropped). Clocks are the database's.
// The elected api-sweepers worker runs it. On the shared layout it first
// retires the mailbox's rows past BodyRetention (RetireExpunged).
//
// left is how many objects and marks the pass may still handle, over all its mailboxes; the
// rest waits for the next pass. Marks past their time whose object is gone go too.
func (s *Store) SweepBodies(ctx context.Context, left *int) (deleted int, err error) {
	if _, _, err := s.RetireExpunged(ctx); err != nil {
		return 0, err
	}
	if s.objects == nil || *left <= 0 {
		return 0, nil
	}
	keys, err := s.objects.List(ctx, s.bodyPrefix)
	if err != nil {
		return 0, err
	}
	var now int64
	var live map[string]struct{}
	var tombstones, orphans map[string]int64
	if s.shared != nil {
		now, live, tombstones, orphans, err = s.sweepSnapshotShared(ctx)
	} else if err = s.db.QueryRowContext(ctx, "SELECT "+s.epoch()).Scan(&now); err == nil {
		live, tombstones, orphans, err = s.loadSweepSnapshot(ctx)
	}
	if err != nil {
		return 0, err
	}
	cutoff := now - int64(BodyRetention/time.Second)
	listed := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		object := strings.TrimPrefix(key, s.bodyPrefix)
		listed[object] = struct{}{}
		if _, isLive := live[object]; isLive {
			if _, hasOrphan := orphans[object]; !hasOrphan {
				continue
			}
		} else if at, isTomb := tombstones[object]; isTomb && at >= cutoff {
			continue
		} else if seenAt, isOrphan := orphans[object]; isOrphan && seenAt >= cutoff {
			continue
		}
		if *left <= 0 {
			return deleted, nil
		}
		*left--
		judge := s.judge
		if s.shared != nil {
			judge = s.judgeShared
		}
		drop, err := judge(ctx, object, now, cutoff)
		if err != nil {
			return deleted, err
		}
		if !drop {
			continue
		}
		if err := s.objects.Remove(ctx, key, 1); err != nil {
			return deleted, err
		}
		// The tombstone and orphan marker go only once the object is gone.
		if err := s.forgetObject(ctx, object); err != nil {
			return deleted, err
		}
		deleted++
	}
	// Past its time a mark is older than the listing, so an object it names and that was not
	// listed is gone: a pass stopped between its two steps, or somebody deleted it.
	for _, marks := range []map[string]int64{tombstones, orphans} {
		for object, at := range marks {
			if _, ok := listed[object]; ok || at >= cutoff {
				continue
			}
			if *left <= 0 {
				return deleted, nil
			}
			*left--
			if err := s.forgetObject(ctx, object); err != nil {
				return deleted, err
			}
		}
	}
	return deleted, nil
}

// forgetObject drops a removed object's tombstone and orphan marker.
func (s *Store) forgetObject(ctx context.Context, object string) error {
	if s.shared != nil {
		return s.forgetObjectShared(ctx, object)
	}
	for _, table := range []string{"body_tombstones", "body_orphans"} {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM "+table+" WHERE object=?", object); err != nil {
			return err
		}
	}
	return nil
}

// loadSweepSnapshot loads the live bodies, tombstones and orphans read-only so
// SweepBodies only opens write transactions for due deletions, newly sighted
// orphans or restored rows that still carry an orphan marker.
func (s *Store) loadSweepSnapshot(ctx context.Context) (live map[string]struct{}, tombstones, orphans map[string]int64, err error) {
	live = map[string]struct{}{}
	tombstones = map[string]int64{}
	orphans = map[string]int64{}
	rows, err := s.db.QueryContext(ctx, "SELECT object FROM bodies")
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var obj string
		if err := rows.Scan(&obj); err != nil {
			_ = rows.Close()
			return nil, nil, nil, err
		}
		live[obj] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx, "SELECT object, at FROM body_tombstones")
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var obj string
		var at int64
		if err := rows.Scan(&obj, &at); err != nil {
			_ = rows.Close()
			return nil, nil, nil, err
		}
		tombstones[obj] = at
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx, "SELECT object, seen_at FROM body_orphans")
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var obj string
		var at int64
		if err := rows.Scan(&obj, &at); err != nil {
			_ = rows.Close()
			return nil, nil, nil, err
		}
		orphans[obj] = at
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, err
	}
	_ = rows.Close()
	return live, tombstones, orphans, nil
}

// judge reports whether object may be deleted, recording a first unnamed sighting.
func (s *Store) judge(ctx context.Context, object string, now, cutoff int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM bodies WHERE object=?", object).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 { // named again, after a restore: its clock starts only when next unnamed
		if _, err := tx.ExecContext(ctx, "DELETE FROM body_orphans WHERE object=?", object); err != nil {
			return false, err
		}
		return false, tx.Commit()
	}
	var at int64
	err = tx.QueryRowContext(ctx, "SELECT at FROM body_tombstones WHERE object=?", object).Scan(&at)
	if err == nil {
		return at < cutoff, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	err = tx.QueryRowContext(ctx, "SELECT seen_at FROM body_orphans WHERE object=?", object).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, "INSERT INTO body_orphans VALUES(?,?)", object, now); err != nil {
			return false, err
		}
		return false, tx.Commit()
	}
	if err != nil {
		return false, err
	}
	return at < cutoff, tx.Commit()
}
