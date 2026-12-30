package vol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
)

// Object keeps message bodies in an S3-compatible bucket, multi mode only
// (docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md, "MH11 object storage,
// amended"). Keys are <app>/cells/<cell>/bodies/<org>/<mailbox>/<object>, where app is the
// per-app prefix (KYPOST_S3_PREFIX), so the suite's apps can share a bucket. Each object is sealed with
// its org's data key, bound to its full key, so the bucket holds no plaintext and a copied
// object never opens. Each object is written once, under a fresh random key; correctness never
// rests on the store refusing an existing key, since Hetzner ignores If-None-Match on a
// versioned bucket. The database owns "already stored": a receipt or row names one object, and
// every read checks it against the row's size and SHA-256.
type Object struct {
	c     *s3.Client
	app   string
	cells []string
	key   func(context.Context, string) ([]byte, error)
}

// MaxObject bounds an object's plaintext: the 25 MiB message cap, not MaxBody.
const MaxObject = 25 << 20

const objectVersion = 1

var (
	// ErrCell is a key outside the cells this deployment serves.
	ErrCell = errors.New("vol: object belongs to a cell this deployment does not serve")
	// ErrWriteOnce is a write at a revision other than 0: objects are never replaced.
	ErrWriteOnce = errors.New("vol: objects are written once")
	// ErrDamaged is an object that was read whole and does not open.
	ErrDamaged = fmt.Errorf("%w: damaged", errObject)
	errObject  = errors.New("vol: object authentication failed")
	errKey     = errors.New("vol: organisation key not available") // the bucket is not to blame
)

// DefaultAppPrefix is KyPost's first object-key segment (KYPOST_S3_PREFIX).
const DefaultAppPrefix = "kypost"

// appPrefix is one key segment, so no app's prefix can sit inside another app's keys.
var appPrefix = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidAppPrefix reports whether app is a per-app key prefix: one nonempty segment, no slash
// and no "..". Every key, list and purge stays under "<app>/".
func ValidAppPrefix(app string) bool {
	return appPrefix.MatchString(app) && !strings.Contains(app, "..")
}

// NewObject opens bodies over client for cells, under the app prefix. key returns an org's
// 32-byte data key; with none, only the unsealed start probe works.
func NewObject(client *s3.Client, app string, cells []string, key func(context.Context, string) ([]byte, error)) (*Object, error) {
	if client == nil || len(cells) == 0 || !ValidAppPrefix(app) {
		return nil, errors.New("vol: object storage needs a client, cells and a valid app prefix")
	}
	return &Object{c: client, app: app, cells: slices.Clone(cells), key: key}, nil
}

// NewObjectID is 128 random bits as 32 lowercase hex digits.
func NewObjectID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// BodyPrefix is the slash-terminated prefix of a cell's org, or of one mailbox in it.
func (o *Object) BodyPrefix(cell, org string, mailbox ...string) string {
	return BodyPrefix(o.app, cell, org, mailbox...)
}

// BodyPrefix is the same prefix under an explicit app prefix.
func BodyPrefix(app, cell, org string, mailbox ...string) string {
	return app + "/cells/" + cell + "/bodies/" + org + "/" + strings.Join(append(mailbox, ""), "/")
}

// scope checks a key's shape and cell and returns its org. Nothing is sent before it.
func (o *Object) scope(path string) (string, error) {
	if err := CheckPath(path); err != nil {
		return "", err
	}
	p := strings.Split(path, "/")
	switch {
	case len(p) == 7 && p[0] == o.app && p[1] == "cells" && p[3] == "bodies":
	case len(p) == 5 && p[0] == o.app && p[1] == "cells" && p[3] == "probe":
	case len(p) == 4 && p[0] == o.app && p[1] == "restore":
		return "", nil // a database's, not a cell's
	default:
		return "", ErrPath
	}
	if !slices.Contains(o.cells, p[2]) {
		return "", ErrCell
	}
	if len(p) != 7 {
		return "", nil
	}
	return p[4], nil
}

func (o *Object) aead(ctx context.Context, org string) (cipher.AEAD, error) {
	if o.key == nil {
		return nil, errObject
	}
	key, err := o.key(ctx, org)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errObject
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func binding(path string) []byte {
	b, _ := json.Marshal([]string{"kypost:body:1", path})
	return b
}

// SealField seals a short row field (a keyless message's subject) under path's org key,
// bound to path, so the row holds ciphertext as the body object does (edge-seal design).
func (o *Object) SealField(ctx context.Context, path string, plain []byte) ([]byte, error) {
	aead, err := o.fieldAEAD(ctx, path)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plain, fieldBinding(path)), nil
}

// OpenField reverses SealField.
func (o *Object) OpenField(ctx context.Context, path string, sealed []byte) ([]byte, error) {
	aead, err := o.fieldAEAD(ctx, path)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, sealed, fieldBinding(path))
	if err != nil {
		return nil, errObject
	}
	return plain, nil
}

// FieldOpener resolves path's org key once and returns a reusable opener for
// multiple fields sealed under that same path (such as a mailbox page of sealed
// subjects), avoiding N+1 org-key lookups.
func (o *Object) FieldOpener(ctx context.Context, path string) (func([]byte) ([]byte, error), error) {
	aead, err := o.fieldAEAD(ctx, path)
	if err != nil {
		return nil, err
	}
	aad := fieldBinding(path)
	return func(sealed []byte) ([]byte, error) {
		plain, err := aead.Open(nil, nil, sealed, aad)
		if err != nil {
			return nil, errObject
		}
		return plain, nil
	}, nil
}

func (o *Object) fieldAEAD(ctx context.Context, path string) (cipher.AEAD, error) {
	org, err := o.scope(path)
	if err != nil {
		return nil, err
	}
	if org == "" {
		return nil, ErrPath
	}
	return o.aead(ctx, org)
}

// ThreadKey derives the threading-token key of path's mailbox at version ver from its org
// data key (HKDF-SHA256, spec §4.3 as built): the info binds the version, org and mailbox,
// never the cell, so a token never changes with placement. A new version gives unrelated
// tokens; it does not replace the org data key the tokens derive from.
func (o *Object) ThreadKey(ctx context.Context, path string, ver int) ([]byte, error) {
	org, err := o.scope(path)
	if err != nil {
		return nil, err
	}
	if org == "" || ver < 1 {
		return nil, ErrPath
	}
	if o.key == nil {
		return nil, errObject
	}
	key, err := o.key(ctx, org)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errObject
	}
	info, _ := json.Marshal([]any{"kypost:thread:1", ver, org, strings.Split(path, "/")[5]})
	return hkdf.Key(sha256.New, key, nil, string(info), 32)
}

func fieldBinding(path string) []byte {
	b, _ := json.Marshal([]string{"kypost:field:1", path})
	return b
}

// Read opens a body; revision 1 means present. A missing object is fs.ErrNotExist.
func (o *Object) Read(ctx context.Context, path string) ([]byte, int64, error) {
	org, err := o.scope(path)
	if err != nil {
		return nil, 0, err
	}
	rc, _, err := o.c.Get(ctx, path, "")
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	sealed, err := io.ReadAll(io.LimitReader(rc, MaxObject+64))
	if err != nil {
		return nil, 0, err
	}
	if org == "" { // a probe or a restore mark is not sealed
		return sealed, 1, nil
	}
	aead, err := o.aead(ctx, org)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errKey, err)
	}
	if len(sealed) < 1 || sealed[0] != objectVersion {
		return nil, 0, ErrDamaged
	}
	body, err := aead.Open(sealed[1:1], nil, sealed[1:], binding(path)) // in place: one copy of a large body
	if err != nil || len(body) > MaxObject {
		return nil, 0, ErrDamaged
	}
	return body, 1, nil
}

// readTries are ReadBody's attempts: base plus the body's size at rate bytes a second.
// From a hosted cell a read takes under 0.1 s at the 95th percentile, but one in a few
// hundred stalls for seconds, so the first try is cut short and a second one asked; that
// one waits long enough for a bucket that is only slow. The third is for a patient caller:
// single objects have been seen to answer after more than eight seconds. Variables for tests.
var readTries = [3]struct {
	base time.Duration
	rate int64
}{{time.Second, 4 << 20}, {5 * time.Second, 1 << 20}, {15 * time.Second, 1 << 20}}

// thirdTries bounds the third tries of a process: each keeps a request and a connection to the
// bucket for up to 16 seconds. Without a free place a read ends after its second.
var thirdTries = make(chan struct{}, 32)

// ReadBody is Read for a body of size bytes under a time limit, asked once more if the
// first try ran out of time, whatever it reported, or broke off. An answer (missing,
// refused, not authentic) is final: the client has already repeated those that are worth it.
// patient asks a silent bucket a third time, within thirdTries, for a person who waits for this
// one body: only from a caller that holds nothing others need, as it can take 23 seconds in all
// for a body of 1 MiB.
func (o *Object) ReadBody(ctx context.Context, path string, size int64, patient bool) ([]byte, error) {
	var body []byte
	var err error
	tries := readTries[:2]
	if patient {
		tries = readTries[:]
	}
	began := time.Now()
	for i, try := range tries {
		p := &readProgress{phase: phaseConnect}
		tctx, cancel := context.WithTimeout(context.WithValue(ctx, progressKey{}, p), try.base+time.Duration(size)*time.Second/time.Duration(try.rate))
		body, _, err = o.Read(tctx, path)
		ranOut := tctx.Err() != nil
		cancel()
		var s3err *s3.Error // status 0: no answer, or one cut off in the body
		fromS3 := errors.As(err, &s3err)
		final := err == nil || errors.Is(err, errObject) || fromS3 && s3err.StatusCode != 0
		if ranOut && !final && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}
		if ctx.Err() != nil {
			break
		}
		last := final || !ranOut && !fromS3 || i == len(tries)-1
		if i == 1 && !last {
			if last = !Silent(err); !last {
				select {
				case thirdTries <- struct{}{}:
					defer func() { <-thirdTries }()
				default:
					last = true
				}
			}
		}
		if last {
			if Silent(err) {
				logSilent(p, i+1, time.Since(began))
			}
			break
		}
	}
	return body, err
}

// NoAnswer reports whether a ReadBody error says that the bucket did not answer: out of
// time, broken off, throttled or a server error. The others are about that one object.
func NoAnswer(err error) bool {
	var e *s3.Error
	if errors.As(err, &e) && !e.Missing {
		return e.StatusCode == 0 || e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// Silent is NoAnswer without a key service that did not answer: the bucket itself is slow.
func Silent(err error) bool { return NoAnswer(err) && !errors.Is(err, errKey) }

// Write stores path at revision 0 with a plain PUT. Callers write only fresh NewObjectID keys;
// on the versioned bucket a hosted cell requires, a write over an existing key keeps the old
// bytes as a version, and the row's digest refuses the new ones.
func (o *Object) Write(ctx context.Context, path string, body []byte, rev int64) (int64, error) {
	if rev != 0 {
		return 0, ErrWriteOnce
	}
	if len(body) > MaxObject {
		return 0, ErrTooLarge
	}
	org, err := o.scope(path)
	if err != nil {
		return 0, err
	}
	sealed := body
	if org != "" {
		aead, err := o.aead(ctx, org)
		if err != nil {
			return 0, err
		}
		sealed = aead.Seal([]byte{objectVersion}, nil, body, binding(path))
	}
	if _, err = o.c.Put(ctx, path, bytes.NewReader(sealed), int64(len(sealed))); err != nil {
		return 0, err
	}
	return 1, nil
}

// Remove hides the current object with a delete marker. Only the bucket lifecycle expires versions.
func (o *Object) Remove(ctx context.Context, path string, rev int64) error {
	if _, err := o.scope(path); err != nil {
		return err
	}
	_, err := o.c.Delete(ctx, path, "")
	return err
}

// List returns every key under a slash-terminated prefix, sorted.
func (o *Object) List(ctx context.Context, prefix string) ([]string, error) {
	if err := o.checkPrefix(prefix); err != nil {
		return nil, err
	}
	return o.keys(ctx, prefix)
}

func (o *Object) keys(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	next := ""
	for range 1 << 20 { // a bound, not a limit any mailbox reaches
		page, err := o.c.ListObjects(ctx, prefix, next)
		if err != nil {
			return nil, err
		}
		for _, obj := range page.Objects {
			keys = append(keys, obj.Key)
		}
		if next = page.Next; next == "" {
			slices.Sort(keys)
			return keys, nil
		}
	}
	return nil, errors.New("vol: object listing did not end")
}

// RemoveAll hides the current objects under a slash-terminated prefix (the purge).
func (o *Object) RemoveAll(ctx context.Context, prefix string) error {
	if err := o.checkPrefix(prefix); err != nil {
		return err
	}
	first := ""
	for range 1 << 20 {
		// Restart the listing after deleting a page; its continuation token can refer to removed keys.
		page, err := o.c.ListObjects(ctx, prefix, "")
		if err != nil {
			return err
		}
		if len(page.Objects) == 0 {
			return nil
		}
		if page.Objects[0].Key == first {
			return errors.New("vol: object purge did not advance")
		}
		first = page.Objects[0].Key
		for _, obj := range page.Objects {
			if err := o.Remove(ctx, obj.Key, 1); err != nil {
				return err
			}
		}
		if page.Next == "" {
			return nil
		}
	}
	return errors.New("vol: object purge did not end")
}

// checkPrefix admits <app>/cells/<cell>/bodies/<org>/ and .../<org>/<mailbox>/ only.
func (o *Object) checkPrefix(prefix string) error {
	trimmed, ok := strings.CutSuffix(prefix, "/")
	if !ok {
		return ErrPath
	}
	if err := CheckPath(trimmed); err != nil {
		return err
	}
	p := strings.Split(trimmed, "/")
	if (len(p) != 5 && len(p) != 6) || p[0] != o.app || p[1] != "cells" || p[3] != "bodies" {
		return ErrPath
	}
	if !slices.Contains(o.cells, p[2]) {
		return ErrCell
	}
	return nil
}

// ErrUnversioned is a bucket without versioning: a hosted cell refuses to start on one.
var ErrUnversioned = errors.New("object storage probe: bucket versioning is off; hosted KyPost requires a versioned bucket (ky-kubernetes docs/HOSTED-BACKUPS.md, section 3)")

// Probe proves in every served cell what KyPost needs from the bucket: a put reads back, a
// plain delete leaves a delete marker over the retained version (versioning is on, or
// ErrUnversioned), and the key then reads as missing. The probe versions expire by lifecycle.
func (o *Object) Probe(ctx context.Context) error {
	for _, cell := range o.cells {
		id, err := NewObjectID()
		if err != nil {
			return err
		}
		path := o.app + "/cells/" + cell + "/probe/" + id
		if err := o.probe(ctx, path, id); err != nil {
			return err
		}
	}
	return nil
}

func (o *Object) probe(ctx context.Context, path, id string) (err error) {
	marked := false
	defer func() {
		if !marked {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if cleanupErr := o.Remove(cleanup, path, 1); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("object storage probe cleanup: %w", cleanupErr))
			}
		}
	}()
	if _, err := o.Write(ctx, path, []byte(id), 0); err != nil {
		return fmt.Errorf("object storage probe write: %w", err)
	}
	if got, _, err := o.Read(ctx, path); err != nil || string(got) != id {
		return errors.New("object storage probe: read back failed")
	}
	if err := o.Remove(ctx, path, 1); err != nil {
		return fmt.Errorf("object storage probe delete: %w", err)
	}
	marked = true
	page, err := o.c.ListObjectVersions(ctx, path, s3.VersionCursor{})
	if err != nil {
		return fmt.Errorf("object storage probe versions: %w", err)
	}
	marker, kept := false, false
	for _, v := range page.Objects {
		if v.Key == path {
			marker = marker || v.DeleteMarker && v.IsLatest
			kept = kept || !v.DeleteMarker && !v.IsLatest
		}
	}
	if !marker || !kept {
		return ErrUnversioned
	}
	if _, _, err := o.Read(ctx, path); !errors.Is(err, s3.ErrNotFound) {
		return errors.New("object storage probe: a deleted key still reads")
	}
	return nil
}

// restoreMarks holds the marks, "<app>/restore/<state.MetaRestoreID>/<mark>". They lie outside
// cells/, so no purge, orphan sweep or body check meets them, and which cells are served does
// not matter. Every mark is an object of its own and the highest counts: storage may carry out
// a write long after its sender gave up, and a later mark must stand then.
func (o *Object) restoreMarks() string { return o.app + "/restore/" }

// RestoreMark is the highest restore mark (state.RestoreMark) of the database named id, 0
// without one.
func (o *Object) RestoreMark(ctx context.Context, id string) (int64, error) {
	marks, err := o.restoreMarksOf(ctx, id)
	if err != nil || len(marks) == 0 {
		return 0, err
	}
	return slices.Max(marks), nil
}

func (o *Object) restoreMarksOf(ctx context.Context, id string) ([]int64, error) {
	prefix := o.restoreMarks() + id + "/"
	keys, err := o.keys(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("listing the bucket's restore marks: %w", err)
	}
	marks := make([]int64, len(keys))
	for i, key := range keys {
		if marks[i], err = strconv.ParseInt(strings.TrimPrefix(key, prefix), 10, 64); err != nil || marks[i] < 1 {
			return nil, errors.New("a restore mark in the bucket is not a number")
		}
	}
	return marks, nil
}

// AnyRestoreMark reports whether the bucket has a mark of any database.
func (o *Object) AnyRestoreMark(ctx context.Context) (bool, error) {
	page, err := o.c.ListObjects(ctx, o.restoreMarks(), "")
	if err != nil {
		return false, fmt.Errorf("listing the bucket's restore marks: %w", err)
	}
	return len(page.Objects) != 0, nil
}

// SetRestoreMark writes a mark of the database named id and then removes the lower ones.
func (o *Object) SetRestoreMark(ctx context.Context, id string, mark int64) error {
	path := func(mark int64) string { return o.restoreMarks() + id + "/" + strconv.FormatInt(mark, 10) }
	if _, err := o.Write(ctx, path(mark), []byte(strconv.FormatInt(mark, 10)), 0); err != nil {
		return fmt.Errorf("writing the bucket's restore mark: %w", err)
	}
	marks, err := o.restoreMarksOf(ctx, id)
	if err != nil {
		return err
	}
	for _, old := range marks {
		if old < mark {
			if err := o.Remove(ctx, path(old), 1); err != nil {
				return fmt.Errorf("removing an old restore mark from the bucket: %w", err)
			}
		}
	}
	return nil
}

var _ Vol = (*Object)(nil)
