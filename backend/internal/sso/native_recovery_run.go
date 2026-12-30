package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The run of version 2 lives in documents beside the lifecycle, all written under the exclusive
// directory fence: the run with its list (written once), one per imported part (written once),
// and the progress, which is small and written for every person. The progress names its run by
// nonce and is written first: from then on nobody works on the old run, whatever else is left.
const (
	recoveryRunFile      = "native-recovery-run.json"
	recoveryProgressFile = "native-recovery-progress.json"
)

func recoveryPartFile(part int) string { return "native-recovery-part-" + strconv.Itoa(part) + ".json" }

type recoveryRunDoc struct {
	recoveryRun
	People []recoveryStart `json:"people"`
}

type recoveryPartDoc struct {
	Nonce  string           `json:"nonce"`
	Digest string           `json:"digest"`
	People []recoveryPerson `json:"people"`
}

type recoveryProgress struct {
	Nonce string `json:"nonce"`
	// Closed holds the people an administrator confirmed to be kept out, sorted, each with the
	// number the directory held for them then: paused, not ended. A newer update still decides.
	Closed []recoveryStart `json:"closed,omitempty"`
	// Done has one bit for each person of the run whose repair is finished.
	Done        []byte     `json:"done,omitempty"`
	RequestedAt *time.Time `json:"requestedAt,omitempty"` // the repair was confirmed and goes on by itself
	CompletedAt *time.Time `json:"completedAt,omitempty"`
	// Failed says why people could not be repaired in the last pass, for the status only.
	Failed map[string]string `json:"failed,omitempty"`
	// read is the document at the revision this was read at; see writeRecoveryProgress.
	read *vol.Document
}

// closes reports whether the confirmation is the last word on a person whose directory entry has
// number revision: they were closed, and nothing newer than what was known then has arrived.
func (p recoveryProgress) closes(start recoveryStart, evidence recoveryPerson, revision int64) bool {
	i, ok := slices.BinarySearchFunc(p.Closed, start.ID, func(c recoveryStart, id string) int { return strings.Compare(c.ID, id) })
	return ok && revision <= max(p.Closed[i].Start, evidence.Revision, start.Start, 1)
}

func (p recoveryProgress) done(i int) bool { return i/8 < len(p.Done) && p.Done[i/8]&(1<<(i%8)) != 0 }

func (p *recoveryProgress) setDone(i int, done bool) {
	if need := i/8 + 1; len(p.Done) < need {
		p.Done = append(p.Done, make([]byte, need-len(p.Done))...)
	}
	if done {
		p.Done[i/8] |= 1 << (i % 8)
	} else {
		p.Done[i/8] &^= 1 << (i % 8)
	}
}

func (s *LifecycleStore) recoveryDoc(name string) *vol.Document {
	return vol.OpenDocument(filepath.Join(filepath.Dir(s.path), name))
}

// readRecoveryDoc reports false for a document that does not exist.
func (s *LifecycleStore) readRecoveryDoc(ctx context.Context, name string, into any) (bool, error) {
	return readRecoveryDoc(ctx, s.recoveryDoc(name), into)
}

func readRecoveryDoc(ctx context.Context, doc *vol.Document, into any) (bool, error) {
	raw, err := doc.ReadContext(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, into)
}

func (s *LifecycleStore) writeRecoveryDoc(ctx context.Context, name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.recoveryDoc(name).Replace(raw)
}

func (s *LifecycleStore) readRecoveryProgress(ctx context.Context) (p recoveryProgress, ok bool, err error) {
	doc := s.recoveryDoc(recoveryProgressFile)
	ok, err = readRecoveryDoc(ctx, doc, &p)
	p.read = doc
	return p, ok, err
}

// writeRecoveryProgress writes what was made of p since it was read. Whoever changes the
// progress holds the directory fence or a person's lock, and those exclude each other. Should a
// server lose its lock without noticing, a newer progress still stays: this fails with vol.ErrStale.
func (s *LifecycleStore) writeRecoveryProgress(ctx context.Context, p recoveryProgress) error {
	raw, err := json.Marshal(p)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return err
	}
	return p.read.Write(raw)
}

// loadRecoveryRun reads the open run and its progress, whether or not its time is over; ok is
// false when there is none.
func (s *LifecycleStore) loadRecoveryRun(ctx context.Context) (run recoveryRunDoc, progress recoveryProgress, ok bool, err error) {
	if progress, ok, err = s.readRecoveryProgress(ctx); err != nil || !ok || progress.Nonce == "" {
		return recoveryRunDoc{}, recoveryProgress{}, false, err
	}
	if ok, err = s.readRecoveryDoc(ctx, recoveryRunFile, &run); err != nil || !ok || run.Nonce != progress.Nonce {
		return recoveryRunDoc{}, recoveryProgress{}, false, err
	}
	return run, progress, true, nil
}

// recoveryPart reads an imported part of run; nil when it has not been imported.
func (s *LifecycleStore) recoveryPart(ctx context.Context, run recoveryRun, part int) (*recoveryPartDoc, error) {
	var doc recoveryPartDoc
	if ok, err := s.readRecoveryDoc(ctx, recoveryPartFile(part), &doc); err != nil || !ok || doc.Nonce != run.Nonce {
		return nil, err
	}
	return &doc, nil
}

// endRecoveryRunHeld drops the run and everything it stored. Caller holds the directory fence.
func (s *LifecycleStore) endRecoveryRunHeld(ctx context.Context) error {
	names := []string{recoveryProgressFile} // first: it names the run
	for part := 1; part <= nativeRecoveryPeople/nativeRecoveryPart; part++ {
		names = append(names, recoveryPartFile(part))
	}
	for _, name := range append(names, recoveryRunFile) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := vol.RemoveFile(filepath.Join(filepath.Dir(s.path), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// recoveryRunReasons says why run can't be used now. It compares what the run is bound to, not
// one digest over everything, so directory events do not end it.
func (s *LifecycleStore) recoveryRunReasons(root string, settings SSOSettings, key []byte, run recoveryRun, now time.Time) error {
	epoch, err := nativeRecoveryEpoch(root)
	if err != nil {
		return err
	}
	fingerprint := sha256.Sum256(key)
	switch {
	case !now.Before(run.ExpiresAt):
		return recoveryRefused("the run ended at %s; request a new challenge", run.ExpiresAt.UTC().Format(time.RFC3339))
	case epoch != run.Epoch:
		return recoveryRefused("the data was restored again since the challenge; request a new challenge")
	case !settings.Enabled || settings.IssuerURL != run.Issuer || settings.ClientID != run.ClientID || hex.EncodeToString(fingerprint[:]) != run.KeyFingerprint:
		return recoveryRefused("the pairing key or the sign-on settings changed since the challenge; request a new challenge")
	}
	return nil
}

// openRecoveryRunHeld is loadRecoveryRun for a caller that needs a usable run.
func (s *LifecycleStore) openRecoveryRunHeld(ctx context.Context, root string, settings SSOSettings, key []byte, now time.Time) (recoveryRunDoc, recoveryProgress, error) {
	run, progress, ok, err := s.loadRecoveryRun(ctx)
	if err != nil {
		return run, progress, err
	}
	if !ok {
		return run, progress, recoveryRefused("no run is open; request a challenge")
	}
	return run, progress, s.recoveryRunReasons(root, settings, key, run.recoveryRun, now)
}

// NativeRecoveryRunRequest is what the administrator takes to KyIdentity: the nonce for the
// resync and the statement, and one request for each part.
type NativeRecoveryRunRequest struct {
	Nonce     string                      `json:"nonce"`
	People    int                         `json:"people"`
	ExpiresAt time.Time                   `json:"expiresAt"`
	Requests  []NativeRecoveryPartRequest `json:"requests"`
}

// BeginNativeRecoverySetHeld starts a run of version 2 and ends whatever ran before, of either
// version. It returns what KyIdentity has to sign. Caller holds the fences of
// BeginNativeRecoveryHeld, which stays the way for up to 256 people.
func (s *LifecycleStore) BeginNativeRecoverySetHeld(ctx context.Context, root string, settings SSOSettings, key []byte, accounts []users.User, systemID, fingerprint string, hosted bool) (*NativeRecoveryRunRequest, error) {
	hold, err := readRestoreHold(context.Background(), filepath.Join(root, NativeRestoreHoldFile))
	if err != nil || !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" || len(key) < syncauth.MinKeyBytes || !nativeRecoveryIdentifier(systemID) {
		return nil, ErrNativeRecovery
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	ledger, err := s.loadNative()
	if err != nil {
		return nil, err
	}
	c, start, _, err := recoverySubjects(hold.epoch, settings, key, accounts, f, ledger, true)
	if err != nil {
		return nil, err
	}
	if fingerprint != c.KeyFingerprint {
		return nil, ErrNativeRecovery
	}
	if len(c.Subjects) > nativeRecoveryPeople {
		return nil, recoveryRefused("KyPost knows %d people here and one run covers at most %d", len(c.Subjects), nativeRecoveryPeople)
	}
	if err := s.raiseRecoveryStarts(ctx, settings.IssuerURL, f, start); err != nil {
		return nil, err
	}
	nonce, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	run := recoveryRunDoc{recoveryRun: recoveryRun{Epoch: hold.epoch, Issuer: settings.IssuerURL, ClientID: settings.ClientID, SystemID: systemID, Hosted: hosted, KeyFingerprint: c.KeyFingerprint, Nonce: nonce,
		Count: len(c.Subjects), SetSHA256: recoverySetSHA256(c.Subjects), CreatedAt: now, ExpiresAt: now.Add(nativeRecoveryRunTime)}}
	for _, id := range c.Subjects {
		run.People = append(run.People, recoveryStart{ID: id, Start: start[id]})
	}
	if err := s.settleHoldHeld(ctx, root, hold); err != nil {
		return nil, err
	}
	// From here on nobody works on the old run any more. Its numbers count until the new
	// list, which has taken them over, replaces it; the new run is open with the last write.
	if err := s.writeRecoveryDoc(ctx, recoveryProgressFile, recoveryProgress{}); err != nil {
		return nil, err
	}
	if err := s.changeLifecycle(ctx, func(f *lifecycleFile) error {
		f.RecoveryChallenge, f.RecoveryReceipt, f.RecoveryRepair, f.RestoreRelease = nil, nil, nil, nil
		return nil
	}); err != nil {
		return nil, err
	}
	if err := s.writeRecoveryDoc(ctx, recoveryRunFile, run); err != nil {
		return nil, err
	}
	if err := s.writeRecoveryDoc(ctx, recoveryProgressFile, recoveryProgress{Nonce: nonce}); err != nil {
		return nil, err
	}
	return &NativeRecoveryRunRequest{Nonce: nonce, People: run.Count, ExpiresAt: run.ExpiresAt, Requests: recoveryParts(nonce, c.Subjects)}, nil
}

// raiseRecoveryStarts takes the highest number KyPost has seen for each person: start holds the
// directory's and version 1's, this adds the lasting floors of an earlier release and what the
// last run stored, ended or not.
func (s *LifecycleStore) raiseRecoveryStarts(ctx context.Context, issuer string, f lifecycleFile, start map[string]int64) error {
	raise := func(id string, revision int64) {
		if have, known := start[id]; known {
			start[id] = max(have, revision)
		}
	}
	for id := range start {
		raise(id, f.ReleaseFloors[directoryKey(issuer, id)].Revision)
	}
	var old recoveryRunDoc
	if ok, err := s.readRecoveryDoc(ctx, recoveryRunFile, &old); err != nil || !ok || old.Issuer != issuer {
		return err
	}
	for _, p := range old.People {
		raise(p.ID, p.Start)
	}
	for part := 1; part <= old.parts(); part++ {
		doc, err := s.recoveryPart(ctx, old.recoveryRun, part)
		if err != nil {
			return err
		}
		if doc != nil {
			for _, p := range doc.People {
				raise(p.ID, p.Revision)
			}
		}
	}
	return nil
}

// ImportNativeRecoveryPartHeld checks one signed part and stores it. The same part again
// changes nothing, a different one is refused. Caller holds the directory fence.
func (s *LifecycleStore) ImportNativeRecoveryPartHeld(ctx context.Context, root string, settings SSOSettings, key, body []byte, headers syncauth.Headers) error {
	now := time.Now().UTC()
	run, _, err := s.openRecoveryRunHeld(ctx, root, settings, key, now)
	if err != nil {
		return err
	}
	part, people, err := verifyRecoveryPart(run.recoveryRun, run.People, key, body, headers, now)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	old, err := s.recoveryPart(ctx, run.recoveryRun, part)
	if err != nil {
		return err
	}
	if old != nil {
		if old.Digest != digest {
			return recoveryRefused("part %d was imported already, with other content; start a new run to replace it", part)
		}
		return nil
	}
	return s.writeRecoveryDoc(ctx, recoveryPartFile(part), recoveryPartDoc{Nonce: run.Nonce, Digest: digest, People: people})
}

// NativeRecoveryRunStarted reports whether a run of version 2 is the last one started, whether
// or not its time is over. It takes no fence.
func (s *LifecycleStore) NativeRecoveryRunStarted(ctx context.Context) (bool, error) {
	_, _, ok, err := s.loadRecoveryRun(ctx)
	return ok, err
}

// NativeRecoveryRunOpen reports whether a run is open and has time left. It takes no fence.
func (s *LifecycleStore) NativeRecoveryRunOpen(ctx context.Context) (bool, error) {
	run, _, ok, err := s.loadRecoveryRun(ctx)
	return ok && time.Now().Before(run.ExpiresAt), err
}

// NativeRecoveryRunStatus is what an administrator sees of a run.
type NativeRecoveryRunStatus struct {
	ExpiresAt     time.Time `json:"expiresAt"`
	People        int       `json:"people"`
	Parts         int       `json:"parts"`
	MissingParts  []int     `json:"missingParts"`
	WithoutRecord []string  `json:"withoutRecord"` // KyIdentity has no record of them and nothing covers them yet
	Closed        []string  `json:"closed"`        // confirmed to be kept out
	Repaired      int       `json:"repaired"`
	SecondsLeft   int64     `json:"secondsLeft"` // until ExpiresAt; 0: the run is over and the hold stays
	// Failed holds the people whose repair failed in the last pass, and why. They are tried again.
	Failed map[string]string `json:"failed,omitempty"`
	// AddressChanged holds the repaired people whose mailbox stays closed after the release:
	// KyIdentity has another address for them now.
	AddressChanged []string `json:"addressChanged,omitempty"`
	// The repair goes on by itself from its request until everybody is done.
	RepairRequestedAt *time.Time `json:"repairRequestedAt,omitempty"`
	RepairedAt        *time.Time `json:"repairedAt,omitempty"`
}

// nextStep is what the administrator does now.
func (st NativeRecoveryRunStatus) nextStep() string {
	switch {
	case len(st.MissingParts) > 0:
		return fmt.Sprintf("Get parts %v signed by KyIdentity and import them (POST /api/admin/native-recovery/part). Start the resync of this run in KyIdentity, with the challenge's nonce.", st.MissingParts)
	case len(st.WithoutRecord) > 0:
		return "KyIdentity has no record of the people in run.withoutRecord: give them the app there, or confirm that they are kept out until it says more (POST /api/admin/native-recovery/confirm)."
	case st.RepairRequestedAt == nil:
		return "Start the repair (POST /api/admin/native-recovery/repair)."
	case st.RepairedAt == nil:
		return fmt.Sprintf("Wait: the repair goes on by itself, %d of %d people are done.", st.Repaired, st.People)
	}
	return "Get KyIdentity's statement of open updates and send it with the release within 5 minutes; as long as updates are open the release names them."
}

// NativeRecoveryRun reports the run that is open, or nil. It takes no fence, so it is advisory.
func (s *LifecycleStore) NativeRecoveryRun(ctx context.Context) (*NativeRecoveryRunStatus, error) {
	run, progress, ok, err := s.loadRecoveryRun(ctx)
	if err != nil || !ok {
		return nil, err
	}
	st := &NativeRecoveryRunStatus{ExpiresAt: run.ExpiresAt, People: run.Count, Parts: run.parts(), MissingParts: []int{}, Closed: []string{}, RepairRequestedAt: progress.RequestedAt, RepairedAt: progress.CompletedAt, Failed: progress.Failed}
	st.SecondsLeft = max(0, int64(time.Until(run.ExpiresAt).Seconds()))
	for _, c := range progress.Closed {
		st.Closed = append(st.Closed, c.ID)
	}
	evidence, missing, err := s.recoveryEvidence(ctx, run)
	if err != nil {
		return nil, err
	}
	st.MissingParts = append(st.MissingParts, missing...)
	if st.WithoutRecord, err = s.uncovered(ctx, run, progress, evidence); err != nil {
		return nil, err
	}
	for i := range run.People {
		if progress.done(i) {
			st.Repaired++
		}
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	ledger, err := s.loadNative()
	if err != nil {
		return nil, err
	}
	for i, p := range run.People {
		key := directoryKey(run.Issuer, p.ID)
		row, a := f.Directory[key], ledger.Accounts[key]
		if !progress.done(i) || !row.Active || row.Resource == nil || a.Source == "" {
			continue
		}
		if address, err := nativePrimary(*row.Resource, AddressDomain(a.Address), run.Hosted); err != nil || address != a.Address {
			st.AddressChanged = append(st.AddressChanged, p.ID)
		}
	}
	return st, nil
}

// recoveryEvidence reads every imported part: one entry for each person of run, in its order,
// with an empty ID where the part is missing.
func (s *LifecycleStore) recoveryEvidence(ctx context.Context, run recoveryRunDoc) (people []recoveryPerson, missing []int, err error) {
	people = make([]recoveryPerson, len(run.People))
	for part := 1; part <= run.parts(); part++ {
		doc, err := s.recoveryPart(ctx, run.recoveryRun, part)
		if err != nil {
			return nil, nil, err
		}
		if doc == nil {
			missing = append(missing, part)
			continue
		}
		copy(people[(part-1)*nativeRecoveryPart:], doc.People)
	}
	return people, missing, nil
}

// withoutRecord lists the people KyIdentity has no record of and who got no update since the
// challenge either.
func (s *LifecycleStore) withoutRecord(ctx context.Context, run recoveryRunDoc, evidence []recoveryPerson) ([]string, error) {
	var ids []string
	starts := map[string]int64{}
	for i, p := range evidence {
		if p.ID != "" && p.Revision == 0 {
			ids = append(ids, p.ID)
			starts[p.ID] = run.People[i].Start
		}
	}
	versions, err := s.DirectoryVersions(ctx, run.Issuer, ids)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(ids, func(id string) bool { return versions[id].Revision > starts[id] }), nil
}

// uncovered is withoutRecord less those an administrator closed: nobody may be left here when
// the repair starts.
func (s *LifecycleStore) uncovered(ctx context.Context, run recoveryRunDoc, progress recoveryProgress, evidence []recoveryPerson) ([]string, error) {
	ids, err := s.withoutRecord(ctx, run, evidence)
	open := []string{}
	for _, id := range ids {
		if _, closed := slices.BinarySearchFunc(progress.Closed, id, func(c recoveryStart, id string) int { return strings.Compare(c.ID, id) }); !closed {
			open = append(open, id)
		}
	}
	return open, err
}

// CloseNativeRecoveryPeopleHeld records that exactly ids are to be kept out: everybody KyIdentity has
// no record of, and, with a statement of open updates, everybody it names. Their repair runs
// (again) afterwards. audit runs right before the one write. Caller holds the directory fence.
func (s *LifecycleStore) CloseNativeRecoveryPeopleHeld(ctx context.Context, root string, settings SSOSettings, key []byte, nonce string, ids []string, statement []byte, headers syncauth.Headers, audit func() error) error {
	now := time.Now().UTC()
	run, progress, err := s.openRecoveryRunHeld(ctx, root, settings, key, now)
	if err != nil {
		return err
	}
	if nonce != run.Nonce {
		return recoveryRefused("the confirmation belongs to another run")
	}
	evidence, missing, err := s.recoveryEvidence(ctx, run)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return recoveryRefused("parts are missing: %v", missing)
	}
	want, err := s.withoutRecord(ctx, run, evidence)
	if err != nil {
		return err
	}
	if len(want) == len(run.People) {
		return recoveryRefused("KyIdentity has no record of anybody here, so the pairing is wrong and not the people")
	}
	if len(statement) > 0 {
		open, err := verifyRecoveryStatement(run.recoveryRun, key, statement, headers, now)
		if err != nil {
			return err
		}
		for _, p := range run.People {
			if open[p.ID] != "" {
				want = append(want, p.ID)
			}
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	versions, err := s.DirectoryVersions(ctx, run.Issuer, want)
	if err != nil {
		return err
	}
	closed := map[string]int64{}
	for _, c := range progress.Closed {
		closed[c.ID] = c.Start
	}
	index := map[string]int{}
	for i, p := range run.People {
		index[p.ID] = i
	}
	// Somebody closed before counts as closed until a newer update has opened them again.
	want = slices.DeleteFunc(want, func(id string) bool {
		i := index[id]
		return progress.closes(run.People[i], evidence[i], versions[id].Revision)
	})
	given := slices.Sorted(slices.Values(ids))
	if len(given) == 0 || !slices.Equal(given, want) {
		return recoveryRefused("the confirmation must name exactly these people: %v", want)
	}
	for _, id := range want {
		closed[id] = versions[id].Revision
		progress.setDone(index[id], false)
	}
	if len(closed) >= len(run.People) {
		return recoveryRefused("everybody can't be closed; the pairing is wrong and not the people")
	}
	progress.Closed = nil
	for _, id := range slices.Sorted(maps.Keys(closed)) {
		progress.Closed = append(progress.Closed, recoveryStart{ID: id, Start: closed[id]})
	}
	progress.CompletedAt = nil
	if err := s.settleOpenHoldHeld(ctx, root); err != nil {
		return err
	}
	if err := audit(); err != nil {
		return err
	}
	return s.writeRecoveryProgress(ctx, progress)
}
