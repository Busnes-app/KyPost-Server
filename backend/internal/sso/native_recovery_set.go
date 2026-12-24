package sso

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// Version 2 of the recovery evidence: a set of more than nativeRecoveryV1People people, signed
// in parts. KyIdentity's docs/KYPOST_RECOVERY_EVIDENCE.md has the format,
// docs/NATIVE_RESTORE_AUTHORITY.md the rules here. Version 1 is unchanged up to its limit.
const (
	nativeRecoveryV1People = 256
	nativeRecoveryPeople   = 10_000
	nativeRecoveryPart     = 1_000
	// nativeRecoveryRunTime bounds the whole run, at least twice what 10,000 people were measured
	// to take. nativeRecoveryPartTime bounds the import of one part after KyIdentity signed it.
	nativeRecoveryRunTime  = 4 * time.Hour
	nativeRecoveryPartTime = 60 * time.Minute

	MaxNativeRecoveryPartBytes      = 8 << 20
	MaxNativeRecoveryStatementBytes = 256 << 10
	maxNativeRecoveryProfileBytes   = 8 << 10

	recoveryPartEvent      = "recovery.evidence.part"
	recoveryStatementEvent = "recovery.release"

	recoveryAccessEnded = "access_ended" // ky_reason: the person was disabled or lost the app
)

// NativeRecoveryRefusedError says why a part, a repair or a release was refused. Reasons name
// people and accounts by their IDs, never evidence, digests or nonces. It is ErrNativeRecovery.
type NativeRecoveryRefusedError struct{ Reasons []string }

func (e *NativeRecoveryRefusedError) Error() string {
	return "recovery refused: " + strings.Join(e.Reasons, "; ")
}
func (e *NativeRecoveryRefusedError) Is(target error) bool { return target == ErrNativeRecovery }

func recoveryRefused(format string, args ...any) error {
	return &NativeRecoveryRefusedError{Reasons: []string{fmt.Sprintf(format, args...)}}
}

// NativeRecoveryPartRequest is what KyIdentity is asked to sign for one part, ready to send.
type NativeRecoveryPartRequest struct {
	Version   int      `json:"version"`
	Nonce     string   `json:"nonce"`
	Part      int      `json:"part"`
	Parts     int      `json:"parts"`
	SetCount  int      `json:"setCount"`
	SetSHA256 string   `json:"setSha256"`
	Subjects  []string `json:"subjects"`
}

// recoverySetSHA256 is the hash of the whole set, ascending by byte.
func recoverySetSHA256(subjects []string) string {
	h := sha256.New()
	h.Write([]byte("kypost-recovery-set/1\n"))
	for _, id := range subjects {
		h.Write([]byte(id + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// recoveryParts cuts subjects, sorted and without repeats, into the requests of one run.
func recoveryParts(nonce string, subjects []string) []NativeRecoveryPartRequest {
	hash := recoverySetSHA256(subjects)
	parts := slices.Collect(slices.Chunk(subjects, nativeRecoveryPart))
	out := make([]NativeRecoveryPartRequest, len(parts))
	for i, ids := range parts {
		out[i] = NativeRecoveryPartRequest{Version: 2, Nonce: nonce, Part: i + 1, Parts: len(parts), SetCount: len(subjects), SetSHA256: hash, Subjects: ids}
	}
	return out
}

// recoveryRun is what one run is bound to. It ends at ExpiresAt, or when anything here changes.
type recoveryRun struct {
	Epoch          string    `json:"epoch"`
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"clientId"`
	SystemID       string    `json:"systemId"`
	Hosted         bool      `json:"hosted,omitempty"` // every person belongs to an organisation
	KeyFingerprint string    `json:"keyFingerprint"`
	Nonce          string    `json:"nonce"`
	Count          int       `json:"count"`
	SetSHA256      string    `json:"setSha256"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

func (r recoveryRun) parts() int { return (r.Count + nativeRecoveryPart - 1) / nativeRecoveryPart }

// recoveryStart is one person of the run and the highest number KyPost held for them when it
// began: their evidence must be newer.
type recoveryStart struct {
	ID    string `json:"id"`
	Start int64  `json:"start"`
}

// recoveryPerson is what KyIdentity signed about one person. Revision 0 is null: it has no
// record of them at this connector.
type recoveryPerson struct {
	ID       string        `json:"id"`
	Revision int64         `json:"revision,omitempty"`
	Deleted  bool          `json:"deleted,omitempty"`
	OrgID    string        `json:"org,omitempty"`    // hosted: as in an ordinary update; the repair compares it
	Reason   string        `json:"reason,omitempty"` // why they are inactive (ky_reason); see standing
	Profile  DirectoryUser `json:"profile"`
}

// standing is the ky_reason the repair acts on for somebody inactive. Only a deletion or
// access_ended ends a person's access. No reason, or one this version doesn't know, is not
// confirmed: the person is paused, as when the app is turned off, until an update says more. An
// ordinary update without a reason still ends their access.
func (p recoveryPerson) standing() string {
	if p.Deleted || p.Reason == recoveryAccessEnded {
		return recoveryAccessEnded
	}
	return LogoutOrgNotActive
}

// ends reports whether the evidence says that the person's access ended.
func (p recoveryPerson) ends() bool { return !*p.Profile.Active && p.standing() == recoveryAccessEnded }

// endsNow reports whether the evidence ends the access of somebody whose entry is active at the
// evidence's own number: an end need not come with a new one.
func (p recoveryPerson) endsNow(row DirectoryState) bool {
	return p.ID != "" && p.ends() && row.Active && row.Revision == p.Revision
}

// paused reports whether the run keeps the person of row out without having ended their access:
// closed, or inactive in the evidence without a reason that ends it. Their account is then paused.
// Whether the evidence or an ordinary update of the same number wrote the entry makes no difference.
func (p recoveryPerson) paused(row DirectoryState) bool {
	return row.Active && (row.EventID == recoveryClosedEventID ||
		p.ID != "" && row.Revision == p.Revision && !*p.Profile.Active && !p.ends())
}

// event is the directory update the evidence stands for, with what KyIdentity leaves out.
func (p recoveryPerson) event() (eventType string, u DirectoryUser) {
	eventType, u = "user.updated", p.Profile
	if p.Deleted {
		eventType = "user.deleted"
	}
	u.Schemas = []string{scimUserSchema}
	u.Meta.Version = `W/"` + strconv.FormatInt(p.Revision, 10) + `"`
	if !*u.Active && !p.ends() {
		// Evidence gives nobody inactive a role. A pause takes none away.
		u.Roles = nil
	}
	return eventType, u
}

func decodeStrict(raw []byte, into any) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(into) == nil && dec.Decode(new(any)) == io.EOF
}

// verifyRecoveryPart checks one signed part against the run. set is everybody in the run,
// ascending; the part must hold exactly its slice of it.
func verifyRecoveryPart(run recoveryRun, set []recoveryStart, key, body []byte, headers syncauth.Headers, now time.Time) (part int, people []recoveryPerson, err error) {
	if !now.Before(run.ExpiresAt) {
		return 0, nil, recoveryRefused("the run ended at %s; request a new challenge", run.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if len(body) == 0 || len(body) > MaxNativeRecoveryPartBytes || headers.EventType != recoveryPartEvent {
		return 0, nil, recoveryRefused("this is not a signed part")
	}
	event, err := syncauth.Verify(key, headers, body, syncauth.Options{Window: nativeRecoveryPartTime, Now: func() time.Time { return now }})
	if err != nil {
		return 0, nil, recoveryRefused("the part's signature or its time does not verify; request the part again")
	}
	var e struct {
		Version   int       `json:"version"`
		Issuer    string    `json:"issuer"`
		SystemID  string    `json:"systemId"`
		Nonce     string    `json:"nonce"`
		Part      int       `json:"part"`
		Parts     int       `json:"parts"`
		SetCount  int       `json:"setCount"`
		SetSHA256 string    `json:"setSha256"`
		IssuedAt  time.Time `json:"issuedAt"`
		ExpiresAt time.Time `json:"expiresAt"`
		Subjects  []struct {
			ID       string          `json:"id"`
			Revision *int64          `json:"revision"`
			Deleted  bool            `json:"deleted"`
			Profile  json.RawMessage `json:"profile"`
		} `json:"subjects"`
	}
	if !decodeStrict(body, &e) || e.Version != 2 {
		return 0, nil, recoveryRefused("the part is not in the format of version 2")
	}
	if e.Issuer != run.Issuer || e.SystemID != run.SystemID || e.Nonce != run.Nonce || e.Parts != run.parts() || e.SetCount != run.Count || e.SetSHA256 != run.SetSHA256 ||
		e.Part < 1 || e.Part > e.Parts || headers.EventID != run.Nonce+"."+strconv.Itoa(e.Part) {
		return 0, nil, recoveryRefused("the part belongs to another run")
	}
	if !event.At.Equal(e.IssuedAt.Truncate(time.Second)) || e.IssuedAt.After(now.Add(syncauth.DefaultWindow)) ||
		!e.ExpiresAt.After(e.IssuedAt) || e.ExpiresAt.Sub(e.IssuedAt) > nativeRecoveryPartTime || !now.Before(e.ExpiresAt) {
		return 0, nil, recoveryRefused("part %d is no longer valid; request it again", e.Part)
	}
	from := (e.Part - 1) * nativeRecoveryPart
	want := set[from:min(from+nativeRecoveryPart, len(set))]
	if len(e.Subjects) != len(want) {
		return 0, nil, recoveryRefused("part %d does not hold exactly its people", e.Part)
	}
	refused := &NativeRecoveryRefusedError{}
	for i, sub := range e.Subjects {
		if sub.ID != want[i].ID {
			return 0, nil, recoveryRefused("part %d does not hold exactly its people", e.Part)
		}
		p := recoveryPerson{ID: sub.ID, Deleted: sub.Deleted}
		profile := struct {
			DirectoryUser
			OrgID    *string `json:"org_id"`
			KyReason string  `json:"ky_reason"`
		}{}
		usable := len(sub.Profile) <= maxNativeRecoveryProfileBytes && decodeStrict(sub.Profile, &profile)
		p.Profile, p.Reason = profile.DirectoryUser, profile.KyReason
		p.Profile.DropUnusable()
		var roles []json.RawMessage
		if !usable || p.Profile.Schemas != nil || p.Profile.Meta.Version != "" ||
			p.Profile.ID != sub.ID || p.Profile.ExternalID != sub.ID || p.Profile.Active == nil || json.Unmarshal(p.Profile.Roles, &roles) != nil || roles == nil {
			return 0, nil, recoveryRefused("the profile of %s is not usable", sub.ID)
		}
		switch {
		case !run.Hosted && profile.OrgID != nil:
			return 0, nil, recoveryRefused("the profile of %s names an organisation, and this server has none", sub.ID)
		case profile.OrgID != nil && !config.ValidOrgID(*profile.OrgID), run.Hosted && *p.Profile.Active && profile.OrgID == nil:
			return 0, nil, recoveryRefused("the profile of %s does not name its organisation", sub.ID)
		case profile.OrgID != nil:
			p.OrgID = *profile.OrgID
		}
		if p.Reason != "" && *p.Profile.Active {
			return 0, nil, recoveryRefused("the profile of %s is not usable", sub.ID)
		}
		if sub.Revision == nil {
			if *p.Profile.Active || sub.Deleted || p.Reason != "" {
				return 0, nil, recoveryRefused("%s has no record in KyIdentity but a state", sub.ID)
			}
			people = append(people, p)
			continue
		}
		p.Revision = *sub.Revision
		if p.Revision <= want[i].Start {
			refused.Reasons = append(refused.Reasons, fmt.Sprintf("the number of %s is not newer than the one KyPost holds; check KyIdentity's clock and start a new run", sub.ID))
			continue
		}
		eventType, u := p.event()
		if _, err := u.Revision(eventType); err != nil {
			return 0, nil, recoveryRefused("the profile of %s is not usable: %v", sub.ID, err)
		}
		people = append(people, p)
	}
	if len(refused.Reasons) > 0 {
		return 0, nil, refused
	}
	return e.Part, people, nil
}

// verifyRecoveryStatement checks the statement of step 5a and returns everybody it names, with
// the state of their open update. It keeps the 5 minutes of any directory event.
func verifyRecoveryStatement(run recoveryRun, key, body []byte, headers syncauth.Headers, now time.Time) (map[string]string, error) {
	if len(body) == 0 || len(body) > MaxNativeRecoveryStatementBytes || headers.EventType != recoveryStatementEvent {
		return nil, recoveryRefused("this is not a signed statement of open updates")
	}
	event, err := syncauth.Verify(key, headers, body, syncauth.Options{Now: func() time.Time { return now }})
	if err != nil {
		return nil, recoveryRefused("the statement's signature does not verify or it is older than 5 minutes; get a new one")
	}
	var e struct {
		Version      int       `json:"version"`
		Issuer       string    `json:"issuer"`
		SystemID     string    `json:"systemId"`
		Nonce        string    `json:"nonce"`
		IssuedAt     time.Time `json:"issuedAt"`
		ResyncQueued *bool     `json:"resyncQueued"`
		OpenCount    int       `json:"openCount"`
		Open         []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"open"`
	}
	if !decodeStrict(body, &e) || e.Version != 2 || e.ResyncQueued == nil || !event.At.Equal(e.IssuedAt.Truncate(time.Second)) {
		return nil, recoveryRefused("the statement is not in the format of version 2")
	}
	if e.Issuer != run.Issuer || e.SystemID != run.SystemID || e.Nonce != run.Nonce || headers.EventID != run.Nonce+".release" {
		return nil, recoveryRefused("the statement belongs to another run")
	}
	// Without it nobody would hear of a person who was added after the backup: their update has
	// long arrived, and this KyPost has forgotten them.
	if !*e.ResyncQueued {
		return nil, recoveryRefused("KyIdentity has not queued the resync of this run; start it there with this run's challenge, wait until its updates have arrived and get a new statement")
	}
	open := make(map[string]string, len(e.Open))
	for _, o := range e.Open {
		if !directoryIdentifier(o.ID) || !slices.Contains([]string{"waiting", "failing", "refused", "unknown"}, o.State) || open[o.ID] != "" {
			return nil, recoveryRefused("the statement is not in the format of version 2")
		}
		open[o.ID] = o.State
	}
	if e.OpenCount != len(open) {
		return nil, recoveryRefused("%d people have an open update and the statement names only %d; wait until fewer are open", e.OpenCount, len(open))
	}
	return open, nil
}
