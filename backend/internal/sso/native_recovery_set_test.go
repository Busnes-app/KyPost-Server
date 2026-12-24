package sso

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
)

var recoverySetKey = []byte("a pairing key of 32 bytes, as is")

// The vector of the spec, which KyIdentity checks too.
func TestRecoverySetVector(t *testing.T) {
	set := []string{"019b0000-0000-7000-8000-000000000001", "019b0000-0000-7000-8000-000000000002", "zed_9"}
	if got := recoverySetSHA256(set); got != "cf503765bfa592149be21d2d61eab145d3442fd2fe30056f57e7208c6384b5c4" {
		t.Fatal(got)
	}
}

func TestRecoveryPartsOfASet(t *testing.T) {
	for n, want := range map[int][]int{257: {257}, 1000: {1000}, 1001: {1000, 1}, 10000: {1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000}} {
		_, set := recoverySet(n)
		ids := make([]string, n)
		for i, s := range set {
			ids[i] = s.ID
		}
		parts := recoveryParts("n", ids)
		var got []int
		next := 0
		for i, p := range parts {
			got = append(got, len(p.Subjects))
			if p.Part != i+1 || p.Parts != len(parts) || p.SetCount != n || p.Subjects[0] != ids[next] {
				t.Errorf("%d people, part %d: %+v", n, i+1, p)
			}
			next += len(p.Subjects)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) || next != n {
			t.Errorf("%d people: %v, want %v", n, got, want)
		}
	}
}

// recoverySet is a run of n people, each with the start number 5.
func recoverySet(n int) (recoveryRun, []recoveryStart) {
	now := time.Now().UTC()
	set := make([]recoveryStart, n)
	ids := make([]string, n)
	for i := range set {
		ids[i] = fmt.Sprintf("p%05d", i)
		set[i] = recoveryStart{ids[i], 5}
	}
	return recoveryRun{Issuer: "https://id.test", SystemID: "sys", Nonce: strings.Repeat("ab", 32), Count: n, SetSHA256: recoverySetSHA256(ids), CreatedAt: now, ExpiresAt: now.Add(nativeRecoveryRunTime)}, set
}

type anyMap = map[string]any

// signedPart is KyIdentity's answer for one part; change edits the body before it is signed.
func signedPart(t *testing.T, run recoveryRun, set []recoveryStart, part int, at time.Time, change func(anyMap)) ([]byte, syncauth.Headers) {
	t.Helper()
	var subjects []any
	for _, s := range set[(part-1)*nativeRecoveryPart : min(part*nativeRecoveryPart, len(set))] {
		subjects = append(subjects, anyMap{"id": s.ID, "revision": s.Start + 1, "profile": anyMap{"id": s.ID, "externalId": s.ID, "userName": s.ID, "active": true, "roles": []any{}, "emails": []any{}}})
	}
	return signRecovery(t, recoveryPartEvent, run.Nonce+"."+fmt.Sprint(part), at, anyMap{"version": 2, "issuer": run.Issuer, "systemId": run.SystemID, "nonce": run.Nonce, "part": part, "parts": run.parts(),
		"setCount": run.Count, "setSha256": run.SetSHA256, "issuedAt": at, "expiresAt": at.Add(nativeRecoveryPartTime), "subjects": subjects}, change)
}

func signRecovery(t *testing.T, eventType, id string, at time.Time, body anyMap, change func(anyMap)) ([]byte, syncauth.Headers) {
	t.Helper()
	if change != nil {
		change(body)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syncauth.Sign(recoverySetKey, at, eventType, id, raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, h
}

func TestRecoveryPartIsChecked(t *testing.T) {
	run, set := recoverySet(1001)
	at := run.CreatedAt.Add(time.Minute)
	person := func(m anyMap) anyMap { return m["subjects"].([]any)[0].(anyMap) }
	profile := func(m anyMap) anyMap { return person(m)["profile"].(anyMap) }
	for name, c := range map[string]struct {
		part   int
		now    time.Time
		change func(anyMap)
		reason string
	}{
		"first":                 {1, at, nil, ""},
		"last":                  {2, at, nil, ""},
		"imported 6 minutes on": {1, at.Add(6 * time.Minute), nil, ""},
		"imported at minute 59": {1, at.Add(58 * time.Minute), nil, ""},
		"the run ended":         {1, run.ExpiresAt, nil, "the run ended"},
		"signed ahead of us":    {1, at.Add(-5*time.Minute - time.Second), nil, "no longer valid"},
		"expired":               {1, at.Add(time.Minute), func(m anyMap) { m["expiresAt"] = at.Add(time.Minute) }, "no longer valid"},
		"valid for too long":    {1, at, func(m anyMap) { m["expiresAt"] = at.Add(nativeRecoveryPartTime + time.Second) }, "no longer valid"},
		"another second":        {1, at, func(m anyMap) { m["issuedAt"] = at.Add(time.Second) }, "no longer valid"},
		"another run":           {1, at, func(m anyMap) { m["nonce"] = strings.Repeat("cd", 32) }, "another run"},
		"another set":           {1, at, func(m anyMap) { m["setSha256"] = strings.Repeat("0", 64) }, "another run"},
		"swapped":               {1, at, func(m anyMap) { m["part"] = 2 }, "another run"},
		"version 1":             {1, at, func(m anyMap) { m["version"] = 1 }, "format"},
		"an unknown field":      {1, at, func(m anyMap) { m["more"] = 1 }, "format"},
		"one person less":       {1, at, func(m anyMap) { m["subjects"] = m["subjects"].([]any)[1:] }, "exactly its people"},
		"another person":        {1, at, func(m anyMap) { person(m)["id"] = "x" }, "exactly its people"},
		"an equal number":       {1, at, func(m anyMap) { person(m)["revision"] = 5 }, "the number of p00000"},
		"a lower number":        {1, at, func(m anyMap) { person(m)["revision"] = 4 }, "the number of p00000"},
		"no record":             {1, at, func(m anyMap) { person(m)["revision"] = nil; profile(m)["active"] = false }, ""},
		"no record but active":  {1, at, func(m anyMap) { person(m)["revision"] = nil }, "no record in KyIdentity"},
		"no record but deleted": {1, at, func(m anyMap) { person(m)["revision"], person(m)["deleted"] = nil, true; profile(m)["active"] = false }, "no record in KyIdentity"},
		"deleted":               {1, at, func(m anyMap) { person(m)["deleted"] = true; profile(m)["active"] = false }, ""},
		"deleted but active":    {1, at, func(m anyMap) { person(m)["deleted"] = true }, "not usable"},
		"active without a name": {1, at, func(m anyMap) { profile(m)["userName"] = "" }, "not usable"},
		"active, unusable name": {1, at, func(m anyMap) { profile(m)["userName"] = "a\u200bb" }, "not usable"},
		"removed, unusable name": {1, at, func(m anyMap) {
			person(m)["deleted"] = true
			profile(m)["active"], profile(m)["userName"] = false, strings.Repeat("n", 257)
		}, ""},
		"no roles":                 {1, at, func(m anyMap) { profile(m)["roles"] = nil }, "not usable"},
		"another person's profile": {1, at, func(m anyMap) { profile(m)["id"] = "x" }, "not usable"},
		"its own number in meta":   {1, at, func(m anyMap) { profile(m)["meta"] = anyMap{"version": `W/"9"`} }, "not usable"},
		"a profile too large":      {1, at, func(m anyMap) { profile(m)["roles"] = []any{strings.Repeat("r", maxNativeRecoveryProfileBytes)} }, "not usable"},
	} {
		body, h := signedPart(t, run, set, c.part, at, c.change)
		part, people, err := verifyRecoveryPart(run, set, recoverySetKey, body, h, c.now)
		if c.reason == "" {
			if err != nil || part != c.part || len(people) != 1000-999*(c.part-1) {
				t.Errorf("%s: part %d, %d people, %v", name, part, len(people), err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.reason) || !errors.Is(err, ErrNativeRecovery) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
	body, h := signedPart(t, run, set, 1, at, nil)
	body[len(body)-3] ^= 1
	if _, _, err := verifyRecoveryPart(run, set, recoverySetKey, body, h, at); err == nil {
		t.Error("a changed part was taken")
	}
	body, h = signRecovery(t, "recovery.evidence", run.Nonce, at, anyMap{"version": 1}, nil)
	if _, _, err := verifyRecoveryPart(run, set, recoverySetKey, body, h, at); err == nil {
		t.Error("version 1 was taken for a part")
	}
}

func TestRecoveryStatementIsChecked(t *testing.T) {
	run, _ := recoverySet(300)
	at := run.CreatedAt.Add(time.Minute).Truncate(time.Second)
	one := []any{anyMap{"id": "p00001", "state": "failing"}}
	for name, c := range map[string]struct {
		now    time.Time
		change func(anyMap)
		reason string
	}{
		"now":                {at, nil, ""},
		"5 minutes old":      {at.Add(5 * time.Minute), nil, ""},
		"one second older":   {at.Add(5*time.Minute + time.Second), nil, "older than 5 minutes"},
		"more than it names": {at, func(m anyMap) { m["openCount"] = 2 }, "names only 1"},
		"named twice":        {at, func(m anyMap) { m["open"], m["openCount"] = append(one, one[0]), 2 }, "format"},
		"an unknown state":   {at, func(m anyMap) { m["open"] = []any{anyMap{"id": "p00001", "state": "fine"}} }, "format"},
		"another run":        {at, func(m anyMap) { m["nonce"] = strings.Repeat("cd", 32) }, "another run"},
		"another second":     {at, func(m anyMap) { m["issuedAt"] = at.Add(-time.Second) }, "format"},
		"no resync":          {at, func(m anyMap) { m["resyncQueued"] = false }, "not queued the resync"},
		"silent about it":    {at, func(m anyMap) { delete(m, "resyncQueued") }, "format"},
	} {
		body, h := signRecovery(t, recoveryStatementEvent, run.Nonce+".release", at, anyMap{"version": 2, "issuer": run.Issuer, "systemId": run.SystemID, "nonce": run.Nonce, "issuedAt": at, "resyncQueued": true, "openCount": 1, "open": one}, c.change)
		open, err := verifyRecoveryStatement(run, recoverySetKey, body, h, c.now)
		if c.reason == "" {
			if err != nil || len(open) != 1 || open["p00001"] != "failing" {
				t.Errorf("%s: %v, %v", name, open, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}

// A hosted server needs to know everybody's organisation, a self-hosted one has none.
func TestRecoveryStandingEndsOnlyTheRemoved(t *testing.T) {
	for p, want := range map[*recoveryPerson]string{
		{}: LogoutOrgNotActive, {Reason: LogoutOrgNotActive}: LogoutOrgNotActive, {Reason: "something_new"}: LogoutOrgNotActive,
		{Reason: "access_ended"}: "access_ended", {Deleted: true}: "access_ended", {Deleted: true, Reason: "something_new"}: "access_ended",
	} {
		if got := p.standing(); got != want {
			t.Errorf("%+v: %s, want %s", *p, got, want)
		}
	}
	run, set := recoverySet(2)
	at := run.CreatedAt.Add(time.Minute)
	body, h := signedPart(t, run, set, 1, at, func(m anyMap) {
		s := m["subjects"].([]any)[0].(anyMap)
		s["deleted"] = true
		p := s["profile"].(anyMap)
		p["active"], p["ky_reason"] = false, "access_ended"
	})
	if _, people, err := verifyRecoveryPart(run, set, recoverySetKey, body, h, at); err != nil || !people[0].Deleted || people[0].Reason != "access_ended" {
		t.Fatalf("a deleted person with a reason: %+v %v", people, err)
	}
}

func TestRecoveryPartNamesTheOrganisation(t *testing.T) {
	const org = "019b0000-0000-7000-8000-00000000000a"
	for name, c := range map[string]struct {
		hosted, active bool
		org            any
		reason         string
	}{
		"hosted, active":               {true, true, org, ""},
		"hosted, inactive":             {true, false, org, ""},
		"hosted, inactive without one": {true, false, nil, ""},
		"hosted, active without one":   {true, true, nil, "does not name its organisation"},
		"hosted, not an organisation":  {true, true, "acme", "does not name its organisation"},
		"hosted, inactive, not one":    {true, false, "", "does not name its organisation"},
		"self-hosted":                  {false, true, org, "this server has none"},
	} {
		run, set := recoverySet(2)
		run.Hosted = c.hosted
		at := run.CreatedAt.Add(time.Minute)
		body, h := signedPart(t, run, set, 1, at, func(m anyMap) {
			for _, s := range m["subjects"].([]any) {
				p := s.(anyMap)["profile"].(anyMap)
				if p["active"] = c.active; c.org != nil {
					p["org_id"] = c.org
				}
			}
		})
		_, people, err := verifyRecoveryPart(run, set, recoverySetKey, body, h, at)
		if want, _ := c.org.(string); c.reason == "" && (err != nil || people[0].OrgID != want) {
			t.Errorf("%s: %+v %v", name, people, err)
		} else if c.reason != "" && (err == nil || !strings.Contains(err.Error(), c.reason)) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}
