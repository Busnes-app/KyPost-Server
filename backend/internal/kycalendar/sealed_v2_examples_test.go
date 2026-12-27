package kycalendar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// sealedV2File is also KyCalendar's internal/clientitip/testdata/calendar-sealed-send-v2.json, byte for byte.
func sealedV2File(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../../testdata/calendar-sealed-send-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// sealedV2 is the part of the shared examples that this test reads.
type sealedV2 struct {
	Payload struct {
		Seed           []byte
		Info           string
		AAD            []string
		Object, Record string
		Body           map[string]any
	}
	Inbound struct {
		Seed       []byte
		Info       string
		AAD        []string
		EventID    string         `json:"event_id"`
		SkeletonOf string         `json:"skeleton_of"`
		InboxKey   map[string]any `json:"inbox_key"`
		Body       map[string]any
	}
	Classes []struct {
		Finding, Class string
		Answer         *struct{ Code string }
	}
	Answers struct{ Final, Again []struct{ Code string } }
	Objects []struct {
		Name    string
		Method  string
		Lines   []string
		Changes []struct{ Name, Find, Put, Answer string }
	}
	Mails       []struct{ Name, Object, Record, Answer string }
	Invitations []struct {
		Name, Method, Proof, From, Organizer string
		Recorded                             bool
	}
	ArrivedAnswers []struct {
		Name, Proof, Organizer, Attendee, Result string
		Event                                    struct {
			Organizer string
			Own       bool
			Guests    []string
		}
		Unchanged bool
	} `json:"arrived_answers"`
	Cancellations []struct {
		Name, Proof, From, Account string
		InvitedBy                  string `json:"invited_by"`
		Attendees                  []string
		Sequence                   int
		DTStamp, Arrived           string
		Held                       struct {
			Sequence int
			DTStamp  string
		}
		Marks bool
	}
	ArrivedMails []struct {
		Name       string
		CalendarOf string `json:"calendar_of"`
		Signatures []struct {
			D string
			H []string
		}
		Proof string
		Lines []string
	} `json:"arrived_mails"`
	Skeletons []struct {
		Name     string
		Parts    []struct{ Lines []string }
		Skeleton []string
		Code     string
	}
}

// calendarParts is what the text/calendar and application/ics parts of a mail say, in order.
func calendarParts(t *testing.T, contentType, encoding string, body io.Reader) (out []string) {
	t.Helper()
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(media, "multipart/") {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return out
			}
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, calendarParts(t, p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p)...)
		}
	}
	if media != "text/calendar" && media != "application/ics" {
		return nil
	}
	if encoding == "base64" {
		body = base64.NewDecoder(base64.StdEncoding, body)
	} else {
		body = quotedprintable.NewReader(body)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	return []string{strings.TrimRight(string(raw), "\r\n") + "\r\n"}
}

func crlf(lines []string) string { return strings.Join(lines, "\r\n") + "\r\n" }

func bindV2(fields ...string) []byte {
	var b []byte
	for _, f := range fields {
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...)
	}
	return b
}

// opensOnly checks that body's sealed bytes open to plain under aad, and under no other value of any field.
func opensOnly(t *testing.T, seed []byte, info string, aad []string, body map[string]any, plain []byte) xwing.PrivateKey {
	t.Helper()
	key, err := xwing.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(body["sealed"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := xwing.Open(key, []byte(info), bindV2(aad...), sealed); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("doesn't open to its object: %v %q", err, got)
	}
	for i := range aad {
		other := slices.Clone(aad)
		other[i] += "x"
		if _, err := xwing.Open(key, []byte(info), bindV2(other...), sealed); err == nil {
			t.Errorf("opens with another field %d (%s)", i, aad[i])
		}
	}
	return key
}

// inBody checks that aad is the named fields, in order.
func inBody(t *testing.T, aad []string, from map[string]any, names ...string) {
	t.Helper()
	for i, n := range names {
		if n != "" && fmt.Sprint(from[n]) != aad[i] {
			t.Errorf("bound field %d is %q, %s is %v", i, aad[i], n, from[n])
		}
	}
}

// The examples both servers build version 2 against are sound in themselves: what is sealed opens
// only as bound, each change applies, and every code used is one of the closed table's.
func TestSealedV2Examples(t *testing.T) {
	var ex sealedV2
	dec := json.NewDecoder(bytes.NewReader(sealedV2File(t)))
	dec.UseNumber()
	if err := dec.Decode(&ex); err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{"": true}
	for _, a := range slices.Concat(ex.Answers.Final, ex.Answers.Again) {
		if a.Code != "" && codes[a.Code] {
			t.Errorf("%s stands twice", a.Code)
		}
		codes[a.Code] = true
	}
	for _, c := range ex.Classes {
		if c.Answer != nil && !codes[c.Answer.Code] {
			t.Errorf("%s seen as %s: unknown code %s", c.Finding, c.Class, c.Answer.Code)
		}
	}
	objects := map[string]string{}
	for _, o := range ex.Objects {
		objects[o.Name] = crlf(o.Lines)
		for _, c := range o.Changes {
			if strings.Count(objects[o.Name], c.Find) != 1 || c.Find == c.Put || !codes[c.Answer] {
				t.Errorf("%s, %s: doesn't change one place or has an unknown code", o.Name, c.Name)
			}
		}
	}
	p := ex.Payload
	opensOnly(t, p.Seed, p.Info, p.AAD, p.Body, bindV2(objects[p.Object], p.Record))
	inBody(t, p.AAD, p.Body, "version", "cell", "org_id", "sender_account", "from", "recipient", "class", "method", "message_id", "key_version", "expires")

	for _, i := range ex.Invitations {
		if i.Recorded != (i.Method == "REQUEST" && i.Proof != "provider" && strings.EqualFold(i.Organizer, "mailto:"+i.From)) {
			t.Errorf("%s: recorded is wrong", i.Name)
		}
	}

	for _, a := range ex.ArrivedAnswers {
		listed := slices.ContainsFunc(a.Event.Guests, func(g string) bool { return strings.EqualFold(a.Attendee, "mailto:"+g) })
		want := "offered"
		switch {
		case !strings.EqualFold(a.Organizer, "mailto:"+a.Event.Organizer), !a.Event.Own, !listed:
			want = "history"
		case a.Proof == "sender" && a.Unchanged:
			want = "counts"
		}
		if a.Result != want {
			t.Errorf("%s: result is wrong", a.Name)
		}
	}

	for _, c := range ex.Cancellations {
		own := slices.ContainsFunc(c.Attendees, func(a string) bool { return strings.EqualFold(a, "mailto:"+c.Account) })
		stamp := min(c.DTStamp, c.Arrived)
		older := c.Sequence < c.Held.Sequence || c.Sequence == c.Held.Sequence && stamp < c.Held.DTStamp
		if c.Marks != (own && c.Proof == "sender" && c.From == c.InvitedBy && !older) {
			t.Errorf("%s: marks is wrong", c.Name)
		}
	}

	in, found := ex.Inbound, false
	for _, s := range ex.Skeletons {
		if (s.Code == "") != (len(s.Skeleton) > 0) {
			t.Errorf("%s: has to have a skeleton or a code", s.Name)
		}
		if s.Code != "" && !slices.Contains([]string{"two_parts", "too_large", "unreadable", "not_a_meeting"}, s.Code) {
			t.Errorf("%s: unknown code %s", s.Name, s.Code)
		}
		for _, l := range s.Skeleton {
			if len(l) > 75 {
				t.Errorf("%s: a line of %d bytes", s.Name, len(l))
			}
		}
		if s.Name != in.SkeletonOf {
			continue
		}
		found = true
		key := opensOnly(t, in.Seed, in.Info, in.AAD, in.Body, []byte(crlf(s.Parts[0].Lines)))
		if in.Body["skeleton"] != crlf(s.Skeleton) {
			t.Error("the hand-over carries another skeleton")
		}
		if hash := sha256.Sum256(key.Public().Bytes()); in.InboxKey["inbox_key_hash"] != hex.EncodeToString(hash[:]) ||
			in.InboxKey["inbox_key"] != base64.StdEncoding.EncodeToString(key.Public().Bytes()) {
			t.Error("the inbox key isn't the one sealed to")
		}
		inBody(t, in.AAD, in.Body, "version", "", "org_id", "", "from", "method", "", "inbox_key_version", "inbox_key_hash", "proof")
		inBody(t, in.AAD, in.InboxKey, "", "cell", "org_id", "account", "", "", "", "inbox_key_version", "inbox_key_hash")
		if in.AAD[6] != in.EventID {
			t.Error("another event ID is bound")
		}
	}
	if !found {
		t.Error("no skeleton for the hand-over")
	}
	for _, m := range ex.ArrivedMails {
		msg, err := mail.ReadMessage(strings.NewReader(crlf(m.Lines)))
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, s := range ex.Skeletons {
			if s.Name == m.CalendarOf {
				for _, p := range s.Parts {
					want = append(want, crlf(p.Lines))
				}
			}
		}
		if got := calendarParts(t, msg.Header.Get("Content-Type"), "", msg.Body); len(got) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: carries %q", m.Name, got)
		}
		from, err := mail.ParseAddress(msg.Header.Get("From"))
		if err != nil {
			t.Fatal(err)
		}
		proof := ""
		for _, s := range m.Signatures {
			covers := func(name string) bool {
				return slices.ContainsFunc(s.H, func(h string) bool { return strings.EqualFold(h, name) })
			}
			if strings.HasSuffix(from.Address, "@"+s.D) && covers("From") && covers("Content-Type") && covers("MIME-Version") {
				proof = "sender"
			}
		}
		if m.Proof != proof {
			t.Errorf("%s: proof is wrong", m.Name)
		}
	}
}

// OpenV2 opens the shared payload, and nothing with another field, a record for a guest outside, or
// version 1's info.
func TestOpenV2(t *testing.T) {
	var ex sealedV2
	if err := json.Unmarshal(sealedV2File(t), &ex); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ex.Payload.Body)
	var m SealedMailV2
	var with struct{ Sealed []byte }
	if err := errors.Join(json.Unmarshal(raw, &m), json.Unmarshal(raw, &with)); err != nil || !m.Valid() {
		t.Fatalf("%+v %v", m, err)
	}
	if !bytes.Equal(m.AAD(), bindV2(ex.Payload.AAD...)) {
		t.Fatal("binds other fields than the examples")
	}
	now := time.Unix(m.Expires, 0).Add(-time.Hour)
	file, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{
		m.Cell: []map[string]any{{"version": m.KeyVersion, "seed": ex.Payload.Seed, "not_after": now.Add(time.Hour).Unix()}}}})
	keys, err := ParseSealedKeys(file)
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	for _, o := range ex.Objects {
		if o.Name == ex.Payload.Object {
			want = crlf(o.Lines)
		}
	}
	if got, changed, err := keys.OpenV2(m, with.Sealed, now); err != nil || changed || string(got) != want {
		t.Fatal(string(got), changed, err)
	}
	other := m
	other.Class = ClassKrotri
	if _, _, err := keys.OpenV2(other, with.Sealed, now); !errors.Is(err, ErrSealed) {
		t.Fatal("opens as the other class", err)
	}
	if _, err := keys.Open(m.SealedMail, with.Sealed, now); !errors.Is(err, ErrSealed) {
		t.Fatal("opens as version 1", err)
	}
	priv, _ := xwing.FromSeed(ex.Payload.Seed)
	for name, plain := range map[string][]byte{"a record": bindV2(want, "x"), "one field": bindV2(want), "three fields": bindV2(want, "", ""), "no fields": []byte(want)} {
		sealed, err := xwing.Seal(priv.Public(), []byte(SealedInfoV2), m.AAD(), plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := keys.OpenV2(m, sealed, now); !errors.Is(err, ErrSealed) {
			t.Error(name, err)
		}
	}
	methods := map[string]string{}
	for _, o := range ex.Objects {
		methods[o.Name] = o.Method
	}
	if len(ex.Mails) == 0 {
		t.Error("no mails")
	}
	for _, x := range ex.Mails { // the record says whether it is a change
		m := m
		m.Method = methods[x.Object]
		sealed, err := xwing.Seal(priv.Public(), []byte(SealedInfoV2), m.AAD(), bindV2(want, x.Record))
		if err != nil {
			t.Fatal(err)
		}
		if _, changed, err := keys.OpenV2(m, sealed, now); errors.Is(err, ErrSealed) != (x.Answer == "bad_seal") || changed != (err == nil && x.Record == "changed") {
			t.Error(x.Name, changed, err)
		}
	}
	for _, bad := range []func(*SealedMailV2){func(m *SealedMailV2) { m.Version = 1 }, func(m *SealedMailV2) { m.Version = 3 }, func(m *SealedMailV2) { m.Class = "" }, func(m *SealedMailV2) { m.Class = "inside" }, func(m *SealedMailV2) { m.MessageID = "x" }} {
		b := m
		if bad(&b); b.Valid() {
			t.Errorf("valid: %+v", b)
		}
	}
}
