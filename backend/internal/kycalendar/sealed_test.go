package kycalendar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// testSealedKeys is a kypost-sending-keys/1 file for cell us-east-2 holding a fresh test key
// (version 3). Tests only: no production key is ever generated, stored or committed.
func testSealedKeys(t *testing.T, notAfter time.Time) (*SealedKeys, xwing.PrivateKey) {
	t.Helper()
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return testSealedKeysFrom(t, priv, notAfter), priv
}

func testSealedKeysFrom(t *testing.T, priv xwing.PrivateKey, notAfter time.Time) *SealedKeys {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{
		"us-east-2": []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": notAfter.Unix()}}}})
	k, err := ParseSealedKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testMail(now time.Time) SealedMail {
	return SealedMail{Cell: "us-east-2", OrgID: "org-1", SenderAccount: "acct-1", From: "alice@example.com",
		Recipient: "bob@x.test", Method: "REQUEST", MessageID: "q0Zx1Yw2Vv3Uu4Tt5Ss6Rr", KeyVersion: 3,
		Expires: now.Add(time.Hour).Unix()}
}

// The AAD is EE20's bind over the contract's fields, in order: pinned bytes, so KyCalendar's
// sealer and KyPost's opener can't drift apart.
func TestSealedMailAADVector(t *testing.T) {
	m := SealedMail{Cell: "c", OrgID: "o", SenderAccount: "a", From: "f@x", Recipient: "r@y", Method: "REQUEST",
		MessageID: "m", KeyVersion: 3, Expires: 1797000000}
	want := "00000001" + hex.EncodeToString([]byte("c")) + "00000001" + hex.EncodeToString([]byte("o")) +
		"00000001" + hex.EncodeToString([]byte("a")) + "00000003" + hex.EncodeToString([]byte("f@x")) +
		"00000003" + hex.EncodeToString([]byte("r@y")) + "00000007" + hex.EncodeToString([]byte("REQUEST")) +
		"00000001" + hex.EncodeToString([]byte("m")) + "00000001" + hex.EncodeToString([]byte("3")) +
		"0000000a" + hex.EncodeToString([]byte("1797000000"))
	if got := hex.EncodeToString(m.AAD()); got != want {
		t.Fatalf("AAD\n got %s\nwant %s", got, want)
	}
}

// A payload opens only with every bound field unchanged, under a known, unretired key.
func TestSealedOpen(t *testing.T) {
	now := time.Now()
	keys, priv := testSealedKeys(t, now.Add(30*24*time.Hour))
	pub := priv.Public()
	m := testMail(now)
	ics := []byte("BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nEND:VCALENDAR\r\n")
	sealed, err := xwing.Seal(pub, []byte(SealedInfo), m.AAD(), ics)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := keys.Open(m, sealed, now); err != nil || !bytes.Equal(got, ics) {
		t.Fatal("open:", err)
	}
	for name, change := range map[string]func(*SealedMail){
		"cell":      func(m *SealedMail) { m.Cell = "eu-1" },
		"org":       func(m *SealedMail) { m.OrgID = "org-2" },
		"account":   func(m *SealedMail) { m.SenderAccount = "acct-2" },
		"from":      func(m *SealedMail) { m.From = "mallory@example.com" },
		"recipient": func(m *SealedMail) { m.Recipient = "eve@x.test" },
		"method":    func(m *SealedMail) { m.Method = "CANCEL" },
		"message":   func(m *SealedMail) { m.MessageID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"version":   func(m *SealedMail) { m.KeyVersion = 4 },
		"expires":   func(m *SealedMail) { m.Expires++ },
	} {
		c := m
		change(&c)
		if _, err := keys.Open(c, sealed, now); err != ErrSealed {
			t.Errorf("%s changed: opened (%v)", name, err)
		}
	}
	other, err := xwing.Seal(pub, []byte("kycalendar/e2ee/v2/other"), m.AAD(), ics)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Open(m, other, now); err != ErrSealed {
		t.Error("another label opened")
	}
	if _, err := testSealedKeysFrom(t, priv, now.Add(-23*time.Hour)).Open(m, sealed, now); err != nil {
		t.Error("a key inside its 24-hour grace refused:", err)
	}
	if _, err := testSealedKeysFrom(t, priv, now.Add(-25*time.Hour)).Open(m, sealed, now); err != ErrSealed {
		t.Error("a key 25 hours past not-after opened")
	}
	var off *SealedKeys
	if off.Serves("us-east-2") || !keys.Serves("us-east-2") || keys.Serves("eu-1") {
		t.Error("Serves")
	}
}

func TestParseSealedKeysRefuses(t *testing.T) {
	seed := make([]byte, 32)
	for name, raw := range map[string]string{
		"empty":       `{}`,
		"format":      `{"format":"x","cells":{"c":[{"version":1,"seed":"` + b64(seed) + `","not_after":1}]}}`,
		"no cells":    `{"format":"kypost-sending-keys/1","cells":{}}`,
		"version 0":   `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":0,"seed":"` + b64(seed) + `","not_after":1}]}}`,
		"short seed":  `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":1,"seed":"AAAA","not_after":1}]}}`,
		"no expiry":   `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":1,"seed":"` + b64(seed) + `"}]}}`,
		"duplicate":   `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":1,"seed":"` + b64(seed) + `","not_after":1},{"version":1,"seed":"` + b64(seed) + `","not_after":1}]}}`,
		"extra field": `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":1,"seed":"` + b64(seed) + `","not_after":1,"public":1}]}}`,
	} {
		if _, err := ParseSealedKeys([]byte(raw)); err == nil {
			t.Error(name, "parsed")
		}
	}
	// rooms: a cell's KyMessages console, an https origin only.
	cells := `"cells":{"c":[{"version":1,"seed":"` + b64(seed) + `","not_after":1}]}`
	for name, raw := range map[string]string{
		"http":     `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c":"http://chat.example"}}`,
		"path":     `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c":"https://chat.example/x"}}`,
		"slash":    `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c":"https://chat.example/"}}`,
		"user":     `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c":"https://u@chat.example"}}`,
		"query":    `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c":"https://chat.example?x"}}`,
		"bad cell": `{"format":"kypost-sending-keys/1",` + cells + `,"rooms":{"c d":"https://chat.example"}}`,
	} {
		if _, err := ParseSealedKeys([]byte(raw)); err == nil {
			t.Error(name, "parsed")
		}
	}
}

func TestRoomsGuestLink(t *testing.T) {
	raw := `{"format":"kypost-sending-keys/1","cells":{"c":[{"version":1,"seed":"` + b64(make([]byte, 32)) + `","not_after":1}]},"rooms":{"c":"https://chat.example:8443"}}`
	k, err := ParseSealedKeys([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("A", 43)
	for link, want := range map[string]bool{
		"": true, "https://chat.example:8443/meet#" + tok: true,
		"https://chat.example/meet#" + tok: false, "https://chat.example:8443/meet#" + tok + "x": false,
		"https://chat.example:8443/meet#" + tok[1:] + "=": false, "https://chat.example:8443/meet/#" + tok: false,
	} {
		if k.GuestLinkOK("c", link) != want {
			t.Error(link, !want)
		}
	}
	if k.GuestLinkOK("d", "https://chat.example:8443/meet#"+tok) || (*SealedKeys)(nil).GuestLinkOK("c", "x") {
		t.Error("a cell without a console took a guest link")
	}
}

func b64(b []byte) string { j, _ := json.Marshal(b); return string(j[1 : len(j)-1]) }

func TestSealedMailValid(t *testing.T) {
	ok := testMail(time.Now())
	if !ok.Valid() {
		t.Fatal("valid mail refused")
	}
	for name, change := range map[string]func(*SealedMail){
		"upper from":     func(m *SealedMail) { m.From = "Alice@example.com" },
		"named":          func(m *SealedMail) { m.Recipient = "Bob <bob@x.test>" },
		"two at":         func(m *SealedMail) { m.Recipient = "a@b@c" },
		"short id":       func(m *SealedMail) { m.MessageID = "abc" },
		"id charset":     func(m *SealedMail) { m.MessageID = "q0Zx1Yw2Vv3Uu4Tt5Ss6R/" },
		"method":         func(m *SealedMail) { m.Method = "PUBLISH" },
		"no version":     func(m *SealedMail) { m.KeyVersion = 0 },
		"no expiry":      func(m *SealedMail) { m.Expires = 0 },
		"cell newline":   func(m *SealedMail) { m.Cell = "us\n" },
		"empty account":  func(m *SealedMail) { m.SenderAccount = "" },
		"control in rcp": func(m *SealedMail) { m.Recipient = "bob@x.test\r\nBcc: e@x" },
	} {
		m := ok
		change(&m)
		if m.Valid() {
			t.Error(name, "accepted")
		}
	}
}
