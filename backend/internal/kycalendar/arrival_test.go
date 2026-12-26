package kycalendar

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// Every field that KyCalendar relies on is bound: with any of them changed the object doesn't open.
func TestSealArrivalBindsEachField(t *testing.T) {
	k, priv := testInboxKey(t)
	sum := sha256.Sum256(k.Key)
	k.Hash = hex.EncodeToString(sum[:])
	a, err := SealArrival(k, "ev", Arrival{From: "alice@example.com", Method: "REPLY", Proof: "sender"}, []byte("object"))
	if err != nil || a.KeyVersion != k.Version || a.KeyHash != k.Hash {
		t.Fatal(a, err)
	}
	fields := []string{"2", k.Cell, k.OrgID, k.Account, "alice@example.com", "REPLY", "ev", strconv.FormatUint(k.Version, 10), k.Hash, "sender"}
	if plain, err := xwing.Open(priv, []byte("kycalendar/e2ee/v3/kypost-inbound"), bind(fields...), a.Sealed); err != nil || string(plain) != "object" {
		t.Fatal(string(plain), err)
	}
	for i := range fields {
		changed := append([]string{}, fields...)
		changed[i] += "x"
		if _, err := xwing.Open(priv, []byte(ArrivalInfo), bind(changed...), a.Sealed); err == nil {
			t.Errorf("field %d isn't bound", i)
		}
	}
	for name, edit := range map[string]func(*InboxKey){
		"no hash": func(k *InboxKey) { k.Hash = "" }, "other hash": func(k *InboxKey) { k.Hash = strings.Repeat("0", 64) },
		"capitals": func(k *InboxKey) { k.Hash = strings.ToUpper(k.Hash) }, "no version": func(k *InboxKey) { k.Version = 0 },
		"no cell": func(k *InboxKey) { k.Cell = "" }, "no org": func(k *InboxKey) { k.OrgID = "" }, "no account": func(k *InboxKey) { k.Account = "" },
		"no key": func(k *InboxKey) { k.Key = nil },
	} {
		bad := k
		edit(&bad)
		if _, err := SealArrival(bad, "ev", Arrival{}, []byte("object")); err == nil {
			t.Error("sealed with", name)
		}
	}
}

func TestTagsKeepTheirUsesApart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECRET_DIR", dir)
	if _, err := LoadTags(); !os.IsNotExist(err) {
		t.Fatal("without a key", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "calendar-hash.key"), []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	tags, err := LoadTags()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewTags([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewTags(make([]byte, 31)); err == nil {
		t.Fatal("a short key")
	}
	seen := map[string]bool{}
	for _, tag := range []string{tags.Sender("u", "x"), tags.Domain("u", "x"), tags.Sender("v", "x"), tags.Invitation("u", "x", "y"), tags.Invitation("u", "xy", ""), other.Sender("u", "x")} {
		if len(tag) != 64 || seen[tag] {
			t.Fatal("two uses share a tag")
		}
		seen[tag] = true
	}
	event := []string{"o", "u", "uid", "from", "guest"}
	tag := func(f []string) string { return tags.Event(f[0], f[1], f[2], f[3], f[4]) }
	for i := range event {
		changed := append([]string{}, event...)
		changed[i] += "x"
		if tag(changed) == tag(event) {
			t.Errorf("an event's tag leaves out field %d", i)
		}
	}
	again, err := LoadTags()
	if err != nil || again.Sender("u", "x") != tags.Sender("u", "x") {
		t.Fatal("another process makes another tag", err)
	}
}

// The hand-over's seal and answers are those of the examples shared with KyCalendar.
func TestArrivalFollowsTheSharedExamples(t *testing.T) {
	var ex struct {
		Inbound struct {
			Seed     []byte
			EventID  string `json:"event_id"`
			AAD      []string
			InboxKey InboxKey `json:"inbox_key"`
			Body     struct {
				From, Method, Proof string
			}
		}
		Answers []struct {
			Status                     int
			Outcome, Code, Then, Count string
			RefreshKey                 bool `json:"refresh_key"`
			AskKey                     bool `json:"ask_key"`
		} `json:"inbound_answers"`
	}
	if err := json.Unmarshal(sealedV2File(t), &ex); err != nil {
		t.Fatal(err)
	}
	in := ex.Inbound
	key, err := xwing.FromSeed(in.Seed)
	if err != nil {
		t.Fatal(err)
	}
	a, err := SealArrival(in.InboxKey, in.EventID, Arrival{From: in.Body.From, Method: in.Body.Method, Proof: in.Body.Proof}, []byte("object"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := xwing.Open(key, []byte(ArrivalInfo), bindV2(in.AAD...), a.Sealed); err != nil || string(plain) != "object" {
		t.Fatal("bound differently than in the examples", err)
	}
	if len(ex.Answers) == 0 {
		t.Fatal("no answers")
	}
	for _, x := range ex.Answers {
		body, _ := json.Marshal(map[string]any{"outcome": x.Outcome, "code": x.Code, "refresh_key": x.RefreshKey})
		got := ArrivalAnswer(x.Status, body)
		if got.Done != (x.Then == "done") || got.Missed != x.Count || got.Refresh != x.AskKey {
			t.Errorf("%d %s%s: %+v", x.Status, x.Outcome, x.Code, got)
		}
	}
}
