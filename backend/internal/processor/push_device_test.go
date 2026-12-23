package processor

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// An Android push through Firebase names the paired phone it is for, by the relay and direct, for
// mail and sign-in requests alike. No other delivery does, and the message itself stays as it is.
func TestPushNamesItsDevice(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	uaPrivate, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	mail := map[string]string{"messageId": "m1", "senderName": "Alice"}
	challenge := map[string]string{"type": "mfa_challenge", "challengeId": "c1"}
	const idBytes = len(deviceField) + 36 // a UUID
	filled := func(size int) map[string]string {
		return map[string]string{"body": strings.Repeat("x", size-len("body"))}
	}
	android := state.NativeDevice{Platform: "android", PushToken: "token"}

	for _, c := range []struct {
		name   string
		data   map[string]string
		device state.NativeDevice
		direct bool
		named  bool
	}{
		{name: "mail by the relay", data: mail, device: android, named: true},
		{name: "sign-in request by the relay", data: challenge, device: android, named: true},
		{name: "mail direct", data: mail, device: android, direct: true, named: true},
		{name: "explicit transport", data: mail, device: state.NativeDevice{Platform: "android", Transport: "FCM", PushToken: "token"}, named: true},
		{name: "no data", device: android, named: true},
		{name: "as long as it may be", data: filled(fcmMaxData - idBytes), device: android, named: true},
		{name: "Apple", data: mail, device: state.NativeDevice{Platform: "ios", PushToken: "token"}},
		{name: "UnifiedPush", data: mail, device: state.NativeDevice{Platform: "android", Transport: "unifiedpush",
			P256DH: base64.RawURLEncoding.EncodeToString(uaPrivate.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(auth)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, err := state.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ids := []string{"7e4c1f0a-52b6-4a0e-9d57-0c9b7a1e2f33", "b1a5d9c2-0f4e-4c7b-8a36-5e2d8c6f7a10"}
			var bodies [][]byte
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				bodies = append(bodies, body)
			}))
			t.Cleanup(server.Close)

			relay, _ := renewTestSender(t, server.URL)
			apns, _ := renewTestSender(t, server.URL)
			keyPath, public := writeVAPIDKeyFile(t)
			unified := NewUnifiedPushSender(nil, public, keyPath)
			relay.client, apns.client, unified.client = server.Client(), server.Client(), server.Client()
			dispatcher := &NativePushDispatcher{fcmSender: relay, apnsSender: apns, unifiedPushSender: unified}
			var google *fakeGoogle
			if c.direct {
				dispatcher.fcmDirect, google = newFakeFCM(t)
			}
			unifiedPush := c.device.Transport == "unifiedpush"
			var devices []state.NativeDevice
			for _, id := range ids {
				d := c.device
				d.DeviceID, d.PushToken = id, d.PushToken+id
				if unifiedPush {
					d.PushToken = server.URL + "/" + id
				}
				if err := store.UpsertNativeDeviceByID(d); err != nil {
					t.Fatal(err)
				}
				devices = append(devices, d)
			}

			before := len(c.data)
			out, err := SendNativePushToDevices(t.Context(), dispatcher, health.NewService(), store, devices, NativePushMessage{Title: "t", Body: "b", Data: c.data}, nil)
			if err != nil || out.Sent != len(ids) {
				t.Fatalf("sent %d, %v", out.Sent, err)
			}

			if c.direct {
				bodies = google.sendBodies
			}
			for i, id := range ids {
				body := bodies[i]
				if unifiedPush {
					body = decryptAES128GCM(t, body, uaPrivate, auth)
				}
				var sent struct {
					Data    map[string]string `json:"data"`
					Message struct {
						Data map[string]string `json:"data"`
					} `json:"message"`
				}
				if err := json.Unmarshal(body, &sent); err != nil {
					t.Fatalf("%v: %s", err, body)
				}
				data := sent.Data
				if c.direct {
					data = sent.Message.Data
				}
				got, named := data["deviceId"]
				if named != c.named || named && got != id {
					t.Errorf("phone %d: names %q (%v), want %q (%v)", i, got, named, id, c.named)
				}
				for k, v := range c.data {
					if data[k] != v {
						t.Errorf("%s = %q, want %q", k, data[k], v)
					}
				}
				queued, _, err := store.PullNotificationsAfterStrict(id, 0)
				if err != nil || len(queued) != 1 || len(queued[0].Data) != before || len(c.data) != before {
					t.Errorf("queue %+v (%v), message %+v; want %d fields in each", queued, err, c.data, before)
				}
			}
		})
	}
}

// A push whose preview is more than FCM takes is shortened until it fits, and never goes without
// its device ID: by the relay and direct.
func TestPushIsShortenedForFCM(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	const id = "7e4c1f0a-52b6-4a0e-9d57-0c9b7a1e2f33"
	const sender = "\"Alice\" <alice@example.com>"
	mail := func(messageID, subject string) map[string]string {
		msg := imapadapter.Message{ID: messageID, Sender: sender, Subject: subject}
		title, body := buildNativeNotificationText(msg, true)
		return buildNativePushData(msg, []string{"Work", "Bills"}, title, body, true)
	}
	// The subject is in it three times: the longest that fits, and one more byte in one of them.
	room := fcmMaxData - fcmDataSize(mail("INBOX:1", "")) - len(deviceField) - len(id)
	room += len("You have a new email.") // an empty subject's body
	fits := mail("INBOX:1", strings.Repeat("s", room/3))
	fits["url"] += strings.Repeat("/", room%3)
	over := maps.Clone(fits)
	over["body"] += "s"
	keywords := mail("INBOX:1", strings.Repeat("s", 1300))
	keywords["Keywords"] = strings.Repeat("k", 500) + ",Work,and more"

	for _, c := range []struct {
		name  string
		data  map[string]string
		check func(data map[string]string) bool
	}{
		{"the longest that fits", fits, func(d map[string]string) bool { return fcmDataSize(d) == fcmMaxData && d["subject"] == fits["subject"] }},
		{"one byte more", over, func(d map[string]string) bool { return len(d["subject"]) == 512 && d["senderName"] == sender }},
		// 512 is inside a character in the first, and on its end in the second.
		{"characters of three bytes", mail("INBOX:1", strings.Repeat("\u20ac", 500)), func(d map[string]string) bool { return d["emailSubject"] == strings.Repeat("\u20ac", 170) }},
		{"characters of four bytes", mail("INBOX:1", strings.Repeat("\U0001F600", 400)), func(d map[string]string) bool { return d["emailSubject"] == strings.Repeat("\U0001F600", 128) }},
		{"a subject that is no text", mail("INBOX:1", strings.Repeat("a\xff", 500)), func(d map[string]string) bool { return strings.HasPrefix(d["subject"], "a\uFFFDa\uFFFD") }},
		{"whole keywords only", keywords, func(d map[string]string) bool { return d["Keywords"] == strings.Repeat("k", 500)+",Work" }},
		{"little room", mail(strings.Repeat("m", 3600), strings.Repeat("s", 900)), func(d map[string]string) bool { return len(d["subject"]) == 64 && d["senderName"] == sender }},
		{"no room for a preview", mail(strings.Repeat("m", 3990), "Hello"), func(d map[string]string) bool {
			return maps.Equal(d, map[string]string{"messageId": strings.Repeat("m", 3990), "url": "/read", "deviceId": id})
		}},
		{"a sign-in request", map[string]string{"type": "mfa_challenge", "challengeId": "c1", "matchDigits": "42", "userAgent": strings.Repeat("u", 5000)}, func(d map[string]string) bool {
			return d["type"] == "mfa_challenge" && d["challengeId"] == "c1" && d["matchDigits"] == "42" && len(d["userAgent"]) == 512
		}},
	} {
		for _, direct := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, direct %v", c.name, direct), func(t *testing.T) {
				var body []byte
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { body, _ = io.ReadAll(r.Body) }))
				t.Cleanup(server.Close)
				relay, _ := renewTestSender(t, server.URL)
				relay.client = server.Client()
				dispatcher := &NativePushDispatcher{fcmSender: relay}
				var google *fakeGoogle
				if direct {
					dispatcher.fcmDirect, google = newFakeFCM(t)
				}
				before := maps.Clone(c.data)
				if err := dispatcher.Send(t.Context(), state.NativeDevice{DeviceID: id, Platform: "android", PushToken: "token"}, NativePushMessage{Data: c.data}); err != nil {
					t.Fatal(err)
				}
				var sent struct {
					Data map[string]string `json:"data"`
				}
				if direct {
					var message struct {
						Message json.RawMessage `json:"message"`
					}
					if err := json.Unmarshal(google.sendBodies[0], &message); err != nil {
						t.Fatal(err)
					}
					body = message.Message
				}
				if err := json.Unmarshal(body, &sent); err != nil {
					t.Fatalf("%v: %s", err, body)
				}
				if size := fcmDataSize(sent.Data); size > fcmMaxData || sent.Data["deviceId"] != id || !c.check(sent.Data) {
					t.Errorf("%d bytes, sent %q", size, sent.Data)
				}
				if !maps.Equal(c.data, before) {
					t.Error("the message itself was changed")
				}
			})
		}
	}
}
