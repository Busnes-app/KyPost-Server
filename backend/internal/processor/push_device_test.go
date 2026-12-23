package processor

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
		{name: "one byte longer", data: filled(fcmMaxData - idBytes + 1), device: android},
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
