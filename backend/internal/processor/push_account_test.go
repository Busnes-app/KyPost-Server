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

// An Android push through Firebase names the account it is for, by the relay and direct, for
// mail and sign-in requests alike. No other delivery does, and the message itself stays as it is.
func TestPushNamesItsAccount(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	uaPrivate, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	mail := map[string]string{"messageId": "m1", "senderName": "Alice"}
	challenge := map[string]string{"type": "mfa_challenge", "challengeId": "c1"}
	const idBytes = len(subscriberField) + 36 // a UUID
	filled := func(size int) map[string]string {
		return map[string]string{"body": strings.Repeat("x", size-len("body"))}
	}
	android := state.NativeDevice{Platform: "android", PushToken: "token"}

	for _, c := range []struct {
		name      string
		data      map[string]string
		device    state.NativeDevice
		direct    bool
		noAccount bool
		named     bool
	}{
		{name: "mail by the relay", data: mail, device: android, named: true},
		{name: "sign-in request by the relay", data: challenge, device: android, named: true},
		{name: "mail direct", data: mail, device: android, direct: true, named: true},
		{name: "explicit transport", data: mail, device: state.NativeDevice{Platform: "android", Transport: "FCM", PushToken: "token"}, named: true},
		{name: "no data", device: android, named: true},
		{name: "as long as it may be", data: filled(fcmMaxData - idBytes), device: android, named: true},
		{name: "one byte longer", data: filled(fcmMaxData - idBytes + 1), device: android},
		{name: "no subscriber ID", data: mail, device: android, noAccount: true},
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
			account := ""
			if !c.noAccount {
				if account, err = store.GetOrCreateSubscriberID(); err != nil || len(account) != 36 {
					t.Fatalf("subscriber ID %q, %v", account, err)
				}
			}
			var body []byte
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ = io.ReadAll(r.Body)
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
			device := c.device
			device.DeviceID = "phone"
			if device.Transport == "unifiedpush" {
				device.PushToken = server.URL + "/topic"
			}
			if err := store.UpsertNativeDeviceByID(device); err != nil {
				t.Fatal(err)
			}

			before := len(c.data)
			out, err := SendNativePushToDevices(t.Context(), dispatcher, health.NewService(), store, []state.NativeDevice{device}, NativePushMessage{Title: "t", Body: "b", Data: c.data}, nil)
			if err != nil || out.Sent != 1 {
				t.Fatalf("sent %d, %v", out.Sent, err)
			}

			if c.direct {
				body = google.sendBodies[0]
			}
			if device.Transport == "unifiedpush" {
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
			got, named := data["subscriberId"]
			if named != c.named || named && got != account {
				t.Errorf("names %q (%v), want %q (%v)", got, named, account, c.named)
			}
			for k, v := range c.data {
				if data[k] != v {
					t.Errorf("%s = %q, want %q", k, data[k], v)
				}
			}
			queued, _, err := store.PullNotificationsAfterStrict("phone", 0)
			if err != nil || len(queued) != 1 || len(queued[0].Data) != before || len(c.data) != before {
				t.Errorf("queue %+v (%v), message %+v; want %d fields in each", queued, err, c.data, before)
			}
		})
	}
}
