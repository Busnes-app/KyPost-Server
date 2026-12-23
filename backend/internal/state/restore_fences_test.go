package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestStripRestoredDevicesKeepsTheRest: the import reads from the rewritten state.json what it
// read from the original, less the devices, subscriptions and subscriber ID.
func TestStripRestoredDevicesKeepsTheRest(t *testing.T) {
	full := stateFile{
		PushAuthScope: "scope", LastCheckpoint: "a<b>&c", Processed: map[string]string{"m1": "2026-10-03T00:00:00Z"},
		Notifications: []NotificationSubscription{{Endpoint: "https://push.example.test/1"}}, NativeDevices: []NativeDevice{{DeviceID: "d1"}}, SubscriberID: "s1",
		NativeDeliveryMode: "pull", PullNotifications: []PullNotification{{Seq: 7, Title: "t", Body: "b", Data: map[string]string{"k": "v"}, CreatedAt: "2026-10-03T00:00:00Z"}},
		PullSeq: 9007199254740993, AICreditsExhausted: true, AICreditsExhaustedAt: "2026-10-04T00:00:00Z", OllamaUpdateNotifiedVersion: "1.2.3",
	}
	for i, v := 0, reflect.ValueOf(full); i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Fatalf("give %s a value here, and check that a restore may keep it", v.Type().Field(i).Name)
		}
	}
	all, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"every field": string(all),
		// Of two spellings the import takes the last one.
		"a key twice": `{"pullSeq":5,"PullSeq":7,"NativeDevices":[{"deviceId":"d1"}],"nativeDevices":[],"SubscriberID":"s1","unknown":1}`,
		"empty":       `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			var want, got stateFile
			if err := json.Unmarshal([]byte(raw), &want); err != nil {
				t.Fatal(err)
			}
			want.Notifications, want.NativeDevices, want.SubscriberID = nil, nil, ""
			if err := StripRestoredDevices(dir); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(after, &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("the import would read %+v, want %+v: %v", got, want, err)
			}
		})
	}
}
