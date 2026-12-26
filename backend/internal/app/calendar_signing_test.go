//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// arrivalKeyFile is a key file with one key for us-east-2, version 7.
func arrivalKeyFile(from, to int64) string {
	seed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return fmt.Sprintf(`{"format":"kypost-arrival-keys/1","cells":{"us-east-2":[{"version":7,"mldsa_seed":%q,"ed25519_seed":%q,"not_before":%d,"not_after":%d}]}}`, seed, seed, from, to)
}

func arrivalKeys(t *testing.T, from, to time.Duration) *kycalendar.ArrivalKeys {
	t.Helper()
	k, err := kycalendar.ParseArrivalKeys([]byte(arrivalKeyFile(time.Now().Add(from).Unix(), time.Now().Add(to).Unix())))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func logged(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &out
}

func (f *arrivalFixture) opened(t *testing.T, id string, sealed []byte) kycalendar.Arrival {
	t.Helper()
	row, err := openOrg(context.Background(), "", "", "", receivingOrgA, kycalendar.ArrivalAAD(receivingOrgA, f.one, id), sealed)
	if err != nil {
		t.Fatal(err)
	}
	var a kycalendar.Arrival
	if err := json.Unmarshal(row, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// The signature lies in the stored row, made for the mailbox's main address at the second of arrival.
func TestCalendarPartIsSignedAtArrival(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	f.r.arrivalKeys = arrivalKeys(t, -time.Hour, time.Hour)
	out := logged(t)
	f.arrives(t, "answer", f.mail(t, arrivalReply), "one@example.test")
	p := f.part(t)
	if p == nil {
		t.Fatal("no part")
	}
	a := f.opened(t, p.ID, p.Sealed)
	if s := a.Signed; s == nil || s.KeyVersion != 7 || s.Mailbox != "one@example.test" || s.ArrivedAt != a.At || len(s.Signature) == 0 {
		t.Fatalf("%+v", s)
	}
	if strings.Contains(out.String(), "unsigned") {
		t.Fatal(out.String())
	}
}

// Each reason leaves the signature out and has its own code. The part itself is kept every time.
func TestCalendarPartWithoutASignature(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	ctx := context.Background()
	if _, err := f.r.domains.ConfigureDomain(ctx, "former.test", "https://identity.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := f.r.domains.RetireDomain(ctx, "former.test", f.r.stateDir, filepath.Join(t.TempDir(), "absent.key")); err != nil {
		t.Fatal(err)
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, sso.NativeDomainsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := func() *kycalendar.ArrivalKeys { return arrivalKeys(t, -time.Hour, time.Hour) }
	for name, c := range map[string]struct {
		from    string
		keys    *kycalendar.ArrivalKeys
		domains *sso.NativeDomainStore
		code    string
	}{
		"signed":                   {"guests.test", valid(), f.r.domains, ""},
		"no key file":              {"guests.test", nil, f.r.domains, unsignedNoKey},
		"ended key":                {"guests.test", arrivalKeys(t, -2*time.Hour, -time.Hour), f.r.domains, unsignedNoKey},
		"later key":                {"guests.test", arrivalKeys(t, time.Hour, 2*time.Hour), f.r.domains, unsignedNoKey},
		"a domain it serves":       {"example.test", valid(), f.r.domains, unsignedOwnDomain},
		"a domain it served":       {"former.test", valid(), f.r.domains, unsignedOwnDomain},
		"no domain list":           {"guests.test", valid(), sso.NewNativeDomainStore(t.TempDir()), unsignedNoDomainList},
		"an unreadable list":       {"guests.test", valid(), sso.NewNativeDomainStore(broken), unsignedNoDomainList},
		"no key in its own domain": {"example.test", nil, f.r.domains, unsignedNoKey},
	} {
		t.Run(name, func(t *testing.T) {
			out := logged(t)
			r := *f.r
			r.arrivalKeys, r.domains = c.keys, c.domains
			raw := f.signed(t, c.from, strings.Replace(arrivalReply, "guests.test", c.from, 1))
			p := r.calendarParts(ctx, ingress.Delivery{State: "staged", Bindings: f.bindings(t)}, raw, ingress.ScanClean)[f.one]
			if p == nil || p.ID == "" {
				t.Fatalf("the part is lost: %+v", p)
			}
			if a := f.opened(t, p.ID, p.Sealed); (a.Signed == nil) != (c.code != "") {
				t.Fatalf("signed: %+v", a.Signed)
			}
			if n := strings.Count(out.String(), `"result":"unsigned_`); n > 1 || (n == 1) != (c.code != "") || c.code != "" && !strings.Contains(out.String(), `"event_id":"`+p.ID+`","result":"`+c.code+`"`) {
				t.Fatal(out.String())
			}
		})
	}
}

// A signature that fails with a valid key isn't reported as a missing key.
func TestCalendarPartWhenSigningFails(t *testing.T) {
	f := newArrivalFixture(t)
	key := f.setKey(t)
	f.r.arrivalKeys = arrivalKeys(t, -time.Hour, time.Hour)
	out := logged(t)
	to := sso.NativeAssignment{Owner: mailbox.Owner{Mailbox: f.one}, Address: "no address"}
	p, err := f.r.sealCalendarPart(context.Background(), to, key, &calpart.Object{Method: "REPLY", ICS: []byte(arrivalReply)}, []byte("{}"), "guest@guests.test", calpart.Sender, "")
	if err != nil || f.opened(t, p.ID, p.Sealed).Signed != nil {
		t.Fatal(p, err)
	}
	if !strings.Contains(out.String(), `"result":"unsigned_failed"`) || strings.Contains(out.String(), "no address") {
		t.Fatal(out.String())
	}
}

// Only the receiving process takes the key file, and one it can't use stops no mail.
func TestReceivingTakesTheArrivalKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECRET_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "calendar-hash.key"), []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "arrival.json")
	t.Setenv("KYPOST_CALENDAR_ARRIVAL_KEYS_FILE", path)
	out := logged(t)
	r := &receivingRuntime{}
	if err := r.openCalendarParts(); err != nil || r.calendarTags == nil || r.arrivalKeys != nil || !strings.Contains(out.String(), `"level":"ERROR"`) {
		t.Fatal("a missing file:", err, out.String())
	}
	now := time.Now().Unix()
	if err := os.WriteFile(path, []byte(arrivalKeyFile(now-60, now+3600)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.openCalendarParts(); err != nil || !r.arrivalKeys.Has("us-east-2", now) {
		t.Fatal(err)
	}
}

func TestMainProcessRefusesTheArrivalKeys(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"CONFIG", "STATE", "SECRET", "LOG"} {
		t.Setenv(name+"_DIR", filepath.Join(root, strings.ToLower(name)))
	}
	t.Setenv("KYPOST_CALENDAR_ARRIVAL_KEYS_FILE", "/run/keys")
	if err := Run([]string{"--mode", "server"}); err == nil || !strings.Contains(err.Error(), "KYPOST_CALENDAR_ARRIVAL_KEYS_FILE") {
		t.Fatal("started with the arrival keys:", err)
	}
}

// Each warning comes at once and then once a day, for as long as its reason lasts.
func TestArrivalKeyWarningsComeDaily(t *testing.T) {
	out := logged(t)
	now := time.Now()
	keys := arrivalKeys(t, -time.Hour, 36*time.Hour)
	var w arrivalKeyWarnings
	for minute := range 4 * 24 * 60 {
		w.check(keys, now.Add(time.Duration(minute)*time.Minute))
		if minute == 35*60 && out.Len() != 0 {
			t.Fatal("warned about a good key", out.String())
		}
	}
	// It ends after 36 hours: warnings at 36, 60 and 84.
	for _, reason := range []string{"ended_key", "no_valid_key"} {
		if n := strings.Count(out.String(), `"reason":"`+reason+`"`); n != 3 {
			t.Errorf("%s: %d warnings", reason, n)
		}
	}
}

// The check ends with its server, and does nothing where calendar parts are off.
func TestArrivalKeyCheckEnds(t *testing.T) {
	out := logged(t)
	r := &receivingRuntime{}
	r.startArrivalKeyCheck(context.Background())()
	if out.Len() != 0 {
		t.Fatal("warned while calendar parts are off", out.String())
	}
	r.calendarTags, _ = kycalendar.NewTags(make([]byte, 32))
	r.startArrivalKeyCheck(context.Background())()
	if strings.Count(out.String(), "no_valid_key") != 1 {
		t.Fatal(out.String())
	}
}
