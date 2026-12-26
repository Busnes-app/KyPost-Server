//go:build linux

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Mail that is stored and tried again by itself is no failure: a sender who reads one sends it
// twice. Only mail that won't go out, or that nobody can tell about, is an error.
func TestSendToAMailboxThatWaits(t *testing.T) {
	s := newNativeRuntimeServer(t)
	people := map[string]users.User{}
	for i, name := range []string{"one", "two", "three"} {
		u := scimUser("native-runtime-"+name, "runtime-"+name, true)
		u["emails"] = []map[string]any{{"value": name + "@example.test", "primary": true}}
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "queued-"+name, i+1, u))
		people[name] = must1(s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-"+name))
	}
	must1(mailmsg.SaveDomainRelay(context.Background(), filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"),
		mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "mail.example.test"}))
	mailmsg.SetDirectTransportForTest(func(_ string, to []string, _ []byte) error {
		switch to[0] {
		case "refused@outside.test":
			return &textproto.Error{Code: 550, Msg: "no"}
		case "busy@outside.test":
			return &textproto.Error{Code: 451, Msg: "later"}
		case "lost@outside.test":
			return mailmsg.ErrSMTPAcceptanceUncertain
		}
		return nil
	})
	t.Cleanup(func() { mailmsg.SetDirectTransportForTest(nil) })
	type answer struct {
		OK, Queued               bool
		OutboxID, Warning, Error string
	}
	send := func(to ...string) (int, answer) {
		t.Helper()
		u := people["one"]
		raw := mailmsg.Message{From: "one@example.test", To: to, Subject: "s", Body: "b"}.Build()
		w := httptest.NewRecorder()
		s.finishNativeSend(w, httptest.NewRequest("POST", "/api/mail/send", nil), AuthContext{UserID: u.ID, NativeSendEpoch: u.NativeSendEpoch}, u,
			"one@example.test", []mailbox.OutboundDelivery{{Recipients: to, Raw: raw}}, raw, false, nil, 0, "")
		var a answer
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatal(err, w.Body)
		}
		return w.Code, a
	}
	states := func(id string) string {
		t.Helper()
		statuses, _, err := s.nativeOutbound().Status(context.Background(), people["one"].ID, id)
		if err != nil {
			return "none"
		}
		var out []string
		for _, status := range statuses {
			out = append(out, status.State)
		}
		return strings.Join(out, ",")
	}
	check := func(name string, code int, a answer, wantCode int, queued bool, text, stored string) {
		t.Helper()
		ok := wantCode == http.StatusOK
		if code != wantCode || a.OK != ok || a.Queued != queued || !strings.Contains(a.Warning+a.Error, text) || text == "" && a.Warning+a.Error != "" || (a.Error == "") != ok || states(a.OutboxID) != stored {
			t.Errorf("%s: %d %+v, stored as %s", name, code, a, states(a.OutboxID))
		}
	}
	code, a := send("two@example.test")
	check("a mailbox that takes it", code, a, 200, false, "", "accepted")

	must1(s.users.SetPaused(people["two"].ID, true))
	code, a = send("two@example.test")
	check("a mailbox that waits", code, a, 200, true, "tries again by itself, so don't send it again", "retryable")
	code, a = send("two@example.test", "three@example.test")
	check("the first of two waits", code, a, 200, true, queuedSomeText, "retryable,accepted")
	code, a = send("three@example.test", "two@example.test")
	check("the second of two waits", code, a, 200, true, queuedSomeText, "accepted,retryable")
	code, a = send("two@example.test", "refused@outside.test")
	check("one waits, one is refused", code, a, 200, true, queuedSomeText+" "+refusedSomeText, "retryable,failed")
	code, a = send("refused@outside.test", "busy@outside.test")
	check("the first is refused, one waits", code, a, 200, true, queuedSomeText, "failed,retryable")
	must1(s.users.SetPaused(people["three"].ID, true))
	code, a = send("three@example.test", "two@example.test")
	check("both wait", code, a, 200, true, queuedAllText, "retryable,retryable")

	// Stored, but given up at the next try: that isn't mail that goes out by itself.
	stored := []mailbox.OutboundStatus{{State: "queued"}, {Sequence: 1, State: "queued"}, {Sequence: 2, State: "retryable"}}
	if waiting, refused, unsure := openDeliveries(stored, []error{nil, sso.ErrNativeOutboundSuppressed, sso.ErrNativeOutboundStale}); waiting != 1 || refused != 0 || unsure != 2 {
		t.Error("deliveries given up:", waiting, refused, unsure)
	}

	code, a = send("busy@outside.test")
	check("a server elsewhere that says later", code, a, 200, true, queuedAllText, "retryable")

	code, a = send("refused@outside.test")
	check("refused", code, a, 503, false, refusedMailText, "failed")
	code, a = send("lost@outside.test")
	check("nobody can tell", code, a, 503, false, unsureText, "uncertain")
	code, a = send("lost@outside.test", "fine@outside.test")
	check("nobody can tell about the first", code, a, 503, false, unsureText, "uncertain,accepted")

	// Somebody has it, and another's server refused it: the Inbox says who, at once and only once.
	notices := func() int {
		t.Helper()
		id := people["one"].ID
		assignment, _, err := s.nativeMailAssignment(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		box := must1(mailbox.OpenExisting(filepath.Join(s.userStateDir(id), "mailbox"), assignment.Owner, assignment.Limits, assignment.Source))
		defer box.Close()
		return len(must1(box.List(context.Background(), "INBOX", 0, 100)))
	}
	before := notices()
	code, a = send("fine@outside.test", "refused@outside.test")
	check("the second is refused", code, a, 200, false, refusedSomeText, "accepted,failed")
	if got := notices() - before; got != 1 {
		t.Errorf("%d notices", got)
	}
	code, a = send("refused@outside.test", "fine@outside.test")
	check("the first is refused", code, a, 503, false, refusedSomeText, "failed,accepted")
	if got := notices() - before; got != 2 || strings.Contains(a.Warning+a.Error, unsureText) {
		t.Errorf("%d notices, %+v", got, a)
	}
	if err := s.nativeOutbound().Finish(context.Background(), people["one"].ID); err != nil {
		t.Error(err)
	}
	// All were refused: the hourly pass has given those back above, and none a second time.
	after := notices()
	if err := s.nativeOutbound().Finish(context.Background(), people["one"].ID); err != nil || notices() != after || after-before != 2 {
		t.Error("told again:", after-before, err)
	}

	// Nothing was written, and the server knows it.
	s.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, errors.New("no DNS") })
	code, a = send("two@example.test")
	check("before anything is stored", code, a, 503, false, notStoredText, "none")
}
