package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	classifier "github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
)

const (
	junkMarker  = "wire-the-deposit-5512"
	classMarker = "quarterly-ledger-7731"
)

func importRaw(subject, body string) []byte {
	return []byte("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: " + subject + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + body + "\r\n")
}

// importSortFixture is a keyed owner with a body rule that files to Junk, a mailbox that
// seals at import, and a classifier on this machine that answers Promotions.
func importSortFixture(t *testing.T) (*Poller, userCtx, mailbox.Owner, *mailbox.Store, *mailbox.Client, string, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	p, uc, _ := incomingPollerForTest(t)
	const issuer = "https://identity.example.test"
	if err := p.users.LinkSSOIssuer(issuer, uc.id, "alice-sub", "alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	owner := mailbox.Owner{Issuer: issuer, Subject: "alice-sub", Mailbox: uc.id}
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Upsert(rules.Rule{Name: "body to junk", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: junkMarker}}}, Actions: []rules.Action{{Type: "spam"}}}); err != nil {
		t.Fatal(err)
	}
	calls, sawPlaintext := &atomic.Int32{}, &atomic.Bool{}
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Prompt string          `json:"prompt"`
			Format json.RawMessage `json:"format"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if len(payload.Format) != 0 {
			calls.Add(1)
			if strings.Contains(payload.Prompt, classMarker) {
				sawPlaintext.Store(true)
			}
		}
		_, _ = w.Write([]byte(`{"response":"Promotions"}`))
	}))
	t.Cleanup(llm.Close)
	p.classifier = classifier.NewHTTPClient(llm.URL, "", "", "", time.Second)
	t.Cleanup(mailbox.InstallSeal(IncomingSeal(p.users, p.stateDir, p.globalStore, nil)))
	t.Cleanup(mailbox.InstallSorter(p.SortIncoming))
	dir := filepath.Join(t.TempDir(), "mailbox")
	store, err := mailbox.Open(dir, owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	uc.mail, uc.mailbox, uc.primary = client, uc.id, uc.store
	return p, uc, owner, store, client, dir, calls, sawPlaintext
}

// deliver is what the receiving importer does: sort in memory, then import with the verdict.
func deliver(t *testing.T, store *mailbox.Store, owner mailbox.Owner, delivery string, raw []byte) int64 {
	t.Helper()
	ctx := context.Background()
	verdicts := map[mailbox.Owner]mailbox.Verdict{}
	if v, ok := mailbox.Sort(ctx, owner, raw); ok {
		verdicts[owner] = v
	}
	id, err := store.Import(mailbox.WithVerdicts(ctx, verdicts), mailbox.Receipt{Gateway: "maddy", Delivery: delivery, Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Body rules, Junk and the classifier act on mail sealed at import; the classifier saw
// the plaintext in process; the poller records each verdict once and runs nothing again;
// no plaintext reaches the mailbox files or the state.
func TestSortAtImport(t *testing.T) {
	p, uc, owner, store, client, dir, calls, sawPlaintext := importSortFixture(t)
	ctx := context.Background()
	junk := deliver(t, store, owner, "j", importRaw("hello", "please "+junkMarker+" today"))
	kept := deliver(t, store, owner, "k", importRaw("statement", "your "+classMarker+" is ready"))

	if raw, err := client.GetRawMessage(ctx, "Junk", int(junk)); err != nil || !isSealedWithout(raw, junkMarker) {
		t.Fatalf("body rule did not file the sealed message to Junk: %v", err)
	}
	inbox, err := store.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 || inbox[0].ID != kept {
		t.Fatalf("INBOX: %v %+v", err, inbox)
	}
	if !strings.Contains(strings.Join(inbox[0].Labels, ","), "Promotions") {
		t.Fatalf("classifier label not applied at import: %v", inbox[0].Labels)
	}
	if !sawPlaintext.Load() {
		t.Fatal("classifier did not read the plaintext before the seal")
	}
	classified := calls.Load()

	for range 2 {
		messages, _, err := client.ListUnreadInbox(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			if !m.PGPEncrypted {
				t.Fatal("INBOX copy is not sealed")
			}
			if seen, _ := uc.store.Seen(m.ID); seen {
				continue
			}
			if err := p.handleMessage(ctx, uc, m); err != nil {
				t.Fatal(err)
			}
		}
		p.recordFiledVerdicts(ctx, uc)
	}
	if calls.Load() != classified {
		t.Fatal("the poller classified sealed mail again")
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil || len(decisions) != 2 {
		t.Fatalf("decisions: %v %+v", err, decisions)
	}
	for _, d := range decisions {
		if d.Label == "" || !strings.Contains(d.Detail, "import") {
			t.Fatalf("decision not from the import verdict: %+v", d)
		}
	}
	if v, err := client.FiledImportVerdicts(ctx); err != nil || len(v) != 0 {
		t.Fatalf("verdicts left after recording: %v %d", err, len(v))
	}
	for _, root := range []string{dir, p.stateDir} {
		noPlaintext(t, root, "please "+junkMarker, classMarker)
	}
}

func TestSortAtImportForwardSafety(t *testing.T) {
	p, uc, owner, _, _, _, _, _ := importSortFixture(t)
	nested := ""
	for i := range 17 {
		nested += fmt.Sprintf("Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n", i, i)
	}
	for _, tc := range []struct {
		name  string
		raw   []byte
		clean bool
	}{
		{"ordinary", importRaw("Statement", "Hello from Bob"), true},
		{"junk-rule", importRaw("Statement", junkMarker), false},
		{"phishing", importRaw("Notice", "kypost://native-pair?sub=someone"), false},
		{"inline-pgp", importRaw("Encrypted", "-----BEGIN PGP MESSAGE-----\r\nopaque\r\n-----END PGP MESSAGE-----"), false},
		{"smime", append([]byte("Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n"), importRaw("Encrypted", "opaque")...), false},
		{"duplicate-from", append([]byte("From: other@example.com\r\n"), importRaw("Notice", "Hello")...), false},
		{"malformed-mime", append([]byte("Content-Type: multipart/mixed\r\n"), importRaw("Notice", "Hello")...), false},
		{"nested-multiparts", append([]byte(nested), importRaw("Notice", "Hello")...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, ok := p.SortIncoming(t.Context(), owner, tc.raw)
			if tc.clean && !ok || v.ForwardClean != tc.clean {
				t.Fatalf("sort produced clean=%t, available=%t, detail=%q", v.ForwardClean, ok, v.Detail)
			}
		})
	}
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	t.Cleanup(unavailable.Close)
	p.classifier = classifier.NewHTTPClient(unavailable.URL, "", "", "", time.Second)
	v, ok := p.SortIncoming(t.Context(), owner, importRaw("Statement", "Classifier offline"))
	if !ok || v.ForwardClean || !strings.Contains(v.Detail, "classifier unavailable") {
		t.Fatalf("classifier failure became a clean or lost local decision: %+v %t", v, ok)
	}
	p.DisableAISorting()
	if err := os.WriteFile(filepath.Join(p.userStateDir(uc.id), "rules.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, ok = p.SortIncoming(t.Context(), owner, importRaw("Statement", "Rules unreadable"))
	if !ok || v.ForwardClean {
		t.Fatalf("incomplete rules became a clean or lost local decision: %+v %t", v, ok)
	}
}

// A rule that only marks mail read leaves it in INBOX, where the unread fetch skips it:
// its verdict is still recorded once, not stranded.
func TestSortAtImportMarkReadOnly(t *testing.T) {
	p, uc, owner, store, client, _, _, _ := importSortFixture(t)
	ctx := context.Background()
	rs, err := p.userRulesStore(uc.id)
	if err != nil {
		t.Fatal(err)
	}
	const readMarker = "read-only-rule-4410"
	if _, err := rs.Upsert(rules.Rule{Name: "mark read", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: readMarker}}}, Actions: []rules.Action{{Type: "read"}}}); err != nil {
		t.Fatal(err)
	}
	id := deliver(t, store, owner, "m", importRaw("note", "a "+readMarker+" note"))
	inbox, err := store.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 || inbox[0].ID != id || !inbox[0].Seen {
		t.Fatalf("rule did not leave the message read in INBOX: %v %+v", err, inbox)
	}
	if unread, _, err := client.ListUnreadInbox(ctx, ""); err != nil || len(unread) != 0 {
		t.Fatalf("unread fetch: %v %d", err, len(unread))
	}
	for range 2 {
		p.recordFiledVerdicts(ctx, uc)
	}
	decisions, err := uc.store.DecisionsStrict(0)
	if err != nil || len(decisions) != 1 || !strings.Contains(decisions[0].Detail, "import") {
		t.Fatalf("read INBOX verdict not recorded once: %v %+v", err, decisions)
	}
	if v, err := client.FiledImportVerdicts(ctx); err != nil || len(v) != 0 {
		t.Fatalf("verdict stranded: %v %d", err, len(v))
	}
}

// A retried delivery (same receipt) applies its verdict once: a second verdict for it,
// however different, changes nothing.
func TestSortAtImportRetryAppliesOnce(t *testing.T) {
	_, _, owner, store, _, _, _, _ := importSortFixture(t)
	ctx := context.Background()
	raw := importRaw("statement", "your "+classMarker+" is ready")
	id := deliver(t, store, owner, "r", raw)
	again, err := store.Import(mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner: {Folder: "Trash", Labels: []string{"Twice"}}}), mailbox.Receipt{Gateway: "maddy", Delivery: "r", Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader(raw))
	if err != nil || again != id {
		t.Fatalf("retry: %v id %d want %d", err, again, id)
	}
	inbox, err := store.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 || strings.Contains(strings.Join(inbox[0].Labels, ","), "Twice") {
		t.Fatalf("retried import re-applied a verdict: %v %+v", err, inbox)
	}
}

// Mail the seal leaves as received (no usable key) gets no verdict: the poller sorts it.
// A classifier that is not on this machine never sees sealed mail's plaintext.
func TestSortAtImportBounds(t *testing.T) {
	p, uc, owner, _, _, _, calls, _ := importSortFixture(t)
	p.classifier = classifier.NewHTTPClient("http://10.0.0.5:11434", "", "", "", time.Second)
	v, ok := p.SortIncoming(context.Background(), owner, importRaw("statement", classMarker))
	if !ok || !strings.Contains(v.Detail, "not on this machine") || calls.Load() != 0 {
		t.Fatalf("off-machine classifier: ok=%v %q calls=%d", ok, v.Detail, calls.Load())
	}
	if _, err := p.users.ClearPGPIdentity(uc.id, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.SortIncoming(context.Background(), owner, importRaw("statement", classMarker)); ok {
		t.Fatal("sorted mail that will be stored as received")
	}
	for raw, want := range map[string]bool{"http://127.0.0.1:11434": true, "http://localhost:1": true, "http://ollama:11434": true, "http://[::1]:1": true, "http://10.0.0.5:1": false, "https://llm.example.com": false, "http://[fe80::1%25eth0]:11434": false, "http://[::1%25lo]:1": true, "http://fe80::1%eth0/": false, "http://ollama_x:1": false, "http://1234:1": false} {
		if classifier.OnMachine(raw) != want {
			t.Errorf("OnMachine(%q) != %v", raw, want)
		}
	}
}

func isSealedWithout(raw []byte, marker string) bool {
	return bytes.Contains(raw, []byte("-----BEGIN PGP MESSAGE-----")) && !bytes.Contains(raw, []byte(marker))
}

func noPlaintext(t *testing.T, root string, markers ...string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		for _, m := range markers {
			if err == nil && bytes.Contains(b, []byte(m)) {
				t.Errorf("plaintext %q left in %s", m, path)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
