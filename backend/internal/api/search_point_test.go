package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// runSearchClient answers every run with a next one, and keeps the points it was given.
type runSearchClient struct {
	*fakeMailClient
	from *[]mailbox.SearchPoint
}

func (c runSearchClient) SearchFrom(_ context.Context, _, _, _ string, _ int, from mailbox.SearchPoint) (mailbox.SearchRun, error) {
	*c.from = append(*c.from, from)
	return mailbox.SearchRun{Found: []imapadapter.Overview{{UID: 7}}, Gone: []int64{9}, Continued: from.Below > 0,
		Next: &mailbox.SearchPoint{After: 5, Below: 40, Again: []int64{50}}}, nil
}

func TestMailSearchGoesOn(t *testing.T) {
	srv := newTestServer(t)
	srv.pairingSecret = "test-pairing-secret-at-least-32-bytes-long"
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	srv.imapConfigKeyPath = filepath.Join(t.TempDir(), "imap-config.key")
	if err := writeIMAPConfigPayload(srv.userIMAPConfigPath(all[0].ID), srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.example.com", Port: 993, Username: "alice@example.com", Password: "pw",
		Mailbox: "INBOX", UpdatedAt: "test",
	}); err != nil {
		t.Fatal(err)
	}
	var from []mailbox.SearchPoint
	srv.userMu.Lock()
	srv.userMail[all[0].ID] = &serverMailEntry{client: runSearchClient{&fakeMailClient{}, &from}, updatedAt: "test"}
	srv.userMu.Unlock()
	search := func(query string) (answer struct {
		Results   []inboxEmail `json:"results"`
		Continue  string       `json:"continue"`
		Continued bool         `json:"continued"`
		Gone      []string     `json:"gone"`

		Incomplete bool `json:"incomplete"`
	}) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/mail/search?"+query, nil)
		authRequest(srv, req)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil {
			t.Fatalf("search %s: status %d, body=%s", query, rec.Code, rec.Body.String())
		}
		return answer
	}

	first := search("q=hello&field=body")
	if first.Continue == "" || first.Incomplete || first.Continued || first.Gone != nil || len(first.Results) != 1 {
		t.Fatalf("first run: %+v", first)
	}
	next := "&continue=" + url.QueryEscape(first.Continue)
	if got := search("q=hello&field=body" + next); !got.Continued || !slices.Equal(got.Gone, []string{"9"}) {
		t.Fatalf("second run: %+v", got)
	}
	if at := from[1]; at.After != 5 || at.Below != 40 || !slices.Equal(at.Again, []int64{50}) {
		t.Fatalf("the second run went on from %+v", at)
	}
	// Another search, or a point that was changed, starts anew.
	for _, query := range []string{"q=hellos&field=body" + next, "q=hello&field=all" + next, "q=hello&field=body&mailbox=Archive" + next,
		"q=hello&field=body&continue=" + url.QueryEscape("x"+first.Continue), "q=hello&field=body&continue=" + strings.Repeat("a", maxSearchPointText) + ".a"} {
		if got := search(query); got.Continued || from[len(from)-1].Below != 0 {
			t.Errorf("search %.60s went on from %+v", query, from[len(from)-1])
		}
	}

	// So do another person's, another mailbox's and one from before a restore; without a key
	// there are no points.
	ac := AuthContext{UserID: "u1", Mailbox: "m1"}
	points := func(ac AuthContext, reference string) searchPoints {
		p := srv.searchPointsFor(ac, &fakeMailClient{}, "INBOX", "body", "hello")
		p.search[3] = reference
		return p
	}
	text := points(ac, "g1-0").text(&mailbox.SearchPoint{After: 1, Below: 2})
	if at := points(ac, "g1-0").point(text); at.After != 1 || at.Below != 2 {
		t.Errorf("a point read back: %+v", at)
	}
	for name, p := range map[string]searchPoints{
		"another person":  points(AuthContext{UserID: "u2", Mailbox: "m1"}, "g1-0"),
		"another mailbox": points(AuthContext{UserID: "u1", Mailbox: "m2"}, "g1-0"),
		"a restore":       points(ac, "g2-0"),
	} {
		if at := p.point(text); at.Below != 0 {
			t.Errorf("%s: %+v", name, at)
		}
	}
	srv.pairingSecret = ""
	if got := points(ac, "g1-0"); got.text(&mailbox.SearchPoint{Below: 2}) != "" || got.point(text).Below != 0 {
		t.Error("a point without a key")
	}
	if got := search("q=hello&field=body"); got.Continue != "" || !got.Incomplete {
		t.Errorf("without a key, an answer with more left: %+v", got)
	}
}
