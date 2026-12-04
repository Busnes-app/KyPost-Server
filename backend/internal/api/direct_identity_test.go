//go:build linux

package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestDirectEgressIdentityProtectedConfiguration(t *testing.T) {
	f := newDKIMFixture(t)
	body := map[string]any{"mode": "direct", "host": "outbound.example.test", "sourceIP": "8.8.4.4", "feedbackDomain": "feedback.example.test"}
	w := f.call("PUT", "/api/admin/mail-relay", body)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	var saved struct{ Host, SourceIP, FeedbackDomain, Generation string }
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.Host != body["host"] || saved.SourceIP != body["sourceIP"] || saved.FeedbackDomain != body["feedbackDomain"] {
		t.Fatal(saved, err)
	}
	w = f.call("PUT", "/api/admin/mail-relay", map[string]any{"domains": []string{"example.test"}})
	var retained struct{ Host, SourceIP, FeedbackDomain, Generation string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &retained) != nil || retained != saved {
		t.Fatal("domain-only edit changed egress authority", w.Code, w.Body)
	}
	body["sourceIP"] = "127.0.0.1"
	if w := f.call("PUT", "/api/admin/mail-relay", body); w.Code != http.StatusConflict {
		t.Fatal("private direct source accepted", w.Code, w.Body)
	}
	w = f.call("GET", "/api/admin/mail-relay", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &retained) != nil || retained != saved {
		t.Fatal("refused configuration changed egress authority", w.Code, w.Body)
	}
}
