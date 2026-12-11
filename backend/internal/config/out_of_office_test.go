package config

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

// Answers may come back in any order: an older applied answer never forgets a
// text a newer sync carried, and a newer one forgets what only older ones did.
func TestOOORemoteTextsSurviveReorderedAnswers(t *testing.T) {
	var l []OOORemoteText
	l, _ = NoteOOORemoteSent(l, "T", 1) // synced earlier
	l, _ = NoteOOORemoteSent(l, "U", 2) // sync A
	l, _ = NoteOOORemoteSent(l, "T", 3) // sync B reuses T
	now := time.Now()
	l = ForgetOOORemoteBefore(l, 3, now) // B applied first
	l = ForgetOOORemoteBefore(l, 2, now) // A's answer arrives late
	if len(l) != 2 || l[0] != (OOORemoteText{Text: "T", Revision: 3}) || l[1].Superseded == 0 {
		t.Fatalf("kept %v", l)
	}
	// U stays refused while a queued REPLY may carry it, then is forgotten.
	if got := ForgetOOORemoteBefore(slices.Clone(l), 3, now.Add(OOORemoteRetention)); len(got) != 2 {
		t.Fatalf("forgotten too early: %v", got)
	}
	if l = ForgetOOORemoteBefore(l, 3, now.Add(OOORemoteRetention+time.Second)); len(l) != 1 || l[0].Text != "T" {
		t.Fatalf("after retention: %v", l)
	}
	for i := range MaxOOORemoteTexts - 1 {
		var ok bool
		if l, ok = NoteOOORemoteSent(l, strconv.Itoa(i), 4); !ok {
			t.Fatalf("refused at %d", i)
		}
	}
	if _, ok := NoteOOORemoteSent(l, "one more", 5); ok {
		t.Fatal("a full list took a new text")
	}
	if _, ok := NoteOOORemoteSent(l, "T", 5); !ok {
		t.Fatal("a full list refused a text it holds")
	}
}

// Repeated undelivered changes to one setting kind coalesce into a single
// pending notice with the newest change time and a fresh ID, so a burst cannot
// evict another setting kind's notice.
func TestQueueNoticeCoalescesByKindKeepingNewest(t *testing.T) {
	var st UserSettings
	st.QueueNotice("out-of-office reply")
	ooo := st.PendingNotices[0]

	oldAt := time.Now().Unix() - 120
	st.PendingNotices = append(st.PendingNotices, PendingNotice{ID: "sig-old", What: "email signatures", At: oldAt})
	for range MaxPendingNotices + 10 {
		st.QueueNotice("email signatures")
	}
	if len(st.PendingNotices) != 2 {
		t.Fatalf("pending = %d (%+v), want 2 coalesced notices", len(st.PendingNotices), st.PendingNotices)
	}
	if st.PendingNotices[0] != ooo {
		t.Fatalf("other setting notice was evicted or modified: got %+v, want %+v", st.PendingNotices[0], ooo)
	}
	sig := st.PendingNotices[1]
	if sig.What != "email signatures" || sig.ID == "" || sig.ID == "sig-old" || sig.At < oldAt {
		t.Fatalf("coalesced signature notice = %+v, want fresh ID and At >= %d", sig, oldAt)
	}

	// Clock skew backwards still keeps the newest change time and rotates ID.
	future := time.Now().Unix() + 300
	st.PendingNotices[1].At = future
	prevID := st.PendingNotices[1].ID
	st.QueueNotice("email signatures")
	if len(st.PendingNotices) != 2 || st.PendingNotices[1].At != future || st.PendingNotices[1].ID == prevID {
		t.Fatalf("after clock-skew coalesce = %+v, want At=%d and rotated ID", st.PendingNotices, future)
	}
}
