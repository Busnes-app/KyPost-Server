package imap

import (
	"net/mail"
	"reflect"
	"strings"
	"testing"

	goimap "github.com/BrianLeishman/go-imap"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

func TestPgpDetectSignature(t *testing.T) {
	t.Run("no attachments", func(t *testing.T) {
		if sig := pgpDetectSignature(nil); sig != "" {
			t.Fatalf("expected empty signature, got %q", sig)
		}
	})

	t.Run("no signature attachment", func(t *testing.T) {
		attachments := []goimap.Attachment{
			{Name: "photo.png", MimeType: "image/png", Content: []byte{0x89, 0x50, 0x4e, 0x47}},
		}
		if sig := pgpDetectSignature(attachments); sig != "" {
			t.Fatalf("expected empty signature, got %q", sig)
		}
	})

	t.Run("armored signature attachment", func(t *testing.T) {
		armored := "-----BEGIN PGP SIGNATURE-----\n\nfakebase64data\n-----END PGP SIGNATURE-----\n"
		attachments := []goimap.Attachment{
			{Name: "unrelated.txt", MimeType: "text/plain", Content: []byte("hello")},
			{Name: "signature.asc", MimeType: "application/pgp-signature", Content: []byte(armored)},
		}
		got := pgpDetectSignature(attachments)
		if got != armored {
			t.Fatalf("expected %q, got %q", armored, got)
		}
	})

	t.Run("leading whitespace still detected", func(t *testing.T) {
		armored := "  \n-----BEGIN PGP SIGNATURE-----\n\nfakebase64data\n-----END PGP SIGNATURE-----\n"
		attachments := []goimap.Attachment{
			{Name: "signature.asc", MimeType: "application/pgp-signature", Content: []byte(armored)},
		}
		if got := pgpDetectSignature(attachments); got != armored {
			t.Fatalf("expected %q, got %q", armored, got)
		}
	})

	// The armor prefix is not evidence on its own. Any sender can attach a text
	// file whose first line is the armor header, and matching it put a signature
	// badge on ordinary mail — which also made that message reachable on the
	// signed-only read path, satisfying the pgpSigned precondition another bug
	// needed. RFC 3156 requires the signature part to declare this media type.
	t.Run("armor prefix on a part that is not a pgp signature", func(t *testing.T) {
		armored := "-----BEGIN PGP SIGNATURE-----\n\nfakebase64data\n-----END PGP SIGNATURE-----\n"
		attachments := []goimap.Attachment{
			{Name: "notes.txt", MimeType: "text/plain", Content: []byte(armored)},
		}
		if got := pgpDetectSignature(attachments); got != "" {
			t.Fatalf("a text/plain attachment must not be taken for a signature, got %q", got)
		}
	})

	t.Run("media type parameters and casing are tolerated", func(t *testing.T) {
		armored := "-----BEGIN PGP SIGNATURE-----\n\nfakebase64data\n-----END PGP SIGNATURE-----\n"
		attachments := []goimap.Attachment{
			{Name: "signature.asc", MimeType: "Application/PGP-Signature; name=\"signature.asc\"", Content: []byte(armored)},
		}
		if got := pgpDetectSignature(attachments); got != armored {
			t.Fatalf("expected the signature to be detected, got %q", got)
		}
	})
}

// TestEmailContentSize exercises the size-accounting GetMessageBodies and
// fetchAttachments both gate on before ever handing content back to a
// caller. GetMessageBodies/fetchAttachments/GetAttachment themselves can't
// be driven directly in this package's tests without a live (or fake)
// *goimap.Dialer connection — none exists in this test suite today, and
// standing one up is out of scope for this change — so this pins down the
// exact arithmetic those call sites depend on: the total of HTML, text, and
// every attachment's content, which is what a real oversized message would
// trip.
func TestEmailContentSize(t *testing.T) {
	t.Run("sums HTML, text, and every attachment", func(t *testing.T) {
		e := &goimap.Email{
			HTML: strings.Repeat("h", 10),
			Text: strings.Repeat("t", 5),
			Attachments: []goimap.Attachment{
				{Content: make([]byte, 3)},
				{Content: make([]byte, 7)},
			},
		}
		got := emailContentSize(e)
		want := int64(10 + 5 + 3 + 7)
		if got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	})

	t.Run("empty email sizes to zero", func(t *testing.T) {
		if got := emailContentSize(&goimap.Email{}); got != 0 {
			t.Fatalf("got %d, want 0", got)
		}
	})

	t.Run("many small attachments add up like one big one", func(t *testing.T) {
		withLoweredMaxInboundMessageBytes(t, 20)
		e := &goimap.Email{}
		for i := 0; i < 5; i++ {
			e.Attachments = append(e.Attachments, goimap.Attachment{Content: make([]byte, 5)})
		}
		// 5 attachments * 5 bytes = 25 bytes total, over the 20-byte cap,
		// even though no single attachment is anywhere near it.
		if size := emailContentSize(e); size <= mailmsg.MaxInboundMessageBytes {
			t.Fatalf("expected aggregate size %d to exceed cap %d", size, mailmsg.MaxInboundMessageBytes)
		}
	})

	t.Run("exactly at the cap does not overflow it", func(t *testing.T) {
		withLoweredMaxInboundMessageBytes(t, 16)
		e := &goimap.Email{HTML: strings.Repeat("a", 16)}
		if size := emailContentSize(e); size > mailmsg.MaxInboundMessageBytes {
			t.Fatalf("expected size %d not to exceed cap %d", size, mailmsg.MaxInboundMessageBytes)
		}
	})
}

// TestPartitionUIDsBySize exercises the pure split ListUnreadInbox uses to
// decide which UIDs are safe to pass to go-imap's GetEmails (which fully
// buffers each message's body/attachments into memory) versus which were
// already identified as oversized by the server-side "UNSEEN LARGER <cap>"
// SEARCH and so must never reach GetEmails at all.
//
// This is the seam that proves the expensive fetch is genuinely skipped for
// an oversized UID — not just checked-and-discarded afterwards: toFetch is
// the exact, and only, slice ListUnreadInbox passes to GetEmails, so any UID
// this function places in tooLarge instead structurally cannot appear in
// that call. ListUnreadInbox itself can't be driven end-to-end in this
// package's tests without a live/fake *goimap.Dialer (see TestEmailContentSize
// above), so partitionUIDsBySize is deliberately factored out as ordinary,
// connection-free logic to make that guarantee directly testable.
func TestPartitionUIDsBySize(t *testing.T) {
	t.Run("oversized UIDs are excluded from toFetch and routed to tooLarge", func(t *testing.T) {
		filtered := []int{1, 2, 3, 4, 5}
		oversized := []int{2, 4}

		toFetch, tooLarge := partitionUIDsBySize(filtered, oversized)

		wantFetch := []int{1, 3, 5}
		wantLarge := []int{2, 4}
		if !reflect.DeepEqual(toFetch, wantFetch) {
			t.Fatalf("toFetch = %v, want %v", toFetch, wantFetch)
		}
		if !reflect.DeepEqual(tooLarge, wantLarge) {
			t.Fatalf("tooLarge = %v, want %v", tooLarge, wantLarge)
		}
		// The defining property: no UID present in tooLarge may also be
		// present in toFetch — that would mean an oversized message's body
		// still gets fetched.
		large := make(map[int]bool, len(tooLarge))
		for _, uid := range tooLarge {
			large[uid] = true
		}
		for _, uid := range toFetch {
			if large[uid] {
				t.Fatalf("uid %d present in both toFetch and tooLarge", uid)
			}
		}
	})

	t.Run("no oversized UIDs: everything goes to toFetch", func(t *testing.T) {
		filtered := []int{10, 20, 30}
		toFetch, tooLarge := partitionUIDsBySize(filtered, nil)
		if !reflect.DeepEqual(toFetch, filtered) {
			t.Fatalf("toFetch = %v, want %v", toFetch, filtered)
		}
		if len(tooLarge) != 0 {
			t.Fatalf("expected no oversized UIDs, got %v", tooLarge)
		}
	})

	t.Run("all UIDs oversized: toFetch is empty", func(t *testing.T) {
		filtered := []int{7, 8}
		toFetch, tooLarge := partitionUIDsBySize(filtered, []int{7, 8})
		if len(toFetch) != 0 {
			t.Fatalf("expected empty toFetch, got %v", toFetch)
		}
		if !reflect.DeepEqual(tooLarge, filtered) {
			t.Fatalf("tooLarge = %v, want %v", tooLarge, filtered)
		}
	})

	t.Run("oversized UID outside this batch is ignored, not fabricated", func(t *testing.T) {
		// The LARGER search is scoped by UNSEEN but not by the checkpoint
		// filter, so it can report a UID that raced out of this batch
		// between the two round trips (e.g. no longer unseen). It must not
		// show up in either output slice.
		filtered := []int{1, 2}
		oversized := []int{2, 99}
		toFetch, tooLarge := partitionUIDsBySize(filtered, oversized)
		if !reflect.DeepEqual(toFetch, []int{1}) {
			t.Fatalf("toFetch = %v, want [1]", toFetch)
		}
		if !reflect.DeepEqual(tooLarge, []int{2}) {
			t.Fatalf("tooLarge = %v, want [2]", tooLarge)
		}
	})

	t.Run("empty filtered returns empty slices regardless of oversized input", func(t *testing.T) {
		toFetch, tooLarge := partitionUIDsBySize(nil, []int{1, 2, 3})
		if len(toFetch) != 0 || len(tooLarge) != 0 {
			t.Fatalf("expected both empty, got toFetch=%v tooLarge=%v", toFetch, tooLarge)
		}
	})
}

// TestUidSetCriteria pins down the exact IMAP sequence-set rendering
// GetMessageBodies (and FetchRawMessage) rely on to scope their pre-fetch
// oversized-message SEARCH to precisely the UIDs they were asked about.
func TestUidSetCriteria(t *testing.T) {
	t.Run("single uid", func(t *testing.T) {
		if got := uidSetCriteria([]int{42}); got != "42" {
			t.Fatalf("got %q, want %q", got, "42")
		}
	})

	t.Run("multiple uids are comma separated", func(t *testing.T) {
		if got := uidSetCriteria([]int{1, 2, 3}); got != "1,2,3" {
			t.Fatalf("got %q, want %q", got, "1,2,3")
		}
	})

	t.Run("empty slice renders as empty string", func(t *testing.T) {
		if got := uidSetCriteria(nil); got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
	})
}

// TestGetMessageBodiesOversizedSearchCriteria pins down the exact server-side
// SEARCH criteria GetMessageBodies composes to identify oversized UIDs among
// the ones it's asked about *before* ever calling go-imap's buffering
// GetEmails — the UID-set-scoped counterpart to ListUnreadInbox's
// "UNSEEN LARGER <cap>" criteria. IMAP ANDs search keys together, so
// "UID <set> LARGER <cap>" restricts the oversized check to exactly this
// call's requested UIDs rather than the whole mailbox.
func TestGetMessageBodiesOversizedSearchCriteria(t *testing.T) {
	withLoweredMaxInboundMessageBytes(t, 100)
	uids := []int{5, 10, 15}
	sb := goimap.Search().UID(uidSetCriteria(uids)).Larger(int(mailmsg.MaxInboundMessageBytes))
	got := sb.Build()
	want := "UID 5,10,15 LARGER 100"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestGetMessageBodiesExcludesOversizedUIDFromBufferingFetch drives
// partitionUIDsBySize exactly as GetMessageBodies does: the requested UID
// batch as filtered, and the result of the "UID <set> LARGER <cap>" SEARCH
// (TestGetMessageBodiesOversizedSearchCriteria above) as oversized.
//
// This is the fix for the final-review finding that GetMessageBodies (unlike
// ListUnreadInbox) had no pre-fetch size bound: an oversized message
// delivered to a victim's mailbox would previously be fully buffered by
// GetEmails on every inbox-cache-sync or rules-run pass, before any size
// check ran. GetMessageBodies itself can't be driven end-to-end without a
// live/fake *goimap.Dialer (see TestPartitionUIDsBySize above), so this pins
// down — at the same pure-function seam that test uses for ListUnreadInbox —
// that an oversized UID the SEARCH reports is structurally excluded from the
// toFetch slice, and therefore never reaches GetEmails at all.
func TestGetMessageBodiesExcludesOversizedUIDFromBufferingFetch(t *testing.T) {
	requested := []int{101, 102, 103, 104}
	// Simulates what
	// d.SearchUIDs(goimap.Search().UID(uidSetCriteria(requested)).Larger(cap))
	// would return: only UID 103 is oversized.
	oversized := []int{103}

	toFetch, tooLarge := partitionUIDsBySize(requested, oversized)

	if !reflect.DeepEqual(toFetch, []int{101, 102, 104}) {
		t.Fatalf("toFetch = %v, want [101 102 104]", toFetch)
	}
	if !reflect.DeepEqual(tooLarge, []int{103}) {
		t.Fatalf("tooLarge = %v, want [103]", tooLarge)
	}
	for _, uid := range toFetch {
		if uid == 103 {
			t.Fatal("oversized uid 103 must never appear in toFetch — it would be buffered by GetEmails")
		}
	}
}

// inboxBodies is the poller's view of a fetched message's content, and it is
// deliberately not the same view the clients get.
//
// ListUnreadInbox (the poller's source) prefers the text/plain part, while
// every client-facing path (GetMessageBodies) prefers
// text/html. So a multipart/alternative message can hand the poller an
// innocuous plain-text part while the clients render a hostile HTML one. That
// asymmetry is why Message carries both: an anti-phishing scan that read only
// Body would systematically miss a kypost:// pairing link planted in the HTML
// part, which is exactly the attack the scan exists to catch.
//
// Body's text-first preference is preserved as-is here on purpose — it is what
// gets classified and warmed into the mail cache, and changing it is a
// different change with different blast radius.
func TestInboxBodies(t *testing.T) {
	t.Run("prefers text for Body and reports HTML separately", func(t *testing.T) {
		body, bodyHTML := inboxBodies(&goimap.Email{
			Text: "  plain part  ",
			HTML: "  <p>html part</p>  ",
		})
		if body != "plain part" {
			t.Fatalf("Body = %q, want the trimmed text part", body)
		}
		if bodyHTML != "<p>html part</p>" {
			t.Fatalf("BodyHTML = %q, want the trimmed html part", bodyHTML)
		}
	})

	t.Run("falls back to HTML for Body when there is no text part", func(t *testing.T) {
		body, bodyHTML := inboxBodies(&goimap.Email{HTML: "<p>only html</p>"})
		if body != "<p>only html</p>" {
			t.Fatalf("Body = %q, want the html fallback", body)
		}
		if bodyHTML != "<p>only html</p>" {
			t.Fatalf("BodyHTML = %q, want the html part", bodyHTML)
		}
	})

	t.Run("reports no HTML for a text-only message", func(t *testing.T) {
		body, bodyHTML := inboxBodies(&goimap.Email{Text: "only text"})
		if body != "only text" {
			t.Fatalf("Body = %q, want the text part", body)
		}
		if bodyHTML != "" {
			t.Fatalf("BodyHTML = %q, want empty", bodyHTML)
		}
	})

	t.Run("empty email yields both empty", func(t *testing.T) {
		body, bodyHTML := inboxBodies(&goimap.Email{})
		if body != "" || bodyHTML != "" {
			t.Fatalf("got Body=%q BodyHTML=%q, want both empty", body, bodyHTML)
		}
	})
}

// TestClampCheckpoint covers the rule that makes "the next tick retries it"
// true: ListUnreadInbox returns only UIDs above the checkpoint it is given and
// advances its own to the highest UID it FETCHED, so a checkpoint written
// without regard for what the caller actually handled retires the messages the
// caller deliberately left alone.
func TestClampCheckpoint(t *testing.T) {
	t.Run("nothing deferred advances to the fetched checkpoint", func(t *testing.T) {
		if got := ClampCheckpoint("10", "20", nil); got != "20" {
			t.Fatalf("ClampCheckpoint = %q, want %q", got, "20")
		}
	})

	t.Run("holds one below the lowest deferred uid", func(t *testing.T) {
		// 14 is left for a later tick, so the checkpoint must stay below it —
		// 15..20 are refetched and filtered by the processed set.
		if got := ClampCheckpoint("10", "20", []string{"18", "14", "16"}); got != "13" {
			t.Fatalf("ClampCheckpoint = %q, want %q", got, "13")
		}
	})

	t.Run("a deferred message is returned again by the next fetch", func(t *testing.T) {
		// The property that actually matters, stated in ListUnreadInbox's own
		// terms: UID > checkpoint.
		next := ClampCheckpoint("10", "20", []string{"14"})
		if _, minUID := parseCheckpoint(next); 14 <= minUID {
			t.Fatalf("checkpoint %q excludes the deferred UID 14 (minUID=%d)", next, minUID)
		}
	})

	t.Run("never rewinds below the previous checkpoint", func(t *testing.T) {
		// The lowest deferred UID is the first of the batch, so there is no
		// room to advance at all — but rewinding would re-scan mail already
		// retired on an earlier tick.
		if got := ClampCheckpoint("10", "20", []string{"11"}); got != "10" {
			t.Fatalf("ClampCheckpoint = %q, want the previous checkpoint %q", got, "10")
		}
	})

	t.Run("never advances past what was fetched", func(t *testing.T) {
		if got := ClampCheckpoint("10", "20", []string{"99"}); got != "20" {
			t.Fatalf("ClampCheckpoint = %q, want %q", got, "20")
		}
	})

	t.Run("an unparseable id holds the checkpoint rather than guessing", func(t *testing.T) {
		// Cannot prove the message would come back, and retiring it is the
		// unrecoverable direction.
		if got := ClampCheckpoint("10", "20", []string{"not-a-uid"}); got != "10" {
			t.Fatalf("ClampCheckpoint = %q, want the previous checkpoint %q", got, "10")
		}
	})

	t.Run("an empty previous checkpoint is a valid floor", func(t *testing.T) {
		if got := ClampCheckpoint("", "20", []string{"1"}); got != "" {
			t.Fatalf("ClampCheckpoint = %q, want an empty checkpoint", got)
		}
		if got := ClampCheckpoint("", "20", []string{"5"}); got != "4" {
			t.Fatalf("ClampCheckpoint = %q, want %q", got, "4")
		}
	})
}

// TestSingleMailboxSender covers review round 1 finding #1: EmailAddresses is
// a map[address]displayName, and its String() ranges over the map with no
// fixed order, so a From naming two or more mailboxes rendered differently on
// different fetches of the same UID (measured 175/25 across 200 renders of a
// two-mailbox From). That value feeds senderAddrSpec, now the entire
// signer-key binding, so a coin-flipping input is a coin-flipping security
// decision. A multi-mailbox From has no single-signer semantics anyway, so ""
// — "match nothing" to senderAddrSpec/boundSignerKeysForSender — is correct.
func TestSingleMailboxSender(t *testing.T) {
	t.Run("single mailbox renders normally", func(t *testing.T) {
		e := &goimap.Email{From: goimap.EmailAddresses{"bob@example.com": "Bob"}}
		if got := singleMailboxSender(e); got != "Bob <bob@example.com>" {
			t.Fatalf("singleMailboxSender = %q, want %q", got, "Bob <bob@example.com>")
		}
	})

	t.Run("no mailbox is empty", func(t *testing.T) {
		e := &goimap.Email{From: goimap.EmailAddresses{}}
		if got := singleMailboxSender(e); got != "" {
			t.Fatalf("singleMailboxSender = %q, want empty", got)
		}
	})

	t.Run("a From naming two mailboxes is empty, not an arbitrary pick", func(t *testing.T) {
		// This is the case that used to be nondeterministic: with two entries,
		// EmailAddresses.String() would render "Bob <bob@example.com>, Eve
		// <eve@evil.example>" or the reverse depending on map iteration order.
		// Run it repeatedly so a regression to e.From.String() (deterministic
		// per-process but order-varying across the many process starts a real
		// deployment sees) still has a chance to show up in one run.
		e := &goimap.Email{From: goimap.EmailAddresses{
			"bob@example.com":  "Bob",
			"eve@evil.example": "Eve",
		}}
		for i := 0; i < 50; i++ {
			if got := singleMailboxSender(e); got != "" {
				t.Fatalf("singleMailboxSender = %q, want empty for a multi-mailbox From", got)
			}
		}
	})
}

// TestOverviewFromEmailSenderBindingAddress is the Overview sibling of
// TestSingleMailboxSender: singleMailboxSender's fix was applied to
// MessageContent.Sender (client-protected read path) but not to
// Overview.Sender, which once fed the server-side signerKeysForSender binding
// for server-protected accounts.
// Overview.Sender itself must keep doing double duty as the displayed inbox
// sender — including for a legitimate multi-mailbox From — so this checks
// Sender is untouched while the new SenderBindingAddress field carries the
// deterministic, fail-closed value instead.
func TestOverviewFromEmailSenderBindingAddress(t *testing.T) {
	t.Run("single mailbox: display and binding agree", func(t *testing.T) {
		e := &goimap.Email{From: goimap.EmailAddresses{"bob@example.com": "Bob"}}
		ov := overviewFromEmail(1, e)
		if ov.Sender != "Bob <bob@example.com>" {
			t.Fatalf("Sender = %q, want %q", ov.Sender, "Bob <bob@example.com>")
		}
		if ov.SenderBindingAddress != "Bob <bob@example.com>" {
			t.Fatalf("SenderBindingAddress = %q, want %q", ov.SenderBindingAddress, "Bob <bob@example.com>")
		}
	})

	t.Run("multi-mailbox: display survives, binding fails closed", func(t *testing.T) {
		e := &goimap.Email{From: goimap.EmailAddresses{
			"bob@example.com":  "Bob",
			"eve@evil.example": "Eve",
		}}
		// The inbox row must still show a sender for this legitimate, if
		// unusual, header: e.From.String(), TrimSpace'd. Run it repeatedly, as
		// the addresses come from a map.
		for i := 0; i < 50; i++ {
			ov := overviewFromEmail(1, e)
			if want := "Bob <bob@example.com>, Eve <eve@evil.example>"; ov.Sender != want {
				t.Fatalf("Sender = %q, want %q", ov.Sender, want)
			}
			if ov.SenderBindingAddress != "" {
				t.Fatalf("SenderBindingAddress = %q, want empty for a multi-mailbox From (fail closed)", ov.SenderBindingAddress)
			}
		}
	})
}

// Every reading of a message gives the same addresses in the same order: the list cache takes
// another text for a change, and then no list is answered with "unchanged".
func TestAddressesKeepTheirOrder(t *testing.T) {
	header := mail.Header{"From": {"a@x.test"}}
	for _, field := range []string{"To", "Cc", "Bcc"} {
		header[field] = []string{`Eve <e@x.test>, "D, D" <d@x.test>, c@x.test, Bob <B@x.test>, a@x.test`}
	}
	const want = `a@x.test, Bob <b@x.test>, c@x.test, "D, D" <d@x.test>, Eve <e@x.test>`
	for range 100 {
		if o := OverviewFromHeaders(1, header); o.SentTo != want || o.CC != want || o.BCC != want {
			t.Fatalf("to %q, cc %q, bcc %q; want %q", o.SentTo, o.CC, o.BCC, want)
		}
	}
}

// Mail on another IMAP server takes its addresses from the ENVELOPE.
func TestFetchedAddressesKeepTheirOrder(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}})
	const people = `(("Eve" NIL "e" "x.test")(NIL NIL "d" "x.test")(NIL NIL "c" "x.test")("Bob" NIL "b" "x.test")(NIL NIL "a" "x.test"))`
	server.mu.Lock()
	server.commandHook = func(tag, command string) (string, bool) {
		ok := tag + " OK done\r\n"
		switch {
		case strings.HasPrefix(command, "UID SEARCH"):
			return "* SEARCH 7\r\n" + ok, true
		case strings.HasPrefix(command, "UID FETCH 7 "):
			return `* 1 FETCH (UID 7 FLAGS () INTERNALDATE "02-Oct-2026 12:00:00 +0000" RFC822.SIZE 300 ENVELOPE ("Fri, 2 Oct 2026 12:00:00 +0000" "s" (("O" NIL "o" "x.test")) NIL NIL ` + people + " " + people + " " + people + ` NIL "<i@x.test>"))` + "\r\n" + ok, true
		}
		return "", false
	}
	server.mu.Unlock()
	client := server.client("INBOX")
	const want = `a@x.test, Bob <b@x.test>, c@x.test, d@x.test, Eve <e@x.test>`
	for range 20 {
		list, err := client.ListOverviews(t.Context(), "INBOX", 10)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		if o := list[0]; o.SentTo != want || o.CC != want || o.BCC != want {
			t.Fatalf("to %q, cc %q, bcc %q; want %q", o.SentTo, o.CC, o.BCC, want)
		}
	}
}

// A sender chooses the name in front of an address. Whatever is in it, the rendered value is one
// quoted name and one address. addressText.test.ts reads the same values.
func TestANameNeverHoldsAnAddressOfItsOwn(t *testing.T) {
	for name, want := range map[string]string{
		`x, evil@planted.test, \`:      `"x, evil@planted.test, \\" <real@x.test>`,
		`x, evil@planted.test, \"`:     `"x, evil@planted.test, \\\"" <real@x.test>`,
		`x", evil@planted.test, "y`:    `"x\", evil@planted.test, \"y" <real@x.test>`,
		`x\", <evil@planted.test>, \\`: `"x\\\", <evil@planted.test>, \\\\" <real@x.test>`,
	} {
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name)
		got := OverviewFromHeaders(1, mail.Header{"From": {`"` + quoted + `" <real@x.test>`}}).Sender
		if got != want {
			t.Errorf("%s: rendered %s, want %s", name, got, want)
		}
		if a, err := mail.ParseAddress(got); err != nil || a.Name != name || a.Address != "real@x.test" {
			t.Errorf("%s: read back as %v, %v", got, a, err)
		}
	}
}
