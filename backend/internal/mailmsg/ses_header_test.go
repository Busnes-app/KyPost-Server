package mailmsg

import "testing"

func TestStampSESConfigSetReplacesSenderHeaders(t *testing.T) {
	in := "From: a@zentrimail.com\nX-SES-CONFIGURATION-SET: other-cell\nx-ses-message-tags: a=b,\n c=d\nSubject: hi\n\nX-SES-CONFIGURATION-SET: body text stays\n"
	got, err := StampSESConfigSet([]byte(in), "cell-a")
	if err != nil {
		t.Fatal(err)
	}
	want := "X-SES-CONFIGURATION-SET: cell-a\r\nFrom: a@zentrimail.com\r\nSubject: hi\r\n\r\nX-SES-CONFIGURATION-SET: body text stays\r\n"
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if _, err := StampSESConfigSet([]byte("a\x00"), "cell-a"); err == nil {
		t.Fatal("NUL accepted")
	}
}
