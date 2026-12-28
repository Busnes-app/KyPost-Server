package mailmsg

import (
	"bufio"
	"errors"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"testing"
)

// scriptedSMTP answers one MAIL/RCPT/DATA transaction with dataReply after the body.
func scriptedSMTP(t *testing.T, dataReply string) *smtp.Client {
	t.Helper()
	return refusingSMTP(t, "", "", dataReply)
}

// refusingSMTP answers the commands that begin with refuse with refusal.
func refusingSMTP(t *testing.T, refuse, refusal, dataReply string) *smtp.Client {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	go func() {
		r, w := bufio.NewReader(server), bufio.NewWriter(server)
		say := func(s string) { _, _ = w.WriteString(s + "\r\n"); _ = w.Flush() }
		say("220 relay.test ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case refuse != "" && strings.HasPrefix(cmd, refuse):
				say(refusal)
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				say("250 relay.test")
			case cmd == "DATA":
				say("354 go ahead")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
				}
				if dataReply == "" {
					_ = server.Close() // the answer is lost
					return
				}
				say(dataReply)
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	c, err := smtp.NewClient(client, "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWriteSMTPMessageReplyReadsSESMessageID(t *testing.T) {
	msg := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: x\r\n\r\nbody\r\n")
	for reply, want := range map[string]string{
		"250 Ok 0107018c2f6a7b8c-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d-000000": "0107018c2f6a7b8c-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d-000000",
		"250 2.0.0 Ok: queued as 4ABCDEF":                                     "", // too short to be an SES ID
		"250 Ok <bad;id>":                                                     "",
		"250 Ok":                                                              "",
	} {
		id, err := writeSMTPMessageReply(scriptedSMTP(t, reply), "a@example.test", []string{"b@example.test"}, msg)
		if err != nil || id != want {
			t.Fatalf("%q: id %q, err %v; want %q", reply, id, err, want)
		}
	}
	var refused *textproto.Error
	if _, err := writeSMTPMessageReply(scriptedSMTP(t, "554 Message rejected"), "a@example.test", []string{"b@example.test"}, msg); !errors.As(err, &refused) || refused.Code != 554 {
		t.Fatalf("refusal: %v", err)
	}
	if _, err := writeSMTPMessageReply(scriptedSMTP(t, ""), "a@example.test", []string{"b@example.test"}, msg); !errors.Is(err, ErrSMTPAcceptanceUncertain) {
		t.Fatalf("lost answer: %v", err)
	}
}

// Only a refusal of MAIL FROM is ErrSMTPSenderRefused, with the server's answer kept.
func TestSMTPSenderRefused(t *testing.T) {
	msg := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: x\r\n\r\nbody\r\n")
	const refusal = "450 4.7.1 not listed"
	for name, tc := range map[string]struct {
		refuse, data string
		sender       bool
	}{
		"MAIL FROM":      {"MAIL FROM", "250 ok", true},
		"RCPT TO":        {"RCPT TO", "250 ok", false},
		"DATA":           {"DATA", "250 ok", false},
		"after the data": {"", refusal, false},
	} {
		_, err := writeSMTPMessageReply(refusingSMTP(t, tc.refuse, refusal, tc.data), "a@example.test", []string{"b@example.test"}, msg)
		var reply *textproto.Error
		if !errors.As(err, &reply) || reply.Code != 450 || errors.Is(domainRelaySubmissionError{err}, ErrSMTPSenderRefused) != tc.sender {
			t.Errorf("%s: %v", name, err)
		}
		if tc.sender && err.Error() != reply.Error() {
			t.Errorf("the text changed to %q", err)
		}
	}
}
