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
