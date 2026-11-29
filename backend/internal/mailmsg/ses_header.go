package mailmsg

import (
	"bytes"
	"strings"
)

// StampSESConfigSet returns msg with every X-SES-* header removed and
// "X-SES-CONFIGURATION-SET: set" first, so SES publishes the message's
// bounces and complaints to this cell's configuration set (and topic) and a
// sender cannot name another. SES removes the header before delivery.
func StampSESConfigSet(msg []byte, set string) ([]byte, error) {
	msg, err := NormalizeSMTPMessage(msg)
	if err != nil {
		return nil, err
	}
	head, body, split := bytes.Cut(msg, []byte("\r\n\r\n"))
	out := []byte("X-SES-CONFIGURATION-SET: " + set + "\r\n")
	drop := false
	for line := range bytes.SplitSeq(head, []byte("\r\n")) {
		if len(line) == 0 || line[0] != ' ' && line[0] != '\t' {
			drop = strings.HasPrefix(strings.ToLower(string(line)), "x-ses-")
		}
		if !drop {
			out = append(append(out, line...), '\r', '\n')
		}
	}
	if split {
		out = append(append(out, '\r', '\n'), body...)
	}
	return out, nil
}
