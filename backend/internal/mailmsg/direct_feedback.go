package mailmsg

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// DirectDeliveryID is stable across retries, separate for each immutable mailbox,
// job and recipient slot. The native relay key never appears in the wire token.
func DirectDeliveryID(key []byte, source, job string, sequence int) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "kypost:direct-feedback:v1\x00%s\x00%s\x00%d", source, job, sequence)
	return hex.EncodeToString(mac.Sum(nil)[:24])
}

func stampDirectID(raw []byte, id string) ([]byte, error) {
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return nil, ErrDomainRelay
	}
	out := []byte("X-KyPost-Delivery-ID: " + id + "\r\n")
	drop := false
	for line := range bytes.SplitSeq(head, []byte("\r\n")) {
		if len(line) == 0 || line[0] != ' ' && line[0] != '\t' {
			name, _, _ := strings.Cut(string(line), ":")
			drop = strings.EqualFold(strings.TrimSpace(name), "X-KyPost-Delivery-ID")
		}
		if !drop {
			out = append(append(out, line...), '\r', '\n')
		}
	}
	return append(append(out, '\r', '\n'), body...), nil
}
