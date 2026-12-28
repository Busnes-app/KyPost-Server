package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The outbound mail gateway passes on mail from customers' domains only if this list names them
// (docs/RECEIVING_SETUP.md, "The sending gateway's list"). It reads the list over the receiving
// tier's transport with a key of its own (config.SendingGatewayPins).

const (
	sendingDomainsCommand = "sending-domains"
	sendingDomainsBytes   = 1 << 20
)

// sendingDomains is the list. Generation rises with every read of KyIdentity's feed; one lower
// than the last, as after a restore, tells the gateway to keep what it has.
type sendingDomains struct {
	Generation int64    `json:"generation"`
	Domains    []string `json:"domains"`
}

// sendingDomainsReply refuses rather than answers with a list that may be wrong: a refusal
// changes nothing on the gateway, an empty list removes every domain there.
func (r *receivingRuntime) sendingDomainsReply(ctx context.Context) (byte, []byte) {
	reply, err := r.sendingDomains(ctx)
	if err != nil {
		slog.Warn("sending domains", "actor", "sending-gateway", "task_id", "native-receiving", "action", sendingDomainsCommand, "result", "refused", "error", err.Error())
		return 1, nil
	}
	return 0, reply
}

func (r *receivingRuntime) sendingDomains(ctx context.Context) ([]byte, error) {
	if r.customDomains == nil {
		return nil, errors.New("customers' mail domains are off")
	}
	domains, polled, err := tenancy.SendingDomains(ctx, r.customDomains.db)
	if err != nil {
		return nil, errors.New("the store of mail domains is unavailable")
	}
	// A stamp from a wrong clock would make every later list look old to the gateway.
	if polled.IsZero() || polled.After(r.customDomains.now().Add(tenancy.MailDomainClockSkew)) {
		return nil, errors.New("the list of mail domains was never read, or by a wrong clock")
	}
	reply, err := json.Marshal(sendingDomains{Generation: polled.Unix(), Domains: domains})
	if err != nil || len(reply) > sendingDomainsBytes {
		return nil, errors.New("the list of mail domains is too long")
	}
	return reply, nil
}

// runSendingDomains prints the list on the gateway's host, which like an MX host has only a key
// and KYPOST_RECEIVING_REMOTE. It prints nothing unless the whole answer is valid.
func runSendingDomains(output io.Writer) error {
	remote, err := loadReceivingRemote()
	if err != nil {
		return err
	}
	if remote == nil {
		return errors.New("receiving sending-domains needs KYPOST_RECEIVING_REMOTE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code, raw, err := remote.call(ctx, []string{sendingDomainsCommand}, nil)
	if err != nil {
		return err
	}
	if code != 0 {
		return errors.New("the server refused the list of sending domains")
	}
	var list sendingDomains
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&list) != nil || list.Generation < 1 || list.Domains == nil {
		return errors.New("the server sent an invalid list of sending domains")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("the server sent an invalid list of sending domains")
	}
	for i, d := range list.Domains {
		if checkReceivingHost(d) != nil || i > 0 && d <= list.Domains[i-1] {
			return errors.New("the server sent an invalid list of sending domains")
		}
	}
	return json.NewEncoder(output).Encode(list)
}
