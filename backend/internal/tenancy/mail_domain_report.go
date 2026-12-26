package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// The mail status report, version 2 (KyIdentity docs/SUITE-DIRECTORY.md). It is what the
// holder's page shows. It holds public keys only, and nothing here reads an answer from it.

type mailStatus struct {
	Version    int            `json:"version"`
	Revision   int64          `json:"binding_revision"`
	Seq        int64          `json:"report_seq"`
	Generation int64          `json:"key_generation"`
	CheckedAt  int64          `json:"checked_at"`
	Signing    string         `json:"signing"`
	Receiving  bool           `json:"receiving_ready"`
	Records    []domainRecord `json:"records"`
}

type domainRecord struct {
	Selector   string  `json:"selector"`
	State      string  `json:"state"`
	Generation int64   `json:"key_generation"`
	Name       string  `json:"record_name"`
	Type       string  `json:"record_type"`
	Value      string  `json:"record_value"`
	PublicKey  *string `json:"public_key"`
	Delegation string  `json:"delegation_check"`
	Key        string  `json:"key_check"`
	CheckedAt  int64   `json:"checked_at"`
	CreatedAt  int64   `json:"created_at,omitempty"`
	Activated  int64   `json:"activated_at,omitempty"`
	KeepUntil  int64   `json:"keep_published_until,omitempty"`
	NotBefore  int64   `json:"switch_not_before,omitempty"`
}

const maxReportSeq = 1<<53 - 1

// holdLost is only this report's word for key rows that are gone; it is never stored.
const holdLost = "lost"

// report sends what the store holds of a binding now. opened are its keys by generation.
func (k DomainKeeper) report(ctx context.Context, id string, opened map[int64]mailmsg.DKIMKey) error {
	feed, err := newSuiteFeed(k.Dir)
	if err != nil {
		return err
	}
	for range 2 {
		// The number is taken before the rows are read, so a higher one never says less.
		var seq int64
		if err := k.DB.QueryRowContext(ctx, `UPDATE mail_domain_labels SET report_seq = report_seq + 1 WHERE binding_id = ? RETURNING report_seq`, id).Scan(&seq); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errBindingMoved
			}
			return err
		}
		rows, err := k.labels(ctx, `WHERE d.id = ? AND d.state IN ('verified','lapsed')`, id)
		if err != nil || len(rows) == 0 {
			return err
		}
		l := rows[0]
		keys, err := k.keys(ctx, l)
		if errors.Is(err, errKeysLost) { // or never here: a label taken over from KyIdentity
			keys = nil
			for _, s := range domainSelectors {
				keys = append(keys, domainKey{selector: s, state: mailmsg.DKIMRemovable, delegation: checkNone})
			}
			if l.held == "" {
				l.held = holdLost
			}
		} else if err != nil {
			return err
		}
		if l.suffix == "" {
			l.suffix = k.Suffix // what a reset makes it
		} else if l.suffix != k.Suffix {
			return errSuffix
		}
		body, err := k.mailStatus(l, keys, opened, seq)
		if err != nil {
			return err
		}
		in, err := json.Marshal(body)
		if err != nil {
			return err
		}
		status, raw, err := feed.do(ctx, http.MethodPut, "mail status", nil, in, "api", "suite", "v1", "org-domains", id, "mail-status")
		if err != nil {
			return err
		}
		var refusal struct {
			Error string `json:"error"`
			Seq   int64  `json:"report_seq"`
		}
		_ = json.Unmarshal(raw, &refusal) // a proxy's page has no code
		switch {
		case status == http.StatusNoContent:
			return nil
		case status == http.StatusNotFound, status == http.StatusConflict && refusal.Error != "stale_report":
			return errBindingMoved // the next read of the feed brings what changed
		case status != http.StatusConflict:
			return fmt.Errorf("KyIdentity refused the report with status %d", status)
		case refusal.Seq < seq || refusal.Seq >= maxReportSeq:
			return errors.New("KyIdentity refused the report's number and named none to continue from")
		}
		// This store is older than the last report: it came from a backup.
		if _, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET report_seq = ? WHERE binding_id = ? AND report_seq < ?`, refusal.Seq, id, refusal.Seq); err != nil {
			return err
		}
	}
	return errors.New("KyIdentity refused the report's number twice")
}

func (k DomainKeeper) mailStatus(l domainLabel, keys []domainKey, opened map[int64]mailmsg.DKIMKey, seq int64) (mailStatus, error) {
	now := k.Now().Unix()
	m := mailStatus{Version: 2, Revision: l.Revision, Seq: seq, CheckedAt: now, Signing: k.signing(l, keys, opened),
		Receiving: l.State == DomainVerified || now-l.LapsedAt <= int64(LapsedReceives/time.Second)}
	for _, d := range keys {
		r := domainRecord{Selector: d.selector, State: d.state, Generation: d.generation, Name: d.selector + "._domainkey." + l.Domain, Type: "CNAME",
			Value: l.target(d.selector), Delegation: d.delegation, Key: d.keyCheck, CheckedAt: d.checked, CreatedAt: d.created, Activated: d.activated, KeepUntil: d.keep}
		if r.CheckedAt == 0 {
			r.CheckedAt = now // of not_checked
		}
		switch d.state {
		case mailmsg.DKIMRemovable:
			r.Key = checkStandby // the only word KyIdentity takes for a slot without a key
		case mailmsg.DKIMActive:
			m.Generation = d.generation
		case mailmsg.DKIMNext:
			r.NotBefore = d.ready
		}
		if private, ok := opened[d.generation]; ok && d.state != mailmsg.DKIMRemovable {
			public, err := private.PublicRecord()
			if err != nil {
				return mailStatus{}, err
			}
			r.PublicKey = &public
		} else if r.Key == checkOK {
			r.Key = checkNone // a key is shown right only together with itself
		}
		m.Records = append(m.Records, r)
	}
	return m, nil
}

func (k DomainKeeper) signing(l domainLabel, keys []domainKey, opened map[int64]mailmsg.DKIMKey) string {
	active := slot(keys, mailmsg.DKIMActive)
	switch {
	case l.held == holdLost:
		return "key_unavailable"
	case l.held != "":
		return "held"
	case active == nil:
		return "preparing"
	}
	if _, ok := opened[active.generation]; !ok {
		return "key_unavailable"
	}
	switch {
	case active.published == 0:
		return "preparing"
	case l.State == DomainVerified && k.fresh(l.proofOK) && active.ready != 0 && k.Now().Unix() >= active.ready && active.keyCheck == checkOK && k.fresh(active.okAt) && k.delegated(keys):
		return "ready"
	}
	return "awaiting_dns"
}
