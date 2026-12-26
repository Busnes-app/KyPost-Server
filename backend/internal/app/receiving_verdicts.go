package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func (r *receivingRuntime) openHostedSorter() error {
	cfg, err := config.Load(filepath.Join(r.configDir, "config.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.Default()
	} else if err != nil {
		return err
	}
	log, err := logging.New()
	if err != nil {
		return err
	}
	noAI, err := config.AISortingDisabled()
	if err != nil {
		return err
	}
	client := newClassifierClient(cfg)
	client.DisableProxy()
	p, err := processor.New(cfg, log, r.state, r.accounts, r.stateDir, r.configDir, nil, client, nil)
	if err != nil {
		return err
	}
	if noAI {
		p.DisableAISorting()
	} else if err := configureSorter(log, p); err != nil {
		p.Stop()
		return err
	}
	p.SetOrgGate(&tenancy.Gate{DB: r.tenancy})
	r.hostedPoller = p
	return nil
}

// Sorting and DNS run outside the authority/quota fences. Only a verdict for the
// same frozen owner can be committed with its ciphertext.
func (r *receivingRuntime) hostedVerdicts(ctx context.Context, d ingress.Delivery, raw []byte, scan ingress.ScanVerdict) (map[mailbox.Owner]mailbox.Verdict, error) {
	if r.tenancy == nil || r.hostedPoller == nil || d.State != "staged" || scan == ingress.ScanSuspect {
		return nil, nil
	}
	byOwner := map[mailbox.Owner][]string{}
	for _, b := range d.Bindings {
		o := mailbox.Owner{Issuer: b.Issuer, Subject: b.Subject, Mailbox: b.Mailbox}
		byOwner[o] = append(byOwner[o], sso.VisibleAddress(b.Address))
	}
	out := map[mailbox.Owner]mailbox.Verdict{}
	optional, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for owner, addresses := range byOwner {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v, ok, err := r.hostedPoller.SortHostedIncoming(ctx, optional, owner, raw, d.Sender, addresses, r.hostedLookupTXT)
		if err != nil {
			return nil, err
		}
		if ok {
			out[owner] = v
		}
	}
	return out, ctx.Err()
}
