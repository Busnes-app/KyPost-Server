package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const feedbackDomainSuffix = ".fb.krotrimail.com"

func feedbackCell(domain string) string {
	cell, ok := strings.CutSuffix(domain, feedbackDomainSuffix)
	if _, configured := tenancy.RelayCell(cell); ok && configured {
		return cell
	}
	return ""
}

func (r *receivingRuntime) receiptProvenance(ctx context.Context, raw []byte, auth ingress.Authentication, peer string) receipt.Payload {
	sender, _ := auth.Identity()
	p := receipt.Payload{Sender: sender, SPFPass: auth.SPF, DKIMDomains: receipt.NormalizeDomains(auth.DKIM)}
	if ip, err := netip.ParseAddr(peer); err == nil && ip.Zone() == "" {
		p.IP = ip.Unmap()
		p.IPSource = receipt.LocalObserved
		if r.tenancy != nil {
			p.IPSource = receipt.MXAsserted
		}
	}
	lookup := r.hostedLookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	did, domain := imap.DKIMVerifiedHeader(raw, "x-kypost-delivery-id", func(d string) bool { return feedbackCell(d) != "" }, func(name string) ([]string, error) {
		return lookup(lookupCtx, name)
	})
	if receipt.ValidDeliveryID(did) {
		p.SourceCell, p.DeliveryID = feedbackCell(domain), did
		p.DKIMDomains = receipt.NormalizeDomains(append(p.DKIMDomains, domain))
	}
	return p
}

func (r *receivingRuntime) stampCopies(ctx context.Context, d ingress.Delivery, clean []byte, current map[string]sso.NativeAssignment, p receipt.Payload) (map[string]string, error) {
	signer, cell := r.receiptSigner, r.receiptCell
	if signer == nil {
		if config.HostedBuild {
			return nil, errors.New("hosted receiving has no receipt signer")
		}
		signer = receipt.Local(filepath.Join(r.stateDir, "receiving", "receipt-signer"))
		cell = "install"
	}
	p.Digest, p.Length = sha256.Sum256(clean), uint64(len(clean))
	payloads := make([]receipt.Payload, 0, len(current))
	seen := make(map[string]bool, len(current))
	// Bindings are in frozen address order. Aliases to one mailbox share
	// a copy, so its first frozen recipient defines that copy's receipt.
	for _, b := range d.Bindings {
		a, ok := current[b.Mailbox]
		if !ok || seen[b.Mailbox] {
			continue
		}
		seen[b.Mailbox] = true
		p.Binding = receipt.Binding{Cell: cell, OwnerID: a.UserID(), MailboxID: b.Mailbox, CopyID: receipt.CopyID(d.Gateway, d.ID, b.Mailbox)}
		p.Recipient, p.Generation = sso.VisibleAddress(b.Address), b.Generation
		payloads = append(payloads, p)
	}
	headers, err := signer.Stamp(ctx, payloads)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(headers))
	for i, h := range headers {
		out[payloads[i].MailboxID] = h
	}
	return out, nil
}

func hostedReceiptCell() (string, error) {
	regions, err := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil {
		return "", err
	}
	if len(regions) == 1 {
		if code, ok := tenancy.RelayCode(regions[0]); ok {
			return code, nil
		}
	}
	return "", errors.New("hosted receipt signing requires KY_CELLS to name one configured receiving cell")
}

func (r *receivingRuntime) startReceiptSigner(ctx context.Context) (func(), error) {
	// Only real hosted builds require dedicated signing storage. The
	// end-to-end test build can use the single-install receipt signer.
	url := os.Getenv(receipt.SignerDatabaseEnv)
	if !config.HostedBuild && url == "" {
		return func() {}, nil
	}
	cell, err := hostedReceiptCell()
	if err != nil {
		return nil, err
	}
	s, err := receipt.OpenSigner(url, receipt.SignerDir)
	if err != nil {
		return nil, err
	}
	api, err := dbbackend.Pool("", true)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	open, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = s.CheckAPIView(open, api)
	cancel()
	_ = api.Close()
	if err != nil {
		_ = s.Close()
		return nil, errors.New("hosted receipt signer startup failed; check both database roles and the key volume")
	}
	r.receiptSigner, r.receiptCell = s, cell
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(receipt.HeartbeatInterval)
		defer tick.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-tick.C:
				heartbeat, cancel := context.WithTimeout(run, 5*time.Second)
				if err := s.Heartbeat(heartbeat); err != nil && run.Err() == nil {
					slog.Warn("receipt signer heartbeat failed")
				}
				cancel()
				maintain, cancel := context.WithTimeout(run, 5*time.Second)
				if err := s.Maintain(maintain); err != nil && run.Err() == nil {
					if errors.Is(err, receipt.ErrSeedCleanupPending) {
						slog.Warn("receipt signer seed destruction pending; check the signer volume and database")
					} else {
						slog.Warn("receipt key maintenance deferred")
					}
				}
				cancel()
			}
		}
	}()
	return func() {
		stop()
		<-done
		_ = s.Close()
	}, nil
}

func checkHostedReceiptAPI(ctx context.Context) error {
	if os.Getenv(receipt.SignerDatabaseEnv) != "" {
		return errors.New("hosted API must not receive the receipt signer database credential")
	}
	db, err := dbbackend.Pool("", true)
	if err != nil {
		return err
	}
	defer db.Close()
	return receipt.CheckAPI(ctx, db)
}

func runReceiptKeys(args []string) error {
	if len(args) != 2 && len(args) != 3 || len(args) == 2 && args[0] != "rotate" ||
		len(args) == 3 && args[0] != "init" && args[0] != "revoke" || args[1] != "--confirm" {
		return errors.New("usage: receiving receipt-keys init --confirm <api-db-role> | rotate --confirm | revoke --confirm <kid>")
	}
	if _, err := hostedReceiptCell(); err != nil {
		return err
	}
	s, err := receipt.OpenSigner(os.Getenv(receipt.SignerDatabaseEnv), receipt.SignerDir)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch args[0] {
	case "init":
		err = s.Install(ctx, args[2])
	case "rotate":
		err = s.Rotate(ctx)
	case "revoke":
		err = s.Revoke(ctx, args[2])
	}
	if err != nil {
		return errors.New("receipt key operation failed; check the dedicated role, key volume, and pending rotations")
	}
	return nil
}
