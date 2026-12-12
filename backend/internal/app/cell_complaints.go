package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/ky-primitives/pqtls"
	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const complaintPath = "/internal/cell-complaints"

type complaintTransport struct {
	store *state.Store
	cert  tls.Certificate
}

var errPeer = errors.New("cell complaint peer unavailable")

func (t complaintTransport) peer(ctx context.Context, cs tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", errPeer
	}
	cert := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errPeer
	}
	cell, err := t.store.ComplaintPeer(ctx, spkiPin(cert.RawSubjectPublicKeyInfo))
	if _, ok := tenancy.RelayCell(cell); err != nil || !ok {
		return "", errPeer
	}
	return cell, nil
}

func (t complaintTransport) serverTLS() *tls.Config {
	return pqtls.HybridOnly(&tls.Config{
		Certificates: []tls.Certificate{t.cert}, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := t.peer(ctx, cs)
			return err
		},
	})
}

func (t complaintTransport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != complaintPath || r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cell, err := t.peer(ctx, *r.TLS)
	if err != nil {
		w.WriteHeader(403)
		return
	}
	var c state.Complaint
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	if err = t.store.ReceiveComplaint(ctx, cell, c); err != nil {
		if errors.Is(err, state.ErrDirectFeedback) {
			w.WriteHeader(422)
		} else {
			w.WriteHeader(503)
		}
		return
	}
	w.WriteHeader(204)
}

func (t complaintTransport) send(ctx context.Context, dest string, c state.Complaint) state.ComplaintOutcome {
	if _, ok := tenancy.RelayCell(dest); !ok {
		return state.ComplaintPermanent
	}
	addr, err := t.store.ComplaintEndpoint(ctx, dest)
	if _, ok := privateAddress(addr); err != nil || !ok {
		return state.ComplaintTransient
	}
	tlsCfg := pinVerifiedClientTLS(t.cert, nil)
	tlsCfg.SessionTicketsDisabled = true
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		peer, err := t.peer(ctx, cs)
		if err != nil || peer != dest {
			return errPeer
		}
		return nil
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: tlsCfg}
	b, err := json.Marshal(c)
	if err != nil {
		return state.ComplaintPermanent
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+complaintPath, bytes.NewReader(b))
	if err != nil {
		return state.ComplaintTransient
	}
	req.Header.Set("Content-Type", "application/json")
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) || ctx.Err() != nil {
		return state.ComplaintTransient
	}
	// RoundTrip sends once. No redirects, proxy, connection reuse or fallback.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return state.ComplaintTransient
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return state.ComplaintSuccess
	case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return state.ComplaintTransient
	default:
		return state.ComplaintPermanent
	}
}

func startComplaints(d runDeps, s *api.Server) (func(), error) {
	addr := os.Getenv("KYPOST_COMPLAINT_LISTEN")
	if addr == "" {
		return func() {}, nil
	}
	if _, ok := privateAddress(addr); !ok || d.tenancy == nil || !config.HostedBuild || len(d.cells) != 1 {
		return nil, errors.New("complaints require one hosted cell and a private IP:port")
	}
	dir := filepath.Join(config.SecretDir(), "complaints")
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "complaint.pem"), filepath.Join(dir, "complaint.key"))
	if err != nil {
		return nil, errors.New("provision the dedicated complaint TLS certificate and key")
	}
	t := complaintTransport{d.store, cert}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: t, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	s.SetComplaintSender(t.send)
	go func() {
		if err := srv.Serve(tls.NewListener(ln, t.serverTLS())); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("cell complaint listener stopped")
		}
	}()
	return func() { _ = srv.Close() }, nil
}
