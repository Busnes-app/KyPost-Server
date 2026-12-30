package vol

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

// What a read of an object waits for.
const (
	phaseConnect   = "connect"
	phaseFirstByte = "first_byte"
	phaseBody      = "body"
	phaseRefused   = "error_answer" // the bucket answered with a status other than 200
	phaseKey       = "key"          // not the bucket: the organisation's data key
)

// readProgress is how far one try of ReadBody came, for the log. NoteProgress fills it.
type readProgress struct {
	mu        sync.Mutex // an httptrace hook may run on another goroutine
	phase     string
	status    int
	requestID string
}

type progressKey struct{}

func (p *readProgress) at(phase string) {
	if p != nil {
		p.mu.Lock()
		p.phase = phase
		p.mu.Unlock()
	}
}

func progress(ctx context.Context) *readProgress {
	p, _ := ctx.Value(progressKey{}).(*readProgress)
	return p
}

type noteProgress struct{ next http.RoundTripper }

// NoteProgress wraps the bucket's transport, so that a body the bucket did not give can be
// logged with the phase it stopped in, the status and the bucket's request ID.
func NoteProgress(next http.RoundTripper) http.RoundTripper { return noteProgress{next} }

func (n noteProgress) RoundTrip(r *http.Request) (*http.Response, error) {
	p := progress(r.Context())
	if p == nil {
		return n.next.RoundTrip(r)
	}
	p.mu.Lock()
	p.phase, p.status, p.requestID = phaseConnect, 0, "" // the client may ask again within a try
	p.mu.Unlock()
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { p.at(phaseFirstByte) },
	}))
	resp, err := n.next.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase, p.status, p.requestID = phaseBody, resp.StatusCode, plainID(resp.Header.Get("X-Amz-Request-Id"))
	if resp.StatusCode != http.StatusOK {
		p.phase = phaseRefused
	}
	return resp, nil
}

// plainID is a request ID fit for the log: the bucket chooses it, so only letters, digits and
// "-_." of it, 64 at most.
func plainID(id string) string {
	id = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune("-_.", r) {
			return r
		}
		return -1
	}, id)
	return id[:min(len(id), 64)]
}

// silentEvery is how often a body the bucket did not give is logged, for the whole process.
const silentEvery = 10 * time.Second

var silent struct {
	sync.Mutex
	last    time.Time
	skipped int
}

// logSilent logs one body that no try got, or counts it for the next line. It names no object,
// path, person or organisation.
func logSilent(p *readProgress, tries int, took time.Duration) {
	silent.Lock()
	now := time.Now()
	if !silent.last.IsZero() && now.Sub(silent.last) < silentEvery {
		silent.skipped++
		silent.Unlock()
		return
	}
	skipped := silent.skipped
	silent.last, silent.skipped = now, 0
	silent.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	slog.Warn("object storage did not give a message body", "phase", p.phase, "status", p.status,
		"duration_ms", took.Milliseconds(), "attempts", tries, "storage_request_id", p.requestID, "skipped", skipped)
}
