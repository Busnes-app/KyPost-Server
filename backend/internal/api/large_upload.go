package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

const (
	sendBusyText = "Mail is busy with other large messages. Nothing was sent or saved, so try again shortly."
	sendDiskText = "The server is low on disk space. Nothing was sent or saved, so try again later."
)

// writeSendBusy answers the ErrOpenBusy of a message that was neither sent nor saved, and says
// whether err was that.
func writeSendBusy(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, imapadapter.ErrOpenBusy) {
		return false
	}
	w.Header().Set("Retry-After", openRetryAfter)
	http.Error(w, sendBusyText, http.StatusServiceUnavailable) // plain: some clients show the body as it is
	return true
}

// takesMail marks a route whose body holds a message, of up to limit bytes. A large one is
// first received into a file, however slow its client is, and read into memory once there is
// room for it and for what is made of it (mailbox.SendingLoaded). A body that declares more
// than the limit is refused before it is read; of another one next sees no more than that.
func (s *Server) takesMail(limit int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > limit {
			http.Error(w, mailTooLarge(limit), http.StatusBadRequest)
			return
		}
		if r.ContentLength >= 0 && r.ContentLength <= mailbox.SmallMessage {
			next(w, r)
			return
		}
		body, size, err := s.receiveMail(r, limit)
		switch {
		case errors.Is(err, fsutil.ErrDriveReserve):
			http.Error(w, sendDiskText, http.StatusInsufficientStorage)
			return
		case errors.Is(err, errMailUpload):
			http.Error(w, "the message was not received completely; nothing was sent or saved", http.StatusBadRequest)
			return
		case err != nil:
			s.logger.Error("a large message could not be received", "error", err.Error())
			http.Error(w, "the message could not be received; nothing was sent or saved, try again later", http.StatusServiceUnavailable)
			return
		}
		defer body.Close()
		ctx, done, err := mailbox.SendingLoaded(r.Context(), size)
		if err != nil {
			writeSendBusy(w, err) // else the client is gone
			return
		}
		defer done()
		r = r.WithContext(ctx)
		r.Body, r.ContentLength = body, size
		next(w, r)
	}
}

var errMailUpload = errors.New("the upload ended early")

// receiveMail streams at most limit bytes of r's body into a file that has no name any more
// and holds only ciphertext, under a key that exists nowhere else. The file is in the folder
// of the imports, whose space it counts against and which a start empties.
func (s *Server) receiveMail(r *http.Request, limit int64) (io.ReadCloser, int64, error) {
	space := &uploadSpace{s: s, every: importReserveEvery, chunked: r.ContentLength < 0}
	defer space.release()
	if !space.chunked {
		if err := space.reserve(r.ContentLength); err != nil {
			return nil, 0, err
		}
	}
	dir := filepath.Join(s.stateDir, importDir, s.instanceID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, 0, err
	}
	f, err := os.CreateTemp(dir, "mail-*")
	if err != nil {
		return nil, 0, err
	}
	space.f = f
	size, stream, err := int64(0), cipher.Stream(nil), os.Remove(f.Name())
	if err == nil {
		size, stream, err = sealUpload(space, io.LimitReader(r.Body, limit))
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{cipher.StreamReader{S: stream, R: f}, f}, size, nil
}

// sealUpload copies from to space, encrypted, and returns what decrypts it from its beginning.
func sealUpload(space *uploadSpace, from io.Reader) (int64, cipher.Stream, error) {
	var key [32]byte
	var iv [aes.BlockSize]byte
	_, _ = rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return 0, nil, err
	}
	in := &uploadReader{r: from}
	n, err := io.Copy(cipher.StreamWriter{S: cipher.NewCTR(block, iv[:]), W: space}, in)
	if in.err != nil {
		err = errMailUpload
	}
	return n, cipher.NewCTR(block, iv[:]), err
}

// uploadReader remembers that it was the client's side that failed.
type uploadReader struct {
	r   io.Reader
	err error
}

func (u *uploadReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if err != nil && err != io.EOF {
		u.err = err
	}
	return n, err
}
