package api

import (
	"compress/gzip"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// largestWrite is a response that notes the largest piece it was given.
type largestWrite struct {
	*httptest.ResponseRecorder
	most int
}

func (w *largestWrite) Write(b []byte) (int, error) {
	w.most = max(w.most, len(b))
	return w.ResponseRecorder.Write(b)
}

// An answer sent in pieces is the same answer, whatever a piece ends with.
func TestTextAnswerInPieces(t *testing.T) {
	texts := map[string]string{
		"short": "hello", "empty": "", "exact": strings.Repeat("a", 2*textPiece),
		"markup": strings.Repeat("<b>&\"\\\u2028x</b>\r\n", textPiece/8), "broken": strings.Repeat("\x80", 3*textPiece+1),
		"mixed": strings.Repeat("a\xff\xe2\x82", textPiece/2),
	}
	for i, r := range []string{"\u00e9", "\u20ac", "\U0001f600"} { // each piece's end falls inside a character
		texts["cut"+r] = strings.Repeat("x", textPiece-i-1) + strings.Repeat(r, textPiece)
	}
	for name, text := range texts {
		answer := map[string]any{"body": text, "bodyMode": "html", "pgpSigned": false, "other": []string{"<a>"}, "z": text}
		write := func(f func(http.ResponseWriter, int, map[string]any), encoding string) (http.Header, string, int) {
			w := &largestWrite{ResponseRecorder: httptest.NewRecorder()}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Accept-Encoding", encoding)
			withGzip(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { f(w, http.StatusAccepted, answer) })).ServeHTTP(w, req)
			var body io.Reader = w.Body
			if w.Header().Get("Content-Encoding") == "gzip" {
				var err error
				if body, err = gzip.NewReader(body); err != nil {
					t.Fatal(name, err)
				}
			}
			got, err := io.ReadAll(body)
			if err != nil || w.Code != http.StatusAccepted {
				t.Fatal(name, w.Code, err)
			}
			return w.Header(), strings.TrimSpace(string(got)), w.most
		}
		for _, encoding := range []string{"", "gzip"} {
			whole, want, _ := write(func(w http.ResponseWriter, status int, v map[string]any) { writeJSON(w, status, v) }, encoding)
			header, got, most := write(writeTextJSON, encoding)
			if got != want || !maps.EqualFunc(header, whole, func(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }) {
				t.Errorf("%s, %q: %d bytes of %d, headers %v, want %v", name, encoding, len(got), len(want), header, whole)
			}
			if most > 6*textPiece {
				t.Errorf("%s, %q: a piece of %d bytes", name, encoding, most)
			}
		}
	}
}
