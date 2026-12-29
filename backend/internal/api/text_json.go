package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"unicode/utf8"
)

// textPiece is how much of a long text writeTextJSON encodes at a time.
const textPiece = 64 << 10

// writeTextJSON is writeJSON for an answer that carries a message's text: a long text at its
// top level is encoded and sent in pieces, so the answer takes no memory beside the text.
func writeTextJSON(w http.ResponseWriter, status int, v map[string]any) {
	long := false
	for _, value := range v {
		text, ok := value.(string)
		long = long || ok && len(text) > textPiece
	}
	if !long {
		writeJSON(w, status, v)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	out, end := io.Writer(w), "}\n"
	if gw, ok := w.(gzipWriter); ok {
		end = "}" // as writeJSON
		gw.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(gw)
		defer func() { _ = zw.Close() }()
		out = zw
	}
	w.WriteHeader(status)
	put := func(b []byte) bool { _, err := out.Write(b); return err == nil }
	next := byte('{')
	for _, key := range slices.Sorted(maps.Keys(v)) {
		name, _ := json.Marshal(key)
		if !put([]byte{next}) || !put(name) || !put([]byte{':'}) {
			return
		}
		next = ','
		text, ok := v[key].(string)
		if !ok {
			value, err := json.Marshal(v[key])
			if err != nil || !put(value) {
				return
			}
			continue
		}
		if !put([]byte{'"'}) {
			return
		}
		for text != "" {
			n := min(textPiece, len(text))
			for i := 0; i < utf8.UTFMax-1 && n < len(text) && !utf8.RuneStart(text[n]); i++ {
				n-- // no character is cut in two
			}
			piece, _ := json.Marshal(text[:n])
			if !put(piece[1 : len(piece)-1]) {
				return
			}
			text = text[n:]
		}
		if !put([]byte{'"'}) {
			return
		}
	}
	put([]byte(end))
}
