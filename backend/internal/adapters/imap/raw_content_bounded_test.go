package imap

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseRawContentBoundedEnforcesRawHeaderAndPartLimits(t *testing.T) {
	t.Run("raw-size-limit", func(t *testing.T) {
		const maxRaw = 4096
		hdr := "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: ok\r\n\r\n"
		atCap := []byte(hdr + strings.Repeat("a", maxRaw-len(hdr)))
		if len(atCap) != maxRaw {
			t.Fatalf("len(atCap)=%d, want %d", len(atCap), maxRaw)
		}
		if _, err := ParseRawContentBounded(atCap, maxRaw, 1024, 16); err != nil {
			t.Fatalf("message at exact raw limit failed: %v", err)
		}

		// Even garbage bytes over maxRaw must return ErrInlineParseLimit before
		// mail.ReadMessage or enmime ever sees them.
		overCap := []byte(strings.Repeat("x", maxRaw+1))
		if _, err := ParseRawContentBounded(overCap, maxRaw, 1024, 16); !errors.Is(err, ErrInlineParseLimit) {
			t.Fatalf("over raw limit err = %v; want ErrInlineParseLimit", err)
		}
	})

	t.Run("header-size-limit", func(t *testing.T) {
		const maxHdr = 1024
		base := "From: alice@example.test\r\nTo: bob@example.test\r\nX-Pad: "
		atCapHdr := base + strings.Repeat("h", maxHdr-len(base)-2) + "\r\n"
		if len(atCapHdr) != maxHdr {
			t.Fatalf("len(atCapHdr)=%d, want %d", len(atCapHdr), maxHdr)
		}
		atCap := []byte(atCapHdr + "\r\nbody\r\n")
		if _, err := ParseRawContentBounded(atCap, 8192, maxHdr, 16); err != nil {
			t.Fatalf("header at exact limit failed: %v", err)
		}

		overCapHdr := base + strings.Repeat("h", maxHdr-len(base)-1) + "\r\n"
		overCap := []byte(overCapHdr + "\r\nbody\r\n")
		if _, err := ParseRawContentBounded(overCap, 8192, maxHdr, 16); !errors.Is(err, ErrInlineParseLimit) {
			t.Fatalf("over header limit err = %v; want ErrInlineParseLimit", err)
		}

		noTerminator := []byte(strings.Repeat("X", maxHdr+200))
		if _, err := ParseRawContentBounded(noTerminator, 8192, maxHdr, 16); !errors.Is(err, ErrInlineParseLimit) {
			t.Fatalf("unterminated oversized header err = %v; want ErrInlineParseLimit", err)
		}
	})

	t.Run("mime-part-limit", func(t *testing.T) {
		buildMultipart := func(parts int) []byte {
			var b strings.Builder
			b.WriteString("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: parts\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n")
			for i := range parts {
				fmt.Fprintf(&b, "--bnd\r\nContent-Type: text/plain\r\n\r\np%d\r\n", i)
			}
			b.WriteString("--bnd--\r\n")
			return []byte(b.String())
		}

		if _, err := ParseRawContentBounded(buildMultipart(8), 64<<10, 4096, 8); err != nil {
			t.Fatalf("message at exact MIME part limit failed: %v", err)
		}
		if _, err := ParseRawContentBounded(buildMultipart(9), 64<<10, 4096, 8); !errors.Is(err, ErrInlineParseLimit) {
			t.Fatalf("message over MIME part limit err = %v; want ErrInlineParseLimit", err)
		}
	})
}
