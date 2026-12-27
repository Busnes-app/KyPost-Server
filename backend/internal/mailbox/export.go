package mailbox

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ExportMessage is one stored message as an export writes it: the exact raw
// bytes plus the envelope sender (empty when no delivery receipt holds one),
// the stored date and the SHA-256 of the message as it came, which the raw bytes
// no longer have once this server encrypted them.
type ExportMessage struct {
	ID     int64
	Folder string
	Sender string
	At     time.Time
	Digest string
	Raw    []byte
}

const exportPage = 200

// ExportFolders resolves an export's folders: every folder for "", else the
// one named folder, which must exist.
func (c *Client) ExportFolders(ctx context.Context, folder string) ([]string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	all, err := c.store.Folders(ctx)
	if err != nil || folder == "" {
		return all, err
	}
	if folder, err = normalizeFolder(folder); err != nil {
		return nil, err
	}
	for _, name := range all {
		if name == folder {
			return []string{folder}, nil
		}
	}
	return nil, ErrNotFound
}

// ExportCount is the number of live messages in folders now; moves during the
// export can change what is written.
func (c *Client) ExportCount(ctx context.Context, folders []string) (int, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return 0, err
	}
	total := 0
	for _, folder := range folders {
		if c.store.shared != nil {
			return c.store.exportCountShared(ctx, folders)
		}
		var n int
		if err := c.store.db.QueryRowContext(ctx, "SELECT count(*) FROM messages WHERE folder=? AND raw IS NOT NULL", folder).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// ExportLeft is how many live messages with an ID above after each folder holds now; only
// folder, unless it is "".
func (c *Client) ExportLeft(ctx context.Context, folder string, after int64) (map[string]int, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	if c.store.shared != nil {
		return c.store.exportLeftShared(ctx, folder, after)
	}
	rows, err := c.store.db.QueryContext(ctx, "SELECT folder, count(*) FROM messages WHERE id>? AND raw IS NOT NULL AND (?='' OR folder=?) GROUP BY folder", after, folder, folder)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	left := map[string]int{}
	for rows.Next() {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		left[name] = n
	}
	return left, rows.Err()
}

// Export calls fn for every live message in folders, oldest first, holding
// one message in memory at a time. A message moved or deleted mid-export is
// skipped. Admission is rechecked on every page.
func (c *Client) Export(ctx context.Context, folders []string, fn func(ExportMessage) error) error {
	for _, folder := range folders {
		if err := c.ExportAfter(ctx, folder, 0, fn); err != nil {
			return err
		}
	}
	return nil
}

// ExportAfter is Export for one folder, or "" for the whole mailbox in the order of its IDs,
// from the first message with an ID above after. A message keeps its ID when it is moved, so
// going through the whole mailbox by ID neither skips nor repeats one.
func (c *Client) ExportAfter(ctx context.Context, folder string, after int64, fn func(ExportMessage) error) error {
	defer runtime.KeepAlive(c)
	var missed ExportMessage
pages:
	for {
		if err := c.checkAccess(ctx); err != nil {
			return err
		}
		page, err := c.store.exportPage(ctx, folder, after)
		if err != nil {
			return err
		}
		for _, m := range page {
			m.Raw, err = c.store.Raw(ctx, m.Folder, m.ID)
			gone := errors.Is(err, ErrNotFound)
			if gone && folder == "" && (m.ID != missed.ID || m.Folder != missed.Folder) {
				// Deleted, or moved since the page was read: look again from here.
				missed = m
				continue pages
			}
			after = m.ID
			if gone {
				continue
			}
			if err != nil {
				return err
			}
			if err = fn(m); err != nil {
				return err
			}
		}
		if len(page) < exportPage {
			return nil
		}
	}
}

// exportRow is one exported message's ID, stored date, receipt envelope and digest.
type exportRow struct {
	id                           int64
	folder, at, envelope, digest string
}

func (s *Store) exportPage(ctx context.Context, folder string, after int64) ([]ExportMessage, error) {
	var page []exportRow
	var err error
	if s.shared != nil {
		page, err = s.exportPageShared(ctx, folder, after)
	} else {
		page, err = s.exportRows(ctx, folder, after)
	}
	if err != nil {
		return nil, err
	}
	out := []ExportMessage{}
	for _, row := range page {
		m := ExportMessage{ID: row.id, Folder: row.folder, Digest: row.digest}
		m.At, _ = time.Parse(time.RFC3339, row.at)
		if row.envelope != "" {
			var r Receipt
			if err = json.Unmarshal([]byte(row.envelope), &r); err != nil {
				return nil, err
			}
			m.Sender = r.Sender
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *Store) exportRows(ctx context.Context, folder string, after int64) ([]exportRow, error) {
	where, args := "", []any{after, exportPage}
	if folder != "" {
		where, args = "m.folder=? AND ", append([]any{folder}, args...)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT m.id,m.folder,m.at_utc,coalesce((SELECT envelope FROM receipts WHERE message_id=m.id LIMIT 1),''),coalesce((SELECT source_hash FROM incoming_replacements WHERE replacement_id=m.id),m.digest) FROM messages m WHERE `+where+`m.raw IS NOT NULL AND m.id>? ORDER BY m.id LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []exportRow
	for rows.Next() {
		var r exportRow
		if err = rows.Scan(&r.id, &r.folder, &r.at, &r.envelope, &r.digest); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WriteMboxrd writes one message in mboxrd form: a "From " separator with the
// envelope sender (MAILER-DAEMON when absent or unfit for the line) and the
// stored date in UTC, the raw bytes with one '>' added to every line matching
// ^>*From , then a blank line. Line endings stay as stored (normally CRLF);
// the separator and blank line are LF, so unquoting returns the exact bytes
// of a message that ends in a newline.
func WriteMboxrd(w io.Writer, m ExportMessage) error {
	sender := m.Sender
	if sender == "" || len(sender) > 320 || strings.IndexFunc(sender, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		sender = "MAILER-DAEMON"
	}
	at := m.At
	if at.IsZero() {
		at = time.Unix(0, 0)
	}
	if _, err := fmt.Fprintf(w, "From %s %s\n", sender, at.UTC().Format(time.ANSIC)); err != nil {
		return err
	}
	for raw := m.Raw; len(raw) > 0; {
		line := raw
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			line = raw[:i+1]
		}
		raw = raw[len(line):]
		if bytes.HasPrefix(bytes.TrimLeft(line, ">"), []byte("From ")) {
			if _, err := io.WriteString(w, ">"); err != nil {
				return err
			}
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
	}
	end := "\n"
	if !bytes.HasSuffix(m.Raw, []byte("\n")) {
		end = "\n\n"
	}
	_, err := io.WriteString(w, end)
	return err
}

// WriteFramed writes one message for a reader that decrypts it: a JSON line with its ID, folder,
// sender, date, size and digest, then exactly that many raw bytes.
func WriteFramed(w io.Writer, m ExportMessage) error {
	head, err := json.Marshal(map[string]any{"id": m.ID, "folder": m.Folder, "sender": m.Sender, "at": m.At.UTC().Format(time.RFC3339), "size": len(m.Raw), "digest": m.Digest})
	if err != nil {
		return err
	}
	if _, err = w.Write(append(head, '\n')); err != nil {
		return err
	}
	_, err = w.Write(m.Raw)
	return err
}

// WriteEML adds one message to a zip as <folder>/<id>.eml holding the exact
// raw bytes. The ID is unique within the mailbox, so sanitized folders that
// collide never collide file names.
func WriteEML(z *zip.Writer, m ExportMessage) error {
	f, err := z.CreateHeader(&zip.FileHeader{Name: ZipFolder(m.Folder) + fmt.Sprintf("/%010d.eml", m.ID), Method: zip.Deflate, Modified: m.At.UTC()})
	if err != nil {
		return err
	}
	_, err = f.Write(m.Raw)
	return err
}

// ZipFolder maps a folder path to a relative zip directory: each segment
// keeps letters, digits, space, '-', '_' and '.', replaces anything else, is
// cut to 64 bytes and loses leading/trailing dots and spaces; an empty or
// dot-only segment becomes "_", and a Windows device name gains a "_" prefix.
// No result is absolute or climbs out.
func ZipFolder(folder string) string {
	parts := strings.Split(folder, "/")
	for i, part := range parts {
		part = strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" -_.", r) {
				return r
			}
			return '_'
		}, part)
		if part = zipSegment(part); windowsDevice(part) {
			part = zipSegment("_" + part)
		}
		if part == "" {
			part = "_"
		}
		parts[i] = part
	}
	return strings.Join(parts, "/")
}

func zipSegment(part string) string {
	for len(part) > 64 {
		_, size := utf8.DecodeLastRuneInString(part)
		part = part[:len(part)-size]
	}
	return strings.Trim(part, ". ")
}

// windowsDevice reports CON, PRN, AUX, NUL, COM1-9 and LPT1-9 in any case,
// alone or before an extension, which Windows opens as devices.
func windowsDevice(part string) bool {
	stem, _, _ := strings.Cut(part, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch {
	case stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL":
		return true
	case len(stem) == 4 && (stem[:3] == "COM" || stem[:3] == "LPT"):
		return stem[3] >= '1' && stem[3] <= '9'
	}
	return false
}
