package api

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// inboxVersionFormat is part of every version. Raise it when the inbox answer changes for
// the same stored data, or open pages keep the answer they have.
const inboxVersionFormat = 1

// inboxVersionKey carries a request's inboxVersion from handleInbox to serveInbox.
type inboxVersionKey struct{}

// inboxVersion is what a request that sent `version` was answered from. The woken pins are
// the ones version was made of, so the list and its version cannot disagree about them.
type inboxVersion struct {
	version  string // empty: this answer cannot be compared later
	pins     map[int]state.Snooze
	pinStore *state.Store
}

// inboxVersionAt names everything the inbox answer is made of, without reading the list:
// the mailbox's change counter and generation, the revisions of the three documents, the
// woken pins and the request itself. It is read before the list, so a change in between
// costs one more full answer and never hides one.
//
// Access was decided before this runs; a version proves nothing and grants nothing. It is
// keyed because document revisions come from one sequence for the whole database: as plain
// numbers they would show one organization how busy the others are.
func (s *Server) inboxVersionAt(ctx context.Context, ac AuthContext, mail imapadapter.Client, folder string, limit int, withBodies, withPreview bool) inboxVersion {
	var at inboxVersion
	at.pins, at.pinStore = s.wokenPins(ctx, ac.UserID, folder)
	counted, ok := mail.(interface {
		ChangeVersion(context.Context) (string, error)
	})
	if !ok || s.pairingSecret == "" || (at.pinStore == nil && inboxCacheMailboxKey(folder) == inboxCacheMailboxKey("")) {
		return at
	}
	list, err := counted.ChangeVersion(ctx)
	if err == nil && list == "" {
		return at
	}
	var documents []int64
	if err == nil {
		var table bool
		documents, table, err = vol.TableRevisions(ctx,
			s.userSettingsPath(ac.UserID),
			filepath.Join(s.userStateDir(ac.UserID), "contacts.json"),
			filepath.Join(s.mailboxStateDir(ac.UserID, ac.Mailbox), "mailcache.json"))
		if err == nil && !table {
			return at
		}
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.logger.Error("failed to read the inbox version", "user_id", ac.UserID, "error", err.Error())
		}
		return at
	}
	pins := make([]state.Snooze, 0, len(at.pins))
	for _, z := range at.pins {
		pins = append(pins, z)
	}
	slices.SortFunc(pins, func(a, b state.Snooze) int { return cmp.Compare(a.MessageID, b.MessageID) })
	raw, err := json.Marshal([]any{inboxVersionFormat, ac.UserID, ac.Mailbox, imapadapter.MailSourceIdentity(mail), list, documents, pins, folder, limit, withBodies, withPreview})
	if err != nil {
		return at
	}
	mac := hmac.New(sha256.New, []byte(s.pairingSecret))
	_, _ = mac.Write([]byte("kypost:inbox-version:v1\x00"))
	_, _ = mac.Write(raw)
	at.version = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return at
}

// listInputsReadable reports whether the label settings and the contacts can be read now. The
// tabs and the signature verdicts on the page rest on them, and the list falls back to the house
// labels and drops every verdict when they can't be: then it is asked.
func (s *Server) listInputsReadable(userID string) bool {
	if _, ok := s.readUserLabels(userID); !ok {
		return false
	}
	store, err := s.userContactsStore(userID)
	if err == nil {
		_, err = store.PGPKeyGeneration()
	}
	return err == nil
}

// readableLater reports list content that could not be read or opened this time and may be
// there next time without anything stored having changed.
func readableLater(c imapadapter.MessageContent, subject string) bool {
	return c.Unavailable || c.Lost || c.PGPDecryptError != "" || mailbox.SubjectSealed(subject)
}
