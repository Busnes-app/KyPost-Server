package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// sharedMailboxAssignment never changes the authenticated user or selects a normal
// owner client. The member and the mailbox must still have native authority, and so must the
// owner unless the mailbox is kept for its members (sso.NativeAssignment.Kept).
func (s *Server) sharedMailboxAssignment(r *http.Request, ac AuthContext, id string) (sso.NativeAssignment, bool) {
	if !s.multiTenant() || !s.nativeMail || !extraMailboxID.MatchString(id) {
		return sso.NativeAssignment{}, false
	}
	members, err := tenancy.MailboxMembers(r.Context(), s.tenancy, id)
	if err != nil || !slices.Contains(members, ac.UserID) {
		return sso.NativeAssignment{}, false
	}
	return s.sharedMailboxCandidate(r, ac, id)
}

// Resolves the same-org accounts only. The move-only route must distinguish
// a missing delegated right (403) from foreign or unknown mailboxes (404).
func (s *Server) sharedMailboxCandidate(r *http.Request, ac AuthContext, id string) (sso.NativeAssignment, bool) {
	if !s.multiTenant() || !s.nativeMail || !extraMailboxID.MatchString(id) {
		return sso.NativeAssignment{}, false
	}
	a, found, err := s.ssoLifecycle.NativeMailboxAssignment(id)
	if err != nil || !found || a.UserID() == ac.UserID {
		return sso.NativeAssignment{}, false
	}
	owner, err := s.users.Get(a.UserID())
	if err != nil || !s.orgAdmit(ac, owner) {
		return sso.NativeAssignment{}, false
	}
	member, err := s.users.Get(ac.UserID)
	if err != nil || !s.orgAdmit(ac, member) || member.NativeMailboxSource == "" {
		return sso.NativeAssignment{}, false
	}
	if _, native, err := s.nativeMailAssignment(r.Context(), member.ID); err != nil || !native {
		return sso.NativeAssignment{}, false
	}
	if settings := s.ssoStore.Load(); a.Kept != "" {
		if !settings.Enabled {
			return sso.NativeAssignment{}, false
		}
		err := s.ssoLifecycle.WithNativeSharedAccess(r.Context(), s.stateDir, settings.IssuerURL, s.users, []string{id}, func(_ context.Context, current map[string]sso.NativeAssignment) error {
			a = current[id]
			return nil
		})
		return a, err == nil
	}
	a, native, err := s.nativeMailboxAssignment(r.Context(), owner.ID, id)
	return a, native && err == nil
}

// withMailboxRead adds just the explicit shared read routes. All other header and
// body selections remain owner-only; in particular a read never sets AuthContext.Mailbox.
func (s *Server) withMailboxRead(next http.HandlerFunc) http.HandlerFunc {
	ownerOnly := s.withMailbox(next)
	return func(w http.ResponseWriter, r *http.Request) {
		ac, ok := authFromContext(r)
		if !ok || r.Method != http.MethodGet {
			ownerOnly(w, r)
			return
		}
		id := r.Header.Get(mailboxHeader)
		a, shared := s.sharedMailboxAssignment(r, ac, id)
		if !shared {
			ownerOnly(w, r)
			return
		}
		if s.refuseUntilEncryptionSetup(w, r, ac) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		s.serveSharedMailbox(w, r, a, ac)
	}
}

func (s *Server) serveSharedMailbox(w http.ResponseWriter, r *http.Request, a sso.NativeAssignment, ac AuthContext) {
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		writeUnavailable(w)
		return
	}
	defer st.Close()
	client, err := mailbox.NewClient(st, a.Address)
	if err != nil {
		writeUnavailable(w)
		return
	}
	q := r.URL.Query()
	ctx := r.Context()
	switch r.Pattern {
	case "GET /api/inbox":
		before := int64(0)
		if ref := q.Get("before"); ref != "" {
			id, err := imapadapter.ResolveMessageReference(client, ref)
			if err != nil {
				http.Error(w, "invalid message reference", http.StatusBadRequest)
				return
			}
			before, _ = strconv.ParseInt(id, 10, 64)
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > maxInboxLimit {
			limit = 500
		}
		messages, err := st.ListShared(ctx, ac.UserID, q.Get("mailbox"), before, limit)
		if err != nil {
			writeSharedMailboxReadError(w, err)
			return
		}
		items := make([]inboxEmail, 0, len(messages))
		for _, m := range messages {
			status := "unread"
			if m.Seen {
				status = "read"
			}
			items = append(items, inboxEmail{MessageID: imapadapter.MessageReference(client, strconv.FormatInt(m.ID, 10)), Sender: m.Sender, Subject: pgpmail.OuterPlaceholderSubject, AtUTC: m.AtUTC, Status: status, PGPEncrypted: true})
		}
		writeJSON(w, http.StatusOK, map[string]any{"tabs": []string{inboxUncategorizedTab}, "byTab": map[string][]inboxEmail{inboxUncategorizedTab: items}})
	case "GET /api/inbox/folders":
		folders, err := st.SharedFolders(ctx, ac.UserID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		parent := strings.TrimSpace(q.Get("parent"))
		out := []inboxFolder{}
		for _, path := range mailbox.ChildFolders(folders, parent) {
			out = append(out, inboxFolder{Path: path})
		}
		writeJSON(w, http.StatusOK, map[string]any{"parent": parent, "folders": out})
	case "GET /api/mail/body", "GET /api/mail/pgp-payload":
		folder, uid, err := attachmentRequestParams(r, client)
		if err != nil {
			http.Error(w, "invalid message reference", http.StatusBadRequest)
			return
		}
		raw, err := st.RawShared(ctx, ac.UserID, folder, int64(uid))
		if errors.Is(err, mailbox.ErrNotFound) {
			http.Error(w, "message not found", http.StatusNotFound)
			return
		}
		if mailbox.StorageSilent(err) {
			w.Header().Set(storageHeader, "slow")
		}
		if err != nil {
			writeSharedMailboxReadError(w, err)
			return
		}
		if !s.stillServed(w, r) {
			return
		}
		if mailbox.WaitedToOpen(ctx) || len(raw) > 1<<20 {
			// The membership asked for at the start is old by now.
			if _, ok := s.sharedMailboxAssignment(r, ac, a.Owner.Mailbox); !ok {
				http.Error(w, "message not found", http.StatusNotFound)
				return
			}
		}
		payload, err := pgpmail.ExtractPGPMIMEEncryptedPayload(raw)
		if err != nil {
			http.Error(w, "message not found", http.StatusNotFound)
			return
		}
		if r.Pattern == "GET /api/mail/body" {
			writeJSON(w, http.StatusOK, map[string]any{"body": "", "bodyMode": "plain", "pgpEncrypted": true})
			return
		}
		u, err := s.users.Get(ac.UserID)
		if err != nil || u.PGPProtection() != users.PGPProtectionClient {
			writeJSON(w, http.StatusConflict, map[string]any{"error": serverCustodyMigrationMessage, "migrationNeeded": true})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"messageId": imapadapter.MessageReference(client, strconv.Itoa(uid)), "mailbox": cmp.Or(strings.TrimSpace(folder), "INBOX"), "encryptedPayload": payload, "signerKeys": []boundSignerKey{}})
	default:
		http.NotFound(w, r)
	}
}

func writeSharedMailboxReadError(w http.ResponseWriter, err error) {
	if errors.Is(err, imapadapter.ErrUnsafeMailbox) {
		http.Error(w, "invalid mail folder", http.StatusBadRequest)
		return
	}
	if writeOpenBusy(w, err) {
		return
	}
	writeUnavailable(w)
}
