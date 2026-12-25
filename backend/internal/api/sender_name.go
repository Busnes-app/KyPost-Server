package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The sender name is the name the user's mail carries beside their own
// primary address (ky-launch#39). It is personal data: no log line names it.
//
// Where it goes:
//   - mail the server builds in the clear (POST /api/mail/send without
//     encrypt) gets it in the From header (withSenderName);
//   - encrypted mail keeps the outer From bare, a send-as alias's name
//     included; a client may carry the name inside the ciphertext, for display
//     only (checkDeliveryName refuses a name outside it, and checkCopyName one
//     on a Sent copy or draft);
//   - masked, plus-tagged, shared-mailbox and send-as addresses never carry
//     it (personalFrom); a send-as alias keeps its own display name;
//   - auto-replies and forwarding are unchanged (no name), and scheduled or
//     held mail keeps the name it was built with.

type senderNameView struct {
	// Name is the user's own choice; null follows IdentityName.
	Name         *string `json:"name"`
	IdentityName string  `json:"identityName"`
	// Effective is what mail from the primary address carries now; "" is address only.
	Effective string `json:"effective"`
	// Address is the one From that carries it (personalFrom); "" when none.
	Address string `json:"address"`
	// NameRefused: a later reserved-name check refused Name, so it is not
	// used (Effective is ""); choosing a name again clears it.
	NameRefused bool `json:"nameRefused"`
}

func newSenderNameView(st config.UserSettings, address string) senderNameView {
	return senderNameView{Name: st.SenderName, IdentityName: st.IdentityName, Effective: st.EffectiveSenderName(), Address: address, NameRefused: st.SenderName != nil && st.NameRefused(*st.SenderName)}
}

// personalAddress is the From personalFrom accepts for userID on their primary
// mailbox, computed the way the send routes do (personalAddressOf): a client
// names that From only, so it never sends a name the server refuses.
func (s *Server) personalAddress(ctx context.Context, userID string) string {
	a, native, err := s.nativeMailAssignment(ctx, userID)
	if err != nil {
		return ""
	}
	if native {
		return personalAddressOf(true, a, userID, "")
	}
	payload, exists, err := s.outboundMailConfig(userID)
	if err != nil || !exists {
		return ""
	}
	return personalAddressOf(false, a, userID, payload.Username)
}

// handleSenderName reads (session or paired device) and sets (session, behind
// withSettingStepUp) the caller's sender name. PUT takes {"name": string} to
// choose one ("" is address only) or {"name": null} to follow KyIdentity.
func (s *Server) handleSenderName(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	if r.Method == http.MethodGet {
		st, err := config.LoadUserSettings(path)
		if err != nil {
			http.Error(w, "failed to read your sender name", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, newSenderNameView(st, s.personalAddress(r.Context(), ac.UserID)))
		return
	}
	var req struct {
		Name *string `json:"name"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid sender name payload"})
		return
	}
	var name *string
	decision := ""
	if req.Name != nil {
		clean, err := config.CleanSenderName(*req.Name)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		name = &clean
		if clean != "" {
			if decision, err = s.checkSenderName(r.Context(), ac.UserID, clean); err != nil {
				if !writeNameRefusal(w, err) {
					http.Error(w, "your sender name could not be checked; try again", http.StatusServiceUnavailable)
				}
				return
			}
		}
	}
	var saved config.UserSettings
	err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		if !sameSenderName(st.SenderName, name) {
			st.QueueNotice("sender name")
		}
		st.SenderName = name
		if name != nil {
			st.RecordNameCheck(*name, true) // checked just now (hosted), or nothing to check
		}
		saved = *st
		return nil
	})
	if err != nil {
		http.Error(w, "failed to save your sender name", http.StatusInternalServerError)
		return
	}
	s.auditNameDecision(decision, "sender_name", ac.UserID)
	s.logger.Info("sender name saved", "user_id", ac.UserID)
	writeJSON(w, http.StatusOK, newSenderNameView(saved, s.personalAddress(r.Context(), ac.UserID)))
}

func sameSenderName(a, b *string) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// checkSenderName asks KyIdentity's reserved-name check (hosted only, as for
// send-as labels) whether name may go beside the user's primary address, so it
// cannot pose as the service or its support.
func (s *Server) checkSenderName(ctx context.Context, userID, name string) (string, error) {
	if !s.multiTenant() {
		return "", nil
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return "", err
	}
	a, native, err := s.nativeMailAssignment(ctx, userID)
	if err != nil || !native {
		return "", errors.Join(errSenderNameAddress, err)
	}
	target, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", tenancy.ErrNameCheck
	}
	dir := s.ssoStore.Load().NameCheckDirectory()
	return tenancy.CheckReservedNames(ctx, s.tenancy, s.cells, dir, u.OrgID, target, tenancy.SendAsNameClaims(a.Address, name)[1:])
}

var errSenderNameAddress = errors.New("no primary address to name")

// identityNameMax bounds what a sign-in may store; a longer claim is not a usable name anyway.
const identityNameMax = 1024

// identityNameWait bounds a sign-in's write of its name, the wait for the settings lock included.
const identityNameWait = 10 * time.Second

var (
	errNameKept      = errors.New("the sign-in name needs no write")
	errAccountLeaves = errors.New("the account is being erased")
)

// rememberIdentityName records the identity provider's name claim from a sign-in whose token
// was issued at issuedAt, the sender name until the user chooses one, and checks it, with any
// name the user typed in the settings. All of it runs in the background: the sign-in never
// waits and no outcome fails it. Off hosted mail there is no check and the claim is the name at
// once. A new or changed claim is not used until the check approves it (address only
// meanwhile); see recheckSenderNames.
//
// Call it after the directory lock is released. The settings lock comes before that one in the
// lock order, so the two can't share a session, and a sign-in that held the first while it
// waited for the second would close a circle with whoever holds them in order.
func (s *Server) rememberIdentityName(userID, claim string, issuedAt int64) {
	if s.onIdentityName != nil {
		s.onIdentityName()
	}
	if clean, err := config.CleanSenderName(claim); err != nil || len(claim) > identityNameMax {
		claim = ""
	} else {
		claim = clean
	}
	ctx, done, ok := s.startNameRecord()
	if !ok {
		return
	}
	go func() {
		defer done()
		st, err := s.recordIdentityName(ctx, userID, claim, issuedAt)
		if err != nil {
			s.logger.Warn("sign-in name not recorded", "user_id", userID)
			return
		}
		chosen := ""
		if st.SenderName != nil {
			chosen = *st.SenderName
		}
		claim := st.IdentityClaim // a newer sign-in's, if there is one
		if !s.multiTenant() || (claim == "" && chosen == "") {
			return
		}
		ctx, done, ok := s.startNameCheck(userID)
		if !ok {
			return // one is running for this account, or too many are: the next sign-in asks
		}
		defer done()
		s.recheckSenderNames(ctx, userID, claim, chosen)
	}()
}

// recordIdentityName stores claim unless a newer sign-in's is stored, and returns the settings
// as they are then. Most sign-ins change nothing and take no lock; so the stored time is that of
// the last change, and only a change can be out of order.
//
// It creates the settings of somebody who signs in for the first time, so it must not bring an
// erased account back: accountStays is asked under the settings lock. The erasure of a person or
// an organisation is recorded before its first step, and PurgeStorage takes the same lock before
// it removes the account's directory. So either the record is there and nothing is written, or
// the purge comes afterwards and removes what was.
func (s *Server) recordIdentityName(ctx context.Context, userID, claim string, issuedAt int64) (config.UserSettings, error) {
	path := s.userSettingsPath(userID)
	stored, err := config.LoadUserSettings(path)
	if err != nil {
		return stored, err
	}
	change := func(st *config.UserSettings) bool {
		approved := st.IdentityName
		if !s.multiTenant() {
			approved = claim
		} else if st.IdentityClaim != claim {
			approved = ""
		}
		if st.IdentityClaim == claim && st.IdentityName == approved || issuedAt < st.IdentityClaimAt {
			return false
		}
		st.IdentityClaim, st.IdentityName, st.IdentityClaimAt = claim, approved, issuedAt
		return true
	}
	if probe := stored; !change(&probe) {
		return stored, nil
	}
	// Asked before the lock too: outside table mode the lock itself makes the directory.
	if err := s.accountStays(ctx, userID); err != nil {
		return stored, err
	}
	if s.beforeIdentityNameLock != nil {
		s.beforeIdentityNameLock()
	}
	err = config.UpdateUserSettingsContext(ctx, path, func(st *config.UserSettings) error {
		if err := s.accountStays(ctx, userID); err != nil {
			return err
		}
		changed := change(st)
		if stored = *st; !changed {
			return errNameKept
		}
		return nil
	})
	if errors.Is(err, errNameKept) {
		err = nil
	}
	if errors.Is(err, errAccountLeaves) || errors.Is(err, users.ErrNotFound) {
		dropEmptySettingsDir(path)
	}
	return stored, err
}

// dropEmptySettingsDir takes back the directory that the lock of a refused first write made for an
// account that is gone. It removes nothing beside other files, and there is none in table mode.
func dropEmptySettingsDir(path string) {
	if vol.OpenDocument(path).IsTable() {
		return
	}
	dir := filepath.Dir(path)
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 1 {
		return
	}
	if name, lock := strings.CutSuffix(left[0].Name(), ".lock"); !lock || name != filepath.Base(path) {
		return
	}
	_ = os.Remove(filepath.Join(dir, left[0].Name()))
	_ = os.Remove(dir)
}

// accountStays is nil while userID has an account whose erasure was not recorded. An answer
// that can't be read is an error. A server without organisations records no erasure: there the
// account itself is the answer, and nothing removes one.
func (s *Server) accountStays(ctx context.Context, userID string) error {
	if !s.multiTenant() {
		_, err := s.users.Get(userID)
		return err
	}
	begun, err := s.erasureBegun(ctx, userID)
	if err == nil && begun {
		err = errAccountLeaves
	}
	return err
}

// startNameRecord admits one background write of a sign-in name, none after Shutdown.
func (s *Server) startNameRecord() (ctx context.Context, done func(), ok bool) {
	s.nameCheckMu.Lock()
	defer s.nameCheckMu.Unlock()
	if s.nameCheckClosed {
		return nil, nil, false
	}
	s.nameChecks.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), identityNameWait)
	return ctx, func() { cancel(); s.nameChecks.Done() }, true
}

// maxNameChecks bounds the background name checks running across the server.
const maxNameChecks = 8

// startNameCheck admits one background name check for userID: none while one
// runs for the account, none past maxNameChecks, none after Shutdown. ctx is
// cancelled at Shutdown; done must be called when the check ends.
func (s *Server) startNameCheck(userID string) (ctx context.Context, done func(), ok bool) {
	s.nameCheckMu.Lock()
	defer s.nameCheckMu.Unlock()
	if s.nameCheckClosed || len(s.nameCheckRunning) >= maxNameChecks || s.nameCheckRunning[userID] != nil {
		return nil, nil, false
	}
	if s.nameCheckRunning == nil {
		s.nameCheckRunning = map[string]context.CancelFunc{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.nameCheckRunning[userID] = cancel
	s.nameChecks.Add(1)
	return ctx, func() {
		cancel()
		s.nameCheckMu.Lock()
		delete(s.nameCheckRunning, userID)
		s.nameCheckMu.Unlock()
		s.nameChecks.Done()
	}, true
}

// stopNameChecks cancels the background name checks and admits no more; a
// cancelled check stores nothing. A write of a sign-in name under way ends by
// itself (identityNameWait).
func (s *Server) stopNameChecks() {
	s.nameCheckMu.Lock()
	s.nameCheckClosed = true
	for _, cancel := range s.nameCheckRunning {
		cancel()
	}
	s.nameCheckMu.Unlock()
	s.nameChecks.Wait()
}

// recheckSenderNames asks the reserved-name check about a sign-in's claim and
// the user's chosen name, and stores only what it learned:
//   - each answer is recorded against its name (RecordNameCheck): a refused
//     name, chosen or claimed, is not used, and scheduled or held mail
//     carrying it is not sent; an approved one is cleared;
//   - claim approved: it becomes IdentityName; refused: IdentityName is "";
//     unavailable: nothing changes (an approved name stays in use, a pending
//     one stays pending and the next sign-in asks again).
//
// IdentityName changes only while the claim is still the stored one, so a
// late answer for an old claim does not replace a newer one; an erased
// account is never written (UpdateExistingUserSettings). A cancelled check
// (Shutdown) has no answer and stores nothing.
// ponytail: an unavailable check is retried at the next sign-in, not on a
// timer; a backoff retry would be the upgrade if sign-ins turn out too rare.
func (s *Server) recheckSenderNames(ctx context.Context, userID, claim, chosen string) {
	claimOK, claimKnown := s.senderNameVerdict(ctx, userID, claim, "identity_name")
	chosenOK, chosenKnown := s.senderNameVerdict(ctx, userID, chosen, "sender_name")
	if !claimKnown && !chosenKnown {
		return
	}
	err := config.UpdateExistingUserSettings(s.userSettingsPath(userID), func(st *config.UserSettings) error {
		if claimKnown {
			st.RecordNameCheck(claim, claimOK)
			if st.IdentityClaim == claim {
				st.IdentityName = ""
				if claimOK {
					st.IdentityName = claim
				}
			}
		}
		if chosenKnown {
			st.RecordNameCheck(chosen, chosenOK)
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logger.Warn("sender name check not recorded", "user_id", userID)
	}
}

// senderNameVerdict reports whether name passed the reserved-name check
// (allowed) and whether the check answered at all (known); "" has nothing to
// check. A refusal is ErrNameUnavailable or ErrInvalidName; anything else,
// the service or its directory unreachable included, is not an answer.
func (s *Server) senderNameVerdict(ctx context.Context, userID, name, field string) (allowed, known bool) {
	if name == "" {
		return false, false
	}
	// ctx ends only at Shutdown; the check bounds itself (tenancy's nameCheckTimeout).
	decision, err := s.checkSenderName(ctx, userID, name)
	switch {
	case err == nil:
		s.auditNameDecision(decision, field, userID)
		return true, true
	case errors.Is(err, tenancy.ErrNameUnavailable), errors.Is(err, tenancy.ErrInvalidName):
		return false, true
	default:
		return false, false
	}
}

// personalFrom reports whether from is the primary address of the user's own
// mailbox, the only From that carries their name: not a shared mailbox's, a
// masked or plus-tagged one, or a send-as alias.
func personalFrom(native bool, a sso.NativeAssignment, userID, from, accountAddr string) bool {
	addr := personalAddressOf(native, a, userID, accountAddr)
	return addr != "" && strings.EqualFold(from, addr)
}

// personalAddressOf is the one address that carries the user's name: their own
// hosted mailbox's (a), else their mail account's username when it is a plain
// address (accountAddr, as stored); "" when neither. GET /api/mail/sender-name
// (address) and the send check (personalFrom) both use it, so they agree.
func personalAddressOf(native bool, a sso.NativeAssignment, userID, accountAddr string) string {
	if native {
		if a.Owner.Mailbox != userID {
			return ""
		}
		return a.Address
	}
	plain := strings.TrimSpace(accountAddr)
	if parsed, err := mail.ParseAddress(plain); err != nil || parsed.Name != "" || parsed.Address != plain {
		return ""
	}
	return plain
}

// senderName is the name mail from a personal From may carry now, or "" when
// none or unreadable: a send is never refused over its display name.
// ponytail: read without a lock, so a message queued just after a name change
// may go out with the name from a moment earlier. That is accepted; a lock
// across settings writes and the send queue would be the upgrade.
func (s *Server) senderName(userID string) string {
	st, err := config.LoadUserSettings(s.userSettingsPath(userID))
	if err != nil {
		s.logger.Warn("sender name unreadable; sending the address only", "user_id", userID)
		return ""
	}
	return st.EffectiveSenderName()
}

// withSenderName puts the user's name beside from in a header From.
func (s *Server) withSenderName(userID, from string) string {
	name := s.senderName(userID)
	if name == "" {
		return from
	}
	return sanitizeHeaderValue((&mail.Address{Name: name, Address: from}).String())
}

// queuedNameRefused reports whether scheduled or held mail carries, in a
// From, a name the reserved-name check refused after it was written, judged
// from stored settings only (no new check). Such mail is not sent, and since
// its bytes may be signed it is not rewritten either: it comes back as a
// draft (reasonName). A bare From, a name merely older than the current one,
// or one whose check never answered goes out.
func (s *Server) queuedNameRefused(userID string, deliveries []mailbox.OutboundDelivery) (bool, error) {
	var st *config.UserSettings
	for _, d := range deliveries {
		name := fromName(d.Raw)
		if name == "" {
			continue
		}
		if st == nil {
			loaded, err := config.LoadUserSettings(s.userSettingsPath(userID))
			if err != nil {
				return false, err
			}
			st = &loaded
		}
		if st.NameRefused(name) {
			return true, nil
		}
	}
	return false, nil
}

// fromName is the display name in raw's From header; "" when none or unreadable.
func fromName(raw []byte) string {
	head, _, found := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !found {
		head, _, found = bytes.Cut(raw, []byte("\n\n"))
	}
	if !found {
		return ""
	}
	hdr, err := parseDeliveryHeaders(string(head))
	if err != nil {
		return ""
	}
	from, err := mail.ParseAddress(hdr.Get("From"))
	if err != nil {
		return ""
	}
	return from.Name
}

// errSenderNameChanged: a client-built message carries a name that is no
// longer the user's, or on a From that is no longer the one that carries it
// (changed in another tab, on another device or by an admin while it was being
// written). Nothing was sent; the client refreshes and retries, draft kept.
var errSenderNameChanged = errors.New("your sender name changed while this message was being written; nothing was sent, review it and send again")

// writeSenderNameChanged answers errSenderNameChanged as a retryable 409 that
// carries the current name and the address that carries it (GET's address),
// so the client can rebuild without another request.
func writeSenderNameChanged(w http.ResponseWriter, current, address string) {
	writeJSON(w, http.StatusConflict, map[string]any{"error": errSenderNameChanged.Error(), "senderNameChanged": true, "senderName": current, "address": address})
}

// checkDeliveryName applies the sender-name rule to one client-built message
// whose From address validateDeliveryFrom already accepted, and to the copies
// a client stores in Sent and Drafts (checkCopyName). No release of any client
// writes a name, a Sender, a Reply-To or a comment there, so the rule refuses
// nothing they send:
//   - one From; no Sender or Resent-* header; Reply-To holds plain addresses;
//     no comment ("a@b (Name)") or group ("Name: a@b;") in From or Reply-To,
//     whose names net/mail would drop or misplace: the name goes only where
//     it is checked;
//   - an encrypted message's outer From is literally the bare address; its
//     name belongs inside the ciphertext, where the server never sees it;
//   - only a personal From (personalFrom) may carry a name at all, and one in
//     the clear (signed only) only allowed, the user's name now. Any other
//     name, or a name on another From, is errSenderNameChanged: a client that
//     follows GET's name and address meets it only by racing a change (the
//     name, or the primary address), so it is retryable, not misuse.
func checkDeliveryName(delivery string, personal bool, allowed string) error {
	hdr, err := deliveryHeaderFields(delivery)
	if err != nil {
		return err
	}
	for _, h := range []string{"Sender", "Resent-From", "Resent-Sender", "Resent-Reply-To"} {
		if len(hdr[h]) > 0 {
			return fmt.Errorf("a client-built message carries no %s header; From names the sender", h)
		}
	}
	if len(hdr["From"]) != 1 {
		return errors.New("a client-built message carries exactly one From header")
	}
	for _, v := range hdr["Reply-To"] {
		list, err := mail.ParseAddressList(v)
		if err != nil || hasCommentOrGroup(v) {
			return errors.New("the Reply-To header holds plain addresses only")
		}
		for _, a := range list {
			if a.Name != "" {
				return errors.New("the Reply-To header holds plain addresses only")
			}
		}
	}
	raw := strings.TrimSpace(hdr.Get("From"))
	if hasCommentOrGroup(raw) {
		return errors.New("the From header carries no comment or group")
	}
	from, err := mail.ParseAddress(raw)
	if err != nil {
		return err
	}
	mediaType, _ := deliveryMediaType(hdr)
	switch {
	case !strings.EqualFold(mediaType, "multipart/signed"):
		if raw != from.Address {
			return errors.New("an encrypted message's outer From must be the address only; the name goes inside the encryption")
		}
		return nil
	case from.Name == "":
		return nil
	case !personal, from.Name != allowed:
		return errSenderNameChanged
	}
	return nil
}

// hasCommentOrGroup reports an RFC 5322 comment or group, a "(" or ":"
// outside a quoted string: old-style places for a display name that no client
// of ours writes, and that net/mail drops ("Name: a@b;" parses with no name).
// A ":" inside a domain literal ("a@[IPv6:2001:db8::1]") is part of the address.
func hasCommentOrGroup(v string) bool {
	quoted, literal := false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case quoted && c == '\\':
			i++
		case quoted:
			quoted = c != '"'
		case c == '"' && !literal:
			quoted = true
		case c == '[':
			literal = true
		case c == ']':
			literal = false
		case c == '(' || (c == ':' && !literal):
			return true
		}
	}
	return false
}

// checkCopyName applies checkDeliveryName to an encrypted copy a client stores
// for itself (Sent copy, draft, draftCopy): no name anywhere in its outer
// headers, as on an encrypted delivery. "" (no copy) passes.
func checkCopyName(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return checkDeliveryName(raw, false, "")
}

// refuseDeliveryName answers checkDeliveryName's refusal for delivery i; it
// reports whether it wrote.
func (s *Server) refuseDeliveryName(w http.ResponseWriter, r *http.Request, userID string, i int, delivery string, personal bool, allowed string) bool {
	err := checkDeliveryName(delivery, personal, allowed)
	switch {
	case err == nil:
		return false
	case errors.Is(err, errSenderNameChanged):
		writeSenderNameChanged(w, allowed, s.personalAddress(r.Context(), userID))
	default:
		http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusForbidden)
	}
	return true
}
