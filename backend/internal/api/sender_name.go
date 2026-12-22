package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The sender name is the name the user's mail carries beside their own
// primary address (ky-launch#39). It is personal data: no log line names it.
//
// Where it goes:
//   - mail the server builds in the clear (POST /api/mail/send without
//     encrypt) gets it in the From header (withSenderName);
//   - encrypted mail gets it only inside the ciphertext, in the protected From
//     the client writes; the outer From stays the bare address
//     (checkDeliveryName refuses anything else);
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
}

func newSenderNameView(st config.UserSettings, address string) senderNameView {
	return senderNameView{Name: st.SenderName, IdentityName: st.IdentityName, Effective: st.EffectiveSenderName(), Address: address}
}

// personalAddress is the From personalFrom accepts for userID: their own
// hosted mailbox's address, else their mail account's; "" when neither. A
// client names that From only, so it never sends a name the server refuses.
func (s *Server) personalAddress(ctx context.Context, userID string) string {
	if a, native, err := s.nativeMailAssignment(ctx, userID); err != nil || native {
		if err != nil || a.Owner.Mailbox != userID {
			return ""
		}
		return a.Address
	}
	payload, exists, err := s.outboundMailConfig(userID)
	if err != nil || !exists {
		return ""
	}
	return sanitizeHeaderValue(strings.TrimSpace(payload.Username))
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
			if decision, err = s.checkSenderName(r, ac.UserID, clean); err != nil {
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
func (s *Server) checkSenderName(r *http.Request, userID, name string) (string, error) {
	if !s.multiTenant() {
		return "", nil
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return "", err
	}
	a, native, err := s.nativeMailAssignment(r.Context(), userID)
	if err != nil || !native {
		return "", errors.Join(errSenderNameAddress, err)
	}
	target, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", tenancy.ErrNameCheck
	}
	dir := s.ssoStore.Load().NameCheckDirectory()
	return tenancy.CheckReservedNames(r.Context(), s.tenancy, s.cells, dir, u.OrgID, target, tenancy.SendAsNameClaims(a.Address, name)[1:])
}

var errSenderNameAddress = errors.New("no primary address to name")

// identityNameMax bounds what a sign-in may store; a longer claim is not a usable name anyway.
const identityNameMax = 1024

// rememberIdentityName keeps the identity provider's name claim from a
// sign-in: the sender name until the user chooses one. It writes only when the
// claim changed, and a failed write never fails the sign-in.
func (s *Server) rememberIdentityName(userID, name string) {
	if len(name) > identityNameMax {
		name = ""
	}
	path := s.userSettingsPath(userID)
	if st, err := config.LoadUserSettings(path); err == nil && st.IdentityName == name {
		return
	}
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.IdentityName = name
		return nil
	}); err != nil {
		s.logger.Warn("sign-in name not recorded", "user_id", userID)
	}
}

// personalFrom reports whether from is the primary address of the user's own
// mailbox, the only From that carries their name: not a shared mailbox's, a
// masked or plus-tagged one, or a send-as alias.
func personalFrom(native bool, a sso.NativeAssignment, userID, from, accountAddr string) bool {
	if native {
		return a.Owner.Mailbox == userID && strings.EqualFold(from, a.Address)
	}
	return accountAddr != "" && from == accountAddr
}

// senderName is the name mail from a personal From may carry now, or "" when
// none or unreadable: a send is never refused over its display name.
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

// errSenderNameChanged: a client-built message carries a name that is no
// longer the user's (changed in another tab or on another device while it was
// being written). Nothing was sent; the client refreshes the name and retries.
var errSenderNameChanged = errors.New("your sender name changed while this message was being written; nothing was sent, review it and send again")

// writeSenderNameChanged answers errSenderNameChanged as a retryable 409 that
// carries the current name, so the client can rebuild without another request.
func writeSenderNameChanged(w http.ResponseWriter, current string) {
	writeJSON(w, http.StatusConflict, map[string]any{"error": errSenderNameChanged.Error(), "senderNameChanged": true, "senderName": current})
}

// checkDeliveryName applies the sender-name rule to one client-built message
// whose From address validateDeliveryFrom already accepted. No release of any
// client writes a name there, so the rule refuses nothing they send:
//   - an encrypted message's outer From is the bare address; its name belongs
//     inside the ciphertext, where the server never sees it;
//   - only a personal From (personalFrom) may carry a name at all;
//   - one in the clear (signed only) may carry allowed, the user's name now,
//     and any other is errSenderNameChanged: a retryable race, not misuse.
func checkDeliveryName(delivery string, personal bool, allowed string) error {
	hdr, err := deliveryHeaderFields(delivery)
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(hdr.Get("From"))
	if err != nil || from.Name == "" {
		return err
	}
	mediaType, _ := deliveryMediaType(hdr)
	switch {
	case !strings.EqualFold(mediaType, "multipart/signed"):
		return errors.New("an encrypted message's outer From must be the address only; the name goes inside the encryption")
	case !personal:
		return errors.New("mail from this address carries no name")
	case from.Name != allowed:
		return errSenderNameChanged
	}
	return nil
}

// refuseDeliveryName answers checkDeliveryName's refusal for delivery i; it
// reports whether it wrote.
func refuseDeliveryName(w http.ResponseWriter, i int, delivery string, personal bool, allowed string) bool {
	err := checkDeliveryName(delivery, personal, allowed)
	switch {
	case err == nil:
		return false
	case errors.Is(err, errSenderNameChanged):
		writeSenderNameChanged(w, allowed)
	default:
		http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusForbidden)
	}
	return true
}
