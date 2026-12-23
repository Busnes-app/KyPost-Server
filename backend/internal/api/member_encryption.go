package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const (
	encryptionRequiredMessage = "Mail to people on this server must be encrypted on your device. Nothing was sent. Update the app or use webmail."
	noMemberKeyMessage        = "Some addresses on this server have no encryption key yet, or don't exist, so its members can't send to them. Nothing was sent."
	calendarAnswerMessage     = "The organizer is on this server too, so this answer can't go as readable mail. Nothing was sent. Answer in your calendar."
	draftReadableMessage      = "Drafts must be encrypted on your device. Nothing was saved. Update the app or use webmail."
	savedCopyReadableMessage  = "The copy of this message to keep must be encrypted on your device. Nothing was sent. Update the app or use webmail."
)

// encryptionRequired refuses a message: the copy of these recipients on the server isn't
// encrypted to their key. noKey are those among them who have none; why isn't told, or it
// would give masked addresses away.
type encryptionRequired struct{ recipients, noKey []string }

func (e *encryptionRequired) Error() string {
	if len(e.noKey) == len(e.recipients) {
		return noMemberKeyMessage
	}
	return encryptionRequiredMessage
}

// encryptedOnly reports whether this server's members get mail from each other only
// encrypted. The lookup says so to clients, which then offer nothing else.
func (s *Server) encryptedOnly() bool {
	mode, _ := config.InternalEncryption()
	return s.multiTenant() && mode != config.EncryptionReport
}

// errMemberKeys: whether a recipient has a key could not be told, so nothing was sent.
var errMemberKeys = errors.New("recipient keys could not be read")

// requireMemberEncryption is the send rule of a hosted server: each recipient on the cell
// gets only a copy encrypted to their key, and nothing without one. A delivery without Raw is
// one this server would build, so it could read it. A server for one organisation has no such rule.
//
// It never looks at the sender's contacts, and no request field changes it. A refusal tells
// who has a key, so it counts towards the sender's lookup limits as a lookup does; past them
// it is ErrKeyLookupQuota and names nobody. Whose key counts is internalAccounts' answer, the one the lookup gives, so a
// domain not verified yet or a hole in the ledger refuses the send too. caller is the sender,
// empty for the outbox; path names the caller in the log, where each finding is one line.
func (s *Server) requireMemberEncryption(ctx context.Context, caller AuthContext, path string, deliveries []mailbox.OutboundDelivery) error {
	if !s.multiTenant() {
		return nil
	}
	mode, _ := config.InternalEncryption() // enforce beside an error
	var recipients []string
	for _, d := range deliveries {
		recipients = append(recipients, d.Recipients...)
	}
	type certificates struct{ best, v4 string }
	members, noKey := map[string]certificates{}, map[string]bool{}
	err := s.internalAccounts(ctx, caller.UserID, recipients, func(address string, u *users.User) error {
		if noKey[address] = true; u == nil {
			return nil
		}
		best, err := s.accountKey(*u, true)
		if err != nil {
			return err
		}
		v4, err := s.accountKey(*u, false)
		if err == nil && best.Usable {
			members[address] = certificates{best.Armored, v4.Armored}
			delete(noKey, address)
		}
		return err
	})
	if err != nil {
		s.recipientKeysFailed(caller.UserID, err)
		s.countMemberEncryption(path, mode, "keys_unreadable", 1)
		if mode == config.EncryptionReport {
			return nil
		}
		return fmt.Errorf("%w: %w", errMemberKeys, err)
	}
	refused := &encryptionRequired{}
	counts := map[string]int{}
	for _, d := range deliveries {
		var message pgpmail.EncryptedPacketSummary
		reason := ""
		for _, recipient := range d.Recipients {
			address := strings.ToLower(strings.TrimSpace(recipient))
			if noKey[address] {
				counts["no_key"]++
				refused.recipients, refused.noKey = append(refused.recipients, recipient), append(refused.noKey, recipient)
				continue
			}
			certs, member := members[address]
			if !member {
				continue
			}
			if message.PKESKs == nil && reason == "" {
				message, reason = sealedPackets(d.Raw)
			}
			switch {
			case reason != "":
				counts[reason]++
			case pgpmail.AddressedTo(message, certs.best):
				continue
			case certs.v4 != "" && pgpmail.AddressedTo(message, certs.v4):
				counts["v4_to_v6_ready"]++ // encrypted: allowed
				continue
			default:
				counts["other_key"]++
			}
			refused.recipients = append(refused.recipients, recipient)
		}
	}
	for reason, n := range counts {
		s.countMemberEncryption(path, mode, reason, n)
	}
	if len(refused.recipients) == 0 || mode == config.EncryptionReport {
		return nil
	}
	if caller.UserID == "" {
		return refused
	}
	told := map[string]resolvedKey{}
	for _, recipient := range refused.recipients {
		told[strings.ToLower(strings.TrimSpace(recipient))] = resolvedKey{Usable: !slices.Contains(refused.noKey, recipient)}
	}
	u, err := s.users.Get(caller.UserID)
	if err == nil {
		err = s.chargeKeyLookups(ctx, u, told)
	}
	switch {
	case errors.Is(err, tenancy.ErrKeyLookupQuota):
		return err
	case err != nil:
		s.recipientKeysFailed(caller.UserID, err)
		return fmt.Errorf("%w: %w", errMemberKeys, err)
	}
	return refused
}

// sealedPackets reads the packets of an encrypted message, or says why it isn't one.
func sealedPackets(raw []byte) (message pgpmail.EncryptedPacketSummary, reason string) {
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(raw)
	if err != nil {
		return message, "readable"
	}
	if message, err = pgpmail.InspectEncryptedPackets(armored); err != nil {
		return message, "readable"
	}
	if !outboundscan.SealedMail(raw) {
		return message, "readable_outside"
	}
	return message, ""
}

func (s *Server) countMemberEncryption(path, mode, reason string, recipients int) {
	s.logger.Info("member encryption", "path", path, "mode", mode, "reason", reason, "recipients", strconv.Itoa(recipients))
}

// savedCopySealed is the rule for the copies a client asks to keep, in Sent or in Drafts.
func (s *Server) savedCopySealed(path string, copies ...string) bool {
	mode, _ := config.InternalEncryption()
	if !s.multiTenant() || !slices.ContainsFunc(copies, func(raw string) bool {
		return strings.TrimSpace(raw) != "" && !outboundscan.SealedMail([]byte(raw))
	}) {
		return true
	}
	s.countMemberEncryption(path, mode, "saved_copy", 1)
	return mode == config.EncryptionReport
}

// encryptedDraft is the draft a client encrypted, ready to keep, or its refusal is written.
func (s *Server) encryptedDraft(w http.ResponseWriter, path, raw, refusal string) ([]byte, bool) {
	if err := validatePGPMimeDeliveryShape(raw); err != nil {
		http.Error(w, "encrypted draft: "+err.Error(), http.StatusBadRequest)
		return nil, false
	}
	if s.multiTenant() {
		raw = string(outboundscan.WithoutNames([]byte(raw)))
	}
	if !s.savedCopySealed(path, raw) {
		writeEncryptionRequired(w, refusal, []string{}, false)
		return nil, false
	}
	return []byte(raw), true
}

// refuseMemberEncryption answers err if it is requireMemberEncryption's; it reports whether it was.
// clientSide makes today's apps open webmail, which they do for the plain send route only.
func refuseMemberEncryption(w http.ResponseWriter, err error, clientSide bool) bool {
	var refused *encryptionRequired
	switch {
	case errors.As(err, &refused):
		writeEncryptionRequired(w, refused.Error(), refused.recipients, clientSide, refused.noKey...)
	case errors.Is(err, tenancy.ErrKeyLookupQuota):
		writeKeyLookupLimit(w)
	case errors.Is(err, errMemberKeys):
		writeUnavailable(w)
	default:
		return false
	}
	return true
}

func writeEncryptionRequired(w http.ResponseWriter, message string, recipients []string, clientSide bool, noKey ...string) {
	body := map[string]any{"error": message, "code": "encryption_required", "recipients": recipients}
	if len(noKey) > 0 {
		body["noKey"] = noKey
	}
	if clientSide {
		body["clientSideNeeded"] = true
	}
	writeJSON(w, http.StatusConflict, body)
}
