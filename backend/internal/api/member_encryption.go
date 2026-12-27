package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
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
	if mode == config.EncryptionReport {
		// Once for each message, where every one passes; its route stays quiet.
		if path == outboxPath {
			s.reportMemberEncryption(ctx, deliveries)
		}
		return nil
	}
	refused, counts, err := s.memberEncryption(ctx, caller.UserID, deliveries)
	if err != nil {
		s.recipientKeysFailed(caller.UserID, err)
		s.countMemberEncryption(path, mode, "keys_unreadable", 1)
		return fmt.Errorf("%w: %w", errMemberKeys, err)
	}
	if len(refused.recipients) > 0 || path == outboxPath { // what passes counts once, there
		for reason, n := range counts {
			s.countMemberEncryption(path, mode, reason, n)
		}
	}
	if len(refused.recipients) == 0 {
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

// DeliverySealed asks the rule again for a stored delivery that is about to go out (sso
// NativeOutbound.Sealed). Under report everything goes, counted once when it was stored.
func (s *Server) DeliverySealed(ctx context.Context, d mailbox.OutboundDelivery) (bool, error) {
	if d.Class != "" { // calendar mail, whatever KYPOST_INTERNAL_ENCRYPTION says
		if fits, err := s.calendarClassFits(ctx, d.Class, d.Recipients); err != nil || !fits {
			return false, err
		}
	}
	if !s.encryptedOnly() {
		return true, nil
	}
	err := s.requireMemberEncryption(ctx, AuthContext{}, "dispatch", []mailbox.OutboundDelivery{d})
	if errors.As(err, new(*encryptionRequired)) {
		return false, nil
	}
	return err == nil, err
}

// SendRule is DeliverySealed for an outbox worker in a process without an api server.
func SendRule(logger *logging.Logger, accounts *users.Store, global *state.Store, db *sql.DB, configDir, stateDir string) func(context.Context, mailbox.OutboundDelivery) (bool, error) {
	read := keyReader(logger, accounts, global, db, configDir, stateDir)
	return func(ctx context.Context, d mailbox.OutboundDelivery) (sealed bool, err error) {
		read(func(s *Server) { sealed, err = s.DeliverySealed(ctx, d) })
		return sealed, err
	}
}

// MemberKeys tells, for mail this server writes itself, whether address is on the cell and
// what key it takes now. A member or masked address without a key, and a shared address, has none.
func MemberKeys(logger *logging.Logger, accounts *users.Store, global *state.Store, db *sql.DB, configDir, stateDir string) func(context.Context, string) (armored string, member bool, err error) {
	read := keyReader(logger, accounts, global, db, configDir, stateDir)
	return func(ctx context.Context, address string) (armored string, member bool, err error) {
		read(func(s *Server) {
			var keys map[string]resolvedKey
			if keys, err = s.internalKeys(ctx, "", []string{address}, true); err != nil {
				s.recipientKeysFailed("", err)
			}
			for _, rk := range keys {
				armored, member = rk.Armored, true
			}
		})
		return armored, member, err
	}
}

// keyReader lends a server with only what reading recipients' keys needs, for a process
// without one. The account stores it opens are closed after each use.
func keyReader(logger *logging.Logger, accounts *users.Store, global *state.Store, db *sql.DB, configDir, stateDir string) func(use func(*Server)) {
	domains, life := sso.NewNativeDomainStore(configDir), sso.NewLifecycleStore(configDir)
	life.Custom = processor.LedgerDomains(db, sso.NewStore(configDir))
	perAccount, perAddress := newKeyedLimiter(5, 5.0/60), newKeyedLimiter(1, 1.0/60)
	return func(use func(*Server)) {
		s := &Server{logger: logger, users: accounts, globalStore: global, tenancy: db, configDir: configDir, stateDir: stateDir,
			nativeDomains: domains, ssoLifecycle: life, keyErrorLogAccount: perAccount, keyErrorLog: perAddress,
			userStores: map[string]*state.Store{}, userLastSeen: map[string]time.Time{}}
		defer func() {
			for _, st := range s.userStores {
				_ = st.Close()
			}
		}()
		use(s)
	}
}

// encryptionReportWait is the longest a send waits to be counted under report, and
// maxEncryptionReports how many may still be reading; past either it goes out untold. Few,
// so that a slow database keeps its connections for the mail itself.
var encryptionReportWait = time.Second

const maxEncryptionReports = 3

// outboxPath names NativeOutbound.queue in the log.
const outboxPath = "outbox"

// reportMemberEncryption counts what enforce would refuse. It never changes or stops a send,
// and holds it up for encryptionReportWait at most. The names that enforce would take out of
// To and Cc don't count.
func (s *Server) reportMemberEncryption(ctx context.Context, deliveries []mailbox.OutboundDelivery) {
	recipients := 0
	named := make([]mailbox.OutboundDelivery, 0, len(deliveries))
	for _, d := range deliveries {
		recipients += len(d.Recipients)
		if d.Raw != nil {
			d.Raw = outboundscan.WithoutNames(d.Raw)
		}
		named = append(named, d)
	}
	if s.encryptionReports.Add(1) > maxEncryptionReports {
		s.encryptionReports.Add(-1)
		s.countMemberEncryption(outboxPath, config.EncryptionReport, "not_told", recipients)
		return
	}
	type finding struct {
		counts map[string]int
		err    error
	}
	found := make(chan finding, 1)
	// Canceled, not timed out: a reading given up here is no fault for the monitor.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	go func() {
		defer s.encryptionReports.Add(-1)
		_, counts, err := s.memberEncryption(ctx, "", named)
		found <- finding{counts, err}
	}()
	select {
	case f := <-found:
		if f.err != nil {
			s.recipientKeysFailed("", f.err)
			f.counts = map[string]int{"keys_unreadable": 1}
		}
		for reason, n := range f.counts {
			s.countMemberEncryption(outboxPath, config.EncryptionReport, reason, n)
		}
	case <-time.After(encryptionReportWait):
		s.countMemberEncryption(outboxPath, config.EncryptionReport, "not_told", recipients)
	}
}

// memberEncryption is the reading behind the rule: who is refused, and how many for which
// reason. An error means that it can't be told for somebody.
func (s *Server) memberEncryption(ctx context.Context, asker string, deliveries []mailbox.OutboundDelivery) (*encryptionRequired, map[string]int, error) {
	var recipients []string
	for _, d := range deliveries {
		recipients = append(recipients, d.Recipients...)
	}
	type certificates struct{ best, v4 string }
	members, noKey := map[string]certificates{}, map[string]bool{}
	err := s.internalAccounts(ctx, asker, recipients, func(address string, u *users.User, masked string) error {
		noKey[address] = true
		best, err := s.recipientKey(ctx, asker, u, masked, true)
		if err = errors.Join(err, ctx.Err()); err != nil { // it reads the store, as the next one does
			return err
		}
		v4, err := s.recipientKey(ctx, asker, u, masked, false)
		if err == nil && best.Usable {
			members[address] = certificates{best.Armored, v4.Armored}
			delete(noKey, address)
		}
		return err
	})
	if err != nil {
		return nil, nil, err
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
			case pgpmail.OpensWithCurrentKey(message, certs.best):
				continue
			case certs.v4 != "" && pgpmail.OpensWithCurrentKey(message, certs.v4):
				counts["v4_to_v6_ready"]++ // encrypted: allowed
				continue
			default:
				counts["other_key"]++
			}
			refused.recipients = append(refused.recipients, recipient)
		}
	}
	return refused, counts, nil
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
	s.logger.Info("member encryption", "path", path, "mode", mode, "reason", reason, "count", strconv.Itoa(recipients))
}

// savedCopySealed is the rule for the copies a client asks to keep, in Sent or in Drafts.
func (s *Server) savedCopySealed(path string, copies ...string) bool {
	mode, _ := config.InternalEncryption()
	if !s.multiTenant() || !slices.ContainsFunc(copies, func(raw string) bool {
		return strings.TrimSpace(raw) != "" && !outboundscan.SealedMail(outboundscan.WithoutNames([]byte(raw)))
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
	if s.encryptedOnly() {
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
