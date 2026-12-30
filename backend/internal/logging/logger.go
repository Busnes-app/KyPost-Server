package logging

import (
	kylog "github.com/Busnes-app/ky-primitives/logging"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Logger adapts existing flat string fields to the suite's filtering handler.
type Logger struct {
	logger *slog.Logger
	suite  *kylog.Logger
}

// New writes JSON to stderr; the supervisor owns capture and rotation.
func New() (*Logger, error) { return NewWithOutput(nil) }
func NewWithOutput(out io.Writer) (*Logger, error) {
	cfg, err := kylog.FromEnv()
	if err != nil {
		return nil, err
	}
	cfg.App = "kypost"
	cfg.Out = out
	logger, err := kylog.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Logger{logger: slog.New(logger.Handler()), suite: logger}, nil
}
func (l *Logger) Handler() slog.Handler { return l.logger.Handler() }
func (l *Logger) Suite() *kylog.Logger  { return l.suite }

// Explicit product vocabulary. Unknown keys are dropped and counted by the
// library; declarations never come from a request or a call site's key string.
var (
	_ = kylog.DeclareString("accounts")
	_ = kylog.DeclareString("actor")
	_ = kylog.DeclareString("since")
	_ = kylog.DeclareString("task_id")
	_ = kylog.DeclareString("target")
	_ = kylog.DeclareString("result")
	_ = kylog.DeclareString("correlation_id")
	_ = kylog.DeclareString("block_level")
	_ = kylog.DeclareString("until_ms")
	_ = kylog.DeclareString("error")
	_ = kylog.DeclareString("reason")
	_ = kylog.DeclareString("revision")
	_ = kylog.DeclareString("event_id")
	_ = kylog.DeclareString("kyidentity_id")
	_ = kylog.DeclareString("file")
	_ = kylog.DeclareString("part")
	_ = kylog.DeclareString("parts")
	_ = kylog.DeclareString("people")
	_ = kylog.DeclareString("path")
	_ = kylog.DeclareString("model")
	_ = kylog.DeclareString("mode")
	// Counts of a mailbox's own copies (processor.storedCopyCounts), and whether there is a way back.
	_ = kylog.DeclareString("readable")
	_ = kylog.DeclareString("sealed")
	_ = kylog.DeclareString("unclear")
	_ = kylog.DeclareString("no_room")
	_ = kylog.DeclareString("kept")
	_ = kylog.DeclareString("lost")
	_ = kylog.DeclareString("shared")
	_ = kylog.DeclareString("undo")
	_ = kylog.DeclareString("port")
	_ = kylog.DeclareString("attempt")
	_ = kylog.DeclareString("devices")
	_ = kylog.DeclareString("digest")
	_ = kylog.DeclareString("key_id")
	_ = kylog.DeclareString("message_id")
	_ = kylog.DeclareString("addr")
	_ = kylog.DeclareString("admin_id")
	_ = kylog.DeclareString("alias_id")
	_ = kylog.DeclareString("allowlist_count")
	_ = kylog.DeclareString("contact_count")
	_ = kylog.DeclareString("attempts")
	_ = kylog.DeclareString("base_url")
	_ = kylog.DeclareString("challenge_id")
	_ = kylog.DeclareString("checkpoint")
	_ = kylog.DeclareString("client_iterations")
	_ = kylog.DeclareString("database_ahead_seconds")
	_ = kylog.DeclareString("deferred")
	_ = kylog.DeclareString("deferred_rate_limited")
	_ = kylog.DeclareString("deliveries")
	_ = kylog.DeclareString("detail")
	_ = kylog.DeclareString("dir")
	_ = kylog.DeclareString("domain")
	_ = kylog.DeclareString("old_selector")
	_ = kylog.DeclareString("new_selector")
	_ = kylog.DeclareString("phase")
	_ = kylog.DeclareString("trigger")
	_ = kylog.DeclareString("dst")
	_ = kylog.DeclareString("duplicates")
	_ = kylog.DeclareString("effect")
	_ = kylog.DeclareString("enrolled")
	_ = kylog.DeclareString("failed")
	_ = kylog.DeclareString("fetched")
	_ = kylog.DeclareString("fetched_through")
	_ = kylog.DeclareString("field")
	_ = kylog.DeclareString("fingerprint")
	_ = kylog.DeclareString("format")
	_ = kylog.DeclareString("generation")
	_ = kylog.DeclareString("hard_cap")
	_ = kylog.DeclareString("header")
	_ = kylog.DeclareString("host")
	_ = kylog.DeclareString("id")
	_ = kylog.DeclareString("installed")
	_ = kylog.DeclareString("interval")
	_ = kylog.DeclareString("jti")
	_ = kylog.DeclareString("key_file")
	_ = kylog.DeclareString("latest")
	_ = kylog.DeclareString("length")
	_ = kylog.DeclareString("limit")
	_ = kylog.DeclareString("managed")
	_ = kylog.DeclareString("messages")
	_ = kylog.DeclareString("minimum")
	_ = kylog.DeclareString("paired_approver_devices")
	_ = kylog.DeclareString("panic")
	_ = kylog.DeclareString("pgp_fingerprint")
	_ = kylog.DeclareString("pickup_id")
	_ = kylog.DeclareString("platform")
	_ = kylog.DeclareString("prefix")
	_ = kylog.DeclareString("processed")
	_ = kylog.DeclareString("recipient_count")
	_ = kylog.DeclareString("recipients")
	_ = kylog.DeclareString("recipient_index")
	_ = kylog.DeclareString("remedy")
	_ = kylog.DeclareString("removed")
	_ = kylog.DeclareString("removed_stale")
	_ = kylog.DeclareString("renamed_to")
	_ = kylog.DeclareString("role")
	_ = kylog.DeclareString("scheme")
	_ = kylog.DeclareString("ended")
	_ = kylog.DeclareString("engine")
	_ = kylog.DeclareString("confidence")
	_ = kylog.DeclareString("sent")
	_ = kylog.DeclareString("sent_saved")
	_ = kylog.DeclareString("sent_via")
	_ = kylog.DeclareString("sessions")
	_ = kylog.DeclareString("skipped")
	_ = kylog.DeclareString("skipped_seen")
	_ = kylog.DeclareString("slot")
	_ = kylog.DeclareString("smtp_host")
	_ = kylog.DeclareString("smtp_port")
	_ = kylog.DeclareString("source")
	_ = kylog.DeclareString("src")
	_ = kylog.DeclareString("stage")
	_ = kylog.DeclareString("storage_request_id")
	_ = kylog.DeclareString("subscriber_id")
	_ = kylog.DeclareString("subscriptions")
	_ = kylog.DeclareString("table")
	_ = kylog.DeclareString("uid")
	_ = kylog.DeclareString("unhealthy_for_seconds")
	_ = kylog.DeclareString("users_cleared_this_boot")
)

func (l *Logger) Info(msg string, kv ...string) {
	l.logger.Info(msg, stringsToArgs(kv)...)
}

func (l *Logger) Warn(msg string, kv ...string) {
	l.logger.Warn(msg, stringsToArgs(kv)...)
}

func (l *Logger) Error(msg string, kv ...string) {
	l.logger.Error(msg, stringsToArgs(kv)...)
}

// stringsToArgs adapts the Logger.Info/Error flat-string-pairs API (kept for
// caller convenience — every call site already has string values) onto
// slog's ...any args.
func stringsToArgs(kv []string) []any {
	args := make([]any, 0, len(kv))
	for i := 0; i+1 < len(kv); i += 2 {
		args = append(args, Escape(kv[i]), Escape(redactValue(kv[i], kv[i+1])))
	}
	return args
}

// Escape makes CR/LF visible so a logged value cannot forge or split a line.
func Escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", `\r`), "\n", `\n`)
}

// redactValue keeps the Logger's convenient flat-string API from turning a
// call-site mistake into a cleartext disclosure. Keys are intentionally
// matched by meaning, not by an exhaustive list of current field names.
func redactValue(key, value string) string {
	if key == "raw_label" || (key == "addr" && strings.Contains(value, "@")) {
		return "[REDACTED]"
	}
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), ".", "_"))
	for _, sensitive := range []string{
		"password", "secret", "token", "credential", "authorization", "cookie",
		"recipient", "email", "username", "subject", "body", "private_key", "api_key",
	} {
		if strings.Contains(normalized, sensitive) {
			return "[REDACTED]"
		}
	}
	return value
}

// anyAddress is whatever looks like a mail address inside a text, URL-escaped too.
var anyAddress = regexp.MustCompile(`(?i)[^\s"'<>(),;:=/?&]+(?:@|%40)[^\s"'<>(),;:=/?&]+`)

// WithoutAddresses is an error's text for the log. A database or storage error can quote what
// it was reading, so this takes out everything that looks like a mail address, and each known
// name (a username, a display name, an address) wherever it stands as a whole word.
func WithoutAddresses(text string, known ...string) string {
	// The longest first: "alice" inside "alice.smith" would leave the rest of the name.
	known = slices.SortedFunc(slices.Values(known), func(a, b string) int { return len(b) - len(a) })
	for _, name := range known {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		var out strings.Builder
		done := 0
		for _, at := range regexp.MustCompile(`(?i)`+regexp.QuoteMeta(name)).FindAllStringIndex(text, -1) {
			before, _ := utf8.DecodeLastRuneInString(text[:at[0]])
			after, _ := utf8.DecodeRuneInString(text[at[1]:])
			if inWord(before) || inWord(after) {
				continue
			}
			out.WriteString(text[done:at[0]] + removed)
			done = at[1]
		}
		text = out.String() + text[done:]
	}
	return anyAddress.ReplaceAllString(text, removed)
}

const removed = "[removed]"

func inWord(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }
