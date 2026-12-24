package processor

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// forbiddenLogKeys are structured-log field names that must never appear in a
// log call in this package.
//
// The poller's logger writes to the instance-wide stderr log, and
// GET /api/logs serves that stream to ANY admin account. Putting a sender,
// subject, IP, username, or user-defined folder/label/keyword/rule name there
// leaks one user's private metadata to an account that is not theirs.
var forbiddenLogKeys = map[string]string{
	"recipient":           "a recipient address is correspondence metadata",
	"sender":              "the sending address is correspondence metadata",
	"subject":             "a subject line is message content",
	"body":                "a body is message content",
	"to":                  "recipient addresses are correspondence metadata",
	"snippet":             "a snippet is message content",
	"email":               "an email address is PII",
	"addr":                "an address field must not carry correspondence metadata",
	"username":            "a username is PII; log opaque user_id instead",
	"ip":                  "never log raw IP addresses",
	"remote_ip":           "never log raw IP addresses",
	"client_ip":           "never log raw IP addresses",
	"peer":                "never log raw peer IP addresses",
	"header_reports":      "never log raw forwarded IP headers",
	"user_agent":          "never log raw User-Agent strings",
	"folder":              "folder names are user-defined metadata",
	"mailbox":             "mailbox names are user-defined metadata",
	"label":               "label names are user-defined metadata",
	"selected_label":      "label names are user-defined metadata",
	"raw_label":           "raw model output may echo message content or user-defined labels",
	"keywords":            "keywords are user-defined metadata",
	"message_keywords":    "keywords are user-defined metadata",
	"configured_keywords": "keywords are user-defined metadata",
	"rules_matched":       "rule names are user-defined metadata",
	"password":            "never log a credential",
	"secret":              "never log a credential",
	"token":               "never log a credential",
	"device_secret":       "never log a credential",
	"csrf_token":          "never log a credential",
}

func TestNoMessageContentInInstanceWideLog(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}

	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Info", "Warn", "Error", "Debug":
			default:
				return true
			}
			if !isProcessorLogReceiver(sel.X) {
				return true
			}
			for i := 1; i < len(call.Args); i += 2 {
				lit, ok := call.Args[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				key, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				if why, bad := forbiddenLogKeys[strings.ToLower(key)]; bad {
					t.Errorf("%s: log field %q must not reach app logs — %s.",
						fset.Position(lit.Pos()), key, why)
				}
			}
			return true
		})
	}
}

func isProcessorLogReceiver(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "log" || x.Name == "logger" || x.Name == "slog"
	case *ast.SelectorExpr:
		return x.Sel.Name == "log" || x.Sel.Name == "logger"
	case *ast.CallExpr:
		if s, ok := x.Fun.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Name == "slog" {
				return true
			}
		}
	}
	return false
}

func TestValidateAutocryptKeyOmitsEmailAddress(t *testing.T) {
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := crypto.NewKeyFromArmored(id.ArmoredPublicKey)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	bin, err := key.Serialize()
	if err != nil {
		t.Fatalf("serialize key: %v", err)
	}

	const canary = "canary-autocrypt-99@test.invalid"
	_, _, err = validateAutocryptKey(bin, canary)
	if err == nil {
		t.Fatal("expected UID mismatch error")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("validateAutocryptKey leaked email address in error: %v", err)
	}
}

type failingRuleMailClient struct {
	noopMailClient
	applyLabelErr  error
	inboxActionErr error
	listUnreadErr  error
	fetchHeaderErr error
}

func (f *failingRuleMailClient) ApplyLabel(_ context.Context, uid, label string) error {
	if f.applyLabelErr != nil {
		return fmt.Errorf("imap set keyword %q on uid %s: %w", label, uid, f.applyLabelErr)
	}
	return nil
}

func (f *failingRuleMailClient) ApplyInboxAction(_ context.Context, _ string, action, folder, target string) error {
	if f.inboxActionErr != nil {
		return fmt.Errorf("imap %s from %q to %q: %w", action, folder, target, f.inboxActionErr)
	}
	return nil
}

func (f *failingRuleMailClient) ListUnreadInbox(context.Context, string) ([]imapadapter.Message, string, error) {
	if f.listUnreadErr != nil {
		return nil, "", f.listUnreadErr
	}
	return nil, "", nil
}

func (f *failingRuleMailClient) FetchHeaderFields(context.Context, string, []int, ...string) (map[int][]string, error) {
	if f.fetchHeaderErr != nil {
		return nil, f.fetchHeaderErr
	}
	return nil, nil
}

func TestPollerLogsOmitUserDefinedLabelsKeywordsAndRules(t *testing.T) {
	t.Setenv("KY_LOG_LEVEL", "info")
	var out bytes.Buffer
	logger, err := logging.NewWithOutput(&out)
	if err != nil {
		t.Fatal(err)
	}

	st, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const (
		secretLabel   = "CanarySecretLabel99"
		secretKeyword = "$CanarySecretKeyword99"
		secretRule    = "CanarySecretRule99"
		secretFolder  = "CanarySecretFolder99"
	)

	prevDelay := keywordRetryDelay
	keywordRetryDelay = time.Millisecond
	t.Cleanup(func() { keywordRetryDelay = prevDelay })

	p := &Poller{
		log:            logger,
		stateDir:       t.TempDir(),
		contactsStores: map[string]*contacts.Store{},
	}
	mail := &failingRuleMailClient{
		applyLabelErr:  fmt.Errorf("server rejected %s: %w", secretLabel, context.DeadlineExceeded),
		inboxActionErr: fmt.Errorf("mailbox %s denied: %w", secretFolder, io.EOF),
		listUnreadErr:  fmt.Errorf("select %q failed: %w", secretFolder, context.DeadlineExceeded),
		fetchHeaderErr: fmt.Errorf("fetch headers in %q failed: %w", secretFolder, context.DeadlineExceeded),
	}
	uc := userCtx{
		id:              "user-1",
		username:        "canary-user-99@test.invalid",
		mail:            mail,
		store:           st,
		keywordMappings: map[string][]string{strings.ToLower(secretLabel): {secretKeyword}},
		settings: config.UserNotificationSettings{
			Mode:     "keywords",
			Keywords: []string{"$OtherSecretKeyword99"},
		},
		rules: []rules.Rule{{
			ID:      "rule-1",
			Name:    secretRule,
			Enabled: true,
			Match: rules.MatchGroup{
				Op: "allof",
				Conditions: []rules.Condition{
					{Field: "subject", Comparator: "contains", Value: "hello"},
				},
			},
			Actions: []rules.Action{{Type: "move", Value: secretFolder}},
		}},
	}
	msg := imapadapter.Message{ID: "42", Sender: "a@example.com", Subject: "hello"}

	labelErr := p.tagWithLabel(context.Background(), uc, msg, secretLabel, "test")
	if labelErr == nil {
		t.Fatal("expected ApplyLabel failure from tagWithLabel")
	}
	p.recordMessageFailure(st, uc.id, uc, msg, labelErr, false)

	p.maybeSendPushNotification(uc, msg, secretLabel, []string{secretKeyword})

	_, ruleErr := p.applyFilterRules(context.Background(), uc, msg, 42)
	if ruleErr == nil {
		t.Fatal("expected rule action failure from applyFilterRules")
	}
	msg2 := imapadapter.Message{ID: "43", Sender: "a@example.com", Subject: "hello"}
	p.recordMessageFailure(st, uc.id, uc, msg2, ruleErr, true)

	_, _, _, _ = p.fetchUnread(context.Background(), uc)
	_, _ = p.loadBatchHeaders(context.Background(), &uc, []imapadapter.Message{msg})
	p.recordTick(uc, 1, tickResult{processed: 1}, false)

	logged := out.String()
	for _, secret := range []string{secretLabel, secretKeyword, secretRule, secretFolder, "$OtherSecretKeyword99", "canary-user-99@test.invalid"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("poller log leaked user-defined metadata %q:\n%s", secret, logged)
		}
	}
	if !strings.Contains(logged, `"error_kind":"imap_timeout"`) {
		t.Fatalf("expected bounded error_kind in poller logs:\n%s", logged)
	}

	// Detailed error must still be preserved in the owning user's private decision record.
	decisions, err := st.DecisionsStrict(10)
	if err != nil {
		t.Fatalf("DecisionsStrict: %v", err)
	}
	foundLabelDetail := false
	for _, d := range decisions {
		if d.MessageID == msg.ID && strings.Contains(d.Detail, secretLabel) {
			foundLabelDetail = true
		}
	}
	if !foundLabelDetail {
		t.Fatalf("expected owning user's private decision record to retain detailed ApplyLabel error, got %+v", decisions)
	}
}

// A pass that found nothing to do is recorded for the health page, not logged.
func TestIdlePassIsNotLogged(t *testing.T) {
	p, _, u, _ := nativeMailboxFixture(t)
	var out bytes.Buffer
	p.log = must1(logging.NewWithOutput(&out))
	st := must1(state.New(t.TempDir()))
	for name, tt := range map[string]struct {
		res    tickResult
		logged bool
	}{
		"idle":         {tickResult{skippedSeen: 3}, false},
		"processed":    {tickResult{processed: 1}, true},
		"failed":       {tickResult{failed: 1}, true},
		"rate limited": {tickResult{rateLimited: 1}, true},
	} {
		out.Reset()
		p.recordTick(userCtx{id: u.ID, store: st}, 3, tt.res, false)
		if got := strings.Contains(out.String(), "user poll tick summary"); got != tt.logged {
			t.Errorf("%s: logged %t", name, got)
		}
		if tick, ok, _, err := st.LastPollTick(); err != nil || !ok || tick.SkippedSeen != tt.res.skippedSeen || tick.Processed != tt.res.processed {
			t.Errorf("%s: recorded %+v", name, tick)
		}
	}
}

func TestIMAPAndProcessorErrorKindBounded(t *testing.T) {
	const canary = "CanarySecretKeyword99"
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"timeout", fmt.Errorf("imap set keyword %q: %w", canary, context.DeadlineExceeded), "imap_timeout"},
		{"canceled", fmt.Errorf("imap set keyword %q: %w", canary, context.Canceled), "imap_canceled"},
		{"eof", fmt.Errorf("imap move to %q: %w", canary, io.EOF), "imap_eof"},
		{"unsafe keyword", fmt.Errorf("imap set keyword %q: %w", canary, imapadapter.ErrUnsafeKeyword), "imap_invalid_keyword"},
		{"unsafe mailbox", fmt.Errorf("imap select %q: %w", canary, imapadapter.ErrUnsafeMailbox), "imap_invalid_mailbox"},
		{"generic", fmt.Errorf("imap set keyword %q refused", canary), "imap_error"},
	}
	for _, tc := range cases {
		got := imapadapter.ErrorKind(tc.err)
		if got != tc.want {
			t.Fatalf("%s: ErrorKind = %q, want %q", tc.name, got, tc.want)
		}
		if strings.Contains(got, canary) {
			t.Fatalf("%s: ErrorKind leaked canary: %q", tc.name, got)
		}
	}
	if got := processorErrorKind(&retryableErr{err: fmt.Errorf("rule %s failed", canary)}); got != "retryable_error" || strings.Contains(got, canary) {
		t.Fatalf("processorErrorKind(retryable) = %q, want retryable_error", got)
	}
	if got := processorErrorKind(&classifierErr{err: fmt.Errorf("bad %s", canary)}); got != "classifier_transient_error" || strings.Contains(got, canary) {
		t.Fatalf("processorErrorKind(classifier) = %q, want classifier_transient_error", got)
	}
}
