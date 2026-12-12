package processor

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
	applyErr error
}

func (f *failingRuleMailClient) ApplyKeywords(context.Context, string, []string) error {
	return f.applyErr
}

func (f *failingRuleMailClient) MoveMessage(context.Context, string, string, string) error {
	return f.applyErr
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
	)

	p := &Poller{log: logger}
	mail := &failingRuleMailClient{applyErr: errors.New("imap write refused")}
	uc := userCtx{
		id:              "user-1",
		username:        "canary-user-99@test.invalid",
		mail:            mail,
		store:           st,
		keywordMappings: map[string][]string{secretLabel: {secretKeyword}},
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
			Actions: []rules.Action{{Type: "move", Value: "Archive"}},
		}},
	}
	msg := imapadapter.Message{ID: "42", Sender: "a@example.com", Subject: "hello"}

	_ = p.tagWithLabel(context.Background(), uc, msg, secretLabel, "test")
	p.maybeSendPushNotification(uc, msg, secretLabel, []string{secretKeyword})
	_, _ = p.applyFilterRules(context.Background(), uc, msg, 42)
	p.recordTick(uc, 1, tickResult{processed: 1}, false)

	logged := out.String()
	for _, secret := range []string{secretLabel, secretKeyword, secretRule, "$OtherSecretKeyword99", "canary-user-99@test.invalid"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("poller log leaked user-defined metadata %q:\n%s", secret, logged)
		}
	}
}
