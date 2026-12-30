package replica

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// TestEveryEnvironmentVariableIsClassified fails on a variable the operator docs, the
// example .env or the server's own reads name that is neither Shared nor PerHost, and on a
// classified name nothing names any more.
func TestEveryEnvironmentVariableIsClassified(t *testing.T) {
	names := map[string]string{}
	add := func(src, text string, re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			names[m[1]] = src
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	add(".env.example", read("../../../.env.example"), regexp.MustCompile(`(?m)^#? ?([A-Z][A-Z0-9_]{2,})=`))
	add("docs/CONFIGURATION.md", read("../../../docs/CONFIGURATION.md"), regexp.MustCompile("`([A-Z][A-Z0-9_]{3,})`"))
	code := regexp.MustCompile(`(?:Getenv|LookupEnv|SecretFile|envBool|envInt|envDuration)\("([A-Z][A-Z0-9_]+)"`)
	consts := regexp.MustCompile(`"((?:KYPOST|POW|ALLOW|TRUSTED|RATE|CLASSIFY|SMTP|UNHEALTHY|MFA|LOG|SECRET|STATE|CONFIG|WEB)_[A-Z0-9_]+)"`)
	_ = filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "third_party") {
			return err
		}
		text := read(p)
		add(p, text, code)
		if strings.Contains(p, "/config/") {
			add(p, text, consts)
		}
		return nil
	})
	perHost := map[string]bool{}
	for _, n := range PerHost {
		if perHost[n] {
			t.Errorf("%s is listed twice as per host", n)
		}
		perHost[n] = true
		if _, ok := Shared[n]; ok {
			t.Errorf("%s is both shared and per host", n)
		}
	}
	// Prose words the docs put in backticks, not settings.
	notSettings := map[string]bool{"TRUE": true}
	for n, src := range names {
		_, multi := MultiShared[n]
		if _, shared := Shared[n]; !shared && !multi && !perHost[n] && !notSettings[n] {
			t.Errorf("%s (named in %s) is not classified as Shared or PerHost", n, src)
		}
	}
	for n := range Shared {
		if _, ok := names[n]; !ok {
			t.Errorf("shared %s is named nowhere", n)
		}
	}
}

func fingerprintKey(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "totp-secret.key")
	if _, err := cryptutil.LoadOrCreateKey(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// An unset hourly or daily limit of the whole platform compares as its default.
func TestPlatformLimitDefaultsAreShared(t *testing.T) {
	key := fingerprintKey(t)
	for _, variable := range []string{"KYPOST_EXTERNAL_CELL_RECIPIENTS_PER_DAY", "KYPOST_MASKED_CREATIONS_PER_HOUR"} {
		single, err := Fingerprint(key, env(nil), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := single[variable]; ok {
			t.Fatal("single-tenant default record changed")
		}
		baseline, err := Fingerprint(key, env(map[string]string{"KYPOST_TENANCY": "multi"}), nil)
		if err != nil {
			t.Fatal(err)
		}
		explicit, _ := Fingerprint(key, env(map[string]string{"KYPOST_TENANCY": "multi", variable: "500"}), nil)
		if names := Diff(baseline, explicit); len(names) != 0 {
			t.Fatal("effective default differs", names)
		}
		lower, _ := Fingerprint(key, env(map[string]string{"KYPOST_TENANCY": "multi", variable: "400"}), nil)
		if names := Diff(baseline, lower); !slices.Equal(names, []string{variable}) {
			t.Fatal("replica budget mismatch was accepted", names)
		}
	}
}

// asBefore is the record a server from before native_signin wrote: its address as written.
func asBefore(t *testing.T, key string, vars map[string]string) map[string]string {
	t.Helper()
	out, err := Fingerprint(key, env(vars), nil)
	if err != nil {
		t.Fatal(err)
	}
	plain := maps.Clone(vars)
	delete(plain, config.AndroidAssetLinksEnv)
	delete(plain, config.AppleAppIDEnv)
	unmarked, err := Fingerprint(key, env(plain), nil)
	if err != nil {
		t.Fatal(err)
	}
	out["SERVER_BASE_URL"] = unmarked["SERVER_BASE_URL"]
	return out
}

// While phones can sign in, a server from before native_signin never runs beside one that knows it,
// whichever starts second and whether or not the older one has the setting. With sign-in off a
// rolling update goes on working.
func TestNativeSignInRefusesServersWithoutTheColumn(t *testing.T) {
	key := fingerprintKey(t)
	record := func(vars map[string]string) map[string]string {
		got, err := Fingerprint(key, env(vars), nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	off := map[string]string{"KYPOST_TENANCY": "multi", "SERVER_BASE_URL": "https://mail.example.org"}
	both := maps.Clone(off)
	for _, name := range []string{config.AndroidAssetLinksEnv, config.AppleAppIDEnv} {
		on := maps.Clone(off)
		on[name], both[name] = "setting", "setting"
		for other, older := range map[string]map[string]string{
			"an older one with the setting": asBefore(t, key, on), "an older one without it": asBefore(t, key, off),
			"this version without it": record(off),
		} {
			for order, names := range map[string][]string{"after": Diff(older, record(on)), "before": Diff(record(on), older)} {
				if !slices.Equal(names, []string{"SERVER_BASE_URL"}) {
					t.Errorf("%s: started %s %s: %v", name, order, other, names)
				}
			}
		}
	}
	// The second platform joins a running deployment: every replica already knows the column.
	for _, name := range []string{config.AndroidAssetLinksEnv, config.AppleAppIDEnv} {
		one := maps.Clone(both)
		delete(one, name)
		if names := append(Diff(record(one), record(both)), Diff(record(both), record(one))...); len(names) != 0 {
			t.Errorf("adding %s to the other platform is refused: %v", name, names)
		}
	}
	// Off everywhere, and single-tenant installs, where these settings switch nothing on.
	single := maps.Clone(both)
	delete(single, "KYPOST_TENANCY")
	for _, vars := range []map[string]string{off, single} {
		if names := Diff(asBefore(t, key, vars), record(vars)); len(names) != 0 {
			t.Errorf("a rolling update is refused: %v %v", vars, names)
		}
	}
}

// A server from before the hosted send rule never runs beside one that enforces it. Counting is a
// rolling update.
func TestEnforcingRefusesServersWithoutTheRule(t *testing.T) {
	key := fingerprintKey(t)
	record := func(tenancy, mode string) map[string]string {
		got, err := Fingerprint(key, env(map[string]string{"KYPOST_TENANCY": tenancy, "SERVER_BASE_URL": "https://mail.example.org", config.InternalEncryptionEnv: mode}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	older := record("multi", "") // it doesn't know the setting, set or not
	for order, names := range map[string][]string{"after": Diff(older, record("multi", "enforce")), "before": Diff(record("multi", "enforce"), older)} {
		if !slices.Equal(names, []string{"SERVER_BASE_URL"}) {
			t.Errorf("enforcing, started %s an older one: %v", order, names)
		}
	}
	if names := append(Diff(older, record("multi", "report")), Diff(record("multi", "report"), older)...); len(names) != 0 {
		t.Errorf("counting is no rolling update: %v", names)
	}
	if names := Diff(record("", ""), record("", "enforce")); slices.Contains(names, "SERVER_BASE_URL") {
		t.Errorf("a server for one organisation: %v", names)
	}
}

// Through the real record: switching phone sign-in on is refused until it is accepted, and then
// every replica with it starts and one without it does not.
func TestSwitchingPhoneSignInOnNeedsAccept(t *testing.T) {
	dbbackend.RequirePostgres(t)
	st, key := globalStore(t, t.TempDir()), fingerprintKey(t)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("SERVER_BASE_URL", "https://mail.example.org")
	t.Setenv(config.AndroidAssetLinksEnv, "")
	t.Setenv(config.AppleAppIDEnv, "")
	start := func() error { return CheckConfig(t.Context(), st, key, nil) }
	refused := func(when string) {
		t.Helper()
		err := start()
		if !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), "SERVER_BASE_URL") || !strings.Contains(err.Error(), config.AppleAppIDEnv) {
			t.Fatalf("%s: %v", when, err)
		}
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.AppleAppIDEnv, "TATYN4X57D.org.kysecurity.mail")
	refused("sign-in on beside replicas without it")
	refused("a second try") // the refusal recorded nothing
	if changed, err := Accept(t.Context(), st, key, nil); err != nil || !slices.Equal(changed, []string{"SERVER_BASE_URL"}) {
		t.Fatal(changed, err)
	}
	for range 2 {
		if err := start(); err != nil {
			t.Fatal("a replica with the accepted settings:", err)
		}
	}
	t.Setenv(config.AppleAppIDEnv, "")
	refused("a replica without sign-in beside others with it")
	if _, err := Accept(t.Context(), st, key, nil); err != nil {
		t.Fatal(err)
	}
	if err := start(); err != nil {
		t.Fatal("switched off and accepted:", err)
	}
}

// The SSO start rate joins the record only when changed: unset and the Compose default
// leave an existing record byte for byte as it was.
func TestSSOStartRateDefaultKeepsTheRecord(t *testing.T) {
	key := fingerprintKey(t)
	const variable = "KYPOST_SSO_START_PER_MINUTE"
	unset, err := Fingerprint(key, env(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"300", " 300 "} {
		got, _ := Fingerprint(key, env(map[string]string{variable: v}), nil)
		if !maps.Equal(unset, got) {
			t.Fatalf("%s=%q changed the record", variable, v)
		}
	}
	raised, _ := Fingerprint(key, env(map[string]string{variable: "600"}), nil)
	if _, ok := raised[variable]; !ok {
		t.Fatalf("a changed %s did not join the record", variable)
	}
	other, _ := Fingerprint(key, env(map[string]string{variable: "900"}), nil)
	if names := Diff(raised, other); !slices.Equal(names, []string{variable}) {
		t.Fatal("two different SSO start rates were not told apart", names)
	}
}

// KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN is Shared (canonical default 64) so a replica
// cannot silently disable schema retirement (0) or run a mismatched cap; changing it
// requires accept-replica-config. KYPOST_DATABASE_MAX_CONN_LIFETIME stays PerHost
// (process-local pool tuning with a mandatory 10s..24h floor).
func TestMaxSchemasPerConnIsSharedAndNormalized(t *testing.T) {
	key := fingerprintKey(t)
	const sharedVar = "KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN"
	const perHostVar = "KYPOST_DATABASE_MAX_CONN_LIFETIME"

	if _, ok := Shared[sharedVar]; !ok {
		t.Fatalf("%s must be classified in Shared", sharedVar)
	}
	if slices.Contains(PerHost, sharedVar) {
		t.Fatalf("%s must not be in PerHost", sharedVar)
	}
	if !slices.Contains(PerHost, perHostVar) {
		t.Fatalf("%s must remain in PerHost", perHostVar)
	}

	baseline, err := Fingerprint(key, env(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"64", " 64 "} {
		got, err := Fingerprint(key, env(map[string]string{sharedVar: v}), nil)
		if err != nil {
			t.Fatal(err)
		}
		if names := Diff(baseline, got); len(names) != 0 {
			t.Fatalf("%s=%q differed from unset default: %v", sharedVar, v, names)
		}
	}
	for _, mismatchVal := range []string{"0", "128"} {
		got, err := Fingerprint(key, env(map[string]string{sharedVar: mismatchVal}), nil)
		if err != nil {
			t.Fatal(err)
		}
		if names := Diff(baseline, got); !slices.Equal(names, []string{sharedVar}) {
			t.Fatalf("%s=%q vs default: got diff %v, want [%s]", sharedVar, mismatchVal, names, sharedVar)
		}
	}
	diffLife, err := Fingerprint(key, env(map[string]string{perHostVar: "2m"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if names := Diff(baseline, diffLife); len(names) != 0 {
		t.Fatalf("per-host %s changed fingerprint: %v", perHostVar, names)
	}

	// Upgrade compatibility: an older release wrote a stored fingerprint without
	// KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN. Diff ignores missing keys and CheckConfig
	// merges the default (64) into the stored record without requiring accept-replica-config;
	// afterward a replica setting 0 (disabled) is refused naming only that field.
	preUpgrade := maps.Clone(baseline)
	delete(preUpgrade, sharedVar)
	if names := Diff(preUpgrade, baseline); len(names) != 0 {
		t.Fatalf("pre-upgrade record without %s differed from default: %v", sharedVar, names)
	}

	// End-to-end CheckConfig upgrade merge + refusal of mismatched cap (0).
	ctx := context.Background()
	dir := t.TempDir()
	st := globalStore(t, dir)
	t.Setenv(sharedVar, "")
	liveBase, err := Fingerprint(key, os.Getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	storedPreUpgrade := maps.Clone(liveBase)
	delete(storedPreUpgrade, sharedVar)
	rawPre, err := json.Marshal(storedPreUpgrade)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(FingerprintSetting, string(rawPre)); err != nil {
		t.Fatal(err)
	}
	if err := CheckConfig(ctx, st, key, nil); err != nil {
		t.Fatalf("CheckConfig failed on pre-upgrade record without %s: %v", sharedVar, err)
	}
	mergedRaw, err := st.Setting(FingerprintSetting)
	if err != nil {
		t.Fatal(err)
	}
	var merged map[string]string
	if err := json.Unmarshal([]byte(mergedRaw), &merged); err != nil {
		t.Fatal(err)
	}
	if _, ok := merged[sharedVar]; !ok {
		t.Fatalf("CheckConfig did not merge %s into pre-upgrade record", sharedVar)
	}
	t.Setenv(sharedVar, "0")
	err = CheckConfig(ctx, st, key, nil)
	if !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), sharedVar) {
		t.Fatalf("CheckConfig with %s=0 after merge: got %v, want ErrConfigMismatch naming %s", sharedVar, err, sharedVar)
	}
	if got := Diff(merged, func() map[string]string {
		fp, err := Fingerprint(key, os.Getenv, nil)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}()); !slices.Equal(got, []string{sharedVar}) {
		t.Fatalf("Diff after merge with %s=0: got %v, want [%s]", sharedVar, got, sharedVar)
	}
}

// Each shared setting that differs is named, alone and without its value; per-host settings
// may differ; canonical forms agree.
func TestEverySharedFieldIsCompared(t *testing.T) {
	key := fingerprintKey(t)
	base := map[string]string{}
	stored, err := Fingerprint(key, env(base), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name := range Shared {
		changed := map[string]string{name: "a-different-value-7f3a"}
		cur, _ := Fingerprint(key, env(changed), nil)
		if got := Diff(stored, cur); !slices.Equal(got, []string{name}) {
			t.Errorf("changing %s: diff %v", name, got)
		}
		if err := mismatch(Diff(stored, cur)); strings.Contains(err.Error(), "7f3a") {
			t.Errorf("the refusal for %s carries its value: %v", name, err)
		}
	}
	for _, name := range PerHost {
		cur, _ := Fingerprint(key, env(map[string]string{name: "per-host-value"}), nil)
		if got := Diff(stored, cur); len(got) != 0 {
			t.Errorf("per-host %s differs: %v", name, got)
		}
	}
	a, _ := Fingerprint(key, env(map[string]string{"RATE_LIMIT_EXEMPT_CIDRS": "10.0.0.1/8, 192.168.1.0/24,10.0.0.0/8", "TRUSTED_PROXY_CIDRS": "::1"}), nil)
	b, _ := Fingerprint(key, env(map[string]string{"RATE_LIMIT_EXEMPT_CIDRS": "192.168.1.0/24 10.0.0.0/8", "TRUSTED_PROXY_CIDRS": "::1/128"}), nil)
	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("canonical networks differ: %v", got)
	}
	other := fingerprintKey(t)
	cur, _ := Fingerprint(other, env(map[string]string{"SERVER_BASE_URL": "x"}), nil)
	if got := Diff(stored, cur); !slices.Equal(got, []string{KeyField}) {
		t.Errorf("a different key: diff %v, want the key alone", got)
	}
	// A setting an upgrade added is no difference.
	delete(cur, "SERVER_BASE_URL")
	same, _ := Fingerprint(key, env(base), nil)
	delete(same, "SERVER_BASE_URL")
	if got := Diff(same, stored); len(got) != 0 {
		t.Errorf("a field missing from the record differs: %v", got)
	}
}

func globalStore(t *testing.T, dir string) *state.Store {
	t.Helper()
	s, err := state.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestReplicaConfigRecordsAndRefuses(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	key := fingerprintKey(t)
	dir := t.TempDir()
	st := globalStore(t, dir)
	t.Setenv("SERVER_BASE_URL", "https://mail.example.org")
	t.Setenv("WEB_PORT", "5866")
	if err := CheckConfig(ctx, st, key, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PORT", "6000")
	if err := CheckConfig(ctx, globalStore(t, dir), key, nil); err != nil {
		t.Fatalf("a per-host difference refused: %v", err)
	}
	t.Setenv("SERVER_BASE_URL", "https://other.example.org")
	err := CheckConfig(ctx, globalStore(t, dir), key, nil)
	if !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), "SERVER_BASE_URL") || strings.Contains(err.Error(), "other.example") {
		t.Fatalf("shared difference: %v", err)
	}
	if err := CheckConfig(ctx, st, fingerprintKey(t), nil); err == nil || !strings.Contains(err.Error(), KeyField) || strings.Contains(err.Error(), "SERVER_BASE_URL") {
		t.Fatalf("different key: %v", err)
	}
	changed, err := Accept(ctx, st, key, nil)
	if err != nil || !slices.Equal(changed, []string{"SERVER_BASE_URL"}) {
		t.Fatalf("Accept = %v, %v", changed, err)
	}
	if err := CheckConfig(ctx, st, key, nil); err != nil {
		t.Fatalf("after accept: %v", err)
	}
	if _, err := Accept(ctx, st, fingerprintKey(t), nil); err == nil {
		t.Fatal("Accept took a different key")
	}
}

// Two first starts with different settings: one records, the other refuses.
func TestFirstStartsRaceThroughTheRecord(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	key := fingerprintKey(t)
	dir := t.TempDir()
	a, b := globalStore(t, dir), globalStore(t, dir)
	var errs [2]error
	var wg sync.WaitGroup
	for i, st := range []*state.Store{a, b} {
		wg.Go(func() {
			cur, err := Fingerprint(key, env(map[string]string{"SERVER_BASE_URL": []string{"https://a", "https://b"}[i]}), nil)
			if err != nil {
				errs[i] = err
				return
			}
			errs[i] = st.Serialized(ctx, "replica-config", func(context.Context) error {
				raw, err := st.Setting(FingerprintSetting)
				if errors.Is(err, state.ErrNotFound) {
					return st.SetSetting(FingerprintSetting, encode(cur))
				}
				if d := Diff(decode(t, raw), cur); len(d) > 0 {
					return mismatch(d)
				}
				return err
			})
		})
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("want exactly one refusal: %v / %v", errs[0], errs[1])
	}
}

func encode(m map[string]string) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func decode(t *testing.T, raw string) map[string]string {
	t.Helper()
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Error(err)
	}
	return out
}

func roots(t *testing.T) []string {
	return []string{t.TempDir(), t.TempDir(), t.TempDir()}
}

func TestTopologyGuard(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	dir := t.TempDir()
	st := globalStore(t, dir)
	set := roots(t)
	noEnv := env(nil)
	_, release, err := Start(ctx, Process{Store: st, Role: "api", Roots: set, BootID: "boot-1", Getenv: noEnv})
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range set {
		if _, err := os.Stat(filepath.Join(root, VolumeIDFile)); err != nil {
			t.Fatalf("first start wrote no ID into %s: %v", root, err)
		}
	}
	_, second, err := Start(ctx, Process{Store: globalStore(t, dir), Role: "daemon", Roots: set, BootID: "boot-1", Getenv: noEnv})
	if err != nil {
		t.Fatalf("a second instance on one host and volume set: %v", err)
	}
	for i := range set {
		missing := slices.Clone(set)
		missing[i] = t.TempDir()
		if _, _, err := Start(ctx, Process{Store: st, Role: "api", Roots: missing, BootID: "boot-1", Getenv: noEnv}); !errors.Is(err, ErrVolumes) {
			t.Fatalf("root %d missing its ID: %v", i, err)
		}
		other := slices.Clone(set)
		other[i] = t.TempDir()
		if err := os.WriteFile(filepath.Join(other[i], VolumeIDFile), []byte("another-deployment\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Start(ctx, Process{Store: st, Role: "api", Roots: other, BootID: "boot-1", Getenv: noEnv}); !errors.Is(err, ErrVolumes) {
			t.Fatalf("root %d from another deployment: %v", i, err)
		}
	}
	if _, _, err := Start(ctx, Process{Store: st, Role: "api", Roots: set, BootID: "boot-2", Getenv: noEnv}); !errors.Is(err, ErrHost) {
		t.Fatalf("another kernel beside a live instance: %v", err)
	}
	if _, _, err := Start(ctx, Process{Store: st, Role: "api", Roots: set, BootID: "boot-1", Getenv: env(map[string]string{"KYPOST_NATIVE_RECEIVER": "true"})}); !errors.Is(err, ErrReceiver) {
		t.Fatalf("receiver on PostgreSQL: %v", err)
	}
	release()
	second()
	// The dead instances no longer pin the host.
	_, third, err := Start(ctx, Process{Store: st, Role: "api", Roots: set, BootID: "boot-2", Getenv: noEnv})
	if err != nil {
		t.Fatalf("after every instance stopped, another boot ID: %v", err)
	}
	third()
}

// Table mode (MH7) admits a replica on another kernel with its own disks, writes no volume ID
// file and records the deployment's volume ID; the Maddy refusal stays.
func TestTableModeLiftsHostChecks(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	st := globalStore(t, t.TempDir())
	noEnv := env(nil)
	_, first, err := Start(ctx, Process{Store: st, Role: "api", Roots: roots(t), BootID: "host-a", Getenv: noEnv, Table: true})
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	other := roots(t)
	_, second, err := Start(ctx, Process{Store: st, Role: "daemon", Roots: other, BootID: "host-b", Getenv: noEnv, Table: true})
	if err != nil {
		t.Fatalf("another host with its own volumes in table mode: %v", err)
	}
	defer second()
	for _, root := range other {
		if _, err := os.Stat(filepath.Join(root, VolumeIDFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("table mode wrote %s into %s: %v", VolumeIDFile, root, err)
		}
	}
	live, err := st.LiveInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := st.Setting(volumeSetting)
	if err != nil || len(live) != 2 || live[0].VolumeID != recorded || live[1].VolumeID != recorded {
		t.Fatalf("instances %+v, recorded volume %q (%v)", live, recorded, err)
	}
	if _, _, err := Start(ctx, Process{Store: st, Role: "api", Roots: other, BootID: "host-c", Getenv: env(map[string]string{"KYPOST_NATIVE_RECEIVER": "true"}), Table: true}); !errors.Is(err, ErrReceiver) {
		t.Fatalf("receiver in table mode: %v", err)
	}
}

// Table mode (MH5) records each provisioned key's digest: a host holding a different key is
// refused naming that key only, a key rotation is accepted offline, and single mode's record
// carries no key entry.
func TestProvisionedKeysAreFingerprinted(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	key := fingerprintKey(t)
	dir := t.TempDir()
	st := globalStore(t, dir)
	pow := filepath.Join(t.TempDir(), "pow.key")
	write := func(b byte) {
		if err := os.WriteFile(pow, []byte(strings.Repeat(string(rune('A'+b)), 44)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keys := map[string]string{"pow.key": pow}
	write(0)
	single, err := Fingerprint(key, env(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := single["pow.key"]; ok {
		t.Fatal("single mode fingerprinted a key")
	}
	if err := CheckConfig(ctx, st, key, keys); err != nil {
		t.Fatal(err)
	}
	write(1)
	err = CheckConfig(ctx, globalStore(t, dir), key, keys)
	if !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), "pow.key") || strings.Contains(err.Error(), "BBBB") {
		t.Fatalf("different key on one host: %v", err)
	}
	changed, err := Accept(ctx, st, key, keys)
	if err != nil || !slices.Equal(changed, []string{"pow.key"}) {
		t.Fatalf("rotation Accept = %v, %v", changed, err)
	}
	if err := CheckConfig(ctx, st, key, keys); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if err := os.Remove(pow); err != nil {
		t.Fatal(err)
	}
	if err := CheckConfig(ctx, st, key, keys); err == nil || !strings.Contains(err.Error(), "pow.key") {
		t.Fatalf("missing key: %v", err)
	}
}

// KY_CELLS (MH9) joins the fingerprint only when set, so a single-tenant record is unchanged,
// and two replicas serving other cells differ (compared as a sorted list).
func TestCellsAreSharedOnlyWhenSet(t *testing.T) {
	key := fingerprintKey(t)
	single, err := Fingerprint(key, env(map[string]string{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := single["KY_CELLS"]; ok {
		t.Fatal("an unset KY_CELLS is in the fingerprint")
	}
	a, _ := Fingerprint(key, env(map[string]string{"KY_CELLS": "us-east-1,us-east-2"}), nil)
	b, _ := Fingerprint(key, env(map[string]string{"KY_CELLS": " us-east-2, us-east-1"}), nil)
	c, _ := Fingerprint(key, env(map[string]string{"KY_CELLS": "us-east-1"}), nil)
	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("the same cells in another order differ: %v", got)
	}
	if got := Diff(a, c); !slices.Equal(got, []string{"KY_CELLS"}) {
		t.Errorf("other cells: diff %v", got)
	}
	if err := mismatch(Diff(a, c)); strings.Contains(err.Error(), "us-east") {
		t.Errorf("the refusal carries a value: %v", err)
	}
}

// KY_APPLE_APP_ID joins the record only when set. A replica that has it runs beside one that
// does not, in either order (a rollout, and a rollback to a build that does not know it);
// two different IDs are refused.
func TestAppleAppIDIsSharedOnlyWhenSet(t *testing.T) {
	key := fingerprintKey(t)
	with := func(id string) map[string]string {
		got, err := Fingerprint(key, env(map[string]string{config.AppleAppIDEnv: id}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	unset, production, staging := with(""), with("TATYN4X57D.org.kysecurity.mail"), with("TATYN4X57D.org.kysecurity.mail.staging")
	if _, ok := unset[config.AppleAppIDEnv]; ok {
		t.Error("an unset app ID is in the record")
	}
	if got := Diff(unset, staging); len(got) != 0 {
		t.Errorf("adding it beside a replica without it: %v", got)
	}
	if got := Diff(staging, unset); len(got) != 0 {
		t.Errorf("rolling back to a build without it: %v", got)
	}
	if got := Diff(production, staging); !slices.Equal(got, []string{config.AppleAppIDEnv}) {
		t.Errorf("two different app IDs: %v", got)
	}
}

// Which keys may read the list of customers' domains is one decision for all replicas.
func TestSendingGatewayPinsAreSharedOnlyWhenSet(t *testing.T) {
	key, a, b := fingerprintKey(t), strings.Repeat("a", 64), strings.Repeat("b", 64)
	with := func(pins string) map[string]string {
		got, err := Fingerprint(key, env(map[string]string{config.SendingGatewayPinsEnv: pins}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if _, ok := with("")[config.SendingGatewayPinsEnv]; ok {
		t.Error("an unset list is in the record")
	}
	if got := Diff(with(a+","+b), with(b+", "+a)); len(got) != 0 {
		t.Errorf("the same keys in another order: %v", got)
	}
	if got := Diff(with(a+","+b), with(a)); !slices.Equal(got, []string{config.SendingGatewayPinsEnv}) {
		t.Errorf("other keys: %v", got)
	}
}

// A replica serving other cells than the deployment's record is refused at start.
func TestReplicaWithOtherCellsRefused(t *testing.T) {
	dbbackend.RequirePostgres(t)
	ctx := context.Background()
	key, dir := fingerprintKey(t), t.TempDir()
	t.Setenv("KY_CELLS", "us-east-1")
	if err := CheckConfig(ctx, globalStore(t, dir), key, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KY_CELLS", "us-east-1,us-east-2")
	if err := CheckConfig(ctx, globalStore(t, dir), key, nil); !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), "KY_CELLS") {
		t.Fatalf("other cells: %v", err)
	}
	t.Setenv("KY_CELLS", " us-east-1 ")
	if err := CheckConfig(ctx, globalStore(t, dir), key, nil); err != nil {
		t.Fatalf("the same cell: %v", err)
	}
}

// Outbound scanning is compared even when unset: a replica without it never starts beside one
// that scans, in either order, and unset agrees with the explicit defaults.
func TestScannerSettingsComparedWhenUnset(t *testing.T) {
	key := fingerprintKey(t)
	on := map[string]string{"KYPOST_OUTBOUND_RSPAMD_URL": "http://rspamd:11333/checkv2"}
	unset, _ := Fingerprint(key, env(map[string]string{}), nil)
	scanning, _ := Fingerprint(key, env(on), nil)
	if got := Diff(unset, scanning); !slices.Equal(got, []string{"KYPOST_OUTBOUND_RSPAMD_URL"}) {
		t.Errorf("unset then scanning: diff %v", got)
	}
	if got := Diff(scanning, unset); !slices.Equal(got, []string{"KYPOST_OUTBOUND_RSPAMD_URL"}) {
		t.Errorf("scanning then unset: diff %v", got)
	}
	explicit, _ := Fingerprint(key, env(map[string]string{"KYPOST_OUTBOUND_SCAN": "true", "KYPOST_OUTBOUND_RSPAMD_URL": "http://rspamd:11333/checkv2"}), nil)
	if got := Diff(scanning, explicit); len(got) != 0 {
		t.Errorf("the same scanner with the flag spelled out differs: %v", got)
	}
	defaults, _ := Fingerprint(key, env(map[string]string{"KYPOST_OUTBOUND_SCAN": "false", "KYPOST_OUTBOUND_REJECT_SCORE": "15.0",
		"KYPOST_OUTBOUND_SPAM_STRIKES": "3", "KYPOST_OUTBOUND_SCAN_TIMEOUT_SECONDS": " 10"}), nil)
	if got := Diff(unset, defaults); len(got) != 0 {
		t.Errorf("explicit defaults differ from unset: %v", got)
	}
	if !dbbackend.OnPostgresTest() {
		return
	}
	ctx := context.Background()
	for _, order := range [][2]map[string]string{{on, {}}, {{}, on}} {
		dir := t.TempDir()
		for k, v := range order[0] {
			t.Setenv(k, v)
		}
		if err := CheckConfig(ctx, globalStore(t, dir), key, nil); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", order[1]["KYPOST_OUTBOUND_RSPAMD_URL"])
		if err := CheckConfig(ctx, globalStore(t, dir), key, nil); !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), "KYPOST_OUTBOUND_RSPAMD_URL") {
			t.Fatalf("mixed scanning replicas: %v", err)
		}
	}
}

// Another bucket, endpoint or prefix refuses the start, so no process reads message bodies
// from a place this deployment did not write them to: also when the prefix was never set, or
// is no longer.
func TestCheckConfigRefusesAnotherBucket(t *testing.T) {
	dbbackend.RequirePostgres(t)
	key := fingerprintKey(t)
	for name, c := range map[string]struct{ before, after map[string]string }{
		"bucket":           {nil, map[string]string{"KYPOST_S3_BUCKET": "copy"}},
		"endpoint":         {nil, map[string]string{"KYPOST_S3_ENDPOINT": "https://other.example.test"}},
		"prefix":           {map[string]string{"KYPOST_S3_PREFIX": "mail"}, map[string]string{"KYPOST_S3_PREFIX": "mial"}},
		"prefix set":       {nil, map[string]string{"KYPOST_S3_PREFIX": "mail"}},
		"prefix taken out": {map[string]string{"KYPOST_S3_PREFIX": "mail"}, map[string]string{"KYPOST_S3_PREFIX": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KYPOST_TENANCY", "multi")
			t.Setenv("KYPOST_S3_ENDPOINT", "https://s3.example.test")
			t.Setenv("KYPOST_S3_BUCKET", "mail")
			t.Setenv("KYPOST_S3_PREFIX", "")
			for k, v := range c.before {
				t.Setenv(k, v)
			}
			dir := t.TempDir()
			if err := CheckConfig(t.Context(), globalStore(t, dir), key, nil); err != nil {
				t.Fatal(err)
			}
			var changed string
			for k, v := range c.after {
				changed = k
				t.Setenv(k, v)
			}
			if err := CheckConfig(t.Context(), globalStore(t, dir), key, nil); !errors.Is(err, ErrConfigMismatch) || !strings.Contains(err.Error(), changed) {
				t.Fatalf("a start with another %s: %v", changed, err)
			}
		})
	}
}

// One replica can't rewrite stored copies while the others don't: unset is off, and differs.
func TestStoredCopiesSettingIsShared(t *testing.T) {
	key := fingerprintKey(t)
	const variable = "KYPOST_SEAL_STORED_COPIES"
	of := func(v string) map[string]string {
		t.Helper()
		f, err := Fingerprint(key, env(map[string]string{variable: v}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if names := Diff(of(""), of(" OFF ")); len(names) != 0 {
		t.Fatal("unset and off differ", names)
	}
	for _, v := range []string{"count", "on"} {
		if names := Diff(of(""), of(v)); !slices.Equal(names, []string{variable}) {
			t.Fatalf("%s beside an unset replica was accepted: %v", v, names)
		}
	}
}
