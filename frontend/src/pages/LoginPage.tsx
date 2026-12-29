import { LoginLoader } from "../LoginLoader";
import { FormEvent, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { credentialFields, deriveCredential } from "../api/auth";
import { Navigate, useLocation, useNavigate } from "react-router";
import { getJSON, HttpError, postJSON } from "../api/client";
import type { AuthState } from "../auth";
import { CaptchaWidget, type CaptchaProvider } from "../components/CaptchaWidget";
import { ChangePasswordForm } from "../components/ChangePasswordForm";
import { ThemeSwitcher } from "../components/ThemeSwitcher";
import { AppMark, LoginIcon } from "./read/icons";
import { APP_NAME, profile } from "../brand";
import { LegalFooter } from "../components/LegalFooter";
import { KeyringError } from "../ky-ui/keyring.js";
import { startHostedSignIn, wipeForSignOut } from "../lib/hostedKeyring";

// /api/auth/login's 401 body is always one of: "invalid credentials",
// "captcha verification failed", "security check expired, please try
// again", or the pow wrong-address message — never anything that reveals
// whether a username exists, so surfacing it is safe. It matters for the
// last two: without this, a stale challenge or a phone's wifi->cellular
// handoff both rendered as "Check username and password", which is the
// opposite of the right advice and, worse, told the user their password
// was wrong on the one path where the lockout strike was refunded because
// it *wasn't* a credential problem.
//
// HttpError's .message is built as `request failed: ${status} - ${detail}`
// (see requestJSON in api/client.ts); stripping that fixed prefix is how
// the server's own text comes back out. Returns undefined rather than the
// generic fallback so a caller can tell "no server message" apart from
// "server message happened to be empty".
function loginServerMessage(err: unknown): string | undefined {
  if (!(err instanceof HttpError) || err.status !== 401) {
    return undefined;
  }
  const prefix = `request failed: ${err.status} - `;
  return err.message.startsWith(prefix) ? err.message.slice(prefix.length) : undefined;
}

// The account was reset while this sign-in was under way (writeSignInChanged): it is over, and
// no further code or approval can finish it.
const SIGN_IN_CHANGED = "Your account changed while you were signing in. Sign in again.";
function signInChanged(err: unknown): boolean {
  return err instanceof HttpError && err.status === 403 && err.message.includes("sign-in changed");
}

// The second factor's 401 is about the code; any other failure is not, and the same code may
// still be good.
function secondFactorMessage(err: unknown, recoveryCode: boolean): string {
  if (err instanceof HttpError && (err.status === 400 || err.status === 401)) {
    return recoveryCode ? "Invalid recovery code." : "Invalid authentication code.";
  }
  if (err instanceof HttpError && err.status === 429) {
    return "Too many failed attempts. Please wait a few minutes before trying again.";
  }
  return "Your code could not be checked just now. Try again shortly.";
}

// Refused for good, as opposed to a fault or "not yet" that asking again may get past.
function refused(err: unknown): boolean {
  return err instanceof HttpError && err.status >= 400 && err.status < 500 && ![408, 409, 429].includes(err.status);
}

type LoginPageProps = {
  auth: AuthState;
  onAuthChanged: () => Promise<void> | void;
  mode?: "login" | "password";
};

type CaptchaConfig = {
  provider: CaptchaProvider | "";
  siteKey: string;
};

export function LoginPage(props: LoginPageProps) {
  if (props.mode === "password") return <PasswordLogin {...props} />;
  if (props.auth.authenticated && !props.auth.mustChangePassword) return <Navigate to="/read" replace />;
  return <SignInEntry {...props} />;
}

const ssoStart = "/api/auth/oidc/login";

// A new organisation's mailbox is there within seconds; past the wait, somebody has to look.
const MAILBOX_ASK_MS = 5_000;
const MAILBOX_SIGN_IN_MS = 30_000;
const MAILBOX_WAIT_MS = 3 * 60_000;

type SignInConfig =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "ready"; hosted: boolean; enabled: boolean; domainRouting: boolean; issuerUrl: string };

type SignInStep =
  | { kind: "email" }
  | { kind: "sso"; email: string }
  | { kind: "password"; username: string; manualSSO: boolean };

function SignInEntry(props: LoginPageProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const fieldId = useId();
  const [config, setConfig] = useState<SignInConfig>({ kind: "loading" });
  const [reload, setReload] = useState(0);
  const [step, setStep] = useState<SignInStep>({ kind: "email" });
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [waitOver, setWaitOver] = useState(false);
  const redirected = useRef(false);
  const query = new URLSearchParams(location.search);
  const entry: unknown = location.state;
  const previousPath = entry && typeof entry === "object" && "returnTo" in entry && typeof entry.returnTo === "string" ? entry.returnTo : "/read";
  const returnTo = query.get("returnTo") ?? previousPath;
  const ssoError = query.has("ssoError");
  const noMailbox = query.get("ssoError") === "no_mailbox";
  const mailboxPending = query.get("ssoError") === "mailbox_pending";
  const signedOut = query.has("signedOut");
  const hosted = config.kind === "ready" && config.hosted;

  useEffect(() => {
    let cancelled = false;
    getJSON<unknown>("/api/auth/sso-config?browser=1")
      .then((value) => {
        if (cancelled) return;
        if (!value || typeof value !== "object" || !("enabled" in value) || typeof value.enabled !== "boolean") {
          setConfig({ kind: "unavailable" });
          return;
        }
        setConfig({
          kind: "ready",
          enabled: value.enabled,
          hosted: "hosted" in value && value.hosted === true,
          domainRouting: "domainRouting" in value && value.domainRouting === true,
          issuerUrl: "issuerUrl" in value && typeof value.issuerUrl === "string" ? value.issuerUrl : "",
        });
      })
      .catch(() => { if (!cancelled) setConfig({ kind: "unavailable" }); });
    return () => { cancelled = true; };
  }, [reload]);

  useEffect(() => {
    if (hosted && !ssoError && !signedOut && !redirected.current) {
      redirected.current = true;
      void hostedSignIn();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hosted, returnTo, signedOut, ssoError]);

  // Somebody who signs in right after the sign-up waits for their mailbox. Only the server knows
  // when signing in again is worth it, and that sign-in alone decides what they get.
  const waiting = hosted && mailboxPending && !waitOver;
  useEffect(() => {
    if (!waiting) return;
    let timer = 0;
    const left = new AbortController();
    // Of its own, so that a request nobody answers cannot keep the page waiting.
    const giveUp = () => { setBusy(false); setWaitOver(true); };
    let deadline = window.setTimeout(giveUp, MAILBOX_WAIT_MS);
    const ask = async () => {
      // A failed question is no answer: ask again. A server that doesn't know the question, as
      // during an update, never answers it.
      const answer = await getJSON<{ state?: string } | null>("/api/auth/oidc/wait", undefined, left.signal)
        .catch((err: unknown) => err instanceof HttpError && err.status === 404 ? { state: "over" } : null);
      if (left.signal.aborted) return;
      if (answer?.state === "changed") {
        window.clearTimeout(deadline);
        deadline = window.setTimeout(giveUp, MAILBOX_SIGN_IN_MS);
        if (!await hostedSignIn() && !left.signal.aborted) setWaitOver(true);
      } else if (answer?.state === "over") {
        setWaitOver(true);
      } else {
        timer = window.setTimeout(() => void ask(), MAILBOX_ASK_MS);
      }
    };
    timer = window.setTimeout(() => void ask(), MAILBOX_ASK_MS);
    return () => { left.abort(); window.clearTimeout(timer); window.clearTimeout(deadline); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [waiting, returnTo]);

  // A hosted sign-in carries this browser's key request (POST only, never in a URL). If the
  // key request cannot be made, stop: a sign-in without it would leave the mailbox locked.
  // True means the page is leaving; false, that it says why it could not.
  async function hostedSignIn() {
    setBusy(true);
    setError("");
    try {
      await startHostedSignIn(returnTo, config.kind === "ready" ? config.issuerUrl : "");
      return true;
    } catch (cause) {
      setError(cause instanceof KeyringError && cause.code === "storage_unavailable"
        ? "Allow site storage for this page, then try again."
        : "Could not open single sign-on. Try again.");
      setBusy(false);
      return false;
    }
  }

  async function routeEmail(event: FormEvent) {
    event.preventDefault();
    const submittedEmail = email.trim();
    setBusy(true);
    setError("");
    try {
      const result = await postJSON<unknown>("/api/auth/login-route", { email: submittedEmail });
      if (result && typeof result === "object" && "method" in result) {
        if (result.method === "sso") {
          setStep({ kind: "sso", email: submittedEmail });
          return;
        }
        if (result.method === "password") {
          setStep({ kind: "password", username: submittedEmail, manualSSO: "manualSSO" in result && result.manualSSO === true });
          return;
        }
      }
      setError(`${APP_NAME} could not check your sign-in method. Try again.`);
    } catch (cause) {
      setError(cause instanceof HttpError && cause.status === 429
        ? "Too many sign-in attempts. Wait a moment and try again."
        : `${APP_NAME} could not check your sign-in method. Try again.`);
    } finally {
      setBusy(false);
    }
  }

  async function continueWithSSO(loginHint?: string) {
    if (hosted) {
      await hostedSignIn();
      return;
    }
    setBusy(true);
    setError("");
    try {
      const result = await postJSON<unknown>(ssoStart, { returnTo, loginHint });
      if (result && typeof result === "object" && "authorizeUrl" in result && typeof result.authorizeUrl === "string") {
        const url = new URL(result.authorizeUrl);
        if (url.protocol === "https:" || url.protocol === "http:") {
          window.location.replace(url.href);
          return;
        }
      }
    } catch {
      // The body can be a proxy error. Keep the action and recovery local.
    }
    setError("Could not open single sign-on. Try again.");
    setBusy(false);
  }

  // Nobody is signed in here, only at the identity provider: without ending that, the next
  // sign-in would bring the same account back.
  async function signOutOfProvider() {
    setBusy(true);
    await wipeForSignOut();
    window.location.assign(`${(config.kind === "ready" ? config.issuerUrl : "").replace(/\/+$/, "")}/oauth/logout`);
  }

  function usePassword() {
    setStep({ kind: "password", username: email.trim(), manualSSO: false });
  }

  if (step.kind === "password") {
    return <PasswordLogin {...props} initialUsername={step.username} manualSSOReturn={step.manualSSO ? returnTo : undefined} />;
  }
  if (!hosted && (props.auth.mustChangePassword || (config.kind === "ready" && !config.enabled))) {
    return <PasswordLogin {...props} />;
  }
  if (config.kind === "loading" || (hosted && !ssoError && !signedOut && !error)) {
    if (profile !== "ky") return <LoginLoader />;
    return <main className="ky-auth"><div className="ky-auth-theme" /><p className="ky-auth-body" role="status">{hosted ? "Opening single sign-on…" : "Checking sign-in…"}</p><LegalFooter /></main>;
  }
  if (config.kind === "unavailable") {
    return (
      <LoginFrame>
        <h2 role="alert">Sign-in is temporarily unavailable</h2>
        <button type="button" className="ky-auth-submit" onClick={() => {
          setConfig({ kind: "loading" });
          setReload((n) => n + 1);
        }}>Try again</button>
      </LoginFrame>
    );
  }
  if (waiting) {
    return (
      <LoginFrame hosted>
        <h2 role="status">Your mailbox is being set up</h2>
        <p className="ky-auth-help">This can take a minute or two after you sign up. Keep this page open: it goes on by itself.</p>
      </LoginFrame>
    );
  }
  if (hosted || (config.enabled && ssoError)) {
    return (
      <LoginFrame hosted={hosted}>
        {noMailbox ? <>
          <h2 role="alert">This account has no mailbox yet</h2>
          <p className="ky-auth-help">Your administrator can add one. If they have just done so, wait a minute, then sign out here and sign in again.</p>
          {config.issuerUrl ? <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void signOutOfProvider()}>Sign out</button> : null}
        </> : mailboxPending && !error ? <>
          <h2 role="alert">Your mailbox isn't ready yet</h2>
          <p className="ky-auth-help">Try again. If that doesn't help, ask your organisation's administrator. If that is you, contact support.</p>
        </> : ssoError || error ? <h2 role="alert">Single sign-on did not complete</h2> : <h2>You signed out of {APP_NAME}</h2>}
        {hosted ? noMailbox && config.issuerUrl ? null : (
          <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void continueWithSSO()}>
            {ssoError || error ? "Try again" : "Continue to sign in"}
          </button>
        ) : (
          <button type="button" className="ky-auth-submit" onClick={() => {
            navigate(`/login?${new URLSearchParams({ returnTo })}`, { replace: true });
          }}>{noMailbox ? "Back to sign-in" : "Try again"}</button>
        )}
        {error ? <p className="auth-status" role="alert">{error}</p> : null}
      </LoginFrame>
    );
  }
  if (!config.domainRouting) {
    return <PasswordLogin {...props} manualSSOReturn={returnTo} />;
  }
  if (step.kind === "sso") {
    return (
      <LoginFrame>
        <h2>Sign in with your identity provider</h2>
        <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void continueWithSSO(step.email)}>
          Continue with single sign-on
        </button>
        <button type="button" className="auth-alt" disabled={busy} onClick={usePassword}>Use a password instead</button>
        {error ? <p className="auth-status" role="alert">{error}</p> : null}
      </LoginFrame>
    );
  }
  return (
    <LoginFrame>
      <form onSubmit={routeEmail}>
        <div className="ky-auth-field">
          <label htmlFor={fieldId}>Email address</label>
          <input id={fieldId} type="email" autoComplete="email" value={email} required maxLength={254}
            autoCapitalize="none" spellCheck={false} autoFocus onChange={(event) => setEmail(event.target.value)} />
        </div>
        <button type="submit" className="ky-auth-submit" disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
      </form>
      {error ? <>
        <p className="auth-status" role="alert">{error}</p>
        <button type="button" className="auth-alt" onClick={usePassword}>Use a password instead</button>
      </> : null}
    </LoginFrame>
  );
}

function PasswordLogin({ auth, onAuthChanged, mode = "login", initialUsername = "", manualSSOReturn }: LoginPageProps & {
  initialUsername?: string;
  manualSSOReturn?: string;
}) {
  const navigate = useNavigate();
  const [username, setUsername] = useState(initialUsername);
  const [password, setPassword] = useState("");
  const [needsPasswordChange, setNeedsPasswordChange] = useState(false);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [mfaChallengeId, setMfaChallengeId] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [mfaMethods, setMfaMethods] = useState<string[]>([]);
  const [mfaMode, setMfaMode] = useState<"totp" | "push">("totp");
  // The number the approving device must send back. Displaying it is what makes
  // push approval more than a blind "yes": the phone shows several numbers and
  // only this screen — the one that actually started the sign-in — says which is
  // right. Without it the person tapping Approve cannot distinguish their own
  // login from an attacker's, which is the whole MFA-fatigue attack.
  const [mfaMatchDigits, setMfaMatchDigits] = useState("");
  // Credential for /api/auth/mfa/push/finish. The challenge id travels in the
  // notification, so it is not a secret; this is, and it never leaves this tab.
  const [mfaFinishSecret, setMfaFinishSecret] = useState("");
  const [captchaConfig, setCaptchaConfig] = useState<CaptchaConfig | null>(null);
  const [captchaToken, setCaptchaToken] = useState("");
  const [captchaNonce, setCaptchaNonce] = useState(0);
  const passwordMode = mode === "password";
  const fieldId = useId();

  useEffect(() => {
    if (passwordMode) {
      return;
    }
    let cancelled = false;
    getJSON<CaptchaConfig>("/api/auth/captcha-config")
      .then((cfg) => {
        if (!cancelled) setCaptchaConfig(cfg);
      })
      .catch(() => {
        // CAPTCHA is an operator opt-in; if the config fetch fails, log in
        // proceeds without it rather than blocking the whole form.
      });
    return () => {
      cancelled = true;
    };
  }, [passwordMode]);

  useEffect(() => {
    if (passwordMode) {
      setNeedsPasswordChange(true);
      setUsername(auth.username ?? username);
      return;
    }
    if (auth.authenticated && !auth.mustChangePassword) {
      navigate("/read", { replace: true });
    }
    if (auth.mustChangePassword) {
      setNeedsPasswordChange(true);
      setUsername(auth.username ?? username);
    }
  }, [auth.authenticated, auth.mustChangePassword, auth.username, navigate, passwordMode, username]);

  function finishSignIn(mustChangePassword: boolean) {
    if (mustChangePassword) {
      // ChangePasswordForm's lede already says why the user landed here (see
      // the `lede` prop below); a second, separately-lived status region
      // saying much the same thing is what let LoginPage's own status
      // outlive its usefulness once the form owned its own status state,
      // producing two live role="status" regions at once. See notice below.
      setNeedsPasswordChange(true);
    } else {
      navigate("/read", { replace: true });
    }
  }

  async function submitLogin(e: FormEvent) {
    e.preventDefault();
    if (captchaConfig?.provider && !captchaToken) {
      setStatus("Complete the security check to continue.");
      return;
    }
    setBusy(true);
    setStatus("");
    try {
      const credential = await deriveCredential(username, password);
      const res = await postJSON<{
        ok?: boolean;
        mustChangePassword?: boolean;
        mfaRequired?: boolean;
        challengeId?: string;
        methods?: string[];
        matchDigits?: string;
        finishSecret?: string;
        pushRetryAfterSeconds?: number;
      }>("/api/auth/login", {
        username,
        ...credentialFields(credential),
        captchaToken: captchaToken || undefined
      });
      if (res.mfaRequired && res.challengeId) {
        const methods = res.methods ?? [];
        setMfaChallengeId(res.challengeId);
        setMfaMatchDigits(res.matchDigits ?? "");
        setMfaFinishSecret(res.finishSecret ?? "");
        setMfaMethods(methods);
        setMfaMode(methods.includes("push") ? "push" : "totp");
        setMfaCode("");
        setUseRecoveryCode(false);
        // The server only offers "push" when it actually sent one. When it has
        // throttled the notification it says how long for, and saying so is the
        // point: a silent drop to the code field looks like the approval feature
        // breaking, which is exactly how this presented before the server stopped
        // advertising a push it had suppressed.
        setStatus(
          res.pushRetryAfterSeconds
            ? `Approval requests are rate-limited — check your device for a request already waiting, or try again in ${res.pushRetryAfterSeconds}s. Enter a code to sign in now.`
            : ""
        );
        return;
      }
      await onAuthChanged();
      finishSignIn(Boolean(res.mustChangePassword));
    } catch (err) {
      const message = err instanceof Error ? err.message : "";
      setStatus(
        message.includes("429")
          ? "Too many failed attempts. Please wait a few minutes before trying again."
          : signInChanged(err)
            ? SIGN_IN_CHANGED
            : loginServerMessage(err) ?? "Login failed. Check username and password."
      );
    } finally {
      // CAPTCHA tokens are single-use: always get a fresh challenge for the
      // next attempt, success or failure.
      setCaptchaToken("");
      setCaptchaNonce((n) => n + 1);
      setBusy(false);
    }
  }

  async function submitMfa(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setStatus("");
    const endpoint = useRecoveryCode ? "/api/auth/mfa/recovery-code" : "/api/auth/mfa/totp";
    try {
      const res = await postJSON<{ ok: boolean; mustChangePassword?: boolean }>(endpoint, {
        challengeId: mfaChallengeId,
        code: mfaCode.trim()
      });
      await onAuthChanged();
      setMfaChallengeId("");
      setMfaMatchDigits("");
      setMfaFinishSecret("");
      setMfaCode("");
      finishSignIn(Boolean(res.mustChangePassword));
    } catch (err) {
      if (signInChanged(err)) {
        setMfaChallengeId("");
        setStatus(SIGN_IN_CHANGED);
        return;
      }
      setStatus(secondFactorMessage(err, useRecoveryCode));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!mfaChallengeId || mfaMode !== "push") {
      return;
    }
    let cancelled = false;
    let asking = false;
    let finished: { mustChangePassword?: boolean } | undefined;
    const startOver = (message: string) => {
      clearInterval(interval);
      setMfaChallengeId("");
      setMfaMatchDigits("");
      setMfaFinishSecret("");
      setStatus(message);
    };
    // Asks until the sign-in is finished or refused for good: a fault on the way, at the
    // approval's last step too, is asked again.
    const ask = async () => {
      if (finished) {
        await onAuthChanged();
        if (cancelled) {
          return;
        }
        clearInterval(interval);
        setMfaChallengeId("");
        setMfaMatchDigits("");
        setMfaFinishSecret("");
        finishSignIn(Boolean(finished.mustChangePassword));
        return;
      }
      try {
        const res = await postJSON<{ status: string }>("/api/auth/mfa/push/poll", {
          challengeId: mfaChallengeId
        });
        if (cancelled) {
          return;
        }
        if (res.status === "approved") {
          finished = await postJSON<{ ok: boolean; mustChangePassword?: boolean }>(
            "/api/auth/mfa/push/finish",
            { challengeId: mfaChallengeId, finishSecret: mfaFinishSecret }
          );
          if (!cancelled) {
            await ask();
          }
        } else if (res.status === "denied" || res.status === "expired" || res.status === "locked") {
          // "locked" is a wrong number tapped on the device: push is finished
          // for this sign-in but the challenge is still good for TOTP, which is
          // why it shares this branch rather than restarting the flow. See
          // mfa.maxMatchAttempts.
          const message =
            res.status === "denied"
              ? "Sign-in was denied on your device."
              : res.status === "locked"
                ? "That was not the number shown here. Approval on your device is locked for this sign-in — enter a code from your authenticator app instead."
                : "The approval request expired.";
          if (mfaMethods.includes("totp")) {
            clearInterval(interval);
            setStatus(message);
            setMfaMode("totp");
          } else {
            startOver(message);
          }
        }
      } catch (err) {
        if (!cancelled && !finished && refused(err)) {
          startOver(signInChanged(err) ? SIGN_IN_CHANGED : "This sign-in could not be finished. Sign in again.");
        }
      }
    };
    const interval = setInterval(() => {
      if (asking) {
        return;
      }
      asking = true;
      void ask()
        .catch(() => {})
        .finally(() => {
          asking = false;
        });
    }, 1500);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
    // finishSignIn/onAuthChanged are stable enough for this flow; re-running on
    // challenge/mode/method changes is what matters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mfaChallengeId, mfaFinishSecret, mfaMode, mfaMethods]);

  // One of four states, each with its own heading and lede, so the card always
  // says which gate you are at instead of carrying one generic title.
  const body = mfaChallengeId ? (
    mfaMode === "push" ? (
      <div className="auth-form">
        <header className="auth-head">
          <h2 className="auth-title">Approve on your device</h2>
          <p className="auth-lede">
            {mfaMatchDigits
              ? "Tap this number on your paired device."
              : `Open ${APP_NAME} on your paired device to approve.`}
          </p>
        </header>

        {mfaMatchDigits ? (
          <div
            className="auth-match"
            role="img"
            aria-label={`Approval number ${mfaMatchDigits.split("").join(" ")}`}
          >
            <span className="auth-match-digits">{mfaMatchDigits}</span>
          </div>
        ) : null}

        {/* Shown in both cases: this screen polls, and without a live indicator
            a pending challenge is indistinguishable from a stalled page. */}
        <p className="auth-waiting-row">
          <span className="auth-waiting" aria-hidden="true">
            <span />
            <span />
            <span />
          </span>
          Waiting for approval…
        </p>

        {mfaMatchDigits ? (
          <p className="auth-caution">
            Did not start this sign-in? Choose <strong>Deny</strong> on your device.
          </p>
        ) : null}

        {mfaMethods.includes("totp") ? (
          <button
            type="button"
            className="auth-alt"
            onClick={() => {
              setMfaMode("totp");
              setStatus("");
              setMfaCode("");
            }}
          >
            Use an authenticator code instead
          </button>
        ) : null}
      </div>
    ) : (
      <form onSubmit={submitMfa} className="auth-form">
        <header className="auth-head">
          <h2 className="auth-title">{useRecoveryCode ? "Use a recovery code" : "Enter your code"}</h2>
          <p className="auth-lede">
            {useRecoveryCode
              ? "Any one of the codes you saved when you set up two-factor sign-in."
              : "The 6-digit code from your authenticator app."}
          </p>
        </header>

        <label className="auth-field">
          <span className="auth-label">{useRecoveryCode ? "Recovery code" : "Authentication code"}</span>
          {useRecoveryCode ? (
            <input
              className="auth-input auth-input-code"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              autoComplete="one-time-code"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              placeholder="xxxx-xxxx-xxxx"
              autoFocus
            />
          ) : (
            <input
              className="auth-input auth-input-code auth-input-otp"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              autoFocus
            />
          )}
        </label>

        <button type="submit" className="auth-submit" disabled={busy || mfaCode.trim() === ""}>
          {busy ? "Verifying…" : "Verify"}
        </button>

        <div className="auth-alts">
          <button
            type="button"
            className="auth-alt"
            onClick={() => {
              setUseRecoveryCode((v) => !v);
              setMfaCode("");
              setStatus("");
            }}
          >
            {useRecoveryCode ? "Use an authenticator code instead" : "Use a recovery code instead"}
          </button>
          {mfaMethods.includes("push") ? (
            <button
              type="button"
              className="auth-alt"
              onClick={() => {
                setMfaMode("push");
                setStatus("");
                setMfaCode("");
              }}
            >
              Approve on a device instead
            </button>
          ) : null}
        </div>
      </form>
    )
  ) : !needsPasswordChange ? (
    <form onSubmit={submitLogin}>
      <div className="ky-auth-field">
        <label htmlFor={`${fieldId}-username`}>Username</label>
        <input
          id={`${fieldId}-username`}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          autoFocus
        />
      </div>
      <div className="ky-auth-field">
        <label htmlFor={`${fieldId}-password`}>Password</label>
        <input
          id={`${fieldId}-password`}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
        />
      </div>

      {captchaConfig?.provider ? (
        // Fixed slot: a third-party widget arrives from its script well after
        // first paint, and an unreserved box made Sign in jump as it loaded.
        <div className={captchaConfig.provider === "pow" ? undefined : "auth-captcha"}>
          <CaptchaWidget
            key={captchaNonce}
            provider={captchaConfig.provider}
            siteKey={captchaConfig.siteKey}
            onToken={setCaptchaToken}
            // Read when the widget remounts after an attempt, so a name the server
            // asks a longer check for gets one on the next try.
            account={username}
          />
        </div>
      ) : (
        // No check runs: the empty line keeps the card's height.
        <p className="ky-auth-check" />
      )}

      <button type="submit" className="ky-auth-submit" disabled={busy}>
        <LoginIcon />
        {busy ? "Signing in…" : "Sign in"}
      </button>

      {manualSSOReturn ? (
        <>
          <hr className="ky-auth-divider" />
          <a href={`${ssoStart}?${new URLSearchParams({ returnTo: manualSSOReturn })}`} className="ky-auth-sso">Continue with single sign-on</a>
        </>
      ) : null}
    </form>
  ) : (
    <ChangePasswordForm
      titleTag={passwordMode ? "h1" : "h2"}
      username={username}
      initialCurrentPassword={password}
      lede={
        passwordMode
          ? "Your PGP key is re-encrypted under the new password automatically."
          : "This account needs a new password before you can go any further."
      }
      onSuccess={async () => {
        await onAuthChanged();
        setNeedsPasswordChange(false);
        setPassword("");
        navigate("/read", { replace: true });
      }}
    />
  );

  // ChangePasswordForm owns its own status region once it is on screen — see
  // finishSignIn above. Rendering LoginPage's own notice alongside it, from
  // whatever `status` last held (a login error, an MFA rate-limit notice,
  // …), would put two role="status" regions live at the same time.
  const notice = status && !needsPasswordChange ? (
    <p className="auth-status" role="status">
      {status}
    </p>
  ) : null;

  // /password is reached from inside the app, so it stays an ordinary panel in
  // the app shell. Only the signed-out front door gets the standalone layout.
  if (passwordMode) {
    return (
      <section className="panel">
        {body}
        {notice}
      </section>
    );
  }

  return <LoginFrame>{body}{notice}</LoginFrame>;
}

function LoginFrame({ children, hosted = false }: { children: ReactNode; hosted?: boolean }) {
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme"><ThemeSwitcher /></div>
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{APP_NAME}</h1>
          {!hosted ? <p>Your mail, on your own server.</p> : null}
        </div>
        <div className="ky-auth-card">{children}</div>
      </div>
      <LegalFooter />
    </main>
  );
}
