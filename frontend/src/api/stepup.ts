import { deleteJSON, getJSON, HttpError, postJSON } from "./client";
import { ACCOUNT_NAME } from "../brand";
import { credentialFields, deriveCredential } from "./auth";

/**
 * Action-bound re-authentication for sessions signed in through KySignOn.
 *
 * Such a session has no account password to re-enter. When a sensitive
 * request is refused with `sso_step_up_required`, the server has minted a
 * challenge bound to exactly that request; the user proves a fresh login to
 * KySignOn with a second factor in a popup (a password alone is refused), and the same request is sent again carrying the
 * challenge in the `X-Kypost-Step-Up` header. The grant is spent once.
 */

export const STEP_UP_HEADER = "X-Kypost-Step-Up";

/** The caller's own step-up: their account password, unused for a KySignOn session. */
export type AccountConfirm = { ssoSession: boolean; accountPassword: string };

/** Sends body with the caller's credential, or through a KySignOn confirmation bound to the identical request. */
export async function confirmedAccount<T>(confirm: AccountConfirm | undefined, body: object, send: (body: object, headers: Record<string, string>) => Promise<T>, purpose?: string): Promise<T> {
  const signed = { ...body, ...(confirm && !confirm.ssoSession ? credentialFields(await deriveCredential("", confirm.accountPassword)) : {}) };
  return withSSOStepUp((headers) => send(signed, headers), purpose);
}

/** The challenge a refusal carries, or null when the refusal is something else. */
export function stepUpChallenge(error: unknown): string | null {
  if (!(error instanceof HttpError) || error.status !== 403) return null;
  const body = error.body;
  if (typeof body !== "object" || body === null) return null;
  const { error: code, challenge } = body as { error?: unknown; challenge?: unknown };
  return code === "sso_step_up_required" && typeof challenge === "string" && challenge ? challenge : null;
}

/**
 * Runs the request; if the server asks for a KySignOn confirmation, obtains
 * one and runs it again with the grant. `run` must send the identical
 * request both times, because the grant is bound to it.
 */
export async function withSSOStepUp<T>(run: (headers: Record<string, string>) => Promise<T>, purpose?: string, scope?: StepUpScope): Promise<T> {
  try {
    return await run({});
  } catch (error) {
    const challenge = stepUpChallenge(error);
    if (!challenge) throw error;
    scope?.signal.throwIfAborted();
    await confirmSSOAction(challenge, purpose, scope);
    scope?.signal.throwIfAborted();
    return run({ [STEP_UP_HEADER]: challenge });
  }
}

/** How long the user has to finish the sign-in; matches the server's challenge life. */
const CONFIRMATION_WINDOW_MS = 5 * 60_000;

/** Shown when the challenge vanished: usually a sign-in without a second factor. */
export const NO_FACTOR = `${ACCOUNT_NAME} did not confirm this with a second factor (passkey, authenticator code or push). Set one up in ${ACCOUNT_NAME} if you have none, then try the action again.`;

type StepUpScope = { headers: Record<string, string>; signal: AbortSignal };

/**
 * Walks the user through proving one action to KySignOn. Opens the popup
 * synchronously from the click so popup blockers allow it, detaches it from
 * this window before navigating, then polls until the server marks the
 * challenge verified. Cancelling or timing out drops the
 * challenge on the server.
 */
export async function confirmSSOAction(challenge: string, purpose?: string, scope?: StepUpScope): Promise<void> {
  scope?.signal.throwIfAborted();
  const endpoint = `/api/auth/oidc/step-up/${encodeURIComponent(challenge)}`;
  let popup: Window | null = null;
  let cancelled = false;
  let verified = false;

  // Same frame as PgpUnlockDialog: backdrop, window, head, body, actions.
  const dialog = document.createElement("dialog");
  dialog.className = "rules-help-backdrop";
  const frame = document.createElement("div");
  frame.className = "rules-help-window rules-help-compact";
  const head = document.createElement("div");
  head.className = "rules-help-head";
  const title = document.createElement("h3");
  title.id = `sso-confirm-${challenge}`;
  title.textContent = "Confirm it is you";
  dialog.setAttribute("aria-labelledby", title.id);
  head.append(title);
  const body = document.createElement("div");
  body.className = "rules-help-body";
  const explanation = document.createElement("p");
  explanation.className = "contacts-muted";
  explanation.textContent = `Sign in again with ${ACCOUNT_NAME}, using your passkey, authenticator code or push approval, to authorize only the action you just requested.`;
  // Names what is being granted, so the confirmation never reads as a generic "an app wants access".
  const what = document.createElement("p");
  what.textContent = purpose ?? "";
  const proceed = document.createElement("button");
  proceed.type = "button";
  proceed.textContent = `Continue to ${ACCOUNT_NAME}`;
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "contacts-action";
  cancel.textContent = "Cancel";
  const actions = document.createElement("div");
  actions.style.cssText = "display:flex;gap:8px;margin-top:16px;justify-content:flex-end";
  actions.append(cancel, proceed);
  body.append(...(purpose ? [what] : []), explanation, actions);
  frame.append(head, body);
  dialog.append(frame);
  document.body.append(dialog);
  const abort = () => {
    cancelled = true;
    popup?.close();
    dialog.close();
    dialog.remove();
  };
  let stopWaiting: (() => void) | undefined;
  const abortConfirmation = () => {
    abort();
    stopWaiting?.();
  };
  scope?.signal.addEventListener("abort", abortConfirmation, { once: true });

  try {
    await new Promise<void>((resolve, reject) => {
      const stop = () => {
        cancelled = true;
        reject(new Error("confirmation cancelled"));
      };
      stopWaiting = stop;
      dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        stop();
      });
      cancel.onclick = stop;
      proceed.onclick = () => {
        popup = window.open("about:blank", "_blank", "popup,width=600,height=750");
        if (!popup) {
          reject(new Error(`allow the ${ACCOUNT_NAME} sign-in window to confirm this action`));
          return;
        }
        // Detached: the sign-in window must not be able to reach this one.
        popup.opener = null;
        proceed.disabled = true;
        explanation.textContent = `Complete the sign-in in the ${ACCOUNT_NAME} window, then come back here; the action continues on its own. Cancel stops it.`;
        resolve();
      };
      dialog.showModal();
    });
    cancel.onclick = () => {
      cancelled = true;
    };

    const { authorizeUrl } = scope
      ? await postJSON<{ authorizeUrl: string }>("/api/auth/oidc/step-up", { challenge }, scope.headers)
      : await postJSON<{ authorizeUrl: string }>("/api/auth/oidc/step-up", { challenge });
    scope?.signal.throwIfAborted();
    const target = new URL(authorizeUrl);
    if (target.protocol !== "https:" && !(target.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname))) {
      throw new Error("the sign-in URL is not secure");
    }
    const signIn = popup as Window | null;
    if (!signIn || cancelled) throw new Error("confirmation cancelled");
    signIn.location.href = target.href;

    // Never read signIn.closed: our Cross-Origin-Opener-Policy severs the popup
    // on the cross-origin navigation, so it reports closed while the user signs in.
    const deadline = Date.now() + CONFIRMATION_WINDOW_MS;
    while (!cancelled && Date.now() < deadline) {
      const status = await (scope ? getJSON<{ verified: boolean }>(endpoint, scope.headers) : getJSON<{ verified: boolean }>(endpoint)).catch((error: unknown) => {
        // The server drops a challenge whose sign-in proved no second factor.
        if (error instanceof HttpError && error.status === 404) throw new Error(NO_FACTOR);
        throw error;
      });
      scope?.signal.throwIfAborted();
      if (status.verified && !cancelled) {
        verified = true;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    throw new Error("confirmation cancelled or expired");
  } finally {
    scope?.signal.removeEventListener("abort", abortConfirmation);
    abort();
    if (!verified && !scope?.signal.aborted) {
      await (scope ? deleteJSON(endpoint, undefined, scope.headers) : deleteJSON(endpoint)).catch(() => undefined);
    }
  }
}
