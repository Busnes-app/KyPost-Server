import { reloadPage } from "../lib/reloadHold";
import { STORAGE_SLOW } from "../lib/slowStorage";

export function toErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

// HttpError carries the parsed JSON error body alongside the usual Error
// message, so a caller that needs more than the flattened `data.error` string
// (e.g. the mail-send 409's `keylessRecipients` list) can read it without a
// second round-trip. It stays a plain Error subclass — same .message shape as
// before, same `instanceof Error` — so every existing caller that only ever
// read `.message` via toErrorMessage() is unaffected.
export class HttpError extends Error {
  readonly status: number;
  readonly body: unknown;
  /** Storage did not answer in time: see lib/slowStorage.ts. */
  readonly storageSlow: boolean;

  constructor(message: string, status: number, body: unknown, storageSlow = false) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.body = body;
    this.storageSlow = storageSlow;
  }
}

// SessionExpiredError is thrown when the server rejects a request because the
// session is gone. It is not a request failure the caller can retry or report:
// a full reload is already in flight, and the only reason it surfaces at all is
// so `finally` blocks run and callers can tell an expiry apart from a real
// error.
export class SessionExpiredError extends Error {
  constructor() {
    super("session expired");
    this.name = "SessionExpiredError";
  }
}

// readCsrfToken reads the non-HttpOnly csrf_token cookie the backend sets
// alongside the session cookie at login (double-submit CSRF pattern — see
// backend's csrfCheckOK). It carries no authority on its own; it only proves
// this request originated from JS that could read our own cookies, which a
// cross-site attacker's forged form/script cannot do. Deliberately NOT exported:
// requestJSON attaches it to every non-GET, including postFormData's uploads, so
// the only reason to reach for it from outside this file was to hand-roll a
// fetch() — which is what the two multipart uploads did, and what cost them the
// 401 recovery and the structured error body. Keeping it private makes that
// contract something the module system enforces rather than something AGENTS.md
// asks for.
function readCsrfToken(): string {
  const match = document.cookie.match(/(?:^|; )csrf_token=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : "";
}

export class BrowserSessionChanged extends Error {}

// postSignOut ends this tab's session, naming it by mark (from /api/auth/me) so
// it ends nothing else: a different session answers 409 sessionChanged. A
// lost csrf_token cookie would refuse every retry with 403 while the session
// lives, so without one the token comes from /api/auth/csrf (which reads the
// session; a session already gone answers 401 there, as sign-out would).
// The signal cancels both.
export async function postSignOut(mark: string, signal?: AbortSignal): Promise<void> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (mark) headers["X-KyPost-Session"] = mark;
  if (!readCsrfToken()) {
    headers["X-CSRF-Token"] = (await getJSON<{ csrfToken: string }>("/api/auth/csrf", undefined, signal)).csrfToken;
  }
  await requestJSON<{ ok: boolean }>("/api/auth/logout", { method: "POST", headers, body: "{}", signal });
}

// A different tab can sign in as the same user with a new cookie. Use the
// captured CSRF token so the server refuses a write even if the cookie changes
// after the last browser-side check but before the request arrives.
export function captureBrowserSession() {
  const token = readCsrfToken();
  const isCurrent = () => token !== "" && readCsrfToken() === token;
  return {
    isCurrent,
    writeJSON<T>(method: "POST" | "PUT" | "DELETE", path: string, body: unknown, headers: Record<string, string>): Promise<T> {
      if (!isCurrent()) throw new BrowserSessionChanged();
      return requestJSON<T>(path, { method, headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) }, token);
    },
  };
}

const MAILBOX_HEADER = "X-KyPost-Mailbox";
// The webmail routes the server wraps with withMailbox (server.go routesMail,
// routesRules). /api/decisions and /api/export/folders honour it too, but
// their Settings screens choose a mailbox themselves or show the primary.
const mailboxScoped = /^\/api\/(inbox(\/folders|\/actions|\/conversations)?|snoozes|mail\/(flags|search|draft|send|send-pgp|body|pgp-payload|pgp-reencrypt\/(candidates|raw|replace)|attachments?|outbox\/[^/?]+)|calendar\/rsvp|kydrive\/(save|view)-attachment|rules\/run)(\?|$)/;
// The webmail's selected extra mailbox; "" is the primary, which sends no header.
let selectedMailbox = "";
let mailboxGone: (id: string) => void = () => {};

/** The account this tab is signed in as; every request names it (see requestResponse). */
let sessionUser = "";
// Set once this tab's cookie belongs to another account; only a reload clears it.
let sessionMoved = false;
const sessionMovedListeners = new Set<() => void>();
const sessionMovedText = "This tab is now signed in as a different account; nothing was sent or changed.";

/**
 * Binds this tab's writes to an account, from /api/auth/me; "" when signed out.
 * A tab bound to one account never becomes another's: given a different one it
 * keeps its binding, so the server keeps refusing its writes, marks the tab
 * moved and answers false. A moved tab binds nothing more, not even "" (signed
 * out): only a reload starts it again, so what it shows stays on screen.
 */
export function bindSessionUser(id: string): boolean {
  if (sessionMoved) return false;
  if (sessionUser && id && id !== sessionUser) {
    markSessionMoved();
    return false;
  }
  sessionUser = id;
  return true;
}

/** The account this tab is bound to; "" when signed out. */
export function sessionUserId(): string {
  return sessionUser;
}

function markSessionMoved() {
  if (sessionMoved) return;
  sessionMoved = true;
  sessionMovedListeners.forEach((listener) => listener());
}

/** Whether this tab's cookie now belongs to another account (see bindSessionUser). */
export function sessionMovedNow(): boolean {
  return sessionMoved;
}

export function subscribeSessionMoved(listener: () => void): () => void {
  sessionMovedListeners.add(listener);
  return () => { sessionMovedListeners.delete(listener); };
}

/**
 * A same-origin API URL the browser fetches by itself (a link, an image, a
 * download, a navigation), which can carry no header: it names this tab's
 * account in the kypostUser query parameter, so the server refuses it (409)
 * once another tab has signed this browser in as someone else. Every such URL
 * goes through here (api/client.apiUrls.test.ts checks).
 */
export function apiURL(path: string): string {
  if (!sessionUser) return path;
  return `${path}${path.includes("?") ? "&" : "?"}kypostUser=${encodeURIComponent(sessionUser)}`;
}

/** The server's 409 for a write from a tab whose cookie another account now holds. */
export function isSessionChanged(e: unknown): boolean {
  return e instanceof HttpError && e.status === 409 && typeof e.body === "object" && e.body !== null && (e.body as { sessionChanged?: unknown }).sessionChanged === true;
}

/** Whether a request was refused because the session (401) or the right to what it asks for (403) ended. */
export function refusedStatus(e: unknown): 401 | 403 | undefined {
  if (e instanceof SessionExpiredError) return 401;
  return e instanceof HttpError && (e.status === 401 || e.status === 403) ? e.status : undefined;
}

/** Whether the answer says that access ended. A 403 alone can have other reasons, such as a wrong password. */
export function isAccessOver(e: unknown): boolean {
  return e instanceof SessionExpiredError || e instanceof HttpError && (e.body as { code?: unknown } | null)?.code === "org_not_active";
}

// A moved tab requests nothing but /api/auth/me: no write, poll or read of the
// other account's mail leaves it, and every caller gets the server's refusal.
function refuseMovedRequest(path: string) {
  if (sessionMoved && path !== "/api/auth/me") {
    throw new HttpError(`request failed: 409 - ${sessionMovedText}`, 409, { error: sessionMovedText, sessionChanged: true });
  }
}

/** Selects the mailbox every scoped request follows; "" is the primary. */
export function selectMailbox(id: string) {
  selectedMailbox = id;
}

export function selectedMailboxId(): string {
  return selectedMailbox;
}

/** Called with the mailbox ID a 404 "mailbox not found" refused. */
export function onMailboxGone(handler: (id: string) => void) {
  mailboxGone = handler;
}

/** Pins a request to a mailbox regardless of the selection; "" is the primary. */
export function mailboxHeaders(id: string): Record<string, string> {
  return { [MAILBOX_HEADER]: id };
}

async function requestResponse(path: string, init?: RequestInit, capturedCsrfToken?: string): Promise<Response> {
  refuseMovedRequest(path);
  const method = (init?.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = { ...(init?.headers as Record<string, string> | undefined) };
  const mailbox = MAILBOX_HEADER in headers ? headers[MAILBOX_HEADER] : mailboxScoped.test(path) ? selectedMailbox : "";
  delete headers[MAILBOX_HEADER];
  if (mailbox) {
    headers[MAILBOX_HEADER] = mailbox;
  }
  if (method !== "GET" && method !== "HEAD") {
    const csrfToken = capturedCsrfToken ?? readCsrfToken();
    if (csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
  }
  // Names the account this tab is signed in as, so the server refuses the
  // request (409) when another tab has since signed this browser in as someone
  // else: no write lands in that account and no poll shows its mail here. A
  // caller's own value (a send bound to who pressed Send) wins. Sign-out and
  // the other /api/auth/ routes that act on the session carry it too, so an old
  // tab cannot sign the new account out; the sign-in routes are public and
  // ignore it, and /api/auth/me is how a tab learns who it is.
  if (sessionUser && !("X-KyPost-User" in headers) && path !== "/api/auth/me") {
    headers["X-KyPost-User"] = sessionUser;
  }
  const response = await fetch(path, {
    credentials: "include",
    ...init,
    headers
  });
  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    // Session cookie expired (or was revoked) mid-session on an endpoint
    // where a 401 is always unexpected — every endpoint where a 401 is an
    // expected, in-band outcome (login, password change, MFA challenge)
    // lives under /api/auth/ and is excluded above. Force a hard reload
    // rather than trying to recover in-SPA: it re-triggers the normal
    // "not authenticated" flow (see refreshAuth/App.tsx) cleanly.
    //
    // Reject rather than hang. This used to return a never-settling promise so
    // that no caller's .then ran against a session that no longer exists — but
    // it also stopped every caller's `finally` from running, which is where the
    // loading flags get cleared and the cleanup happens. That is only harmless
    // while the reload is guaranteed to win the race, and it isn't: reload can
    // be blocked, deferred by the browser's lifecycle handling, or (in tests)
    // stubbed. A distinct error type keeps the original intent available —
    // callers that must not render an expiry as a normal failure can check for
    // it — without making "the page is about to reload" the only thing keeping
    // application state consistent.
    reloadPage();
    throw new SessionExpiredError();
  }
  if (!response.ok) {
    let detail = "";
    let body: unknown;
    try {
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const data = await response.json() as { error?: string; message?: string };
        detail = data.error || data.message || "";
        body = data;
      } else {
        const rawText = (await response.text()).trim();
        // Gateways/CDNs (e.g. Cloudflare) sometimes substitute their own
        // branded HTML error page for certain status codes (502/504) instead
        // of passing the origin's real plain-text error through — dumping
        // that markup into the UI is useless noise, so treat it as "no
        // detail available" and fall through to the bare status message
        // below, same as an empty body.
        const looksLikeHtml = contentType.includes("text/html") || /^<(!doctype|html)/i.test(rawText);
        detail = looksLikeHtml ? "" : rawText;
      }
    } catch {
      detail = "";
    }
    if (response.status === 404 && mailbox && detail === "mailbox not found") {
      mailboxGone(mailbox);
    }
    const slow = response.headers.get("X-KyPost-Storage") === "slow";
    const message = slow ? `${STORAGE_SLOW} Try again in a few minutes.`
      : detail ? `request failed: ${response.status} - ${detail}` : `request failed: ${response.status}`;
    const error = new HttpError(message, response.status, body, slow);
    if (isSessionChanged(error)) markSessionMoved();
    throw error;
  }
  return response;
}

async function requestJSON<T>(path: string, init?: RequestInit, capturedCsrfToken?: string): Promise<T> {
 const response = await requestResponse(path, init, capturedCsrfToken);
 if (response.status === 204) {
    // No body to parse (e.g. DELETE endpoints that answer 204 No Content).
    // response.json() would throw on the empty body, so short-circuit here.
    return undefined as T;
  }
  return response.json() as Promise<T>;
}

// The optional headers carry an X-KyPost-Mailbox selection; the signal cancels the request.
export async function getJSON<T>(path: string, headers?: Record<string, string>, signal?: AbortSignal): Promise<T> {
  return requestJSON<T>(path, (headers || signal) && { headers, signal });
}

/** getJSON for an answer that can be long: once it is over maxBytes the rest isn't read, and nothing is parsed. */
export async function getJSONWithin<T>(path: string, maxBytes: number): Promise<T> {
  const reader = (await requestResponse(path)).body?.getReader();
  if (!reader) throw new Error("The answer is empty.");
  const text = new TextDecoder();
  const parts: string[] = [];
  let size = 0;
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    size += next.value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("The answer is too long.");
    }
    parts.push(text.decode(next.value, { stream: true }));
  }
  return JSON.parse(parts.join("") + text.decode()) as T;
}

// The optional headers carry a KySignOn step-up grant (see api/stepup.ts);
// nothing else should need them.
export async function putJSON<T>(path: string, body: unknown, headers: Record<string, string> = {}): Promise<T> {
  return requestJSON<T>(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
}

export async function postJSON<T>(path: string, body: unknown, headers: Record<string, string> = {}): Promise<T> {
  return requestJSON<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
}

// postFormData is the multipart/form-data arm of the same client: uploads
// (contact import, contact photo) that cannot send a JSON body but need
// everything else requestJSON does — the CSRF header, credentials, the 401
// hard-reload recovery, and an HttpError carrying the backend's structured
// error body and status. Both upload paths used a bare fetch() before, so an
// expired session on them threw "Import failed: Unauthorized" at the user
// instead of re-triggering the sign-in flow, and every backend error message
// was replaced by response.statusText.
//
// Content-Type is deliberately NOT set: the browser has to add it itself,
// because only it knows the multipart boundary it generated for this FormData.
export async function postFormData<T>(path: string, formData: FormData): Promise<T> {
  return requestJSON<T>(path, { method: "POST", body: formData });
}

export async function deleteJSON<T>(path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
  return requestJSON<T>(path, {
    method: "DELETE",
    headers,
    ...(body !== undefined ? { headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) } : {})
  });
}

// Capsule downloads share authentication, CSRF and error handling with JSON calls.
export async function postBlob(path: string, body: unknown, headers: Record<string, string> = {}): Promise<Blob> {
  const response = await requestResponse(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
  return response.blob();
}

/** A GET answer's bytes, held in memory. headers may pin the mailbox (mailboxHeaders). */
export async function getBytes(path: string, headers?: Record<string, string>): Promise<Uint8Array> {
  return new Uint8Array(await (await requestResponse(path, headers && { headers })).arrayBuffer());
}

/**
 * A GET whose answer the caller reads itself, refusals and a 401 included: a long export keeps
 * what it has when its session ends, where every other request reloads the page.
 */
export async function getStream(path: string, signal?: AbortSignal): Promise<Response> {
  refuseMovedRequest(path);
  const response = await fetch(path, { credentials: "include", signal, headers: sessionUser ? { "X-KyPost-User": sessionUser } : {} });
  if (response.status === 409 && await response.clone().json().then((b: { sessionChanged?: unknown }) => b.sessionChanged === true, () => false)) {
    markSessionMoved();
    throw new HttpError(`request failed: 409 - ${sessionMovedText}`, 409, { error: sessionMovedText, sessionChanged: true });
  }
  return response;
}

// downloadFile saves a GET answer as a file. An <a href> download cannot carry
// the mailbox header, so attachments of an extra mailbox come through here.
// The octet-stream type keeps the same-origin blob from ever rendering.
export async function downloadFile(path: string, name: string): Promise<void> {
  const blob = await (await requestResponse(path)).blob();
  const url = URL.createObjectURL(new Blob([blob], { type: "application/octet-stream" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  // ponytail: a fixed delay for the browser to take the blob; a download
  // still starting after a minute would fail and need a retry.
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// uploadWithProgress POSTs a raw file through XMLHttpRequest, the one browser
// API that reports upload progress, with the same CSRF and account headers, credentials,
// 401 recovery and HttpError as requestJSON. Aborting `signal` aborts it.
export function uploadWithProgress<T>(path: string, body: Blob, onProgress: (loaded: number, total: number) => void, signal?: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    refuseMovedRequest(path);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", path);
    xhr.withCredentials = true;
    const csrfToken = readCsrfToken();
    if (csrfToken) xhr.setRequestHeader("X-CSRF-Token", csrfToken);
    if (sessionUser) xhr.setRequestHeader("X-KyPost-User", sessionUser);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => onProgress(e.loaded, e.lengthComputable ? e.total : body.size);
    xhr.onerror = () => reject(new Error("The upload failed; check your connection and try again."));
    xhr.onabort = () => reject(new DOMException("upload cancelled", "AbortError"));
    xhr.onload = () => {
      if (xhr.status === 401) {
        window.location.reload();
        reject(new SessionExpiredError());
        return;
      }
      let data: unknown;
      try { data = JSON.parse(xhr.responseText); } catch { data = undefined; }
      if (xhr.status < 200 || xhr.status >= 300) {
        const detail = typeof data === "object" && data !== null && typeof (data as { error?: unknown }).error === "string" ? (data as { error: string }).error : "";
        const error = new HttpError(detail ? `request failed: ${xhr.status} - ${detail}` : `request failed: ${xhr.status}`, xhr.status, data);
        if (isSessionChanged(error)) markSessionMoved();
        reject(error);
        return;
      }
      resolve(data as T);
    };
    signal?.addEventListener("abort", () => xhr.abort(), { once: true });
    xhr.send(body);
  });
}
