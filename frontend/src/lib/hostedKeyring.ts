import { dropAddressKeyChecks } from "./addressKeyPublisher";
import { dropAddressKeys } from "./addressKeys";
import { hostedSession, setContactSession } from "./contactBook";
import { forgetProgress } from "./exportProgress";
// Hosted mail key (App Keyring Integration design, row 7). KyIdentity hands this browser a
// 32-byte subkey in the URL fragment; it becomes the cache key (non-extractable) that wraps the
// OpenPGP keyring as `keyring/1` envelopes. No passphrase, no recovery file, no import.
// Nothing here logs or stores key bytes, `#kh=`, or a binding.
import {
  KeyringError,
  assertAuthorizeUrl,
  beginHandoff,
  captureFragment,
  clearCachedKek,
  consumeHandoff,
  errorForStatus,
  loadCachedKek,
  openEnvelope,
  openKeyringStore,
  restoreReturnHash,
  SEED_TTL_MS,
  sealEnvelope,
  stashReturnTo,
  wipeSeed,
  type CachedKek,
  type HandoffBinding,
  type KeyringErrorCode,
  type KeyringStore,
  type RawFragment,
  type XWingAdapter,
} from "../ky-ui/keyring.js";
import { requirePGPRevision, upgradePGPToPQC, type PGPBootstrap } from "../api/pgp";
import { withSSOStepUp } from "../api/stepup";
import { HttpError, postJSON } from "../api/client";
import { lock } from "./keyVault";
import { addAddressSecret, addPQCertificate, parseKeyring, type ParsedKeyring } from "./pgpKeyring";
import { generateIdentity } from "./pgpClient";
import { engineModule, PgpEngineLoadError } from "./pgpEngine";
import { acceptCommittedPGPKey, loadPGPSession } from "./pgpSession";

const APP = "kypost";
/** Where an export-only sign-in lands; the server sends it there whatever was asked for. */
export const EXPORT_PAGE = "/settings/account?tab=export";
export const KEYRING_PREFIX = "keyring/1:";
const PENDING = "kypost-keyring-pending";
const RESTARTED = "kypost-keyring-restarted";
const ADDRESS_WAITS = 10;
const ADDRESS_WAIT_MS = 2000;
// A mailbox still being set up is asked for less often after a minute, and no longer after ten.
const MAILBOX_SLOW_AFTER_MS = 60_000;
const MAILBOX_SLOW_WAIT_MS = 10_000;
const MAILBOX_WAIT_LIMIT_MS = 600_000;
const MAILBOX_FAILURES = 5;
// The first write needs a sign-in at most 60 seconds old (the server's allowance), or a confirmation.
const FRESH_WAIT_LIMIT_MS = 40_000;
const SETUP_OWED = "Finish email encryption setup.";
const WRAPPED = "mail-keyring";
const RECOVERY = "mail-recovery";

/** The cached key's scope as GET /api/auth/me reports it. */
export type KeyringScope = { issuer: string; orgId: string; userId: string; clientId: string };

export type KeyringStatus =
  // waiting: the server is still setting up this member's mailbox, and the page asks again by itself.
  | { status: "checking"; waiting?: true }
  | { status: "ready" }
  // No key in this browser: the hosted member sees the locked screen and nothing is written.
  | { status: "locked"; code: KeyringErrorCode | "no_key" }
  // A key exists but the v6 certificate is missing, or a first write failed: retry-only screen.
  | { status: "retry"; message: string };

let store: KeyringStore | undefined;
const getStore = () => (store ??= openKeyringStore(APP));

let state: KeyringStatus = { status: "checking" };
const listeners = new Set<(s: KeyringStatus) => void>();
function set(next: KeyringStatus) {
  state = next;
  for (const l of listeners) l(state);
}
export const keyringStatus = () => state;
export function subscribeKeyring(listener: (s: KeyringStatus) => void): () => void {
  listeners.add(listener);
  listener(state);
  return () => listeners.delete(listener);
}

const bridge = async () => (await engineModule()).loadBridge();

const adapter: XWingAdapter = {
  async generate() {
    const out = (await bridge()).xwingGenerate({});
    if (out.error) throw new Error(out.error);
    return { seed: out.seed as Uint8Array, publicKey: out.publicKey as Uint8Array };
  },
  async open(seed, info, aad, packet) {
    // packet = version byte || enc (1120) || ct
    const out = (await bridge()).xwingOpen({ seed, info, aad, enc: packet.slice(1, 1121), ct: packet.slice(1121) });
    if (out.error) throw new Error(out.error);
    return out.plaintext as Uint8Array;
  },
};

let fragment: RawFragment | null = null;
/** Strips `#kh=` from the address bar. Call once, before the router mounts. */
export function captureHandoffFragment(): void {
  fragment = captureFragment();
}

/** Signs in with a fresh X-Wing key, so KyIdentity can hand this browser the mail subkey. wanted: asked after each wait, so a sign-out stops it. */
export async function startHostedSignIn(returnTo: string, issuerUrl: string, start = "/api/auth/oidc/login", wanted = () => true): Promise<void> {
  const keyringPk = await beginHandoff({ adapter, store: getStore() });
  // The sign-out's own wipe may have run before this seed was stored.
  if (!wanted()) return void (await wipeSeed(getStore(), keyringPk));
  const path = stashReturnTo(returnTo);
  const result = await postJSON<{ authorizeUrl?: string }>(start, { returnTo: path, keyring_pk: keyringPk });
  const url = assertAuthorizeUrl(String(result.authorizeUrl ?? ""), { issuerOrigin: issuerUrl, keyringPk });
  if (!wanted()) return void (await wipeSeed(getStore(), keyringPk));
  sessionStorage.setItem(PENDING, "1");
  location.replace(url);
}

const scopeList = (s: KeyringScope) => [s.issuer, s.orgId, s.userId, s.clientId];
const wrapContext = (s: KeyringScope, kek: CachedKek, purpose: string) => ({ app: APP, orgId: s.orgId, userId: s.userId, purpose, keyVersion: kek.key_version });

const toB64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function sealWrapped(scope: KeyringScope, kek: CachedKek, plaintext: string, purpose = WRAPPED): Promise<string> {
  return KEYRING_PREFIX + toB64(await sealEnvelope(kek.kek, wrapContext(scope, kek, purpose), new TextEncoder().encode(plaintext)));
}

export async function openWrapped(scope: KeyringScope, kek: CachedKek, wrapped: string, purpose = WRAPPED): Promise<string> {
  if (!wrapped.startsWith(KEYRING_PREFIX)) throw new KeyringError("decrypt_failed");
  return new TextDecoder().decode(await openEnvelope(kek.kek, wrapContext(scope, kek, purpose), fromB64(wrapped.slice(KEYRING_PREFIX.length))));
}

/** Claims the binding the callback left, then opens `#kh=`. Null on 404 so the caller wipes. keep: store the key in this browser. */
async function claimAndOpen(scope: KeyringScope, redirectUri: string, keep = true): Promise<CachedKek> {
  // Load the engine before claiming anything: one that cannot load fails here,
  // with the binding, the fragment and the seed all still unused, instead of
  // inside the open as a decrypt failure that spends them.
  await bridge();
  let binding: HandoffBinding | null = null;
  try {
    binding = await postJSON<HandoffBinding>("/api/auth/sso/keyring-binding", {});
  } catch (e) {
    const mapped = e instanceof HttpError ? errorForStatus(e.status) : null;
    if (!mapped) throw new KeyringError("storage_unavailable");
    if (mapped.code === "rate_limited") throw mapped;
  }
  const frag = fragment;
  fragment = null;
  try {
    return await consumeHandoff({ fragment: frag, binding, expected: { issuer: scope.issuer, clientId: scope.clientId, redirectUri }, adapter, persistKek: keep,
      // Not keeping it would also delete a key this browser had before; that one stays.
      store: keep ? getStore() : { ...getStore(), getKek: async () => undefined } });
  } finally {
    // A seed whose binding never arrived is dead either way.
    if (!binding) await wipeSeedByScan();
  }
}

// consumeHandoff wipes the seed it opened; with no binding there is no key to name, so every
// seed goes (spec 1.2 binding_expired): this page load's sign-in is the only one in flight.
// (Sign-out wipes them too, whichever tab started the sign-in: wipeForSignOut.)
async function wipeSeedByScan(): Promise<void> {
  await getStore().purgeSeeds(Number.MAX_SAFE_INTEGER).catch(() => {});
}

/**
 * Run at every page start: drops the seeds of abandoned sign-ins once past
 * their ten-minute TTL, so one never lingers until the next sign-in. A seed
 * still inside its TTL may be a round trip in flight (this tab's return from
 * KyIdentity, or another tab's), so it stays. Nothing is opened, or created,
 * where no sign-in ever made the database (and where the browser cannot list
 * databases: the next sign-in's start sweeps them instead).
 */
export async function sweepExpiredSeeds(): Promise<void> {
  const dbs = await globalThis.indexedDB?.databases?.().catch(() => []);
  if (!dbs?.some((d) => d.name === `ky-${APP}-keyring`)) return;
  await getStore().purgeSeeds(Date.now()).catch(() => {});
}

/** Run once per page load, after /api/auth/me shows a hosted member's key scope. */
export async function bringUpHostedKeyring(scope: KeyringScope): Promise<void> {
  setContactSession({ scope, load: () => loadCachedKek(getStore(), scopeList(scope)) });
  set({ status: "checking" });
  const session = keyringDrops;
  const redirectUri = `${location.origin}/api/auth/oidc/callback`;
  let fresh = false;
  identityExists = false;
  try {
    let record = await loadCachedKek(getStore(), scopeList(scope));
    if (fragment || sessionStorage.getItem(PENDING)) {
      sessionStorage.removeItem(PENDING);
      try {
        record = await claimAndOpen(scope, redirectUri);
        fresh = true;
        restoreReturnHash();
      } catch (e) {
        // A cached key from before still works; a failed new handoff never overwrites it.
        if (!record) throw e;
      }
    }
    if (session !== keyringDrops) return;
    if (!record) return set({ status: "locked", code: "no_key" });
    const opened = await openedMailbox(session);
    if (!opened) return;
    const { boot, waited } = opened;
    // No key yet: only the sign-in that just proved delivery may write one (the server's
    // 60-second allowance). A cached key without that restarts the handoff once.
    if (!boot.hasIdentity && (!fresh || waited > FRESH_WAIT_LIMIT_MS)) return await restartOnce(scope, SETUP_OWED, session);
    // A key without v6 needs the normal step-up, which the retry button runs; never auto-run it on a reload.
    if (boot.hasIdentity && !boot.publicKeyV6 && !fresh) return set({ status: "retry", message: SETUP_OWED });
    await ensureMailKey(scope, record, fresh, session);
  } catch (e) {
    if (session !== keyringDrops) return; // signing out: no new sign-in, no other screen
    if (e instanceof KeyringError) return set({ status: "locked", code: e.code });
    // Another sign-in would only wait again.
    if (e instanceof MailboxWaitError) return set({ status: "retry", message: e.message });
    // A failing first write restarts the sign-in once, then stops on the retry screen. Once an
    // identity exists the restart cannot help (its allowance is stage 0 again): retry only.
    const message = "Email encryption setup did not finish.";
    if (fresh && !identityExists) {
      try {
        return await restartOnce(scope, message, session);
      } catch {
        // A restart that cannot start must not leave the page on "checking".
        if (session !== keyringDrops) return;
      }
    }
    set({ status: "retry", message: e instanceof PgpEngineLoadError ? e.message : message });
  }
}

// The key an export-only sign-in handed over. Only in this page's memory: such a sign-in may be
// on a borrowed computer, and nobody signs out of a closed tab.
let exportKey: CachedKek | null = null;
let exportKeyDrops = 0;

/** Forgets that key: at a sign-out, once access has ended, and when the page goes away. */
export function dropExportKey(): void {
  exportKeyDrops++;
  exportKey = null;
  // Nothing is unlocked on that page, but the keys of private addresses were calculated in it,
  // and maybe one still is: this ends that and forgets them.
  if (hostedSession()?.keys) lock();
}

/** Whether this page has the account's present key, so that another sign-in would bring no other. */
export const hasPresentExportKey = () => exportKey !== null;

/** What an export-only page can open with: the key handed over, then one kept from before. */
async function exportKeys(scope: KeyringScope): Promise<CachedKek[]> {
  const kept = await loadCachedKek(getStore(), scopeList(scope)).catch(() => null);
  return [exportKey, kept].filter(k => k !== null);
}

/**
 * An export-only session's key: the one its sign-in handed over, or one kept from before. Unlike
 * bringUpHostedKeyring it sets nothing up, stores no key and writes nothing to the server. False:
 * no key here.
 */
export async function bringUpExportKey(scope: KeyringScope): Promise<boolean> {
  const drops = exportKeyDrops;
  // A page kept for the back button keeps its memory too.
  globalThis.addEventListener?.("pagehide", dropExportKey);
  setContactSession({ scope, load: async () => (await exportKeys(scope))[0] ?? null, keys: () => exportKeys(scope) });
  if (fragment || sessionStorage.getItem(PENDING)) {
    sessionStorage.removeItem(PENDING);
    try {
      const key = await claimAndOpen(scope, `${location.origin}/api/auth/oidc/callback`, false);
      if (drops === exportKeyDrops) exportKey = key;
    } catch { /* a key from before still works */ }
  }
  return (await exportKeys(scope)).length > 0;
}

/** Why startHostedSignIn could not start, in words the person can act on. */
export function signInFailure(e: unknown): string {
  if (e instanceof PgpEngineLoadError) return e.message;
  if (e instanceof DOMException || e instanceof KeyringError && e.code === "storage_unavailable") return "Could not start unlocking. Allow site storage for this page, then try again.";
  return "Could not start unlocking. Check your connection, then try again.";
}

/** The ring an export-only session opens mail with, from the sealed copy the export gave it. Null: no key here opens it. */
export async function openExportRing(scope: KeyringScope, wrapped: string): Promise<ParsedKeyring | null> {
  for (const record of await exportKeys(scope)) {
    let ring: string;
    try {
      ring = await openWrapped(scope, record, wrapped);
    } catch (e) {
      if (e instanceof KeyringError) continue;
      throw e;
    }
    return parseKeyring(ring);
  }
  return null;
}

async function restartOnce(scope: KeyringScope, message: string, session: number): Promise<void> {
  if (sessionStorage.getItem(RESTARTED)) return set({ status: "retry", message });
  sessionStorage.setItem(RESTARTED, "1");
  try {
    await startHostedSignIn("/read", scope.issuer, undefined, () => session === keyringDrops);
  } finally {
    if (session !== keyringDrops) sessionStorage.removeItem(RESTARTED); // stopped: that one didn't count
  }
}

let identityExists = false;

type Snapshot = Pick<PGPBootstrap, "fingerprint" | "publicKey" | "pgpRevision" | "suggestedUserIDs" | "displayName">;

class MailboxWaitError extends Error {
  constructor() { super("Your mailbox is not ready yet. Try again in a few minutes."); }
}

/**
 * The bootstrap, once this account's mailbox is set up: until then the server refuses it, and
 * this asks again. waited: how long that took, 0 if it was ready. Null: signed out meanwhile.
 */
async function openedMailbox(session: number): Promise<{ boot: PGPBootstrap; waited: number } | null> {
  const began = Date.now();
  let waiting = false;
  for (let failures = 0; ; ) {
    const { bootstrap: boot, mailboxPending } = await loadPGPSession();
    if (session !== keyringDrops) return null;
    const waited = Date.now() - began;
    if (mailboxPending || (boot && !boot.hasIdentity && boot.mailbox === "pending")) {
      waiting = true;
      failures = 0;
      set({ status: "checking", waiting: true });
    } else if (boot) {
      return { boot, waited: waiting ? Math.max(waited, 1) : 0 };
    } else if (!waiting) {
      throw new Error("bootstrap unavailable");
    } else if (++failures > MAILBOX_FAILURES) {
      throw new MailboxWaitError();
    }
    if (waited > MAILBOX_WAIT_LIMIT_MS) throw new MailboxWaitError();
    await new Promise((r) => setTimeout(r, waited > MAILBOX_SLOW_AFTER_MS ? MAILBOX_SLOW_WAIT_MS : ADDRESS_WAIT_MS));
    if (session !== keyringDrops) return null;
  }
}

/** Asks a short while for a missing address. Null: signed out meanwhile. */
async function waitForAddress(boot: PGPBootstrap, session: number): Promise<PGPBootstrap | null> {
  for (let i = 0; i < ADDRESS_WAITS && !boot.hasIdentity && !boot.suggestedUserIDs[0]; i++) {
    await new Promise((r) => setTimeout(r, ADDRESS_WAIT_MS));
    const next = session === keyringDrops ? (await loadPGPSession()).bootstrap : null;
    if (session !== keyringDrops) return null;
    boot = next ?? boot;
  }
  return boot;
}

/**
 * Both writes, in order, each only if still owed: the v4 identity under a keyring/1 `wrapped`,
 * then the v6 certificate and the address secret with a new keyring/1 envelope over the whole
 * ring as `wrapped` and `recoveryEnvelope`. Safe to run again after a failure; sets "ready" only after the pair.
 * fresh: this page load's sign-in may write without a confirmation, for a short while.
 */
export async function ensureMailKey(scope: KeyringScope, record: CachedKek, fresh = false, session = keyringDrops): Promise<void> {
  const opened = await openedMailbox(session);
  if (!opened) return;
  let boot: PGPBootstrap | null = opened.boot;
  identityExists = boot.hasIdentity;
  if (boot.hasIdentity) {
    // A key made another way fails to open here: locked, never a passphrase fallback.
    const plaintext = await openWrapped(scope, record, boot.wrappedPrivateKey);
    if (session !== keyringDrops) return;
    if (boot.publicKeyV6) {
      acceptCommittedPGPKey(plaintext, { fingerprint: boot.fingerprint, pgpRevision: requirePGPRevision(boot) });
      return done();
    }
    return addV6(scope, record, plaintext, boot, session);
  }
  // The wait may have used up the sign-in's allowance to write.
  if (opened.waited && (!fresh || opened.waited > FRESH_WAIT_LIMIT_MS)) return restartOnce(scope, SETUP_OWED, session);
  boot = await waitForAddress(boot, session);
  if (!boot) return;
  if (boot.hasIdentity) return ensureMailKey(scope, record, fresh, session); // another tab or device was first
  const [address, ...aliases] = boot.suggestedUserIDs;
  if (!address) throw new Error("Your mailbox address is not ready yet.");
  const v4 = await generateIdentity(boot.displayName, address, aliases);
  const body = {
    expectedRevision: requirePGPRevision(boot),
    publicKey: v4.armoredPublicKey,
    wrapped: await sealWrapped(scope, record, v4.armoredPrivateKey),
    source: "generated",
  };
  if (session !== keyringDrops) return;
  const identity = await withSSOStepUp((h) => {
    if (session !== keyringDrops) throw new Error("signed out");
    return postJSON<{ fingerprint: string; publicKey: string; pgpRevision?: number }>("/api/pgp/identity/client", body, h);
  }, undefined, { headers: {}, signal: setupStopped.signal });
  if (session !== keyringDrops) return;
  identityExists = true;
  await addV6(scope, record, v4.armoredPrivateKey, { ...boot, fingerprint: identity.fingerprint, publicKey: identity.publicKey, pgpRevision: requirePGPRevision(identity) }, session);
}

function done() {
  sessionStorage.removeItem(RESTARTED);
  set({ status: "ready" });
}

async function addV6(scope: KeyringScope, record: CachedKek, privateRing: string, snap: Snapshot, session: number): Promise<void> {
  const [email, ...aliases] = snap.suggestedUserIDs;
  const pq = await generateIdentity(snap.displayName, email, aliases, "v6");
  const { plaintext, metadata } = await addPQCertificate(privateRing, { fingerprint: snap.fingerprint, publicKey: snap.publicKey }, pq, true);
  await upgradePGPToPQC({
    expectedRevision: requirePGPRevision(snap),
    expectedFingerprint: snap.fingerprint,
    publicKeyV6: pq.armoredPublicKey,
    wrapped: await sealWrapped(scope, record, plaintext),
    recoveryEnvelope: await sealWrapped(scope, record, plaintext, RECOVERY),
    keyring: metadata,
    credentialSecret: "",
    isCurrent: () => session === keyringDrops,
    signal: setupStopped.signal,
  });
  const current = (await loadPGPSession()).bootstrap;
  if (session !== keyringDrops) return;
  if (!current?.publicKeyV6) throw new Error("setup not confirmed");
  acceptCommittedPGPKey(plaintext, { fingerprint: current.fingerprint, pgpRevision: requirePGPRevision(current) });
  done();
}

/**
 * Adds the address secret to a complete ring made without one: by an earlier version, or by a
 * phone app that set the account up. Mail works without it, so nothing runs this by itself or
 * holds the mailbox back for it. Paired phones need a new code afterwards: the ring has grown.
 */
export async function addHostedAddressSecret(scope: KeyringScope): Promise<void> {
  const session = keyringDrops;
  const record = await loadCachedKek(getStore(), scopeList(scope));
  const boot = (await loadPGPSession()).bootstrap;
  if (!record || !boot?.publicKeyV6) throw new Error("Your mail key is not ready. Reload the page, then try again.");
  // Another tab or device was first: its secret is the account's.
  if (boot.keyring?.addressSecret) return;
  const { plaintext, metadata } = await addAddressSecret(await openWrapped(scope, record, boot.wrappedPrivateKey), { ...boot, publicKeyV6: boot.publicKeyV6 });
  await upgradePGPToPQC({
    expectedRevision: requirePGPRevision(boot),
    expectedFingerprint: boot.fingerprint,
    wrapped: await sealWrapped(scope, record, plaintext),
    recoveryEnvelope: await sealWrapped(scope, record, plaintext, RECOVERY),
    keyring: metadata,
    credentialSecret: "",
    isCurrent: () => session === keyringDrops,
    signal: setupStopped.signal,
  });
  const current = (await loadPGPSession()).bootstrap;
  if (session !== keyringDrops) return;
  if (current?.keyring?.addressSecret !== metadata.addressSecret) throw new Error("The change was not confirmed. Reload the page.");
  acceptCommittedPGPKey(plaintext, { fingerprint: current!.fingerprint, pgpRevision: requirePGPRevision(current!) });
}

/** The retry screen's button: whatever is still owed, under the normal step-up. */
export async function retryHostedSetup(scope: KeyringScope): Promise<void> {
  // A sign-in whose handoff was not claimed yet (the engine could not load) claims it now.
  if (fragment) return bringUpHostedKeyring(scope);
  const session = keyringDrops;
  try {
    const record = await loadCachedKek(getStore(), scopeList(scope));
    if (!record) return set({ status: "locked", code: "no_key" });
    await ensureMailKey(scope, record, false, session);
  } catch (e) {
    if (session !== keyringDrops) return;
    set(e instanceof KeyringError ? { status: "locked", code: e.code }
      : { status: "retry", message: e instanceof PgpEngineLoadError || e instanceof MailboxWaitError ? e.message : "Email encryption setup did not finish. Try again." });
  }
}

/** Sign-out, back-channel logout or a scope change: the cached key goes with the session. */
export async function forgetHostedKeyring(): Promise<void> {
  await dropHostedKeyring().catch(() => {});
}

// A running bring-up goes on only while this is what it was at its start.
let keyringDrops = 0;
// Closes a confirmation that such a bring-up has open.
let setupStopped = new AbortController();

function stopRunning(): void {
  keyringDrops++;
  setupStopped.abort();
  setupStopped = new AbortController();
}

/**
 * A sign-out has begun: a bring-up still running stops, so it neither writes a key nor starts
 * another sign-in. The cached key stays until the sign-out is confirmed (wipeForSignOut); if the
 * app comes back without that, the retry button goes on.
 */
export function stopHostedSetup(): void {
  stopRunning();
  if (state.status === "checking") set({ status: "retry", message: "Email encryption setup did not finish." });
}

async function dropHostedKeyring(): Promise<void> {
  stopRunning();
  dropExportKey();
  setContactSession();
  dropAddressKeys();
  dropAddressKeyChecks();
  fragment = null;
  sessionStorage.removeItem(PENDING);
  sessionStorage.removeItem(RESTARTED);
  set({ status: "checking" });
  await clearCachedKek(getStore());
}

// The time of a confirmed sign-out whose wipe has not finished, in this tab.
const SIGN_OUT_WIPE = "kypost.signout-wipe";
/** The longest a confirmed sign-out waits for its wipe before the page moves on. */
export const SIGN_OUT_WIPE_LIMIT_MS = 3000;

/**
 * A confirmed sign-out's wipe of a mail export's mark, the cached hosted key and every sign-in
 * seed (whichever tab's), waited for before the page navigates away, which
 * could cut it off, but at most SIGN_OUT_WIPE_LIMIT_MS: a stuck IndexedDB
 * must not hold the page. One that fails or is still running stays marked in
 * this tab, and the next page load, once signed out, tries again
 * (finishSignOutWipe).
 */
export async function wipeForSignOut(): Promise<void> {
  forgetProgress();
  const at = String(Date.now());
  try {
    sessionStorage.setItem(SIGN_OUT_WIPE, at);
  } catch { /* storage unavailable: no retry, the wipe still runs */ }
  const wiped = Promise.all([dropHostedKeyring(), getStore().purgeSeeds(Number.MAX_SAFE_INTEGER)]).then(() => unmarkWipe(at), () => {});
  await Promise.race([wiped, new Promise((resolve) => setTimeout(resolve, SIGN_OUT_WIPE_LIMIT_MS))]);
}

/**
 * Retries a sign-out wipe that did not finish (wipeForSignOut); call once the
 * page knows it is signed out. Only seeds that existed at that sign-out go:
 * a seed of a sign-in started since, in another tab, expires later than any
 * of them, so it stays.
 */
export async function finishSignOutWipe(): Promise<void> {
  let at = "";
  try {
    at = sessionStorage.getItem(SIGN_OUT_WIPE) ?? "";
  } catch { /* storage unavailable: nothing marked */ }
  if (!at) return;
  await Promise.all([dropHostedKeyring(), getStore().purgeSeeds(Number(at) + SEED_TTL_MS)]).then(() => unmarkWipe(at), () => {});
}

function unmarkWipe(at: string) {
  try {
    if (sessionStorage.getItem(SIGN_OUT_WIPE) === at) sessionStorage.removeItem(SIGN_OUT_WIPE);
  } catch { /* storage unavailable */ }
}
