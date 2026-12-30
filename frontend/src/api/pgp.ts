import { privateContacts, withBook, findRow, localRecipients, localSigners, publicInfo, savedKeys, signingVersionsNow, type SavedKey } from "../lib/contactBook";
import { mailAddress, mailDomain, notAnAddressText } from "../lib/mailAddress";
import { withSSOStepUp } from "./stepup";
import { parseKeyringMetadata, type KeyringMetadata } from "../lib/pgpKeyring";
import { getJSON, postJSON, putJSON, deleteJSON, HttpError } from "./client";
import { credentialFields, deriveCredential } from "./auth";
import type { HpkeDeviceEnvelope } from "../lib/deviceEnrollment";
import type { KeyInfo } from "../lib/pgpEngine";
import { parseEnvelope, type RecoveryBackup, type WrappedKeyEnvelope } from "../lib/keyVault";

export type PGPIdentity = {
  keyring?: KeyringMetadata | null;
  pgpRevision?: number;
  fingerprint: string;
  keyId: string;
  publicKey: string;
  source: "generated" | "imported";
  createdAt: string;
};

/** Older servers remain readable, but cannot safely accept browser key writes. */
export function requirePGPRevision(snapshot: { pgpRevision?: number } | null | undefined): number {
  const revision = snapshot?.pgpRevision;
  if (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 0) {
    throw new Error("PGP revision unavailable. Reload; if this persists, update the server before changing keys or passwords.");
  }
  return revision;
}

// PGPRecipientTier mirrors the backend's resolveTier ladder. The
// recipients-check endpoint currently only ever emits "verified" (a usable
// key already pinned to a contact) or "none" — the remaining values are
// produced by the send-time resolver (WKD/keyserver lookups, TOFU
// fingerprint changes) and are included here so the UI can render them
// wherever they do show up without another type change.
export type PGPRecipientTier = "verified" | "wkd" | "keyserver_confirm" | "key_changed" | "none";

export type PGPRecipientStatus = {
  capability?: "pq" | "v6" | "v4";
  selectedCapability?: "pq" | "v6" | "v4";
  address: string;
  hasKey: boolean;
  tier?: PGPRecipientTier;
  /** On the server's own mail domains: its answer is final. Hosted servers only. */
  hosted?: boolean;
};

export type DiscoverySettings = {
  autoEncryptWhenKeyKnown: boolean;
  storeDiscoveredKeys: boolean;
  advertiseAutocrypt: boolean;
  // publishWKD controls whether this user's key is published at their mail
  // domain's Web Key Directory location, once an admin has verified that
  // domain via the (admin-only) WKD domain endpoints below. Default true.
  publishWKD: boolean;
  // publishWKDV6 appends the user's OpenPGP v6 post-quantum certificate beside
  // their v4 certificate on WKD. Opt-in (default false) because older GnuPG
  // releases reject multi-certificate / v6 WKD answers.
  publishWKDV6?: boolean;
};

export function getPGPIdentity(): Promise<PGPIdentity> {
  return getJSON<PGPIdentity>("/api/pgp/identity");
}

/**
 * Step-up credential for the operations that create, replace or destroy a PGP
 * identity.
 *
 * A session cookie is a bearer token, and everything else it authorises ends
 * with the session. A published key does not: it goes out over WKD and
 * Autocrypt, so every future correspondent encrypts to it. Deleting the
 * identity is worse and cannot be undone at all.
 *
 * That includes the FIRST identity, which the server used to leave ungated on
 * the reasoning that a keyless account has nothing to lose. It has: the key the
 * operation publishes. Every caller here must send a credential.
 *
 * An account with no password confirms these writes with KySignOn instead, so
 * every one goes through withSSOStepUp.
 */
async function stepUp(password: string): Promise<Record<string, string>> {
  if (!password) return {};
  return credentialFields(await deriveCredential("", password));
}

// generatePGPIdentity and importPGPIdentity used to POST to
// /api/pgp/identity/generate and /import, which minted a key this server could
// read. Both endpoints now refuse. The browser generates or imports the key and
// wraps it itself — see generateIdentity/importIdentity in lib/pgpClient and
// storeClientPGPIdentity below.

export async function deletePGPIdentity(password: string, expectedRevision: number): Promise<{ ok: boolean }> {
  const body = { expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }), ...(await stepUp(password)) };
  return withSSOStepUp((h) => deleteJSON<{ ok: boolean }>("/api/pgp/identity", body, h));
}

/** `sign` lets a v4-only sender keep v4 keys it can sign for. */
export async function checkPGPRecipients(addresses: string[], sign = false): Promise<{ results: PGPRecipientStatus[] }> {
  if (privateContacts()) {
    const { results, unknown } = await localRecipients(addresses, false, sign);
    const local = results.map(r => ({ ...r, hasKey: r.usable }));
    if (!unknown.length) return { results: local };
    const remote = await postJSON<{ results: PGPRecipientStatus[] }>("/api/pgp/recipients/check", { addresses: unknown, sign, acceptsV6: true });
    const allowed = new Set(unknown.map(a => a.trim().toLowerCase()));
    return { results: [...local, ...remote.results.filter(r => allowed.has(r.address.trim().toLowerCase()))] };
  }
  return postJSON<{ results: PGPRecipientStatus[] }>("/api/pgp/recipients/check", { addresses, sign, acceptsV6: true });
}

export function getPGPDiscoverySettings(): Promise<DiscoverySettings> {
  return getJSON<DiscoverySettings>("/api/pgp/discovery/settings");
}

export function updatePGPDiscoverySettings(settings: DiscoverySettings): Promise<DiscoverySettings> {
  return putJSON<DiscoverySettings>("/api/pgp/discovery/settings", settings);
}

export function lookupPGPKeyserver(
  email: string
): Promise<{ email: string; fingerprint: string; keyId: string; publicKey: string; revoked: boolean; expired: boolean }> {
  return getJSON(`/api/pgp/keyserver/lookup?email=${encodeURIComponent(email)}`);
}

export type DiscoverySuppression = {
  email: string;
  suppressedAt: string;
  reason: "deleted" | "explicit";
};

export function listDiscoverySuppressions(): Promise<{ suppressions: DiscoverySuppression[] }> {
  return getJSON<{ suppressions: DiscoverySuppression[] }>("/api/pgp/discovery/suppressions");
}

export function removeDiscoverySuppression(email: string): Promise<{ ok: boolean }> {
  return deleteJSON<{ ok: boolean }>(`/api/pgp/discovery/suppressions/${encodeURIComponent(email)}`);
}

export function suppressContactDiscovery(contactUID: string): Promise<{ uid: string }> {
  if (privateContacts()) return withBook(rows => {
    const row = findRow(rows, contactUID);
    delete row.pgpKey;
    delete row.pgpKeyV6;
    delete row.pgpKeyFingerprint;
    delete row.pgpKeyV6Fingerprint;
    row.pgpKeyVerified = row.pgpKeyV6Verified = false;
    row.discoverySuppressed = true;
    return { uid: contactUID };
  });
  return postJSON<{ uid: string }>("/api/pgp/discovery/suppress-contact", { contactUID });
}

// WKDDomainClaim mirrors backend/internal/wkdpublish.Claim's JSON shape
// (see wkdpublish/store.go), as returned by both the GET list and embedded
// (via Go struct embedding) in the POST claim response.
export type WKDDomainClaim = {
  domain: string;
  token: string;
  verified: boolean;
  createdAt: string;
  verifiedAt?: string;
  lastCheckedAt?: string;
};

// WKDDomainClaimResponse is the POST /api/pgp/wkd/domains response: the
// claim plus the literal DNS TXT record name/value to add (see
// wkdClaimResponse in backend/internal/api/pgp_wkd_publish.go).
export type WKDDomainClaimResponse = WKDDomainClaim & {
  recordName: string;
  recordValue: string;
};

// The WKD domain-management calls below (list/claim/verify/delete) hit
// admin-only endpoints (`s.withAdmin` on the backend) — they manage the
// instance-wide DNS verification for a mail domain, not any one user's
// key. A non-admin caller gets a 403. See ConfigPage's "WKD key
// publishing (domains)" admin section.

export function listWKDDomains(): Promise<{ domains: WKDDomainClaim[] }> {
  return getJSON<{ domains: WKDDomainClaim[] }>("/api/pgp/wkd/domains");
}

export function claimWKDDomain(domain: string): Promise<WKDDomainClaimResponse> {
  return postJSON<WKDDomainClaimResponse>("/api/pgp/wkd/domains", { domain });
}

export function verifyWKDDomain(domain: string): Promise<{ verified: boolean }> {
  return postJSON<{ verified: boolean }>(`/api/pgp/wkd/domains/${encodeURIComponent(domain)}/verify`, {});
}

export function deleteWKDDomain(domain: string): Promise<void> {
  return deleteJSON<void>(`/api/pgp/wkd/domains/${encodeURIComponent(domain)}`);
}

// wkdDomainRecord derives the DNS TXT record a claim needs, the same way
// the backend does (wkdpublish.TXTRecordName + "kypost-wkd-verify=" +
// token — see handleWKDDomains). The GET list response only carries
// domain/token per claim (not a per-item recordName/recordValue — those
// are only on the POST response), so this lets already-claimed, still-
// unverified domains re-display their DNS instructions without a second
// POST.
export function wkdDomainRecord(claim: Pick<WKDDomainClaim, "domain" | "token">): {
  name: string;
  value: string;
} {
  return { name: `_kypost-wkd.${claim.domain}`, value: `kypost-wkd-verify=${claim.token}` };
}

// ---- end-to-end (client-protected) key handling ----------------------------

/**
 * A contact's public key together with the addresses the ADDRESS BOOK binds it
 * to — the contact's own email addresses, never anything the key asserts about
 * itself via its User IDs.
 *
 * The binding travels with the key deliberately. Handing the browser a bare
 * list of keys made it re-derive "which key is the sender's" from the keys'
 * User IDs, using a different OpenPGP parser from the one that decided which
 * contact each key was pinned to, and against data the key's owner writes. See
 * boundSignerKeys in backend/internal/api/pgp_receive.go.
 */
export type BoundSignerKey = {
  addresses: string[];
  /** Empty on a conflicted entry: a key that fails its TOFU pin is never sent. */
  publicKey: string;
  /** True when a human confirmed this key, false for a machine-harvested one. */
  verified?: boolean;
  /** manual | qr | wkd | keyserver | autocrypt. */
  source?: string;
  /**
   * The contact's stored key no longer matches its TOFU pin — the one event
   * TOFU exists to announce. The server deliberately withholds the key
   * material, so this entry cannot verify anything; without modelling the flag
   * the reader could not tell a changed key from an unknown correspondent.
   */
  conflict?: boolean;
};

/** The cold-start snapshot — see docs/E2E_PGP.md "Cold start". */
export type PGPBootstrap = {
  publicKeyV6?: string;
  fingerprintV6?: string;
  v6Ready?: boolean;
  keyring?: KeyringMetadata | null;
  pgpRevision?: number;
  hasIdentity: boolean;
  /** "client" (end-to-end), "server" (legacy), or "" (no key). */
  protection: "client" | "server" | "";
  fingerprint: string;
  keyId: string;
  publicKey: string;
  keySource: string;
  createdAt: string;
  /** The self-describing wrapped envelope; empty unless protection is "client". */
  wrappedPrivateKey: string;
  /** Absent on older servers; absence is unknown, not proof of no backup. */
  envelopeSlots?: string[];
  unlockRequired: boolean;
  canDecryptServerSide: boolean;
  migrationAvailable: boolean;
  signerKeys: BoundSignerKey[];
  /**
   * Addresses a newly generated key must carry as User IDs — the IMAP
   * account address first, then verified send-as aliases. Empty means no
   * mail account is configured yet; do not guess from the login name, which
   * is often not an email address.
   */
  suggestedUserIDs: string[];
  /** Why suggestedUserIDs is empty; absent on an older server (treat as pending). */
  mailbox?: "ready" | "pending" | "none" | "administrator" | "unavailable";
  displayName: string;
  /** Absent on a server older than the payload endpoint. */
  payloadEndpoint?: string;
};

export function getPGPBootstrap(): Promise<PGPBootstrap> {
  return getJSON<PGPBootstrap>("/api/pgp/bootstrap");
}

/** Available to forced-reset sessions, unlike the full bootstrap. */
export async function getPasswordSnapshot() {
  const result = await getJSON<unknown>("/api/auth/password");
  if (!result || typeof result !== "object" || !("pgpRevision" in result) ||
      typeof result.pgpRevision !== "number" || !("protection" in result) ||
      (result.protection !== "" && result.protection !== "client" && result.protection !== "server") ||
      !("wrappedPrivateKey" in result) || typeof result.wrappedPrivateKey !== "string" ||
      !("mustChangePassword" in result) || typeof result.mustChangePassword !== "boolean") {
    throw new Error("Password preparation data is unavailable. Reload or update the server before changing your password.");
  }
  return { pgpRevision: requirePGPRevision({ pgpRevision: result.pgpRevision }), protection: result.protection,
    wrappedPrivateKey: result.wrappedPrivateKey, mustChangePassword: result.mustChangePassword,
    ...("keyring" in result && result.keyring != null ? { keyring: parseKeyringMetadata(result.keyring) } : {}) };
}

/**
 * Stores a browser-generated or imported identity. `wrapped` is opaque to the
 * server.
 *
 * The caller retains the revision from before preparation; every upload requires step-up.
 */
export async function storeClientPGPIdentity(
  publicKey: string,
  wrapped: string,
  source: "generated" | "imported",
  password: string,
  expectedRevision: number
): Promise<PGPIdentity> {
  const body = {
    expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }),
    publicKey,
    wrapped,
    source,
    ...(await stepUp(password))
  };
  return withSSOStepUp((h) => postJSON<PGPIdentity>("/api/pgp/identity/client", body, h));
}

/**
 * Replaces the wrapped envelope.
 *
 * `password` is always required here: rewrapping presupposes an identity to
 * rewrap, and the server cannot inspect the envelope it is given — so an
 * unconfirmed caller could replace it with a blob that opens to nothing and
 * strand every message ever encrypted to this key.
 *
 * Note the password-CHANGE path does not come through here: it sends the
 * re-sealed envelope inside /api/auth/password, which verifies the old password
 * already (see LoginPage).
 */
export async function rewrapPGPPrivateKey(wrapped: string, password: string, expectedFingerprint: string, expectedRevision: number): Promise<{ ok: boolean; pgpRevision: number }> {
  const body = { wrapped, expectedFingerprint, expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }), ...(await stepUp(password)) };
  return withSSOStepUp((h) => postJSON<{ ok: boolean; pgpRevision: number }>("/api/pgp/identity/rewrap", body, h));
}

/** Explicit complete-ring writer; older servers reject it through their legacy guard. */
export async function rewrapPGPKeyring(input: { wrapped: string; password: string; expectedFingerprint: string; expectedRevision: number; isCurrent: () => boolean; keyringVersion?: 1 | 2 }): Promise<void> {
  const credential = await stepUp(input.password);
  if (!input.isCurrent()) throw new Error("The restore session changed. Reload before restoring.");
  const body = { wrapped: input.wrapped, expectedFingerprint: input.expectedFingerprint,
    expectedRevision: requirePGPRevision({ pgpRevision: input.expectedRevision }), keyringVersion: input.keyringVersion ?? 1, ...credential };
  await withSSOStepUp((h) => postJSON<unknown>("/api/pgp/identity/rewrap", body, h));
}

export async function putRecoveryEnvelope(envelope: WrappedKeyEnvelope, password: string, expectedFingerprint: string, expectedRevision: number): Promise<void> {
  const body = {
    envelope: JSON.stringify(envelope), expectedFingerprint, expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }), ...(await stepUp(password))
  };
  await withSSOStepUp((h) => putJSON("/api/pgp/identity/envelope/recovery", body, h));
}

/** A single versioned write followed by an exact-slot confirmation read. */
export async function putPGPKeyringRecovery(input: { envelope: string; password: string; expectedFingerprint: string; expectedRevision: number; isCurrent: () => boolean; keyringVersion?: 1 | 2 }): Promise<unknown> {
  const credential = await stepUp(input.password);
  if (!input.isCurrent()) throw new Error("The recovery session changed. Reload before storing this copy.");
  try {
    const body = { envelope: input.envelope, expectedFingerprint: input.expectedFingerprint,
      expectedRevision: requirePGPRevision({ pgpRevision: input.expectedRevision }), keyringVersion: input.keyringVersion ?? 1, ...credential };
    await withSSOStepUp((h) => putJSON("/api/pgp/identity/envelope/recovery", body, h));
  } catch {
    // A lost response may follow a commit; confirm by read, never retry the write.
  }
  if (!input.isCurrent()) throw new Error("The recovery session changed.");
  return getJSON<unknown>("/api/pgp/identity/envelope/recovery");
}

/** Fetches only ciphertext and public metadata, from one server snapshot. */
export async function getRecoveryBackup(): Promise<RecoveryBackup> {
  const result = await getJSON<unknown>("/api/pgp/identity/envelope/recovery");
  if (!result || typeof result !== "object" || !("envelope" in result) || typeof result.envelope !== "string" ||
      !("fingerprint" in result) || typeof result.fingerprint !== "string" || !result.fingerprint ||
      !("publicKey" in result) || typeof result.publicKey !== "string") {
    throw new Error("The server recovery copy cannot be read. Try your downloaded file.");
  }
  const envelope = parseEnvelope(result.envelope);
  if (!envelope) throw new Error("The server recovery copy cannot be read. Try your downloaded file.");
  return "keyring" in result && result.keyring != null
    ? { format: "kypost-pgp-recovery-v2", fingerprint: result.fingerprint, publicKey: result.publicKey,
        envelope, keyring: parseKeyringMetadata(result.keyring) }
    : { format: "kypost-pgp-recovery-v1", fingerprint: result.fingerprint, publicKey: result.publicKey, envelope };
}

/**
 * One-time migration: hands a legacy server-held key back so the browser can
 * rewrap it. Requires the account password, not just a session.
 */
// The derivation parameters come from the caller's own session, so no username
// is needed here.
export async function exportLegacyPGPKey(
  password: string
): Promise<{ privateKey: string; publicKey: string; pgpRevision?: number }> {
  const credential = await deriveCredential("", password);
  return postJSON<{ privateKey: string; publicKey: string; pgpRevision?: number }>("/api/pgp/identity/export-legacy", {
    ...credentialFields(credential)
  });
}

export type PGPMessagePayload = {
  resolvedSender?: string;
  messageId: string | number;
  mailbox: string;
  encryptedPayload: string;
  signaturePayload: string;
  /**
   * The verbatim signed MIME part, base64-encoded — headers, CRLFs and
   * transfer encoding exactly as transmitted, which is what the detached
   * signature covers. Base64 because JSON is UTF-8 and any re-encoding of
   * these bytes breaks the hash. Empty when the message is encrypted, or when
   * the server could not pull a usable signed part out of the raw message.
   */
  signedPartBase64: string;
  /**
   * The server's own decoded render. Not what a signature verdict may be shown
   * against — verifySignedMessage returns the body it parsed out of the bytes
   * it verified, and that is what the reader displays for a signed message.
   */
  body: string;
  signerKeys: BoundSignerKey[];
};

/** Fetches one message's ciphertext for local decryption. */
export function getPGPMessagePayload(mailbox: string, messageId: string | number, signal?: AbortSignal): Promise<PGPMessagePayload> {
  const params = new URLSearchParams({ mailbox, messageId: String(messageId) });
  return getJSON<PGPMessagePayload>(`/api/mail/pgp-payload?${params.toString()}`, undefined, signal).then(async payload =>
    // The server parses the From mailbox. Never let a display-name address
    // select a different contact. An unavailable book cannot verify a signer.
    privateContacts() ? { ...payload, signerKeys: await localSigners(payload.resolvedSender ?? "").catch(() => []) } : payload);
}

export type ResolvedRecipientKey = {
  capability?: "pq" | "v6" | "v4";
  selectedCapability?: "pq" | "v6" | "v4";
  address: string;
  publicKey?: string;
  fingerprint?: string;
  tier: PGPRecipientTier;
  usable: boolean;
  /** Contacts holds a confirmed key that can't be used now. Ask before anything readable goes out. */
  brokenKey?: boolean;
  /** An address of this server without a key, where members get nothing readable: it can't be sent to. */
  unreachable?: boolean;
};

/** Resolves recipients to actual public keys, running the server's discovery ladder. */
export async function resolveRecipientKeys(addresses: string[], sign = false): Promise<{ results: ResolvedRecipientKey[] }> {
  if (privateContacts()) {
    const { results, unknown } = await localRecipients(addresses, true, sign);
    const local = results;
    if (!unknown.length) return { results: local };
    const remote = await postJSON<{ results: ResolvedRecipientKey[] }>("/api/pgp/recipients/resolve", { addresses: unknown, sign, acceptsV6: true });
    const allowed = new Set(unknown.map(a => a.trim().toLowerCase()));
    return { results: [...local, ...remote.results.filter(r => allowed.has(r.address.trim().toLowerCase()))] };
  }
  return postJSON<{ results: ResolvedRecipientKey[] }>("/api/pgp/recipients/resolve", { addresses, sign, acceptsV6: true });
}

/**
 * Which key each recipient's copy is encrypted to on a hosted server, or none for a
 * readable copy. unreachable gets neither: the server accepts nothing readable for them. The server decides for addresses on its own domains, and a key saved in
 * Contacts can only stop the send (see recipientKey). Outside addresses use a confirmed
 * saved key and nothing else, so the server looks nothing up for them.
 *
 * ownDomains are the mail domains known without asking: the hosted service's own and those of
 * the person's addresses. They match exactly, never a subdomain. Whatever the server answers,
 * nobody there gets a readable copy: with no key they are unreachable.
 *
 * Throws when anything can't be told. That is never "no key".
 */
export async function resolveHostedRecipients(addresses: string[], sign: boolean, ownDomains: string[]): Promise<{ results: ResolvedRecipientKey[] }> {
  try {
    const clean = addresses.map(mailAddress);
    const bad = addresses.filter((_, i) => !clean[i]);
    if (bad.length > 0) throw new Error(`${notAnAddressText(bad)} Nothing was sent.`);
    return await hostedRecipients(clean, sign, new Set(ownDomains.map((d) => d.toLowerCase())));
  } catch (e) {
    if (e instanceof HttpError && e.status === 429 && (e.body as { code?: unknown } | null)?.code === "key_lookup_limit") throw new Error(KEY_LOOKUP_LIMIT);
    throw e;
  }
}

/** The caller keeps the message: nothing goes out, readable or not, until the lookup works again. */
export const KEY_LOOKUP_LIMIT = "Too many new addresses were looked up today, so it can't be told who gets encrypted mail. Nothing was sent. Keep this message as a draft and try again later, or take out the newest addresses.";

/** addresses are in their one form (mailAddress), and so are those of the results. */
async function hostedRecipients(addresses: string[], sign: boolean, own: Set<string>): Promise<{ results: ResolvedRecipientKey[] }> {
  const bare = (address: string) => address.trim().toLowerCase();
  const here = (address: string) => own.has(mailDomain(address));
  const asked = [...new Set(addresses.map(bare))];
  const unknown = () => new Error("Could not check who can receive encrypted mail. Try again.");
  const request = { sign, acceptsV6: true };
  const answer = await postJSON<{ results: PGPRecipientStatus[]; encryptedOnly?: boolean }>("/api/pgp/recipients/check", { addresses: asked, ...request });
  const checked = new Map(answer.results.map((r) => [bare(r.address), r]));
  if (asked.some((a) => !checked.has(a))) throw unknown();
  const hosted = asked.filter((a) => checked.get(a)?.hosted);
  const server = new Map<string, ResolvedRecipientKey>();
  if (hosted.length > 0) {
    const { results } = await postJSON<{ results: ResolvedRecipientKey[] }>("/api/pgp/recipients/resolve", { addresses: hosted, ...request });
    for (const r of results) server.set(bare(r.address), !r.usable && (answer.encryptedOnly || here(r.address)) ? { ...r, unreachable: true } : r);
    if (hosted.some((a) => { const r = server.get(a); return !r || (r.usable && !(r.publicKey && r.fingerprint)); })) throw unknown();
  }
  const saved = await savedKeys(asked);
  // Contacts are compared with the key itself, not with what the answer calls it.
  const known = hosted.filter((a) => saved.has(a) && server.get(a)?.usable);
  const check = async (a: string, r: ResolvedRecipientKey) => {
    if (!r.publicKey) throw unknown();
    const info = await publicInfo(r.publicKey);
    if (info.fingerprint.toUpperCase() !== r.fingerprint?.toUpperCase()) throw unknown();
    stillGood(a, info, saved.get(a)!);
  };
  for (const a of known) await check(a, server.get(a)!);
  // A saved v4 key beside the server's v6 one: only the server's own v4 key tells whether it is current.
  const older = known.filter((a) => server.get(a)!.selectedCapability !== "v4" && pinsOf(saved.get(a)!).every((k) => k.version === 4));
  const current = new Map<string, ResolvedRecipientKey>();
  if (older.length > 0) {
    const { results } = await postJSON<{ results: ResolvedRecipientKey[] }>("/api/pgp/recipients/resolve", { addresses: older, ...request, acceptsV6: false });
    for (const r of results) {
      if (!saved.has(bare(r.address))) throw unknown();
      if (r.usable) await check(bare(r.address), r);
      current.set(bare(r.address), r);
    }
    if (older.some((a) => !current.has(a))) throw unknown();
  }
  const signs = sign ? await signingVersionsNow() : undefined;
  const chosen = new Map(asked.map((a) => [a, recipientKey(a, server.get(a), saved.get(a) ?? [], signs, current.get(a))]));
  return { results: addresses.map((address) => {
    const r = chosen.get(bare(address))!;
    return !r.usable && here(address) ? { address, tier: "none", usable: false, unreachable: true } : { ...r, address };
  }) };
}

const signingMismatch = (address: string) => `Your signing key doesn't match the key saved for ${address}. Turn off Sign, or add a matching key in Security.`;

/**
 * The server's copy of a key must be valid by itself. A revocation in a saved copy of the same
 * key counts even where the server's copy doesn't carry it: only the key's owner can make one.
 */
export function stillGood(address: string, server: KeyInfo, saved: SavedKey[]) {
  const same = saved.filter((k) => k.fingerprint.toUpperCase() === server.fingerprint.toUpperCase());
  if (same.some((k) => k.revoked.some((f) => f === server.fingerprint || f === server.encryptionKey))) {
    throw new Error(`The key of ${address} was revoked: the copy in your Contacts says so. Ask them which key is theirs now, then update the contact. Nothing was sent.`);
  }
  if (!server.encryptionAlgorithm || (server.expires && server.expires * 1000 <= Date.now())) {
    throw new Error(`The key of ${address} can't be used: it has expired, was revoked or is damaged. Ask them to renew it. Nothing was sent.`);
  }
}

/** The saved keys that count: once a key is confirmed, one that nobody confirmed vouches for nothing. */
function pinsOf(saved: SavedKey[]): SavedKey[] {
  const confirmed = saved.filter((k) => k.confirmed);
  return confirmed.length > 0 ? confirmed : saved;
}

/**
 * One recipient's key. server is absent for an outside address; serverV4 is the server's v4
 * key, asked for when it chose v6 and Contacts has v4 alone.
 *
 * A saved key that the server's answer contradicts stops the send: it is what a new key
 * looks like, and what a swapped one looks like. Readable instead is not offered.
 */
export function recipientKey(
  address: string,
  server: ResolvedRecipientKey | undefined,
  saved: SavedKey[],
  signs?: Set<number>,
  serverV4?: ResolvedRecipientKey
): ResolvedRecipientKey {
  const own = (keys: SavedKey[]): ResolvedRecipientKey => {
    const usable = keys.filter((k) => k.confirmed && k.encrypts).sort((a, b) => b.version - a.version);
    const key = usable.find((k) => !signs || signs.has(k.version));
    if (!key) {
      if (usable.length > 0) throw new Error(signingMismatch(address));
      return { address, tier: "none", usable: false, ...(keys.some((k) => k.confirmed) ? { brokenKey: true } : {}) };
    }
    if (usable.some((k) => k.version === key.version && k.fingerprint !== key.fingerprint)) {
      throw new Error(`Contacts holds more than one key for ${address}. Keep the right one there, then send again.`);
    }
    return { address, tier: "verified", usable: true, publicKey: key.publicKey, fingerprint: key.fingerprint, capability: usable[0].capability, selectedCapability: key.capability };
  };
  if (!server) return own(saved);
  if (saved.length === 0) return server;
  if (!server.usable) {
    throw new Error(`${address} had a key in your Contacts and has none now. Ask them about it${server.unreachable ? "" : ", then remove the saved key to send without it"}. Nothing was sent.`);
  }
  const pins = pinsOf(saved);
  const pinned = (key: ResolvedRecipientKey) => pins.some((k) => k.fingerprint.toUpperCase() === key.fingerprint?.toUpperCase());
  if (pinned(server)) return server;
  const version = server.selectedCapability === "v4" ? 4 : 6;
  // A new v6 key is no contradiction while the saved v4 key is still theirs. A confirmed one
  // then stays in use, as the server has it now.
  if (version === 6 && pins.every((k) => k.version === 4)) {
    if (serverV4?.usable && pinned(serverV4)) {
      if (!pins[0].confirmed) return server;
      if (signs && !signs.has(4)) throw new Error(signingMismatch(address));
      return serverV4;
    }
    if (own(pins).brokenKey) {
      throw new Error(`The key you confirmed for ${address} can't be used: it has expired, was revoked or is damaged. They have a new key now. Check its fingerprint with them, then update the contact. Nothing was sent.`);
    }
  }
  // The server picks a key we can sign for, so a v4 one beside a confirmed v6 key may only
  // mean that we can't sign for that. own says so.
  if (signs && version === 4 && !signs.has(6) && pins.every((k) => k.version === 6)) own(pins);
  throw new Error(`The key of ${address} changed. That is what a new key looks like, and also what an interception looks like. Check the new fingerprint with them, then update the contact. Nothing was sent.`);
}

export type ClientEncryptedDelivery = { recipients: string[]; ciphertext: string };

/** Sends browser-encrypted deliveries; the server only relays them. */
export function sendClientEncryptedMail(payload: {
  from: string;
  subject: string;
  deliveries: ClientEncryptedDelivery[];
  to: string[];
  cc: string[];
  bcc: string[];
  /** A complete PGP/MIME message encrypted to the sender's own key. */
  sentCopy: string;
  /** Asserts sentCopy is ciphertext. The server refuses to store it otherwise. */
  sentCopyEncrypted: boolean;
  mode: string;
  /** Whether the deliveries are signed. The server requires false from a masked address. */
  signed: boolean;
  /** The keyring generation the message was encrypted and signed with. The server refuses a stale one on a converted account. */
  materialGeneration?: number;
  /** Schedules the send (RFC 3339); every delivery must already be dated then. */
  sendAt?: string;
  /** The encrypted draft a scheduled or held send returns to Drafts if it cannot go out. */
  draftCopy?: string;
  /** Hold it for the account's Send delay; needs draftCopy, and deliveries dated now. */
  sendDelay?: boolean;
}, headers: Record<string, string> = {}): Promise<{ ok?: boolean; scheduled?: boolean; delayed?: boolean; id?: string; sendAt?: string; sentSaved?: boolean; warning?: string; queued?: boolean; message?: string; outboxId?: string }> {
  return postJSON("/api/mail/send-pgp", payload, headers);
}

/**
 * Stores a browser-sealed pickup blob and returns the link to email.
 *
 * The returned url contains the record id and fetch token but NOT the
 * decryption key — the caller appends that as a `#` fragment, which browsers
 * never transmit.
 */
export function createSealedPickup(
  recipient: string,
  sealed: unknown
): Promise<{ id: string; url: string; expiresAt: string }> {
  return postJSON("/api/pgp/pickup", { recipient, sealed: JSON.stringify(sealed) });
}

// ---- device enrollment slots -----------------------------------------------

/**
 * Installs a device's ECDH-sealed envelope in its `device:<id>` slot.
 *
 * CALLERS MUST HAVE VERIFIED THE ENROLLMENT CODE FIRST. This request is what
 * the comparison in DeviceEnrollmentCard gates: by the time it is issued the
 * private key is ALREADY sealed to whatever public key the server served, so
 * nothing here or downstream can undo a decision made upstream of it. The
 * function cannot check that for itself, which is exactly why the gate belongs
 * at the call site.
 *
 * `password` is the ACCOUNT credential the route's step-up requires — not the
 * vault passphrase, which the stale-envelope recovery path proves may differ.
 */
export async function putDeviceEnvelope(
  deviceId: string,
  envelope: HpkeDeviceEnvelope,
  password: string,
  expectedRevision: number,
  /** The device key the envelope was sealed to; the server refuses a delivery for a key the device has since replaced. */
  enrollmentPublicKey: string,
  /** The identity snapshot used to seal the envelope. */
  expectedFingerprint: string,
  /** The keyring generation the sealing was prepared from; required on a converted account. */
  materialGeneration?: number
): Promise<{ ok: boolean; version?: number }> {
  const body = {
    envelope: JSON.stringify(envelope),
    expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }),
    enrollmentPublicKey,
    expectedFingerprint,
    ...(materialGeneration !== undefined ? { materialGeneration } : {}),
    ...(await stepUp(password))
  };
  return withSSOStepUp((h) => putJSON<{ ok: boolean; version?: number }>(`/api/pgp/identity/envelope/device:${encodeURIComponent(deviceId)}`, body, h));
}

/**
 * Removes the server's transport copy of a device's sealing.
 *
 * This is weaker than it sounds and the UI must not imply otherwise: it removes
 * the server's copy only. Once the device has fetched that envelope and
 * re-sealed it under its own keystore key, the server has no reach into it at
 * all, and revoking that device means rotating the identity.
 */
export async function deleteDeviceEnvelope(deviceId: string, password: string, expectedRevision: number): Promise<{ ok: boolean }> {
  const body = { expectedRevision: requirePGPRevision({ pgpRevision: expectedRevision }), ...(await stepUp(password)) };
  return withSSOStepUp((h) => deleteJSON<{ ok: boolean }>(`/api/pgp/identity/envelope/device:${encodeURIComponent(deviceId)}`, body, h));
}

export type IncomingEncryptionPreference = { enabled: boolean; pending: boolean };

export async function getIncomingEncryption(): Promise<IncomingEncryptionPreference> {
  const value = await getJSON<unknown>("/api/pgp/incoming");
  if (typeof value !== "object" || value === null || !("enabled" in value) || !("pending" in value) || typeof value.enabled !== "boolean" || typeof value.pending !== "boolean") {
    throw new Error("Invalid incoming encryption preference response");
  }
  return { enabled: value.enabled, pending: value.pending };
}

export async function setIncomingEncryption(enabled: boolean, password: string, identity: PGPIdentity | null, acknowledgeReplacement: boolean): Promise<void> {
  const body = {
    enabled,
    acknowledgeReplacement,
    ...(enabled ? { expectedRevision: requirePGPRevision(identity) } : {}),
    ...(await stepUp(password))
  };
  await withSSOStepUp((headers) => putJSON("/api/pgp/incoming", body, headers));
}

/**
 * One prepared, revision-bound addition to the ring; no plaintext crosses this API. Without
 * `publicKeyV6` it only adds the address secret that `keyring` names.
 */
export async function upgradePGPToPQC(input: { expectedRevision: number; expectedFingerprint: string; publicKeyV6?: string;
  wrapped: string; recoveryEnvelope: string; keyring: KeyringMetadata; credentialSecret: string; isCurrent: () => boolean;
  /** Closes the confirmation that may be open. */ signal?: AbortSignal }) {
  const credential = await stepUp(input.credentialSecret);
  if (!input.isCurrent()) throw new Error("The encryption session changed. Prepare the upgrade again.");
  const { credentialSecret: _credentialSecret, isCurrent, signal, ...prepared } = input;
  const body = { ...prepared, ...credential };
  return withSSOStepUp((h) => {
    if (!isCurrent()) throw new Error("The encryption session changed. Prepare the upgrade again.");
    return postJSON<{ ok: boolean; pgpRevision: number }>("/api/pgp/identity/pqc", body, h);
  }, undefined, signal && { headers: {}, signal });
}
