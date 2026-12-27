import { mailAddress } from "./mailAddress";
import type { Group } from "../api/groups";
import { KeyringError, openEnvelope, sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { apiURL, getJSON, HttpError, putJSON, postJSON } from "../api/client";
import type { Contact, ContactInput } from "../api/contacts";
import type { KeyringScope } from "./hostedKeyring";
import { isUnlocked, requireUnlockedKeyMaterial } from "./keyVault";
import { parseKeyring } from "./pgpKeyring";
import { pgpEngine, type KeyInfo } from "./pgpEngine";

/** keys: every key to try, where there may be more than the one load answers (an export-only page). */
type Session = { scope: KeyringScope; load: () => Promise<CachedKek | null>; keys?: () => Promise<CachedKek[]> };
let session: Session | undefined;
export function setContactSession(next?: Session) {
  session = next;
}
export const privateContacts = () => !!session;
/** The hosted session whose key other modules seal with. */
export const hostedSession = () => session;
const path = "/api/contact-book";
const utf8 = new TextEncoder();
const encode = (data: Uint8Array) => {
  let raw = "";
  for (let i = 0; i < data.length; i += 32768) raw += String.fromCharCode(...data.subarray(i, i + 32768));
  return btoa(raw);
};
const decode = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
type IndexEntry = { tag: string; primary?: string };
type Book = { photos: string[]; envelope: string; index: IndexEntry[] };
type Snapshot = { revision: number; book: Book | null; legacy?: Contact[]; groups?: Group[]; subject: string; org: string };

export async function publicInfo(key: string) {
  const info = await (await pgpEngine()).inspect(key);
  if (info.isPrivate || info.count !== 1 || info.packets[0]?.[0] !== 0xc6) throw new Error("Expected one OpenPGP public key.");
  return info;
}

async function indexFor(rows: Contact[], record: CachedKek, scope: KeyringScope) {
  const info = utf8.encode(JSON.stringify(["kypost/contacts/index/1", scope.orgId, scope.userId, record.key_version]));
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", info, salt: new Uint8Array(32) },
    record.kek, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
  const index: IndexEntry[] = [];
  for (const row of rows) {
    // Only the canonical primary packet. Never expose user IDs, signatures or armor headers.
    const certificate = row.pgpKey || row.pgpKeyV6;
    const primary = certificate ? encode((await publicInfo(certificate)).packets[0]) : undefined;
    for (const { value } of row.emails ?? []) {
      const address = value.trim().toLowerCase();
      if (address) index.push({ tag: encode(new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8.encode(address)))), primary });
    }
  }
  return index;
}

const photoTypes = ["image/jpeg", "image/png", "image/gif", "image/webp"];
/** The photo itself can't be opened, now or later. */
class DamagedPhoto extends Error {}

async function photoKey(active: Session, known?: CachedKek) {
  const record = known ?? await active.load();
  if (!record || session !== active) throw new Error("Unlock contacts to open photos.");
  const { orgId, userId } = active.scope;
  return { key: record.kek, context: { app: "kypost", orgId, userId, purpose: "contacts/photo/1", keyVersion: record.key_version } };
}
async function photoRef(envelope: Uint8Array<ArrayBuffer>) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", envelope));
  return Array.from(digest, b => b.toString(16).padStart(2, "0")).join("") + ".enc";
}
async function stagePhoto(file: Blob, migrationIndex?: number) {
  const active = session;
  const type = photoTypes.indexOf(file.type);
  if (!active || type < 0 || !file.size || file.size > 5 * 1024 * 1024) throw new Error("Choose a JPEG, PNG, WebP or GIF up to 5 MiB.");
  const { key, context } = await photoKey(active);
  const data = new Uint8Array(file.size + 1);
  data[0] = type;
  data.set(new Uint8Array(await file.arrayBuffer()), 1);
  const bytes = new Uint8Array(await sealEnvelope(key, context, data));
  const ref = await photoRef(bytes);
  const saved = await postJSON<{ref: string}>(path + "/photos", { envelope: encode(bytes), migration: migrationIndex !== undefined, restart: migrationIndex === 0 });
  if (saved.ref !== ref || active !== session) throw new Error("Contact photo was not saved.");
  return ref;
}
export async function openPhoto(ref: string, known?: CachedKek) {
  const active = session;
  if (!active) throw new Error("Contact session changed.");
  if (!/^[a-f0-9]{64}\.enc$/.test(ref)) throw new DamagedPhoto("Invalid contact photo.");
  const { key, context } = await photoKey(active, known);
  const result = await getJSON<{envelope: string}>(path + "/photos/" + ref);
  const bytes = decode(result.envelope);
  if (await photoRef(bytes) !== ref) throw new DamagedPhoto("Photo changed.");
  const data = await openEnvelope(key, context, bytes);
  if (session !== active) throw new Error("Contact session changed.");
  if (!photoTypes[data[0]]) throw new DamagedPhoto("Cannot open photo.");
  return "data:" + photoTypes[data[0]] + ";base64," + encode(data.subarray(1));
}

export class MissingContactPhoto extends Error {
  constructor() {
    super("A saved photo is missing. Open Contacts to retry migration without missing photos.");
  }
}

type Stage = (file: Blob, migrationIndex?: number) => Promise<string>;

async function migrate(rows: Contact[], stage: Stage, omitMissing: boolean) {
  let omitted = 0;
  const staged = new Map<string, string>();
  for (const row of rows) {
    if (row.photoRef && staged.has(row.photoRef)) {
      row.photoRef = staged.get(row.photoRef);
    } else if (row.photoRef) {
      const res = await fetch(apiURL("/api/contacts/" + encodeURIComponent(row.uid) + "/photo"), { redirect: "error", cache: "no-store" });
      if (res.status === 404) {
        if (!omitMissing) throw new MissingContactPhoto();
        delete row.photoRef;
        omitted++;
      } else {
        if (!res.ok) throw new Error("Cannot encrypt a contact photo. The original address book was kept.");
        const ref = await stage(await res.blob(), staged.size);
        staged.set(row.photoRef, ref);
        row.photoRef = ref;
      }
    }
    // The pre-migration server could change any pin. Require a fresh comparison.
    row.pgpKeyVerified = false;
    row.pgpKeyV6Verified = false;
    if (row.pgpKey) row.pgpKeyFingerprint = (await publicInfo(row.pgpKey)).fingerprint;
    if (row.pgpKeyV6) row.pgpKeyV6Fingerprint = (await publicInfo(row.pgpKeyV6)).fingerprint;
  }
  return omitted;
}

type BookOperation<T> = (rows: Contact[], groups: Group[], stage: Stage, omitted: number) => T | Promise<T>;

async function transact<T>(active: Session, operation: BookOperation<T>, write: boolean, omitMissing = false): Promise<T> {
  const refs: string[] = [];
  const stage: Stage = async (file, index) => {
    if (active !== session) throw new Error("Contact session changed.");
    const ref = await stagePhoto(file, index);
    refs.push(ref);
    return ref;
  };
  try {
    return await applyBook(active, operation, write, stage, omitMissing);
  } catch (error) {
    // A lost response may hide a successful write. The server always checks
    // published references before releasing this transaction's uploads.
    if (refs.length && active === session) {
      try {
        await postJSON(path + "/photos/discard", { refs });
      } catch {
        // Offline or signed out: the normal orphan sweep remains the fallback.
      }
    }
    throw error;
  }
}

export function migrateWithoutMissingPhotos() {
  if (!session) throw new Error("No hosted keyring.");
  return transact(session, (_rows, _groups, _stage, omitted) => omitted, false, true);
}

async function loadSnapshot({ scope }: Session) {
  const snap = await getJSON<Snapshot>(path);
  if (snap.subject !== scope.userId || snap.org !== scope.orgId || !Number.isSafeInteger(snap.revision) || snap.revision < 0)
    throw new Error("Contact account changed. Sign in again.");
  return snap;
}

const bookContext = ({ orgId, userId }: KeyringScope, record: CachedKek, revision: number) => ({ app: "kypost", orgId, userId,
  purpose: "contacts/1/" + revision, keyVersion: record.key_version });
const openBook = async (scope: KeyringScope, record: CachedKek, book: Book, revision: number) => new TextDecoder("utf-8", { fatal: true }).decode(
  await openEnvelope(record.kek, bookContext(scope, record, revision), decode(book.envelope)));

/** The address book of an export-only session. `photo` answers "" for one that is lost or damaged. */
export type ReadOnlyBook = { rows: Contact[]; groups: Group[]; photo: (row: Contact) => Promise<string> };

/**
 * Reads the address book and writes nothing: unlike withBook it leaves one from before the
 * encryption as it is, which needs no key. Null: the book is encrypted and no key is here. A
 * KeyringError: no key here opens it.
 */
export async function readBookOnly(): Promise<ReadOnlyBook | null> {
  const active = session;
  if (!active) throw new Error("No hosted keyring.");
  const snap = await loadSnapshot(active);
  let book: { rows: Contact[]; groups: Group[] } = { rows: snap.legacy ?? [], groups: snap.groups ?? [] };
  let load = plainPhoto;
  if (snap.book) {
    const keys = active.keys ? await active.keys() : [await active.load()].filter(k => k !== null);
    if (!keys.length) return null;
    let failure: unknown;
    let text = "";
    for (const record of keys) {
      try {
        text = await openBook(active.scope, record, snap.book, snap.revision);
        load = row => openPhoto(row.photoRef!, record);
        break;
      } catch (e) {
        failure ??= e;
      }
    }
    if (!text) throw failure;
    book = JSON.parse(text);
  }
  if (!Array.isArray(book.rows) || !Array.isArray(book.groups) || !book.rows.every(row => row && typeof row === "object")) throw new Error("Your address book is damaged and can't be read.");
  const photo = async (row: Contact) => {
    try {
      return await load(row);
    } catch (e) {
      // Lost or damaged: the rest must still come out. Anything else, a lost sign-in above all,
      // ends the download, or the file would look complete.
      if (e instanceof DamagedPhoto || e instanceof HttpError && e.status === 404 || e instanceof KeyringError && e.code === "decrypt_failed") return "";
      throw e;
    }
  };
  const groups = book.groups.filter(g => g?.name);
  const known = new Set(groups.map(g => g.id));
  const rows = book.rows.map(row => ({ ...row, groupIDs: row.groupIDs?.filter(id => known.has(id)) }));
  return { rows, groups, photo };
}

async function plainPhoto(row: Contact) {
  const res = await fetch(apiURL("/api/contacts/" + encodeURIComponent(row.uid) + "/photo"), { redirect: "error", cache: "no-store" });
  if (!res.ok) throw new HttpError("Cannot read a contact photo.", res.status, null);
  const type = res.headers.get("Content-Type") ?? "";
  if (!photoTypes.includes(type)) throw new DamagedPhoto("Not a contact photo.");
  return "data:" + type + ";base64," + encode(new Uint8Array(await res.arrayBuffer()));
}

async function applyBook<T>(active: Session, operation: BookOperation<T>, write: boolean, stage: Stage, omitMissing: boolean): Promise<T> {
  const { scope } = active;
  const record = await active.load();
  if (!record || active !== session) throw new Error("Unlock your address book first.");
  const snap = await loadSnapshot(active);
  const open = (book: Book, revision: number) => openBook(scope, record, book, revision);
  let rows: Contact[], groups: Group[];
  let omitted = 0;
  if (snap.book === null) {
    rows = snap.legacy ?? [];
    groups = snap.groups ?? [];
    omitted = await migrate(rows, stage, omitMissing);
  } else {
    ({ rows, groups } = JSON.parse(await open(snap.book, snap.revision)));
  }
  if (!Array.isArray(rows) || !Array.isArray(groups)) throw new Error("Invalid encrypted contacts.");
  if (active !== session) throw new Error("Contact session changed.");
  const result = await operation(rows, groups, stage, omitted);
  if (write || (snap.book === null && (rows.length || groups.length))) {
    if (rows.length > 10000) throw new Error("The address book holds at most 10,000 contacts.");
    const plaintext = JSON.stringify({ rows, groups });
    const revision = snap.revision + 1;
    const envelope = encode(await sealEnvelope(record.kek, bookContext(scope, record, revision), utf8.encode(plaintext)));
    const book = { envelope, photos: rows.flatMap(row => row.photoRef ? [row.photoRef] : []), index: await indexFor(rows, record, scope) };
    if (await open(book, revision) !== plaintext || active !== session) throw new Error("Could not verify encrypted contacts.");
    const payload = { revision: snap.revision, subject: scope.userId, org: scope.orgId, book };
    if (JSON.stringify(payload).length > 32 * 1024 * 1024 || book.index.length > 100000)
      throw new Error("Address book exceeds the encrypted sync limit. No changes saved.");
    await putJSON(path, payload);
  }
  if (active !== session) throw new Error("Contact session changed.");
  return result;
}

// Contacts and group views can mount together. One read owns the initial
// migration and each caller gets its own copy for presentation and sorting.
let reading: { active: Session; task: Promise<{rows: Contact[]; groups: Group[]}> } | undefined;

export function withBook<T>(operation: (rows: Contact[], groups: Group[]) => T | Promise<T>, write = true): Promise<T> {
  if (!session) throw new Error("No hosted keyring.");
  if (write) return transact(session, operation, true);
  const active = session;
  if (reading?.active !== active) {
    const task = transact(active, (rows, groups) => ({ rows, groups }), false)
      .finally(() => { if (reading?.task === task) reading = undefined; });
    reading = { active, task };
  }
  return reading.task.then(data => {
    if (active !== session) throw new Error("Contact session changed.");
    const { rows, groups } = structuredClone(data);
    return operation(rows, groups);
  });
}

export function withPhotoBook<T>(operation: BookOperation<T>): Promise<T> {
  if (!session) throw new Error("No hosted keyring.");
  return transact(session, operation, true);
}

export function findRow(rows: Contact[], uid: string) {
  const row = rows.find(c => c.uid === uid);
  if (!row) throw new Error("Contact no longer exists.");
  return row;
}

export async function saveRow(rows: Contact[], input: ContactInput, uid?: string) {
  const old = uid ? findRow(rows, uid) : undefined;
  const row = await prepareRow(input, old);
  if (old) rows[rows.indexOf(old)] = row;
  else rows.push(row);
  return row;
}

export async function prepareRow(input: ContactInput, old?: Contact) {
  const now = new Date().toISOString();
  const row: Contact = { ...old, ...input, uid: old?.uid ?? crypto.randomUUID(), createdAt: old?.createdAt ?? now,
    updatedAt: now, rev: (old?.rev ?? 0) + 1, photoRef: old?.photoRef, discoveryCreated: false };
  // The edit form trims armor. Whitespace alone does not replace a certificate.
  const primaryChanged = (row.pgpKey ?? "").trim() !== (old?.pgpKey ?? "").trim();
  if (primaryChanged || JSON.stringify(row.emails) !== JSON.stringify(old?.emails)) {
    row.pgpKeyVerified = false;
    row.pgpKeyV6Verified = false;
    row.discoverySuppressed = false;
  }
  if (primaryChanged) {
    row.pgpKeyFingerprint = row.pgpKey ? (await publicInfo(row.pgpKey)).fingerprint : undefined;
    row.pgpKeyV6 = undefined;
    row.pgpKeyV6Fingerprint = undefined;
    row.pgpKeySource = row.pgpKey ? "manual" : undefined;
  }
  return row;
}

export type SavedKey = {
  publicKey: string;
  fingerprint: string;
  version: number;
  capability: "pq" | "v6" | "v4";
  /** A person confirmed it. */
  confirmed: boolean;
  /** It can encrypt now: not expired, revoked or damaged. */
  encrypts: boolean;
  /** What this copy revokes: fingerprints of the key itself or of its subkeys. */
  revoked: string[];
};

async function confirmedKeys(row: Contact) {
  const keys: { publicKey: string; info: KeyInfo }[] = [];
  for (const [publicKey, pin, verified, secondary] of [
    [row.pgpKeyV6, row.pgpKeyV6Fingerprint, row.pgpKeyV6Verified, true],
    [row.pgpKey, row.pgpKeyFingerprint, row.pgpKeyVerified, false],
  ] as const) {
    if (!publicKey || !verified) continue;
    const info = await publicInfo(publicKey);
    if (info.fingerprint !== pin || (secondary && info.version !== 6)) throw new Error("Contact key changed.");
    keys.push({ publicKey, info });
  }
  return keys;
}

function capability(info: KeyInfo): SavedKey["capability"] {
  if (info.version !== 6) return "v4";
  return info.encryptionAlgorithm === 35 ? "pq" : "v6";
}

/** Versions of our own keys that can sign now; v4 alone while the ring is locked. */
export async function signingVersionsNow(): Promise<Set<number>> {
  if (!isUnlocked()) return new Set([4]);
  return new Set((await parseKeyring(requireUnlockedKeyMaterial())).activeKeys
    .filter(({ info }) => !info.expires || info.expires * 1000 > Date.now())
    .map(({ info }) => info.version));
}

/** Every key the address book holds for each address (lower case), confirmed or not. */
export async function savedKeys(addresses: string[]): Promise<Map<string, SavedKey[]>> {
  const out = new Map<string, SavedKey[]>();
  if (!privateContacts()) return out;
  await pgpEngine(); // an engine that can't load says nothing about a key
  return withBook(async rows => {
    for (const address of addresses.map(a => a.trim().toLowerCase())) {
      const keys: SavedKey[] = [];
      for (const row of rows.filter(r => r.emails?.some(e => (mailAddress(e.value) || e.value.trim()).toLowerCase() === address))) {
        for (const [publicKey, pin, verified, version] of [
          [row.pgpKeyV6, row.pgpKeyV6Fingerprint, row.pgpKeyV6Verified, 6],
          [row.pgpKey, row.pgpKeyFingerprint, row.pgpKeyVerified, 4],
        ] as const) {
          if (!publicKey) continue;
          const info = await publicInfo(publicKey).catch(() => null);
          // Damaged, or not the key that was confirmed. It still says that a key was.
          const damaged = !info || (verified && info.fingerprint !== pin) || (version === 6 && info.version !== 6);
          keys.push(damaged
            ? { publicKey, fingerprint: pin ?? "", version, capability: version === 6 ? "v6" : "v4", confirmed: Boolean(verified), encrypts: false, revoked: [] }
            : {
              publicKey, fingerprint: info.fingerprint, version: info.version, capability: capability(info), confirmed: Boolean(verified),
              encrypts: Boolean(info.encryptionAlgorithm) && (!info.expires || info.expires * 1000 > Date.now()),
              revoked: info.revoked
            });
        }
      }
      if (keys.length) out.set(address, keys);
    }
    return out;
  }, false);
}

// A stored certificate is authoritative for its addresses. An unconfirmed or
// ambiguous binding must never fall through to discovery or a pickup link.
export async function localRecipients(addresses: string[], sending: boolean, sign: boolean) {
  return withBook(async rows => {
    const results: import("../api/pgp").ResolvedRecipientKey[] = [];
    const unknown: string[] = [];
    // Use the same active signing material as pgpClient. A locked preview
    // keeps the compatible v4 choice until the user unlocks the ring.
    const signingVersions = sign ? await signingVersionsNow() : undefined;
    for (const address of addresses) {
      const matches = rows.filter(row => row.emails?.some(e => e.value.trim().toLowerCase() === address.trim().toLowerCase())
        && (row.pgpKey || row.pgpKeyV6 || row.discoverySuppressed));
      if (!matches.length) {
        unknown.push(address);
        continue;
      }
      const row = matches[0];
      if (matches.length === 1 && row.discoverySuppressed && !row.pgpKey && !row.pgpKeyV6) {
        results.push({ address, tier: "none", usable: false });
        continue;
      }
      const keys = matches.length === 1 ? (await confirmedKeys(row)).filter(({ info }) =>
        info.encryptionAlgorithm && (!info.expires || info.expires * 1000 > Date.now())) : [];
      const selected = keys.find(({ info }) => !signingVersions || signingVersions.has(info.version));
      if (!selected) {
        if (sending && keys.length) throw new Error("Unlock a compatible signing key or turn off signing for " + address + ".");
        if (sending) throw new Error("Check and confirm the PGP key for " + address + " in Contacts before sending.");
        results.push({ address, tier: "keyserver_confirm", usable: false });
        continue;
      }
      results.push({ address, tier: "verified", usable: true, publicKey: selected.publicKey,
        fingerprint: selected.info.fingerprint, capability: capability(keys[0].info), selectedCapability: capability(selected.info) });
    }
    return { results, unknown };
  }, false);
}

export async function localSigners(sender: string) {
  const address = sender.trim().toLowerCase();
  if (!address) return [];
  return withBook(rows => signersIn(rows, address), false);
}

/** The keys a person confirmed for address, a bare lower-case one. */
export async function signersIn(rows: Contact[], address: string) {
  const keys = new Map<string, import("../api/pgp").BoundSignerKey>();
  for (const row of rows) {
    if (!row.emails?.some(e => e.value.trim().toLowerCase() === address)) continue;
    for (const { publicKey, info } of await confirmedKeys(row)) {
      keys.set(info.fingerprint, { publicKey, verified: true, addresses: [address] });
    }
  }
  return [...keys.values()];
}
