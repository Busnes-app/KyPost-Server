import type { Group } from "../api/groups";
import { openEnvelope, sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { getJSON, putJSON, postJSON } from "../api/client";
import type { Contact, ContactInput } from "../api/contacts";
import type { KeyringScope } from "./hostedKeyring";
import { pgpEngine } from "./pgpEngine";

type Session = { scope: KeyringScope; load: () => Promise<CachedKek | null> };
let session: Session | undefined;
export function setContactSession(next?: Session) {
  session = next;
}
export const privateContacts = () => !!session;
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
    const primary = row.pgpKey ? encode((await publicInfo(row.pgpKey)).packets[0]) : undefined;
    for (const { value } of row.emails ?? []) {
      const address = value.trim().toLowerCase();
      if (address) index.push({ tag: encode(new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8.encode(address)))), primary });
    }
  }
  return index;
}

const photoTypes = ["image/jpeg", "image/png", "image/gif", "image/webp"];
async function photoKey(active: Session) {
  const record = await active.load();
  if (!record || session !== active) throw new Error("Unlock contacts to open photos.");
  const { orgId, userId } = active.scope;
  return { key: record.kek, context: { app: "kypost", orgId, userId, purpose: "contacts/photo/1", keyVersion: record.key_version } };
}
async function photoRef(envelope: Uint8Array<ArrayBuffer>) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", envelope));
  return Array.from(digest, b => b.toString(16).padStart(2, "0")).join("") + ".enc";
}
export async function stagePhoto(file: Blob, migrationIndex?: number) {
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
export async function openPhoto(ref: string) {
  const active = session;
  if (!active || !/^[a-f0-9]{64}\.enc$/.test(ref)) throw new Error("Invalid contact photo.");
  const { key, context } = await photoKey(active);
  const result = await getJSON<{envelope: string}>(path + "/photos/" + ref);
  const bytes = decode(result.envelope);
  if (await photoRef(bytes) !== ref) throw new Error("Photo changed.");
  const data = await openEnvelope(key, context, bytes);
  if (session !== active || !photoTypes[data[0]]) throw new Error("Cannot open photo.");
  return "data:" + photoTypes[data[0]] + ";base64," + encode(data.subarray(1));
}

async function migrate(rows: Contact[]) {
  const staged = new Map<string, string>();
  for (const row of rows) {
    if (row.photoRef && staged.has(row.photoRef)) {
      row.photoRef = staged.get(row.photoRef);
    } else if (row.photoRef) {
      const res = await fetch("/api/contacts/" + encodeURIComponent(row.uid) + "/photo", { redirect: "error", cache: "no-store" });
      if (!res.ok) throw new Error("Cannot encrypt a contact photo. The original address book was kept.");
      const ref = await stagePhoto(await res.blob(), staged.size);
      staged.set(row.photoRef, ref);
      row.photoRef = ref;
    }
    // The pre-migration server could change any pin. Require a fresh comparison.
    row.pgpKeyVerified = false;
    row.pgpKeyV6Verified = false;
    if (row.pgpKey) row.pgpKeyFingerprint = (await publicInfo(row.pgpKey)).fingerprint;
  }
}

async function transact<T>(active: Session, operation: (rows: Contact[], groups: Group[]) => T | Promise<T>, write: boolean): Promise<T> {
  const { scope } = active;
  const record = await active.load();
  if (!record || active !== session) throw new Error("Unlock your address book first.");
  const snap = await getJSON<Snapshot>(path);
  if (snap.subject !== scope.userId || snap.org !== scope.orgId || !Number.isSafeInteger(snap.revision) || snap.revision < 0)
    throw new Error("Contact account changed. Sign in again.");
  const context = (revision: number) => ({ app: "kypost", orgId: scope.orgId, userId: scope.userId,
    purpose: "contacts/1/" + revision, keyVersion: record.key_version });
  const open = async (book: Book, revision: number) => new TextDecoder("utf-8", { fatal: true }).decode(
    await openEnvelope(record.kek, context(revision), decode(book.envelope)));
  let rows: Contact[], groups: Group[];
  if (snap.book === null) {
    rows = snap.legacy ?? [];
    groups = snap.groups ?? [];
    await migrate(rows);
  } else {
    ({ rows, groups } = JSON.parse(await open(snap.book, snap.revision)));
  }
  if (!Array.isArray(rows) || !Array.isArray(groups)) throw new Error("Invalid encrypted contacts.");
  if (active !== session) throw new Error("Contact session changed.");
  const result = await operation(rows, groups);
  if (write || (snap.book === null && (rows.length || groups.length))) {
    if (rows.length > 10000) throw new Error("The address book holds at most 10,000 contacts.");
    const plaintext = JSON.stringify({ rows, groups });
    const revision = snap.revision + 1;
    const envelope = encode(await sealEnvelope(record.kek, context(revision), utf8.encode(plaintext)));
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

export function findRow(rows: Contact[], uid: string) {
  const row = rows.find(c => c.uid === uid);
  if (!row) throw new Error("Contact no longer exists.");
  return row;
}

export async function saveRow(rows: Contact[], input: ContactInput, uid?: string) {
  const now = new Date().toISOString();
  const old = uid ? findRow(rows, uid) : undefined;
  const row: Contact = { ...old, ...input, uid: old?.uid ?? crypto.randomUUID(), createdAt: old?.createdAt ?? now,
    updatedAt: now, rev: (old?.rev ?? 0) + 1, photoRef: old?.photoRef, discoveryCreated: false };
  if (row.pgpKey !== old?.pgpKey || JSON.stringify(row.emails) !== JSON.stringify(old?.emails)) {
    row.pgpKeyFingerprint = row.pgpKey ? (await publicInfo(row.pgpKey)).fingerprint : undefined;
    row.pgpKeyVerified = false;
    row.pgpKeyV6Verified = false;
    row.pgpKeyV6 = undefined;
    row.pgpKeyV6Fingerprint = undefined;
    row.discoverySuppressed = false;
    row.pgpKeySource = row.pgpKey ? "manual" : undefined;
  }
  if (old) rows[rows.indexOf(old)] = row;
  else rows.push(row);
  return row;
}

// A stored certificate is authoritative for its addresses. An unconfirmed or
// ambiguous binding must never fall through to discovery or a pickup link.
export async function localRecipients(addresses: string[], sending: boolean) {
  return withBook(async rows => {
    const results: import("../api/pgp").ResolvedRecipientKey[] = [];
    const unknown: string[] = [];
    for (const address of addresses) {
      const matches = rows.filter(row => row.emails?.some(e => e.value.trim().toLowerCase() === address.trim().toLowerCase())
        && (row.pgpKey || row.pgpKeyV6 || row.discoverySuppressed));
      if (!matches.length) {
        unknown.push(address);
        continue;
      }
      const row = matches[0];
      if (row.discoverySuppressed && !row.pgpKey) {
        results.push({ address, tier: "none", usable: false });
        continue;
      }
      const info = row.pgpKey ? await publicInfo(row.pgpKey) : null;
      if (matches.length !== 1 || !info || !row.pgpKeyVerified || info.fingerprint !== row.pgpKeyFingerprint) {
        if (sending) throw new Error("Check and confirm the PGP key for " + address + " in Contacts before sending.");
        results.push({ address, tier: "keyserver_confirm", usable: false });
        continue;
      }
      results.push({ address, tier: "verified", usable: true, publicKey: row.pgpKey,
        fingerprint: info.fingerprint, capability: info.version === 6 ? "v6" : "v4" });
    }
    return { results, unknown };
  }, false);
}

export async function localSigners(sender: string) {
  const address = sender.trim().toLowerCase();
  if (!address) return [];
  return withBook(async rows => {
    const keys = new Map<string, import("../api/pgp").BoundSignerKey>();
    for (const row of rows) {
      if (!row.pgpKey || !row.pgpKeyVerified || !row.emails?.some(e => e.value.trim().toLowerCase() === address)) continue;
      const info = await publicInfo(row.pgpKey);
      if (info.fingerprint !== row.pgpKeyFingerprint) throw new Error("Contact key changed.");
      keys.set(info.fingerprint, { publicKey: row.pgpKey, verified: true, addresses: [address] });
    }
    return [...keys.values()];
  }, false);
}
