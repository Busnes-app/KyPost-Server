// Keys of the account's hidden addresses. Each address has a v4 and a v6 key of its own, which
// nothing ties to the account. No key is stored: every app calculates it from a secret in the
// ring (ky-primitives addresskey) and the address. This module only reads mail with them.
//
// The server keeps the list of keys in use. It only grows, and this browser keeps what it has
// read: an answer that is empty, shorter or missing never makes old mail unreadable.
import { getJSON, HttpError } from "../api/client";
import { openEnvelope, sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { hostedSession } from "./contactBook";
import { keySession, onVaultChange } from "./keyVault";
import { NoMessageKeyError, pgpEngine, type MessageKey } from "./pgpEngine";
import type { ParsedKeyring } from "./pgpKeyring";

type KeyPair = { fingerprint: string; subkey: string };
/** `secret` is the fingerprint of the ring member the keys come from. A record never changes. */
type Record1 = { version: "v1"; address: string; secret: string; v4: KeyPair; v6: KeyPair };
/** Made by a newer version: known only by its address. Never read as if it were a v1 record. */
type NewerRecord = { version: string; address: string; newer: true };
type AddressRecord = Record1 | NewerRecord;

/** How many records one opening tries when the message doesn't say whose key it needs. */
export const HIDDEN_LIMIT = 20;
const KEPT = "kypost.address-keys";
const PURPOSE = "address-keys/1";
const FRESH_MS = 60_000;

/** The message hides its key, and there are more addresses to try, from `next` on. */
export class MoreAddressKeysError extends NoMessageKeyError {
  constructor(readonly next: number) {
    super("This message doesn't say which key it needs. The most likely ones did not fit.");
    this.name = "MoreAddressKeysError";
  }
}

let records: AddressRecord[] = [];
let readKept = false;
let loadedAt = 0;
const calculated = new Map<string, string>();

function forget() {
  records = [];
  readKept = false;
  loadedAt = 0;
  calculated.clear();
}
// The calculated keys are as secret as the ring they come from, so they go when it does.
onVaultChange(forget);

/** Sign-out and a change of account: also what this browser kept. */
export function dropAddressKeys(): void {
  forget();
  try {
    globalThis.localStorage?.removeItem(KEPT);
  } catch { /* storage unavailable: nothing was kept */ }
}

const hex = (value: unknown, length: number) =>
  typeof value === "string" && value.length === length && /^[a-f0-9]+$/i.test(value) ? value.toUpperCase() : undefined;

function readRecord(value: unknown): AddressRecord | undefined {
  const r = value as { version?: unknown; address?: unknown; secret?: unknown; v4?: Partial<KeyPair>; v6?: Partial<KeyPair> } | null;
  if (typeof r?.version !== "string" || typeof r.address !== "string") return undefined;
  const address = r.address.trim().toLowerCase();
  if (r.version !== "v1") return { version: r.version, address, newer: true };
  const secret = hex(r.secret, 64), f4 = hex(r.v4?.fingerprint, 40), s4 = hex(r.v4?.subkey, 40), f6 = hex(r.v6?.fingerprint, 64), s6 = hex(r.v6?.subkey, 64);
  if (!secret || !f4 || !s4 || !f6 || !s6) return undefined;
  return { version: "v1", address, secret, v4: { fingerprint: f4, subkey: s4 }, v6: { fingerprint: f6, subkey: s6 } };
}

/** Adds what is new and takes nothing away. True: something was added. */
function merge(list: unknown): boolean {
  const known = new Set(records.map((r) => JSON.stringify(r)));
  const before = records.length;
  for (const value of Array.isArray(list) ? list : []) {
    const record = readRecord(value);
    if (!record || known.has(JSON.stringify(record))) continue;
    known.add(JSON.stringify(record));
    records.push(record);
  }
  return records.length > before;
}

const context = (scope: { orgId: string; userId: string }, kek: CachedKek) =>
  ({ app: "kypost", orgId: scope.orgId, userId: scope.userId, purpose: PURPOSE, keyVersion: kek.key_version });

async function openKept(stillOpen: () => void): Promise<void> {
  if (readKept) return;
  const session = hostedSession();
  let list: unknown;
  try {
    const sealed = localStorage.getItem(KEPT);
    const kek = sealed && session ? await session.load() : null;
    if (sealed && session && kek) {
      const data = await openEnvelope(kek.kek, context(session.scope, kek), Uint8Array.from(atob(sealed), (c) => c.charCodeAt(0)));
      list = JSON.parse(new TextDecoder().decode(data));
    }
  } catch { /* another account's, another key's or damaged: the server has the list */ }
  stillOpen();
  merge(list);
  readKept = true;
}

async function keep(stillOpen: () => void): Promise<void> {
  const session = hostedSession();
  // An export-only page may be on a borrowed computer and leaves nothing behind.
  if (!session || session.keys) return;
  try {
    const kek = await session.load();
    if (!kek) return;
    const sealed = await sealEnvelope(kek.kek, context(session.scope, kek), new TextEncoder().encode(JSON.stringify(records)));
    let raw = "";
    for (const byte of sealed) raw += String.fromCharCode(byte);
    stillOpen();
    if (session === hostedSession()) localStorage.setItem(KEPT, btoa(raw));
  } catch { /* no storage, or signed out meanwhile: the list is read from the server again */ }
}

/** Asks the server for the list. False: it did not answer. */
async function refresh(stillOpen: () => void): Promise<boolean> {
  if (loadedAt && Date.now() - loadedAt < FRESH_MS) return true;
  let list: unknown;
  try {
    list = (await getJSON<{ records?: unknown }>("/api/addresses/keys")).records;
  } catch (e) {
    // A server without this route has no such keys.
    if (!(e instanceof HttpError && e.status === 404)) return false;
  }
  stillOpen();
  loadedAt = Date.now();
  if (merge(list)) await keep(stillOpen);
  return true;
}

/** Whether the message names this key: by its whole fingerprint, or by the key ID taken from it. */
const names = (key: MessageKey, version: 4 | 6, fingerprint: string) =>
  key.fingerprint ? key.fingerprint === fingerprint
    : key.keyID !== "" && key.keyID === (version === 4 ? fingerprint.slice(-16) : fingerprint.slice(0, 16));

/** Calculates one key, or says why it can't be used. */
async function calculate(ring: ParsedKeyring, record: Record1, version: 4 | 6, stillOpen: () => void): Promise<string> {
  const expected = version === 4 ? record.v4 : record.v6;
  const known = calculated.get(expected.fingerprint);
  if (known) return known;
  const members = ring.addressSecrets.filter((key) => key.info.fingerprint === record.secret);
  if (members.length !== 1) throw new Error(`The key for ${record.address} is not among this account's keys.`);
  const key = await (await pgpEngine()).addressKey({ secret: members[0].armored, address: record.address, version });
  stillOpen();
  if (key.fingerprint !== expected.fingerprint || key.subkey !== expected.subkey) {
    throw new Error(`The key for ${record.address} doesn't match the one in the account's list. It was not used.`);
  }
  calculated.set(expected.fingerprint, key.armoredPrivateKey);
  return key.armoredPrivateKey;
}

/** `addresses`: whom the message is written to. `from`: where an earlier try stopped (MoreAddressKeysError). */
export type AddressSearch = { addresses: string[]; from?: number };

/**
 * Opens a message that fits no key of the ring itself. `open` tries the keys it is given and
 * throws NoMessageKeyError when none fits, which is also what this throws in the end. Without
 * `search` only a key the message names is looked for.
 */
export async function openWithAddressKeys<T>(ring: ParsedKeyring, armoredMessage: string, open: (keys: string[]) => Promise<T>, search?: AddressSearch): Promise<T> {
  const none = new NoMessageKeyError();
  if (ring.addressSecrets.length === 0) throw none;
  const stillOpen = keySession();
  const wanted = await (await pgpEngine()).messageKeys(armoredMessage);
  await openKept(stillOpen);

  let problem: Error | undefined;
  const tryKeys = async (candidates: { record: Record1; version: 4 | 6 }[]): Promise<{ value: T } | undefined> => {
    const keys: string[] = [];
    for (const { record, version } of candidates) {
      try {
        keys.push(await calculate(ring, record, version, stillOpen));
      } catch (e) {
        stillOpen();
        problem ??= e instanceof Error ? e : new Error("A key could not be calculated.");
      }
    }
    if (keys.length === 0) return undefined;
    try {
      return { value: await open(keys) };
    } catch (e) {
      if (e instanceof NoMessageKeyError) return undefined;
      throw e;
    }
  };
  const usable = () => records.filter((r): r is Record1 => !("newer" in r));
  const named = () => usable().flatMap((record) => ([4, 6] as const)
    .filter((version) => wanted.some((key) => names(key, version, version === 4 ? record.v4.subkey : record.v6.subkey)))
    .map((version) => ({ record, version })));

  // Named: a kept record is enough, so old mail opens without the server.
  let found = named();
  let answered = true;
  if (found.length === 0) {
    answered = await refresh(stillOpen);
    found = named();
  }
  const opened = await tryKeys(found);
  if (opened) return opened.value;

  const versions = ([4, 6] as const).filter((version) => wanted.some((key) => !key.keyID && !key.fingerprint && key.algorithm === (version === 4 ? 18 : 35)));
  const written = new Set((search?.addresses ?? []).map((a) => a.trim().toLowerCase()));
  if (search && versions.length > 0) {
    const newest = usable().reverse();
    const order = [...newest.filter((r) => written.has(r.address)), ...newest.filter((r) => !written.has(r.address))];
    const from = search.from ?? 0;
    const hidden = await tryKeys(order.slice(from, from + HIDDEN_LIMIT).flatMap((record) => versions.map((version) => ({ record, version }))));
    if (hidden) return hidden.value;
    if (order.length > from + HIDDEN_LIMIT) throw new MoreAddressKeysError(from + HIDDEN_LIMIT);
  }
  if (problem) throw problem;
  if (!answered) throw new Error("The list of your private addresses could not be loaded, so this message may need a key that is not known here. Check your connection, then open it again.");
  if (records.some((r) => "newer" in r && (written.has(r.address) || (search && versions.length > 0)))) {
    throw new Error("This message may need a key from a newer version of this app. Update the app, then open it again.");
  }
  throw none;
}
