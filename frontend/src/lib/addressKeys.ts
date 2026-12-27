// Keys of the account's hidden addresses. Each address has a v4 and a v6 key of its own, which
// nothing ties to the account. No key is stored: every app calculates it from a secret in the
// ring (ky-primitives addresskey) and the address. This module only reads mail with them;
// addressKeyPublisher.ts publishes them.
//
// The server keeps the list of keys in use. It only grows, and this browser keeps what it has
// read: an answer that is empty, shorter or missing never makes old mail unreadable.
import { getJSONWithin, HttpError, isSessionChanged, refusedStatus } from "../api/client";
import { openEnvelope, sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { hostedSession } from "./contactBook";
import { keySession, onVaultChange } from "./keyVault";
import { NoMessageKeyError, pgpEngine, type MessageKey } from "./pgpEngine";
import type { ParsedKeyring } from "./pgpKeyring";

type KeyPair = { fingerprint: string; subkey: string };
/** `secret` is the fingerprint of the ring member the keys come from. A record never changes. */
type Record1 = { version: "v1"; address: string; secret: string; v4: KeyPair; v6: KeyPair };
/**
 * Made by a newer version, and never read as if it were a v1 record. Its address and the subkeys,
 * if they are where v1 has them, only serve to say that a message needs a newer app.
 */
type NewerRecord = { version: string; address: string; newer: true; subkeys: { 4?: string; 6?: string } };
type AddressRecord = Record1 | NewerRecord;

/** How many records one opening tries when the message doesn't say whose key it needs, and how many keys it calculates when it does. */
export const HIDDEN_LIMIT = 20;
/** How many records are kept. A kept one never makes room: what comes after them lasts until the ring closes. */
export const MAX_RECORDS = 10_000;
/** An answer with more records than can be held is refused as a whole, so none is left out unsaid. */
export const MAX_ANSWER = 2 * MAX_RECORDS;
/** The same limit before the answer is parsed: 2 KiB hold the longest record, without its certificates, which no reader needs. */
export const MAX_ANSWER_BYTES = MAX_ANSWER * 2048;
const KEPT = "kypost.address-keys";
const PURPOSE = "address-keys/1";
const FRESH_MS = 60_000;

/** There are more addresses to try. The next try starts from `next`, and goes on with what this one calculated. */
export class MoreAddressKeysError extends NoMessageKeyError {
  constructor(readonly next: number) {
    super("The most likely keys did not fit this message. There are more to try.");
    this.name = "MoreAddressKeysError";
  }
}

/** Without the server's list nobody knows whether a message can be opened. It says nothing about the message. */
export class AddressListError extends Error {
  /** reason: why there is no list, where the request said so. */
  constructor(readonly reason?: unknown) {
    super("The list of your private addresses could not be loaded, so this message may need a key that is not known here. Check your connection, then open it again.");
    this.name = "AddressListError";
  }

  /** Access ended, or another account holds this browser's sign-in. Not: the server can't be reached. */
  get refused(): boolean {
    return refusedStatus(this.reason) !== undefined || isSessionChanged(this.reason);
  }
}

let records: AddressRecord[] = [];
/** Newer than those, and more than are kept. */
let unkept: AddressRecord[] = [];
let readKept = false;
let loadedAt = 0;
/** By secret, address and version. Null: it could not be calculated. No private key: it didn't match the list. */
type Calculated = { fingerprint: string; subkey: string; armoredPrivateKey?: string } | null;
const calculated = new Map<string, Calculated>();
const calculation = (record: Record1, version: 4 | 6) => JSON.stringify([record.secret, record.address, version]);

function forget() {
  records = [];
  unkept = [];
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
  if (address.length > 254 || r.version.length > 32) return undefined;
  const s4 = hex(r.v4?.subkey, 40), s6 = hex(r.v6?.subkey, 64);
  if (r.version !== "v1") return { version: r.version, address, newer: true, subkeys: { 4: s4, 6: s6 } };
  const secret = hex(r.secret, 64), f4 = hex(r.v4?.fingerprint, 40), f6 = hex(r.v6?.fingerprint, 64);
  if (!secret || !f4 || !s4 || !f6 || !s6) return undefined;
  return { version: "v1", address, secret, v4: { fingerprint: f4, subkey: s4 }, v6: { fingerprint: f6, subkey: s6 } };
}

/** Adds what is new and takes no kept record away. True: there is more to keep. */
function merge(list: unknown): boolean {
  const known = new Set([...records, ...unkept].map((r) => JSON.stringify(r)));
  const answered = new Map<string, AddressRecord>();
  for (const value of Array.isArray(list) ? list : []) {
    const record = readRecord(value);
    if (record) answered.set(JSON.stringify(record), record);
  }
  const added = [...answered].filter(([key]) => !known.has(key)).map(([, record]) => record);
  const fits = added.splice(0, MAX_RECORDS - records.length);
  records = [...records, ...fits];
  unkept = [...unkept, ...added].slice(-MAX_RECORDS);
  return fits.length > 0;
}

const context = (scope: { orgId: string; userId: string }, kek: CachedKek) =>
  ({ app: "kypost", orgId: scope.orgId, userId: scope.userId, purpose: PURPOSE, keyVersion: kek.key_version });

async function keptList(): Promise<unknown> {
  const session = hostedSession();
  try {
    const sealed = localStorage.getItem(KEPT);
    const kek = sealed && session ? await session.load() : null;
    if (!sealed || !session || !kek) return undefined;
    const data = await openEnvelope(kek.kek, context(session.scope, kek), Uint8Array.from(atob(sealed), (c) => c.charCodeAt(0)));
    return JSON.parse(new TextDecoder().decode(data));
  } catch {
    return undefined; // another account's, another key's or damaged: the server has the list
  }
}

async function openKept(stillOpen: () => void): Promise<void> {
  if (readKept) return;
  const list = await keptList();
  stillOpen();
  merge(list);
  readKept = true;
}

const oneTabAtATime = (work: () => Promise<void>): Promise<void> =>
  globalThis.navigator?.locks ? navigator.locks.request("kypost-address-keys", work) as Promise<void> : work();

async function keep(stillOpen: () => void): Promise<void> {
  const session = hostedSession();
  // An export-only page may be on a borrowed computer and leaves nothing behind.
  if (!session || session.keys) return;
  try {
    const kek = await session.load();
    if (!kek) return;
    await oneTabAtATime(async () => {
      // Another tab may have kept records this one doesn't know.
      const list = await keptList();
      stillOpen();
      merge(list);
      const sealed = await sealEnvelope(kek.kek, context(session.scope, kek), new TextEncoder().encode(JSON.stringify(records)));
      let raw = "";
      for (const byte of sealed) raw += String.fromCharCode(byte);
      stillOpen();
      if (session === hostedSession()) localStorage.setItem(KEPT, btoa(raw));
    });
  } catch { /* no storage, or signed out meanwhile: the list is read from the server again */ }
}

/** A record this browser just made: its mail opens before the list is read again. */
export async function learnAddressRecord(record: unknown): Promise<void> {
  const stillOpen = keySession();
  await openKept(stillOpen);
  if (merge([record])) await keep(stillOpen);
}

/** Asks the server for the list. The error, not thrown: it did not answer with one. */
async function refresh(stillOpen: () => void): Promise<AddressListError | undefined> {
  if (loadedAt && Date.now() - loadedAt < FRESH_MS) return undefined;
  let list: unknown;
  try {
    list = (await getJSONWithin<{ records?: unknown } | null>("/api/addresses/keys", MAX_ANSWER_BYTES))?.records;
    if (!Array.isArray(list) || list.length > MAX_ANSWER) return new AddressListError();
  } catch (e) {
    // A server without this route has no such keys.
    if (!(e instanceof HttpError && e.status === 404)) return new AddressListError(e);
  }
  stillOpen();
  loadedAt = Date.now();
  if (merge(list)) await keep(stillOpen);
  return undefined;
}

/** Answers whether the message names a key: by its whole fingerprint, or by the key ID taken from it. Reads the recipients once. */
function namedIn(wanted: MessageKey[]): (version: 4 | 6, fingerprint?: string) => boolean {
  const fingerprints = new Set<string>(), keyIDs = new Set<string>();
  for (const { fingerprint, keyID } of wanted) {
    if (fingerprint) fingerprints.add(fingerprint);
    else if (keyID) keyIDs.add(keyID);
  }
  return (version, fingerprint) => !!fingerprint &&
    (fingerprints.has(fingerprint) || keyIDs.has(version === 4 ? fingerprint.slice(-16) : fingerprint.slice(0, 16)));
}

/** The ring members a record names. Exactly one is right. */
const membersFor = (ring: ParsedKeyring, record: Record1) => ring.addressSecrets.filter((key) => key.info.fingerprint === record.secret);

/** Calculates one key, or says why it can't be used. What it says is checked against the record every time. */
async function calculate(ring: ParsedKeyring, record: Record1, version: 4 | 6, stillOpen: () => void): Promise<string> {
  const expected = version === 4 ? record.v4 : record.v6;
  const members = membersFor(ring, record);
  if (members.length !== 1) throw new Error(`The key for ${record.address} is not among this account's keys.`);
  const id = calculation(record, version);
  const matches = (key: Calculated) => key?.fingerprint === expected.fingerprint && key.subkey === expected.subkey;
  let key = calculated.get(id);
  if (key === undefined || (key && !key.armoredPrivateKey && matches(key))) {
    const engine = await pgpEngine();
    key = await engine.addressKey({ secret: members[0].armored, address: record.address, version }).catch(() => null);
    stillOpen();
    // Of a key that isn't used only the fingerprints stay.
    calculated.set(id, key && !matches(key) ? { fingerprint: key.fingerprint, subkey: key.subkey } : key);
  }
  if (!key) throw new Error(`The key for ${record.address} could not be calculated.`);
  if (!key.armoredPrivateKey || !matches(key)) {
    throw new Error(`The key for ${record.address} doesn't match the one in the account's list. It was not used.`);
  }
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
  const usable = () => [...records, ...unkept].filter((r): r is Record1 => !("newer" in r)).reverse();
  const isNamed = namedIn(wanted);

  // Named: one key at a time, so the right one ends the search. Only a wrong list has many that fail.
  const tried = new Set<string>();
  let left = HIDDEN_LIMIT, more = false;
  const tryNamed = async (): Promise<{ value: T } | undefined> => {
    for (const record of usable()) {
      for (const version of [4, 6] as const) {
        const { fingerprint, subkey } = version === 4 ? record.v4 : record.v6;
        const id = calculation(record, version);
        if (!isNamed(version, subkey) || tried.has(id + fingerprint)) continue;
        // A record without its secret costs no calculation, so it doesn't count.
        if (!calculated.has(id) && membersFor(ring, record).length === 1 && left-- <= 0) {
          more = true;
          return undefined;
        }
        tried.add(id + fingerprint);
        const opened = await tryKeys([{ record, version }]);
        if (opened) return opened;
      }
    }
  };
  // A kept record is enough, so old mail opens without the server. When none is right, the server
  // may have a better one.
  let opened = await tryNamed();
  if (opened) return opened.value;
  const failure = await refresh(stillOpen);
  // Known keys open mail without the server, but not after it said that access has ended.
  if (failure?.refused) throw failure;
  opened = await tryNamed();
  if (opened) return opened.value;
  const from = search?.from ?? 0;
  if (more) throw search ? new MoreAddressKeysError(from) : none;

  const versions = ([4, 6] as const).filter((version) => wanted.some((key) => !key.keyID && !key.fingerprint && key.algorithm === (version === 4 ? 18 : 35)));
  const written = new Set((search?.addresses ?? []).map((a) => a.trim().toLowerCase()));
  if (search && versions.length > 0) {
    const newest = usable();
    const order = [...newest.filter((r) => written.has(r.address)), ...newest.filter((r) => !written.has(r.address))];
    const hidden = await tryKeys(order.slice(from, from + HIDDEN_LIMIT).flatMap((record) => versions.map((version) => ({ record, version }))));
    if (hidden) return hidden.value;
    if (order.length > from + HIDDEN_LIMIT) throw new MoreAddressKeysError(from + HIDDEN_LIMIT);
  }
  if (failure) throw failure;
  if (problem) throw problem;
  if ([...records, ...unkept].some((r) => "newer" in r && (written.has(r.address) || isNamed(4, r.subkeys[4]) || isNamed(6, r.subkeys[6]) || (search && versions.length > 0)))) {
    throw new Error("This message may need a key from a newer version of this app. Update the app, then open it again.");
  }
  throw none;
}
