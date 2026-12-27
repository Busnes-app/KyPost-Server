// Publishes the keys of the account's hidden addresses, so that members can write to them, and
// checks what the server gives senders for them. Each published certificate is calculated from
// the ring again and compared byte for byte: only this can tell that somebody put another there.
import { getJSON, getJSONWithin, HttpError, putJSON } from "../api/client";
import { learnAddressRecord, MAX_ANSWER_BYTES } from "./addressKeys";
import { hostedSession } from "./contactBook";
import { keySession, requireUnlockedKeyMaterial } from "./keyVault";
import { pgpEngine } from "./pgpEngine";
import { parseKeyring } from "./pgpKeyring";
import { pgpSessionState } from "./pgpSession";

export type AddressKeyState = {
  /** Senders were given another key than this account's. `restored`: they get the right one again. */
  changed: { address: string; restored: boolean }[];
  /** Published by a newer version of the app, so not checked and left alone. */
  newer: string[];
  /** No key of theirs could be published yet. */
  waiting: string[];
};
type Pair = { fingerprint: string; subkey: string };
type Published = { address?: unknown; version?: unknown; secret?: unknown; certificates?: { v4?: unknown; v6?: unknown } | null };
type Answer = { addressSecret?: unknown; published?: unknown } | null;
type Listed = { addressKeys?: boolean; masked?: { address: string; state: string; expiresAt?: number }[] };
type Secret = { armored: string; fingerprint: string };
type Secrets = { all: Secret[]; current: Secret; signer: string };

const CHECKED = "kypost.address-keys-checked";
const CHECK_EVERY_MS = 12 * 3600_000;
/** Certificates of the addresses in use come on top of the list: about 20 KB each. */
const MAX_CHECK_BYTES = MAX_ANSWER_BYTES + (8 << 20);
const NONE: AddressKeyState = { changed: [], newer: [], waiting: [] };

let state = NONE;
const listeners = new Set<() => void>();
export const addressKeyState = () => state;
export function subscribeAddressKeys(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
function set(patch: Partial<AddressKeyState>) {
  state = { ...state, ...patch };
  for (const listener of listeners) listener();
}
const others = (address: string) => state.waiting.filter((a) => a !== address);
export const dismissChangedAddressKeys = () => set({ changed: [] });

function mark(checkedAt?: number) {
  try {
    if (checkedAt === undefined) globalThis.localStorage?.removeItem(CHECKED);
    else globalThis.localStorage?.setItem(CHECKED, String(checkedAt));
  } catch { /* no storage: checked again at the next unlock */ }
}
function checkedLately(): boolean {
  try {
    const age = Date.now() - Number(globalThis.localStorage?.getItem(CHECKED) || NaN);
    return age >= 0 && age < CHECK_EVERY_MS;
  } catch {
    return false;
  }
}

let account = 0;
/** Sign-out and a change of account. */
export function dropAddressKeyChecks(): void {
  account++;
  mark();
  set(NONE);
}

const base64 = (bytes: Uint8Array) => {
  let raw = "";
  for (const byte of bytes) raw += String.fromCharCode(byte);
  return btoa(raw);
};
/** Lets the page answer between two addresses: calculating a key takes a moment. */
const pause = () => new Promise((done) => setTimeout(done, 0));

/** The ring's address secrets, the one in use, and the account's own key. Undefined: this account or page publishes nothing. */
async function openSecrets(): Promise<Secrets | undefined> {
  const session = hostedSession();
  const named = pgpSessionState().bootstrap?.keyring?.addressSecret;
  // An export-only page changes nothing.
  if (!session || session.keys || !named) return undefined;
  const ring = await parseKeyring(requireUnlockedKeyMaterial());
  const all = ring.addressSecrets.map(({ armored, info }) => ({ armored, fingerprint: info.fingerprint }));
  const current = only(all, named);
  const signer = ring.activeKeys.find((key) => key.info.version === 6) ?? ring.activeKey;
  return current && { all, current, signer: signer.armored };
}
const only = (secrets: Secret[], fingerprint: unknown) => {
  const found = secrets.filter((s) => s.fingerprint === fingerprint);
  return found.length === 1 ? found[0] : undefined;
};

async function calculate(secret: Secret, address: string) {
  const engine = await pgpEngine();
  const v4 = await engine.addressKey({ secret: secret.armored, address, version: 4 });
  const v6 = await engine.addressKey({ secret: secret.armored, address, version: 6 });
  return { v4, v6, certificates: { v4: base64(v4.certificate), v6: base64(v6.certificate) } };
}

/** What the account's own key signs to publish a key. The server checks it, so a stolen session alone can't put another key there. */
export async function addressKeyProof(address: string, secret: string, v4: Uint8Array, v6: Uint8Array): Promise<Uint8Array> {
  const sum = async (bytes: Uint8Array) =>
    [...new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes)))].map((b) => b.toString(16).padStart(2, "0")).join("");
  return new TextEncoder().encode(["kypost-address-key/v1", address, secret, await sum(v4), await sum(v6)].join("\n"));
}

/** Publishes one address's key, after a trial: what is written to it opens with a key calculated anew. */
async function publish({ current: secret, signer }: Secrets, address: string, stillOpen: () => void): Promise<void> {
  const engine = await pgpEngine();
  const made = await calculate(secret, address);
  const again = await calculate(secret, address);
  for (const version of ["v4", "v6"] as const) {
    const text = `Trial for ${address}`;
    const armoredMessage = await engine.encrypt({ text, encryptionKeys: [await engine.armor(made[version].certificate, "PGP PUBLIC KEY BLOCK")] });
    const opened = await engine.decrypt({ armoredMessage, decryptionKeys: [again[version].armoredPrivateKey], verificationKeys: [], maxBytes: 4096 });
    if (opened.data !== text) throw new Error("The new key did not open its own mail.");
  }
  const message = await addressKeyProof(address, secret.fingerprint, made.v4.certificate, made.v6.certificate);
  const { armoredSignature: proof } = await engine.signDetached(message, signer);
  stillOpen();
  const record = await putJSON<{ address?: string; secret?: string; v4?: Pair; v6?: Pair }>(`/api/addresses/masked/${encodeURIComponent(address)}/key`,
    { version: "v1", secret: secret.fingerprint, certificates: made.certificates, proof });
  const same = (pair: Pair | undefined, key: Pair) => pair?.fingerprint === key.fingerprint && pair.subkey === key.subkey;
  if (record?.address !== address || record.secret !== secret.fingerprint || !same(record.v4, made.v4) || !same(record.v6, made.v6)) {
    throw new Error("The server recorded another key.");
  }
  stillOpen();
  // Mail to it may be here before the list is read again.
  await learnAddressRecord(record);
}

/** One job at a time, so two never publish for the same address. */
let last: Promise<unknown> = Promise.resolve();
function enqueue<T>(job: () => Promise<T>): Promise<T> {
  const next = last.then(job, job);
  last = next.catch(() => undefined);
  return next;
}

/** For an address just made or resumed. A failure is not one of the address: it is tried again later. */
export function publishAddressKey(address: string): Promise<void> {
  // Until it is published the next unlock has something to do, also when this page is closed now.
  mark();
  const started = account;
  return enqueue(async () => {
    let done: boolean;
    try {
      const stillOpen = keySession();
      const secrets = await openSecrets();
      if (secrets) await publish(secrets, address, stillOpen);
      done = true;
    } catch {
      done = false;
    }
    if (started === account) set({ waiting: done ? others(address) : [...others(address), address] });
  });
}

type Verdict = "right" | "older" | "newer" | "missing" | "changed";
async function judge(found: Published | undefined, secrets: Secrets, address: string): Promise<Verdict> {
  if (!found) return "missing";
  if (found.version !== "v1") return "newer";
  const secret = only(secrets.all, found.secret);
  if (!secret) return "changed";
  const { certificates } = await calculate(secret, address);
  if (found.certificates?.v4 !== certificates.v4 || found.certificates?.v6 !== certificates.v6) return "changed";
  return secret === secrets.current ? "right" : "older";
}

/** What senders are given now, by address. Undefined: the account's keys changed meanwhile, so nothing here can be compared. */
async function readPublished(current: Secret): Promise<Map<unknown, Published> | undefined> {
  const answer = await getJSONWithin<Answer>("/api/addresses/keys?published=1", MAX_CHECK_BYTES);
  if (!Array.isArray(answer?.published)) throw new Error("The list of published keys is not readable.");
  if (answer.addressSecret !== current.fingerprint) return undefined;
  return new Map((answer.published as (Published | null)[]).filter((p) => p !== null).map((p) => [p.address, p]));
}

async function check(): Promise<void> {
  const stillOpen = keySession();
  const secrets = await openSecrets();
  if (!secrets) return;
  const listed = await getJSON<Listed>("/api/addresses").catch((e: unknown) => {
    // No hosted mailbox, or a server without hidden addresses.
    if (e instanceof HttpError && e.status === 404) return null;
    throw e;
  });
  if (!listed?.addressKeys) return;
  const live = (listed.masked ?? []).filter((m) => m.state === "active" && (!m.expiresAt || m.expiresAt * 1000 > Date.now())).map((m) => m.address);
  let published = await readPublished(secrets.current);
  if (!published) return;

  const verdicts = new Map<string, Verdict>();
  for (const address of live) {
    await pause();
    stillOpen();
    verdicts.set(address, await judge(published.get(address), secrets, address));
  }
  if ([...verdicts.values()].includes("changed")) {
    // Read again before saying so: another device may just have changed the account's keys.
    published = await readPublished(secrets.current);
    if (!published) return;
    for (const [address, verdict] of verdicts) {
      if (verdict === "changed") verdicts.set(address, await judge(published.get(address), secrets, address));
    }
  }
  stillOpen();
  const named = (verdict: Verdict) => live.filter((address) => verdicts.get(address) === verdict);
  const wrong = named("changed");
  // Wrong ones first: the server takes only so many new keys a day.
  const todo = [...wrong, ...named("missing"), ...named("older")];
  set({
    newer: named("newer"),
    // An older key still opens its mail, so it is no reason to say that nobody can write.
    waiting: named("missing"),
    changed: [...state.changed.filter((c) => !wrong.includes(c.address)), ...wrong.map((address) => ({ address, restored: false }))],
  });
  let failed = false;
  for (const address of todo) {
    await pause();
    stillOpen();
    try {
      await publish(secrets, address, stillOpen);
    } catch (e) {
      stillOpen();
      failed = true;
      // Paused, deleted or refused meanwhile concerns this address only. Anything else would fail for each of them.
      if (e instanceof HttpError && [400, 404, 409].includes(e.status)) continue;
      break;
    }
    set({ waiting: others(address), changed: state.changed.map((c) => (c.address === address ? { address, restored: true } : c)) });
  }
  stillOpen();
  mark(failed || wrong.length > 0 ? undefined : Date.now());
}

let checking: Promise<void> | undefined;
/** Compares and publishes what is missing. Without `force` at most every 12 hours in this browser. Never throws: it runs by itself. */
export function checkAddressKeys(force = false): Promise<void> {
  if (!force && checkedLately()) return Promise.resolve();
  checking ??= enqueue(check).catch(() => mark()).finally(() => { checking = undefined; });
  return checking;
}
