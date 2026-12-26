// @vitest-environment node
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";
import type { EngineKey } from "./pgpEngine";
import { pgpEngine, NoMessageKeyError } from "./pgpEngine";
import { addAddressSecret, addPQCertificate, parseKeyring } from "./pgpKeyring";

const api = vi.hoisted(() => ({ list: [] as unknown[], error: null as Error | null, calls: 0, during: null as null | (() => void) }));
vi.mock("../api/client", async (original) => ({
  ...(await original<object>()),
  getJSON: vi.fn(async (path: string) => {
    if (path !== "/api/addresses/keys") throw new Error(`unexpected ${path}`);
    api.calls++;
    api.during?.();
    if (api.error) throw api.error;
    return { addressSecret: "", records: api.list };
  }),
}));
const hosted = vi.hoisted(() => ({ session: undefined as undefined | { scope: object; load: () => Promise<unknown>; keys?: () => Promise<unknown[]> } }));
vi.mock("./contactBook", () => ({ hostedSession: () => hosted.session }));
vi.mock("../api/pgp", () => ({ getPGPBootstrap: vi.fn() }));

import { dropAddressKeys, HIDDEN_LIMIT, MoreAddressKeysError } from "./addressKeys";
import { lock, unlockWithArmoredKey } from "./keyVault";
import { decryptForList, decryptMessage, generateIdentity, openSealedToSelf } from "./pgpClient";

let raw: string, second: string;
let secret: { armored: string; fingerprint: string }, other: { armored: string; fingerprint: string };
let v4: EngineKey;
const kept = new Map<string, string>();

beforeAll(async () => {
  v4 = await generateIdentity("Owner", "owner@example.test");
  const v6 = await generateIdentity("Owner", "owner@example.test", [], "v6");
  raw = (await addPQCertificate(v4.armoredPrivateKey, { fingerprint: v4.fingerprint, publicKey: v4.armoredPublicKey }, v6, true)).plaintext;
  const ring = await parseKeyring(raw);
  secret = { armored: ring.addressSecrets[0].armored, fingerprint: ring.addressSecrets[0].info.fingerprint };
  // A ring with two secrets, as after a change of the secret. No writer makes one yet.
  const engine = await pgpEngine();
  const added = (await engine.newAddressSecret()).armoredPrivateKey;
  const info = await engine.inspect(added);
  other = { armored: added, fingerprint: info.fingerprint };
  const value = JSON.parse(raw);
  value.keys.push({ fingerprint: info.fingerprint, privateKey: added });
  value.keyFingerprints.push(...info.fingerprints);
  second = JSON.stringify(value);
}, 60_000);

beforeEach(async () => {
  vi.useRealTimers();
  Object.assign(api, { list: [], error: null, calls: 0, during: null });
  kept.clear();
  vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v), removeItem: (k: string) => void kept.delete(k) });
  const kek = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveBits", "deriveKey"]);
  hosted.session = { scope: { orgId: "1a2b3c4d-0000-4000-8000-00000000000a", userId: "member-1" }, load: async () => ({ kek, key_version: 1 }) };
  unlockWithArmoredKey(raw);
});
afterEach(() => { dropAddressKeys(); lock(); vi.unstubAllGlobals(); });

type Made = { record: Record<string, unknown>; keys: { 4: string; 6: string } };
async function make(address: string, from = secret): Promise<Made> {
  const engine = await pgpEngine();
  const a = await engine.addressKey({ secret: from.armored, address, version: 4 });
  const b = await engine.addressKey({ secret: from.armored, address, version: 6 });
  const pair = (k: typeof a) => ({ fingerprint: k.fingerprint, subkey: k.subkey });
  return { record: { version: "v1", address, secret: from.fingerprint, v4: pair(a), v6: pair(b), certificates: { v4: "AA==", v6: "AA==" } }, keys: { 4: a.armoredPrivateKey, 6: b.armoredPrivateKey } };
}
const mail = async (key: string, text = "Hello") =>
  (await pgpEngine()).encrypt({ text: `Content-Type: text/plain; charset=utf-8\r\n\r\n${text}`, encryptionKeys: [key] });

/** The same message with the recipient's name taken out, as senders do for Bcc. */
async function hide(armored: string): Promise<string> {
  const engine = await pgpEngine();
  const bytes = await engine.dearmor(armored);
  if (bytes[0] !== (0xc0 | 1)) throw new Error("expected one session key packet first");
  let at = 1, length = bytes[at++];
  if (length === 255) { length = new DataView(bytes.buffer, bytes.byteOffset + at, 4).getUint32(0); at += 4; }
  else if (length >= 192) length = ((length - 192) << 8) + bytes[at++] + 192;
  const body = bytes.slice(at, at + length), rest = bytes.slice(at + length);
  const hidden = body[0] === 3 ? Uint8Array.from([3, 0, 0, 0, 0, 0, 0, 0, 0, ...body.slice(9)])
    : Uint8Array.from([6, 0, ...body.slice(2 + body[1])]);
  const size = new Uint8Array(4);
  new DataView(size.buffer).setUint32(0, hidden.length);
  return engine.armor(Uint8Array.from([0xc1, 255, ...size, ...hidden, ...rest]), "PGP MESSAGE");
}
const open = (message: string, addresses: string[] = [], from?: number) => decryptMessage(message, [], "sender@example.test", { addresses, from });
/** Everything this page holds is gone, as after a reload. What the browser keeps stays. */
const reload = () => { lock(); unlockWithArmoredKey(raw); };

it("opens mail to a hidden address with either key, wherever it is opened", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [a.record];
  for (const version of [4, 6] as const) {
    const message = await mail(a.keys[version], `version ${version}`);
    expect((await open(message)).body).toContain(`version ${version}`);
    expect((await decryptForList(message)).body).toContain(`version ${version}`);
    // Drafts and other things sealed to the account itself never are.
    await expect(openSealedToSelf(message)).rejects.toThrow(NoMessageKeyError);
  }
  expect(api.calls).toBe(1);
});

it("doesn't ask for the list when a key of the ring opens the message, or when there is no secret", async () => {
  expect((await open(await mail(v4.armoredPublicKey))).body).toContain("Hello");
  const a = await make("quiet.fox@example.test");
  lock();
  unlockWithArmoredKey(v4.armoredPrivateKey);
  await expect(open(await mail(a.keys[4]))).rejects.toThrow(NoMessageKeyError);
  expect(api.calls).toBe(0);
});

it("opens old mail without the server, and an empty or missing answer takes nothing away", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [a.record];
  await open(await mail(a.keys[4]));
  // What is kept is sealed.
  expect([...kept.keys()]).toEqual(["kypost.address-keys"]);
  expect(atob(kept.get("kypost.address-keys")!)).not.toContain("quiet.fox");

  reload();
  api.error = new Error("offline");
  expect((await open(await mail(a.keys[6]))).body).toContain("Hello");
  expect(api.calls).toBe(1);

  reload();
  api.error = null;
  api.list = [b.record];
  await open(await mail(b.keys[4]));
  reload();
  api.error = new Error("offline");
  for (const key of [a.keys[4], b.keys[4]]) expect((await open(await mail(key))).body).toContain("Hello");
});

it("keeps nothing for an export-only page, for a session that ended meanwhile, or after sign-out", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [a.record];
  const session = hosted.session!;
  hosted.session = { ...session, keys: async () => [] };
  await open(await mail(a.keys[4]));
  expect(kept.size).toBe(0);

  reload();
  hosted.session = { ...session, load: async () => { const kek = await session.load(); hosted.session = undefined; return kek; } };
  await open(await mail(a.keys[4]));
  expect(kept.size).toBe(0);

  reload();
  hosted.session = session;
  await open(await mail(a.keys[4]));
  expect(kept.size).toBe(1);
  dropAddressKeys();
  expect(kept.size).toBe(0);
});

it("gives nothing out when the key is locked meanwhile", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [a.record];
  api.during = lock;
  await expect(open(await mail(a.keys[4]))).rejects.toThrow();
  expect(kept.size).toBe(0);
});

it("reads several keys of one address, each from the secret its record names", async () => {
  lock();
  unlockWithArmoredKey(second);
  const first = await make("quiet.fox@example.test"), later = await make("quiet.fox@example.test", other);
  api.list = [first.record, later.record];
  for (const made of [first, later]) {
    expect((await open(await mail(made.keys[4]))).body).toContain("Hello");
    expect((await open(await hide(await mail(made.keys[6])), ["quiet.fox@example.test"])).body).toContain("Hello");
  }
});

it("uses no key when the secret is missing or gives another key than the record says", async () => {
  const lost = await make("quiet.fox@example.test", other);
  api.list = [lost.record];
  await expect(open(await mail(lost.keys[4]))).rejects.toThrow(/is not among this account's keys/);

  dropAddressKeys();
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  // Says it is the key of an address it isn't the key of.
  api.list = [{ ...a.record, address: "brave.lynx@example.test" }];
  await expect(open(await mail(a.keys[4]))).rejects.toThrow(/doesn't match/);

  // One bad record doesn't stand in the way of a good one.
  dropAddressKeys();
  api.list = [b.record, { ...a.record, address: "brave.lynx@example.test" }];
  expect((await open(await hide(await mail(b.keys[4])), ["brave.lynx@example.test"])).body).toContain("Hello");
});

it("asks for a newer app only when a newer record can be the reason", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [a.record, { ...b.record, version: "v2" }, { version: "v1", address: "broken@example.test" }, null];
  // Never read as if it were a v1 record.
  await expect(open(await mail(b.keys[4]), ["Brave.Lynx@example.test"])).rejects.toThrow(/newer version of this app/);
  await expect(open(await mail(b.keys[4]), ["someone@example.test"])).rejects.toThrow(NoMessageKeyError);
  await expect(open(await hide(await mail(b.keys[4])))).rejects.toThrow(/newer version of this app/);
});

it("says so when the list could not be loaded, and treats an older server as one without such keys", async () => {
  const a = await make("quiet.fox@example.test");
  const message = await mail(a.keys[4]);
  api.error = new Error("offline");
  await expect(open(message)).rejects.toThrow(/could not be loaded/);
  // A failure is not remembered.
  api.error = null;
  api.list = [a.record];
  expect((await open(message)).body).toContain("Hello");
  dropAddressKeys();
  api.error = new HttpError("not found", 404, null);
  await expect(open(message)).rejects.toThrow(NoMessageKeyError);
});

it("tries the message's own addresses first when it hides its key, then the newest, up to a limit", async () => {
  const all: Made[] = [];
  for (let i = 0; i < HIDDEN_LIMIT + 2; i++) all.push(await make(`box.${i}@example.test`));
  api.list = all.map((m) => m.record);
  const oldest = await hide(await mail(all[0].keys[4]));
  const last = all[all.length - 1];

  expect((await open(await hide(await mail(last.keys[4])))).body).toContain("Hello");
  expect((await open(oldest, ["Box.0@example.test"])).body).toContain("Hello");
  // The list of mail doesn't search.
  await expect(decryptForList(oldest)).rejects.toThrow(NoMessageKeyError);

  const stopped = await open(oldest).then(() => null, (e: unknown) => e);
  expect(stopped).toBeInstanceOf(MoreAddressKeysError);
  expect((stopped as MoreAddressKeysError).next).toBe(HIDDEN_LIMIT);
  expect((await open(oldest, [], HIDDEN_LIMIT)).body).toContain("Hello");
  // At the end of the list there is nothing more to offer.
  const strange = await hide(await mail((await make("not.listed@example.test")).keys[4]));
  const end = await open(strange, [], HIDDEN_LIMIT).then(() => null, (e: unknown) => e);
  expect(end).toBeInstanceOf(NoMessageKeyError);
  expect(end).not.toBeInstanceOf(MoreAddressKeysError);
}, 60_000);

it("gives an existing ring its secret once, and changes nothing else in it", async () => {
  const v6 = await generateIdentity("Owner", "owner@example.test", [], "v6");
  const before = await addPQCertificate(v4.armoredPrivateKey, { fingerprint: v4.fingerprint, publicKey: v4.armoredPublicKey }, v6);
  const snapshot = { fingerprint: v4.fingerprint, publicKey: v4.armoredPublicKey, publicKeyV6: v6.armoredPublicKey, keyring: before.metadata };
  const after = await addAddressSecret(before.plaintext, snapshot);
  const ring = await parseKeyring(after.plaintext);
  expect(JSON.parse(after.plaintext).keys.slice(0, 2)).toEqual(JSON.parse(before.plaintext).keys);
  expect(ring.addressSecrets.map((k) => k.info.fingerprint)).toEqual([after.metadata.addressSecret]);
  expect(after.metadata.materialGeneration).toBe(before.metadata.materialGeneration + 1);
  await expect(addAddressSecret(after.plaintext, { ...snapshot, keyring: after.metadata })).rejects.toThrow();
  // In the ring already but its name was lost: named, and not a byte changes.
  const { addressSecret, ...unnamed } = after.metadata;
  const named = await addAddressSecret(after.plaintext, { ...snapshot, keyring: unnamed });
  expect(named.plaintext).toBe(after.plaintext);
  expect(named.metadata.addressSecret).toBe(addressSecret);
});
