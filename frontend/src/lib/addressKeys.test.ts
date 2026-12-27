// @vitest-environment node
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { HttpError, SessionExpiredError } from "../api/client";
import type { EngineKey } from "./pgpEngine";
import { pgpEngine, NoMessageKeyError } from "./pgpEngine";
import { addAddressSecret, addPQCertificate, parseKeyring } from "./pgpKeyring";

const api = vi.hoisted(() => ({ list: [] as unknown[], error: null as Error | null, body: null as unknown, response: null as Response | null, calls: 0, during: null as null | (() => void) }));
vi.mock("../api/client", async (original) => {
  const real = await original<typeof import("../api/client")>();
  return {
    ...real,
    getJSONWithin: vi.fn(async (path: string, maxBytes: number) => {
      if (path !== "/api/addresses/keys") throw new Error(`unexpected ${path}`);
      api.calls++;
      api.during?.();
      if (api.error) throw api.error;
      if (api.response) {
        vi.stubGlobal("fetch", async () => api.response);
        return real.getJSONWithin(path, maxBytes);
      }
      return api.body ?? { addressSecret: "", records: api.list };
    }),
  };
});
const hosted = vi.hoisted(() => ({ session: undefined as undefined | { scope: object; load: () => Promise<unknown>; keys?: () => Promise<unknown[]> } }));
vi.mock("./contactBook", () => ({ hostedSession: () => hosted.session }));
vi.mock("../api/pgp", () => ({ getPGPBootstrap: vi.fn() }));

import { AddressListError, dropAddressKeys, HIDDEN_LIMIT, MAX_ANSWER, MAX_ANSWER_BYTES, MAX_RECORDS, MoreAddressKeysError } from "./addressKeys";
import { lock, unlockWithArmoredKey } from "./keyVault";
import { decryptForList, decryptMessage, generateIdentity, openRing, openSealedToSelf } from "./pgpClient";
import type { Progress } from "./exportProgress";
import { opener, runReadableExport } from "./readableExport";
import { readableMessage, type OpenMessage } from "./readableMail";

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
  Object.assign(api, { list: [], error: null, body: null, response: null, calls: 0, during: null });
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

it("asks the server again when no kept record is right", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [{ ...a.record, address: "brave.lynx@example.test" }];
  const message = await mail(a.keys[4]);
  await expect(open(message)).rejects.toThrow(/doesn't match/);
  reload();
  api.list = [a.record];
  expect((await open(message)).body).toContain("Hello");
  expect(api.calls).toBe(2);
  // The wrong one is still kept, and the right one now opens the message without the server.
  reload();
  api.error = new Error("offline");
  expect((await open(message)).body).toContain("Hello");
  expect(api.calls).toBe(2);
});

it("checks a record also when its key was calculated before", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [a.record];
  await open(await mail(a.keys[4]));
  // Claims b's subkey for a's key, and a's key for a secret that is not here.
  const v4 = a.record.v4 as object, subkey = (b.record.v4 as { subkey: string }).subkey;
  for (const [change, why] of [[{ v4: { ...v4, subkey } }, /doesn't match/], [{ v4: { ...v4, subkey }, secret: "0".repeat(64) }, /is not among this account's keys/]] as const) {
    dropAddressKeys();
    api.list = [a.record];
    await open(await mail(a.keys[4]));
    vi.useFakeTimers({ now: Date.now() + 61_000, toFake: ["Date"] });
    api.list = [{ ...a.record, ...change }];
    await expect(open(await mail(b.keys[4]))).rejects.toThrow(why);
    vi.useRealTimers();
  }
});

it("calculates only so many named keys at once, and goes on from there", async () => {
  const a = await make("quiet.fox@example.test");
  // The right record is the oldest, so it comes last.
  api.list = [a.record, ...Array.from({ length: HIDDEN_LIMIT + 3 }, (_, i) => ({ ...a.record, address: `box.${i}@example.test` }))];
  const calculate = vi.spyOn(await pgpEngine(), "addressKey");
  const message = await mail(a.keys[4]);
  const stopped = await open(message).then(() => null, (e: unknown) => e);
  expect(stopped).toBeInstanceOf(MoreAddressKeysError);
  expect((stopped as MoreAddressKeysError).next).toBe(0);
  expect(calculate).toHaveBeenCalledTimes(HIDDEN_LIMIT);
  expect((await open(message)).body).toContain("Hello");
  expect(calculate).toHaveBeenCalledTimes(HIDDEN_LIMIT + 4);
  calculate.mockRestore();
});

it("gets past any number of named records whose secret is not here", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [a.record, ...Array.from({ length: HIDDEN_LIMIT + 3 }, (_, i) => ({ ...a.record, secret: i.toString(16).padStart(64, "0") }))];
  expect((await open(await mail(a.keys[4]))).body).toContain("Hello");
});

it("keeps a limited list, and no answer pushes a kept record out", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [b.record];
  await open(await mail(b.keys[4]));
  reload();
  const print = (i: number) => i.toString(16).padStart(40, "0");
  // Full with others, the right one is last: it opens mail now, but isn't kept.
  api.list = [...Array.from({ length: MAX_RECORDS }, (_, i) => ({ ...a.record, address: `box.${i}@example.test`, v4: { fingerprint: print(i), subkey: print(i) } })), a.record];
  expect((await open(await mail(a.keys[4]))).body).toContain("Hello");
  reload();
  api.error = new Error("offline");
  expect((await open(await mail(b.keys[4]))).body).toContain("Hello");
  await expect(open(await mail(a.keys[4]))).rejects.toThrow(/could not be loaded/);
}, 60_000);

it("refuses an answer with more records than it can hold, and leaves none out unsaid", async () => {
  const a = await make("quiet.fox@example.test");
  const message = await mail(a.keys[4]);
  const others = (length: number) => Array.from({ length }, (_, i) => ({ ...a.record, address: `box.${i}@example.test` }));
  api.list = [...others(MAX_RECORDS), a.record, ...others(MAX_RECORDS)];
  await expect(open(message)).rejects.toThrow(/could not be loaded/);
  expect(kept.size).toBe(0);
  api.list = [...others(MAX_RECORDS), a.record, ...others(MAX_ANSWER - MAX_RECORDS - 1)];
  expect((await open(message)).body).toContain("Hello");
}, 60_000);

it("doesn't parse an answer that is too long, and goes on with the kept records", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [a.record];
  await open(await mail(a.keys[4]));
  reload();
  // Valid, with the right record in it: only its length is wrong.
  api.response = new Response(JSON.stringify({ records: [b.record] }) + " ".repeat(MAX_ANSWER_BYTES));
  const parse = vi.spyOn(JSON, "parse");
  expect((await open(await mail(a.keys[4]))).body).toContain("Hello");
  await expect(open(await mail(b.keys[4]))).rejects.toThrow(/could not be loaded/);
  expect(parse.mock.calls.some(([text]) => text.includes("brave.lynx"))).toBe(false);
  parse.mockRestore();
});

it("has room for as many full records as it can hold", async () => {
  const a = await make("quiet.fox@example.test");
  const { certificates: _, ...listed } = a.record;
  // JSON writes one character as six at most.
  const longest = JSON.stringify({ ...listed, address: `${"\u0001".repeat(252)}@b` });
  expect(longest.length).toBeGreaterThan(252 * 6);
  expect((new TextEncoder().encode(longest).length + 1) * MAX_ANSWER).toBeLessThan(MAX_ANSWER_BYTES);
});

it("reads the recipients once, however many records there are", async () => {
  const a = await make("quiet.fox@example.test");
  const message = await mail(a.keys[4]);
  // The search starts with the newest record, so the right one is the last it looks at.
  api.list = [a.record, ...Array.from({ length: 500 }, (_, i) => {
    const print = i.toString(16).padStart(40, "0");
    return { ...a.record, address: `box.${i}@example.test`, v4: { fingerprint: print, subkey: print } };
  })];
  const engine = await pgpEngine();
  const [right] = await engine.messageKeys(message);
  let reads = 0;
  const others = Array.from({ length: 200 }, (_, i) => ({ ...right, fingerprint: "", get keyID() { reads++; return (i + 1).toString(16).padStart(16, "F"); } }));
  const messageKeys = vi.spyOn(engine, "messageKeys").mockResolvedValue([...others, right]);
  expect((await open(message)).body).toContain("Hello");
  // A few passes over the recipients, none of them per record.
  expect(reads).toBeLessThan(others.length * 10);
  messageKeys.mockRestore();
});

it("keeps no key that doesn't match the list, and still uses it for a record it does match", async () => {
  const a = await make("quiet.fox@example.test");
  const message = await mail(a.keys[4]);
  const { subkey } = a.record.v4 as { subkey: string };
  const calculate = vi.spyOn(await pgpEngine(), "addressKey");
  api.list = [{ ...a.record, v4: { fingerprint: "0".repeat(40), subkey } }];
  await expect(open(message)).rejects.toThrow(/doesn't match/);
  await expect(open(message)).rejects.toThrow(/doesn't match/);
  expect(calculate).toHaveBeenCalledTimes(1);
  api.list = [a.record];
  vi.setSystemTime(Date.now() + 61_000);
  expect((await open(message)).body).toContain("Hello");
  expect(calculate).toHaveBeenCalledTimes(2);
  calculate.mockRestore();
});

it("asks for a newer app only when a newer record can be the reason", async () => {
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  api.list = [a.record, { ...b.record, version: "v2" }, { version: "v1", address: "broken@example.test" }, null];
  // Never read as if it were a v1 record.
  await expect(open(await mail(b.keys[4]), ["Brave.Lynx@example.test"])).rejects.toThrow(/newer version of this app/);
  // As a blind copy it is written to someone else, but it names the key.
  for (const version of [4, 6] as const) {
    await expect(open(await mail(b.keys[version]), ["someone@example.test"])).rejects.toThrow(/newer version of this app/);
  }
  const c = await make("someone@example.test");
  await expect(open(await mail(c.keys[4]), ["someone@example.test"])).rejects.toThrow(NoMessageKeyError);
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
  // Neither is an answer without a list "no such keys".
  for (const body of [{}, { records: null }, "x"]) {
    dropAddressKeys();
    api.body = body;
    await expect(open(message)).rejects.toThrow(/could not be loaded/);
  }
  dropAddressKeys();
  api.error = new HttpError("not found", 404, null);
  await expect(open(message)).rejects.toThrow(NoMessageKeyError);
});

it("opens nothing more with a known key once the list is refused, but does while the server is away", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const a = await make("quiet.fox@example.test");
  api.list = [a.record];
  const hidden = await hide(await mail(a.keys[4]));
  expect((await open(hidden)).body).toContain("Hello");
  // The list is asked for again after a minute.
  vi.setSystemTime(Date.now() + 61_000);
  for (const reason of [new SessionExpiredError(), new HttpError("closed", 403, null), new HttpError("moved", 409, { sessionChanged: true })]) {
    api.error = reason;
    const failure = await open(hidden).then(() => null, (e: unknown) => e);
    expect(failure).toBeInstanceOf(AddressListError);
    expect((failure as AddressListError).reason).toBe(reason);
  }
  for (const error of [new Error("offline"), new HttpError("down", 503, null)]) {
    api.error = error;
    expect((await open(hidden)).body).toContain("Hello");
  }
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

const stored = (armored: string, to = "quiet.fox@example.test") => new TextEncoder().encode(`From: a@outside.test\r\nTo: <${to}>\r\nContent-Type: text/plain\r\n\r\n${armored}`);
const noSigners = async () => [];

it("opens such mail in a readable copy, a hidden one too, however many addresses there are", async () => {
  const wrong = (address: string, record: Record<string, unknown>) => ({ ...record, address });
  const a = await make("quiet.fox@example.test"), b = await make("brave.lynx@example.test");
  // The right record is the oldest of more than one try takes.
  api.list = [a.record, ...Array.from({ length: HIDDEN_LIMIT }, (_, i) => wrong(`other${i}@example.test`, b.record))];
  const copy = async (raw: Uint8Array) => {
    const { bytes, kept } = await readableMessage(raw, opener(await openRing(), noSigners), "");
    return [new TextDecoder().decode(bytes).split("\r\n").pop(), kept];
  };
  for (const version of [4, 6] as const) expect(await copy(stored(await mail(a.keys[version], `version ${version}`)))).toEqual([`version ${version}`, undefined]);
  expect(await copy(stored(await hide(await mail(a.keys[6], "hidden")), "somebody@example.test"))).toEqual(["hidden", undefined]);
  // The recipient's own address is tried first.
  const asked = vi.fn<OpenMessage>(async () => ({ bytes: new Uint8Array(), signature: "none" }));
  await readableMessage(stored(await mail(a.keys[4])), asked, "");
  expect(asked).toHaveBeenCalledWith(expect.any(String), "a@outside.test", ["quiet.fox@example.test"]);
  // Mail for somebody else, and mail for an address whose key this page can't work out.
  const stranger = await generateIdentity("Else", "else@example.test");
  expect((await copy(stored(await mail(stranger.armoredPublicKey))))[1]).toBe("no-key");
  dropAddressKeys();
  api.list = [wrong("brave.lynx@example.test", a.record)];
  expect((await copy(stored(await mail(a.keys[4]))))[1]).toBe("address-key");
}, 60_000);

it("counts no message of a readable copy while the list can't be loaded, and asks for its part again", async () => {
  const a = await make("quiet.fox@example.test");
  api.list = [a.record];
  api.error = new HttpError("down", 503, null);
  const raw = stored(await mail(a.keys[4]));
  const line = (value: unknown) => new TextEncoder().encode(`${JSON.stringify(value)}\n`);
  const from: Progress = { mailbox: "m", only: "", after: 0, files: 0, messages: 0, kept: {}, unconfirmed: [] };
  const message = (id: number, bytes: Uint8Array<ArrayBuffer>) => [line({ id, folder: "INBOX", sender: "", at: "2026-09-01T10:00:00Z", size: bytes.length, digest: "" }), bytes];
  const run = async (answer: (part: number) => Response | undefined, first?: Uint8Array<ArrayBuffer>) => {
    vi.useFakeTimers();
    let part = 0;
    const saved: Progress[] = [], files: string[] = [], told: number[] = [];
    const result = runReadableExport({
      url: "/api/export/t", from, open: opener(await openRing(), noSigners), fileBytes: 1 << 20, signal: new AbortController().signal,
      get: async () => answer(++part) ?? new Response(new Blob([line({ left: { INBOX: 1 } }), ...first ? message(1, first) : [], ...message(first ? 2 : 1, raw), line({ end: true, more: false, messages: 1 })])),
      save: (_, name) => files.push(name.slice(16)), saved: (p) => saved.push(p), progress: () => {}, kept: () => {}, refused: (s) => told.push(s),
    });
    let over = false;
    void result.finally(() => { over = true; });
    while (!over) await vi.advanceTimersByTimeAsync(1000);
    return { result: await result, part, saved, files, told };
  };
  const offline = await run(() => undefined);
  expect(offline.result).toEqual({ why: "failed", message: expect.stringMatching(/list of your private addresses could not be loaded/) });
  expect(offline.saved).toEqual([]);
  // Access ended meanwhile: the part says so.
  expect((await run((part) => part > 1 ? new Response(null, { status: 401 }) : undefined)).result).toEqual({ why: "ended" });
  // When the list itself is refused, that is the answer: neither it nor another part is asked for again.
  const read = new TextEncoder().encode("Subject: 1\r\n\r\nread\r\n");
  for (const [error, want] of [
    [new HttpError("forbidden", 403, null), [{ why: "closed" }, ["001-incomplete.zip"], [403]]],
    [new SessionExpiredError(), [{ why: "ended" }, ["001-to-be-continued.zip"], [401]]],
    // Another account's sign-in: nothing of this one's is saved.
    [new HttpError("moved", 409, { sessionChanged: true }), [{ why: "failed", message: "moved" }, [], []]],
  ] as const) {
    api.error = error;
    api.calls = 0;
    const refused = await run(() => undefined, read);
    expect([refused.result, refused.files, refused.told]).toEqual(want);
    expect([refused.part, api.calls, refused.saved.map((p) => p.after)]).toEqual([1, 1, want[1].length ? [1] : []]);
  }
  api.error = new HttpError("down", 503, null);
  const back = await run((part) => { if (part > 1) api.error = null; return undefined; });
  expect([back.result, back.part, back.saved[0]!.kept]).toEqual([{ why: "done", inMailbox: 1 }, 2, {}]);
}, 60_000);
