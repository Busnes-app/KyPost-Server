// @vitest-environment node
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";
import { pgpEngine } from "./pgpEngine";
import { addPQCertificate, parseKeyring } from "./pgpKeyring";

type Certificates = { v4: string; v6: string };
type Sent = { version: string; secret: string; certificates: Certificates; proof?: string };
type Entry = { address: string } & Sent;
/** A small server: what it lists, what it publishes, and what it refuses. */
const server = vi.hoisted(() => ({
  addresses: [] as { address: string; state: string; expiresAt?: number }[],
  addressKeys: true as boolean | undefined,
  secret: "",
  published: new Map<string, unknown>(),
  calls: [] as string[],
  refuse: null as null | ((address: string) => Error | undefined),
  onRead: null as null | (() => void),
  answer: null as null | ((record: Record<string, unknown>) => unknown),
  listError: null as Error | null,
}));
vi.mock("../api/client", async (original) => {
  const { pgpEngine: engine } = await import("./pgpEngine");
  return {
    ...(await original<typeof import("../api/client")>()),
    getJSON: vi.fn(async (path: string) => {
      server.calls.push(`GET ${path}`);
      if (server.listError) throw server.listError;
      return { masked: server.addresses, addressKeys: server.addressKeys };
    }),
    getJSONWithin: vi.fn(async (path: string) => {
      server.calls.push(`GET ${path}`);
      const answer = path === "/api/addresses/keys" ? { addressSecret: server.secret, records: [] }
        : { addressSecret: server.secret, records: [], published: [...server.published.values()] };
      server.onRead?.();
      return answer;
    }),
    putJSON: vi.fn(async (path: string, body: Sent) => {
      const address = decodeURIComponent(path.split("/")[4]);
      server.calls.push(`PUT ${address}`);
      const refused = server.refuse?.(address);
      if (refused) throw refused;
      server.published.set(address, { address, ...body });
      const pair = async (certificate: string) => {
        const e = await engine();
        const info = await e.inspect(await e.armor(Uint8Array.from(atob(certificate), (c) => c.charCodeAt(0)), "PGP PUBLIC KEY BLOCK"));
        return { fingerprint: info.fingerprint, subkey: info.encryptionKey };
      };
      const record = { address, version: body.version, secret: body.secret, v4: await pair(body.certificates.v4), v6: await pair(body.certificates.v6) };
      return server.answer?.(record) ?? record;
    }),
  };
});
const hosted = vi.hoisted(() => ({ session: undefined as undefined | { scope: object; load: () => Promise<unknown>; keys?: () => Promise<unknown[]> } }));
vi.mock("./contactBook", () => ({ hostedSession: () => hosted.session }));
const named = vi.hoisted(() => ({ secret: undefined as string | undefined }));
vi.mock("./pgpSession", () => ({ pgpSessionState: () => ({ bootstrap: { keyring: { addressSecret: named.secret } } }) }));
vi.mock("../api/pgp", () => ({ getPGPBootstrap: vi.fn() }));

import { addressKeyProof, addressKeyState, checkAddressKeys, dismissChangedAddressKeys, dropAddressKeyChecks, publishAddressKey } from "./addressKeyPublisher";
import { dropAddressKeys } from "./addressKeys";
import { lock, unlockWithArmoredKey } from "./keyVault";
import { decryptMessage, generateIdentity } from "./pgpClient";

let raw: string, both: string, first: string, second: string, stranger: string;
const stored = new Map<string, string>();
const CHECKED = "kypost.address-keys-checked";
const FOX = "quiet.fox@example.test", LYNX = "brave.lynx@example.test";
const puts = () => server.calls.filter((c) => c.startsWith("PUT ")).map((c) => c.slice(4));
const entry = (address: string) => server.published.get(address) as Entry;
const active = (...addresses: string[]) => addresses.map((address) => ({ address, state: "active" }));

beforeAll(async () => {
  const v4 = await generateIdentity("Owner", "owner@example.test");
  const v6 = await generateIdentity("Owner", "owner@example.test", [], "v6");
  raw = (await addPQCertificate(v4.armoredPrivateKey, { fingerprint: v4.fingerprint, publicKey: v4.armoredPublicKey }, v6, true)).plaintext;
  first = (await parseKeyring(raw)).addressSecrets[0].info.fingerprint;
  const engine = await pgpEngine();
  const added = await engine.newAddressSecret();
  second = added.fingerprint;
  const value = JSON.parse(raw);
  value.keys.push({ fingerprint: second, privateKey: added.armoredPrivateKey });
  value.keyFingerprints.push(...(await engine.inspect(added.armoredPrivateKey)).fingerprints);
  both = JSON.stringify(value);
  stranger = (await engine.newAddressSecret()).armoredPrivateKey;
}, 60_000);

beforeEach(async () => {
  stored.clear();
  vi.stubGlobal("localStorage", { getItem: (k: string) => stored.get(k) ?? null, setItem: (k: string, v: string) => void stored.set(k, v), removeItem: (k: string) => void stored.delete(k) });
  Object.assign(server, { addresses: active(FOX), addressKeys: true, secret: first, published: new Map(), calls: [], refuse: null, onRead: null, answer: null, listError: null });
  const kek = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveBits", "deriveKey"]);
  hosted.session = { scope: { orgId: "1a2b3c4d-0000-4000-8000-00000000000a", userId: "member-1" }, load: async () => ({ kek, key_version: 1 }) };
  named.secret = first;
  unlockWithArmoredKey(raw);
});
afterEach(() => { dropAddressKeys(); dropAddressKeyChecks(); lock(); vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

/** What somebody else's secret would give for the address, as a complete entry that names `secret`. */
async function foreign(address: string, secret = first): Promise<Entry> {
  const engine = await pgpEngine();
  const certificate = async (version: 4 | 6) => btoa(String.fromCharCode(...(await engine.addressKey({ secret: stranger, address, version })).certificate));
  return { address, version: "v1", secret, certificates: { v4: await certificate(4), v6: await certificate(6) } };
}

it("publishes what is missing for the addresses in use, and mail to them opens at once", async () => {
  server.addresses = [...active(FOX, LYNX), { address: "paused@example.test", state: "paused" }, { address: "gone@example.test", state: "deleted" },
    { address: "over@example.test", state: "active", expiresAt: 1 }];
  await checkAddressKeys();
  expect(puts()).toEqual([FOX, LYNX]);
  expect(addressKeyState()).toEqual({ changed: [], newer: [], waiting: [] });
  const engine = await pgpEngine();
  for (const version of ["v4", "v6"] as const) {
    const key = await engine.armor(Uint8Array.from(atob(entry(FOX).certificates[version]), (c) => c.charCodeAt(0)), "PGP PUBLIC KEY BLOCK");
    const message = await engine.encrypt({ text: "Content-Type: text/plain\r\n\r\nHello", encryptionKeys: [key] });
    expect((await decryptMessage(message, [], "sender@example.test", { addresses: [FOX] })).body).toContain("Hello");
  }
  // The record came with the answer to publishing.
  expect(server.calls).not.toContain("GET /api/addresses/keys");
});

it("signs what it publishes with the account's own key, the v6 one when there is one", async () => {
  // The server's test has the same bytes (TestAddressKeyProofMessage).
  expect(new TextDecoder().decode(await addressKeyProof(FOX, "ABCD", Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2, 3)))).toBe(
    `kypost-address-key/v1\n${FOX}\nABCD\n${"039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81\n".repeat(2).trim()}`);
  await checkAddressKeys();
  const { secret, certificates, proof } = entry(FOX);
  const bytes = (certificate: string) => Uint8Array.from(atob(certificate), (c) => c.charCodeAt(0));
  const message = await addressKeyProof(FOX, secret, bytes(certificates.v4), bytes(certificates.v6));
  const v6 = (await parseKeyring(raw)).activeKeys.find((key) => key.info.version === 6)!;
  const engine = await pgpEngine();
  const signatures = await engine.verifyDetached({
    data: message, armoredSignature: proof!, verificationKeys: [await engine.armor(v6.info.publicKey, "PGP PUBLIC KEY BLOCK")],
  });
  expect(signatures).toMatchObject([{ valid: true }]);
});

it("leaves right ones alone, and looks at most twice a day unless told to", async () => {
  await checkAddressKeys();
  const calls = server.calls.length;
  await checkAddressKeys();
  expect(server.calls).toHaveLength(calls);
  await checkAddressKeys(true);
  expect(server.calls.length).toBeGreaterThan(calls);
  expect(puts()).toEqual([FOX]);
  vi.useFakeTimers({ now: Date.now() + 13 * 3600_000, toFake: ["Date"] });
  const later = server.calls.length;
  await checkAddressKeys();
  expect(server.calls.length).toBeGreaterThan(later);
  dropAddressKeyChecks();
  expect(stored.has(CHECKED)).toBe(false);
});

it("says when senders were given another key, puts its own back and looks again next time", async () => {
  server.addresses = active(FOX, LYNX);
  await checkAddressKeys();
  const own = entry(FOX);
  // One differs only in v6, the other names a secret that is not in the ring.
  const other = await foreign(LYNX, "0".repeat(64));
  server.published.set(FOX, { ...own, certificates: { ...own.certificates, v6: (await foreign(FOX)).certificates.v6 } });
  server.published.set(LYNX, other);
  server.calls.length = 0;
  await checkAddressKeys(true);
  expect(puts()).toEqual([FOX, LYNX]);
  expect(entry(FOX).certificates).toEqual(own.certificates);
  expect(addressKeyState().changed).toEqual([{ address: FOX, restored: true }, { address: LYNX, restored: true }]);
  expect(stored.has(CHECKED)).toBe(false);
  // The warning stays until it is dismissed, also when all is well again or the key is locked.
  await checkAddressKeys(true);
  lock();
  expect(addressKeyState().changed).toHaveLength(2);
  dismissChangedAddressKeys();
  expect(addressKeyState().changed).toEqual([]);
});

it("says when its own key could not be put back", async () => {
  server.published.set(FOX, await foreign(FOX));
  server.refuse = () => new HttpError("busy", 503, null);
  await checkAddressKeys();
  expect(addressKeyState().changed).toEqual([{ address: FOX, restored: false }]);
});

it("replaces a key made from an older secret without a warning", async () => {
  await checkAddressKeys();
  lock();
  unlockWithArmoredKey(both);
  named.secret = server.secret = second;
  await checkAddressKeys(true);
  expect(entry(FOX).secret).toBe(second);
  expect(addressKeyState()).toEqual({ changed: [], newer: [], waiting: [] });
});

it("doesn't call it a foreign key when the account's keys changed meanwhile", async () => {
  server.published.set(FOX, await foreign(FOX, second));
  // Another device changed the secret between the two reads.
  server.onRead = () => { server.secret = second; };
  await checkAddressKeys();
  expect(addressKeyState().changed).toEqual([]);
  expect(puts()).toEqual([]);
});

it("leaves a newer version's key alone", async () => {
  server.published.set(FOX, { ...(await foreign(FOX)), version: "v2" });
  await checkAddressKeys();
  expect(addressKeyState()).toEqual({ changed: [], newer: [FOX], waiting: [] });
  expect(puts()).toEqual([]);
});

it("goes on after an address that was refused, and stops at the daily limit", async () => {
  server.addresses = active("a@example.test", "b@example.test", "c@example.test", "d@example.test");
  server.refuse = (address) => address.startsWith("a") ? new HttpError("paused", 409, null) : address.startsWith("c") ? new HttpError("limit", 429, null) : undefined;
  await checkAddressKeys();
  expect(puts()).toEqual(["a@example.test", "b@example.test", "c@example.test"]);
  expect(addressKeyState().waiting).toEqual(["a@example.test", "c@example.test", "d@example.test"]);
  // Not done, so the next unlock goes on.
  server.refuse = null;
  await checkAddressKeys();
  expect(addressKeyState().waiting).toEqual([]);
});

it("publishes nothing that does not open its own mail, and believes no other record", async () => {
  const engine = await pgpEngine();
  const real = engine.addressKey.bind(engine);
  let n = 0;
  // Each calculation gives another key.
  const broken = vi.spyOn(engine, "addressKey").mockImplementation((o) => real({ ...o, address: `x${n++}@example.test` }));
  await publishAddressKey(FOX);
  expect(puts()).toEqual([]);
  expect(addressKeyState().waiting).toEqual([FOX]);
  broken.mockRestore();
  server.answer = (record) => ({ ...record, v6: { fingerprint: "0".repeat(64), subkey: "0".repeat(64) } });
  await publishAddressKey(FOX);
  expect(puts()).toEqual([FOX]);
  expect(addressKeyState().waiting).toEqual([FOX]);
  server.answer = null;
  await publishAddressKey(FOX);
  expect(addressKeyState().waiting).toEqual([]);
});

it("tries an address made while the key was locked at the next unlock", async () => {
  await checkAddressKeys();
  expect(stored.has(CHECKED)).toBe(true);
  server.addresses = active(FOX, LYNX);
  lock();
  await publishAddressKey(LYNX);
  expect(addressKeyState().waiting).toEqual([LYNX]);
  unlockWithArmoredKey(raw);
  await checkAddressKeys();
  expect(puts()).toEqual([FOX, LYNX]);
  expect(addressKeyState().waiting).toEqual([]);
});

it("stops when the key is locked meanwhile", async () => {
  server.onRead = lock;
  await checkAddressKeys();
  expect(puts()).toEqual([]);
  expect(stored.has(CHECKED)).toBe(false);
});

it("asks for nothing without a hosted account, on an export-only page or without the secret", async () => {
  const session = hosted.session!;
  for (const [next, secret] of [[undefined, first], [{ ...session, keys: async () => [] }, first], [session, undefined], [session, second]] as const) {
    hosted.session = next;
    named.secret = secret;
    await checkAddressKeys(true);
    await publishAddressKey(FOX);
  }
  expect(server.calls).toEqual([]);
});

it("publishes nothing on a server without these keys", async () => {
  server.addressKeys = false;
  await checkAddressKeys(true);
  server.listError = new HttpError("not found", 404, null);
  await checkAddressKeys(true);
  expect(server.calls).toEqual(["GET /api/addresses", "GET /api/addresses"]);
});
