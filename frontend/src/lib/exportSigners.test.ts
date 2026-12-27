// @vitest-environment node
import { beforeAll, beforeEach, expect, it, vi } from "vitest";
import { HttpError, SessionExpiredError } from "../api/client";
import { wasmEngine } from "./pgpEngineWasm";

const { privateContacts, readBookOnly, knownSignerKeys } = vi.hoisted(() => ({ privateContacts: vi.fn(), readBookOnly: vi.fn(), knownSignerKeys: vi.fn() }));
vi.mock("./contactBook", async original => ({ ...await original<object>(), privateContacts, readBookOnly }));
vi.mock("./pgpSession", () => ({ knownSignerKeys }));
import { exportSigners } from "./exportSigners";

let ann: { armoredPrivateKey: string; armoredPublicKey: string; fingerprint: string };
beforeAll(async () => { ann = await wasmEngine.generate([{ name: "", email: "ann@outside.test" }], "v4"); });
beforeEach(() => { vi.resetAllMocks(); });
const fingerprint = async (armored: string) => (await wasmEngine.inspect(armored)).fingerprint;

it("takes one's own keys for one's own addresses only, without the private part", async () => {
  knownSignerKeys.mockReturnValue([]);
  const signers = exportSigners([ann.armoredPrivateKey], ["Me@Example.test"], false);
  const [key] = await signers("me@example.test");
  expect(key).toContain("BEGIN PGP PUBLIC KEY BLOCK");
  expect(await fingerprint(key!)).toBe(ann.fingerprint);
  expect(await signers("ann@outside.test")).toEqual([]);
  expect(await signers("")).toEqual([]);
});

it("takes what a person confirmed for the sender from the encrypted address book, read once", async () => {
  const row = { uid: "1", emails: [{ value: " Ann@Outside.test" }], pgpKey: ann.armoredPublicKey, pgpKeyFingerprint: ann.fingerprint, pgpKeyVerified: true };
  readBookOnly.mockResolvedValue({ rows: [row, { ...row, uid: "2", emails: [{ value: "bob@outside.test" }], pgpKeyVerified: false }] });
  const signers = exportSigners([], [], true);
  expect(await signers("ann@outside.test")).toEqual([ann.armoredPublicKey]);
  expect(await signers("bob@outside.test")).toEqual([]);
  expect(readBookOnly).toHaveBeenCalledTimes(1);
  expect(knownSignerKeys).not.toHaveBeenCalled();
  for (const answer of [() => Promise.resolve(null), () => Promise.reject(new Error("offline")), () => Promise.reject(new HttpError("hosted member session required", 403, null))]) {
    readBookOnly.mockImplementation(answer);
    expect(await exportSigners([], [], true)("ann@outside.test")).toEqual([]);
  }
});

it("doesn't take an answer that access has ended for an address book that can't be read", async () => {
  for (const error of [new SessionExpiredError(), new HttpError("closed", 403, { code: "org_not_active" }), new HttpError("moved", 409, { sessionChanged: true })]) {
    readBookOnly.mockRejectedValue(error);
    await expect(exportSigners([], [], true)("ann@outside.test")).rejects.toBe(error);
  }
});

it("takes the server's confirmed keys on a self-hosted server, and none from a message or in conflict", async () => {
  const k = { addresses: ["ann@outside.test"], publicKey: "k1", verified: true, source: "manual" };
  knownSignerKeys.mockReturnValue([k, { ...k, publicKey: "k2", source: "autocrypt", verified: false }, { ...k, publicKey: "", conflict: true }, { ...k, publicKey: "k3", addresses: ["bob@outside.test"] }]);
  expect(await exportSigners([], [], false)("ann@outside.test")).toEqual(["k1"]);
});
