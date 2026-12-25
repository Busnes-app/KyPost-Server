import { beforeEach, describe, expect, it, vi } from "vitest";

const postJSON = vi.fn(async (_url: string, _body: { addresses: string[] }): Promise<unknown> => ({ results: [] }));
vi.mock("./client", () => ({ postJSON: (url: string, body: { addresses: string[] }) => postJSON(url, body), getJSON: vi.fn(), putJSON: vi.fn(), deleteJSON: vi.fn(),
  HttpError: class HttpError extends Error {
    constructor(message: string, public status: number, public body: unknown) { super(message); }
  }
}));
const saved = new Map<string, SavedKey[]>();
/** What the browser finds in the server's copy, where it isn't simply a good key. */
const found = new Map<string, object>();
vi.mock("../lib/contactBook", () => ({
  savedKeys: async () => saved,
  publicInfo: async (key: string) => {
    const fingerprint = key.split(" ")[1];
    return { fingerprint, encryptionKey: `${fingerprint}-sub`, encryptionAlgorithm: 35, expires: 0, revoked: [], ...found.get(key) };
  },
  signingVersionsNow: async () => new Set([4, 6]),
  privateContacts: () => true
}));

import type { SavedKey } from "../lib/contactBook";
import { HttpError } from "./client";
import { KEY_LOOKUP_LIMIT, recipientKey, resolveHostedRecipients, type ResolvedRecipientKey } from "./pgp";

const key = (version: 4 | 6, fingerprint: string, more: Partial<SavedKey> = {}): SavedKey =>
  ({ publicKey: `key ${fingerprint}`, fingerprint, version, capability: version === 6 ? "pq" : "v4", confirmed: true, encrypts: true, revoked: [], ...more });
const answer = (version: 4 | 6, fingerprint: string): ResolvedRecipientKey =>
  ({ address: "a@x.test", usable: true, tier: "verified", publicKey: `server ${fingerprint}`, fingerprint, selectedCapability: version === 6 ? "pq" : "v4" });
const none: ResolvedRecipientKey = { address: "a@x.test", usable: false, tier: "none" };

describe("recipientKey", () => {
  it.each<[string, ResolvedRecipientKey | undefined, SavedKey[], string | undefined, ResolvedRecipientKey?]>([
    ["the server's key without a contact", answer(6, "S6"), [], "server S6"],
    ["the server's key when the contact has the same", answer(6, "s6"), [key(6, "S6"), key(4, "S4")], "server s6"],
    ["the confirmed v4 key while only the v6 one is new", answer(6, "S6"), [key(4, "S4")], "server s4", answer(4, "s4")],
    ["the server's renewed v4 key while only the v6 one is new", answer(6, "S6"), [key(4, "S4", { encrypts: false })], "server S4", answer(4, "S4")],
    ["the confirmed v4 key, though the new v6 one is saved unconfirmed", answer(6, "S6"), [key(6, "S6", { confirmed: false }), key(4, "S4")], "server S4", answer(4, "S4")],
    ["the server's key beside an unconfirmed v4 key that expired", answer(6, "S6"), [key(4, "S4", { confirmed: false, encrypts: false })], "server S6", answer(4, "S4")],
    ["the server's renewed copy of a confirmed key that expired", answer(4, "S4"), [key(4, "S4", { encrypts: false })], "server S4"],
    ["the server's key beside a v4 key nobody confirmed", answer(6, "S6"), [key(4, "S4", { confirmed: false })], "server S6", answer(4, "S4")],
    ["no key where the server has none", none, [], undefined],
    ["a confirmed key of an outside contact", undefined, [key(4, "O4")], "key O4"],
    ["no key for an outside contact nobody confirmed", undefined, [key(4, "O4", { confirmed: false })], undefined],
    ["no key for an outside contact whose key expired", undefined, [key(4, "O4", { encrypts: false })], undefined],
    ["no key for a stranger outside", undefined, [], undefined]
  ])("uses %s", (_name, server, keys, want, serverV4) => {
    const got = recipientKey("a@x.test", server, keys, undefined, serverV4);
    expect([got.usable, got.publicKey]).toEqual([want !== undefined, want]);
  });

  it.each<[string, ResolvedRecipientKey | undefined, SavedKey[], RegExp, ResolvedRecipientKey?]>([
    ["new v4 and v6 keys where Contacts has the old v4 one", answer(6, "NEW6"), [key(4, "OLD")], /changed/, answer(4, "NEW4")],
    ["the same with an old v4 key nobody confirmed", answer(6, "NEW6"), [key(4, "OLD", { confirmed: false })], /changed/, answer(4, "NEW4")],
    ["the same with both new keys saved unconfirmed", answer(6, "NEW6"), [key(4, "OLD"), key(6, "NEW6", { confirmed: false }), key(4, "NEW4", { confirmed: false })], /changed/, answer(4, "NEW4")],
    ["a v6 key alone where Contacts has a v4 one", answer(6, "NEW6"), [key(4, "OLD")], /changed/, none],
    ["a v6 key when the server didn't say which v4 key is current", answer(6, "NEW6"), [key(4, "OLD")], /changed/],
    ["another v4 key", answer(4, "NEW"), [key(4, "OLD")], /changed/],
    ["another v6 key", answer(6, "NEW"), [key(6, "OLD"), key(4, "S4")], /changed/],
    ["another v4 key nobody confirmed", answer(4, "NEW"), [key(4, "OLD", { confirmed: false })], /changed/],
    ["v4 where Contacts has v6", answer(4, "S4"), [key(6, "S6")], /changed/],
    ["another v4 key that is saved, but not the confirmed one", answer(4, "NEW"), [key(4, "OLD"), key(4, "NEW", { confirmed: false })], /changed/],
    ["another v6 key that is saved, but not the confirmed one", answer(6, "NEW"), [key(6, "OLD"), key(6, "NEW", { confirmed: false })], /changed/],
    ["v4 that is saved unconfirmed where v6 is confirmed", answer(4, "S4"), [key(6, "S6"), key(4, "S4", { confirmed: false })], /changed/],
    ["a new v6 key while the confirmed v4 one can't be used", answer(6, "NEW"), [key(4, "OLD", { encrypts: false })], /can't be used.*update the contact/],
    ["a new v6 key saved unconfirmed while the confirmed v4 one can't be used", answer(6, "NEW"), [key(6, "NEW", { confirmed: false }), key(4, "OLD", { encrypts: false })], /can't be used/],
    ["no key any more", none, [key(4, "OLD")], /none now/],
    ["two different outside keys", undefined, [key(4, "A"), key(4, "B")], /more than one/]
  ])("stops the send for %s", (_name, server, keys, why, serverV4) => {
    expect(() => recipientKey("a@x.test", server, keys, undefined, serverV4)).toThrow(why);
  });

  it("tells a confirmed key that can't be used from no key", () => {
    const broken = (...keys: SavedKey[]) => recipientKey("a@x.test", undefined, keys).brokenKey;
    expect(broken(key(4, "O4", { encrypts: false }))).toBe(true);
    expect(broken(key(6, "O6", { encrypts: false }), key(4, "O4", { confirmed: false }))).toBe(true);
    expect(broken(key(6, "O6", { encrypts: false }), key(4, "O4"))).toBeUndefined();
    expect(broken(key(4, "O4", { encrypts: false, confirmed: false }))).toBeUndefined();
    expect(broken()).toBeUndefined();
  });

  it("says that our signing key doesn't match, not that their key changed", () => {
    const v4 = answer(4, "S4");
    for (const keys of [[key(6, "S6")], [key(6, "S6"), key(4, "S4", { confirmed: false })]]) {
      expect(() => recipientKey("a@x.test", v4, keys, new Set([4]))).toThrow(/signing key doesn't match/);
      // Able to sign for v6, the server should have named the v6 key.
      expect(() => recipientKey("a@x.test", v4, keys, new Set([4, 6]))).toThrow(/changed/);
    }
    expect(() => recipientKey("a@x.test", v4, [key(6, "S6"), key(4, "OLD")], new Set([4]))).toThrow(/changed/);
    expect(() => recipientKey("a@x.test", answer(6, "S6"), [key(4, "S4")], new Set([6]), v4)).toThrow(/signing key doesn't match/);
  });

  it("never turns a key we can't sign for into a readable copy", () => {
    expect(() => recipientKey("a@x.test", undefined, [key(6, "O6")], new Set([4]))).toThrow(/signing key/);
    expect(recipientKey("a@x.test", undefined, [key(6, "O6"), key(4, "O4")], new Set([4])).publicKey).toBe("key O4");
  });
});

describe("resolveHostedRecipients", () => {
  beforeEach(() => { postJSON.mockReset(); saved.clear(); found.clear(); });
  const status = (address: string, hosted: boolean) => ({ address, hasKey: false, ...(hosted ? { hosted } : {}) });

  it("looks up keys for the server's own addresses only, and answers for each in its one form", async () => {
    postJSON.mockImplementation(async (url, { addresses }) => ({
      results: url.endsWith("/check") ? addresses.map((a) => status(a, a.endsWith("@home.test")))
        : addresses.map((a) => (a === "none@home.test" ? { ...none, address: a } : { ...answer(6, "S6"), address: a }))
    }));
    const { results } = await resolveHostedRecipients(["Bob <Bob@home.test>", "none@home.test", "out@far.test", "bob@home.test"], true, []);
    expect(results.map((r) => [r.address, r.usable])).toEqual([["Bob@home.test", true], ["none@home.test", false], ["out@far.test", false], ["bob@home.test", true]]);
    expect(postJSON.mock.calls.map(([url, body]) => [url, body])).toEqual([
      ["/api/pgp/recipients/check", { addresses: ["bob@home.test", "none@home.test", "out@far.test"], sign: true, acceptsV6: true }],
      ["/api/pgp/recipients/resolve", { addresses: ["bob@home.test", "none@home.test"], sign: true, acceptsV6: true }]
    ]);
  });

  it("finds the confirmed key and the own domain however the address is written", async () => {
    postJSON.mockImplementation(async (_url, { addresses }) => ({ results: addresses.map((a) => status(a, false)) }));
    saved.set("bob@out.test", [key(4, "O4")]);
    for (const typed of ["bob@out.test (Bob)", "bob@out.test(Bob)", "<bob@out.test> (Bob)", '"bob"@out.test', '"eve@far.test" <bob@OUT.test>']) {
      expect((await resolveHostedRecipients([typed], true, [])).results).toMatchObject([{ address: "bob@out.test", usable: true, publicKey: "key O4" }]);
    }
    expect((await resolveHostedRecipients(["ann@home.test (Ann)", "ann@B\u00dcCHER.test"], true, ["home.test", "xn--bcher-kva.test"])).results.map((r) => r.unreachable)).toEqual([true, true]);
    expect(postJSON.mock.calls.flatMap(([, body]) => body.addresses).join()).not.toMatch(/[^a-z0-9@.,-]/);
  });

  it("asks nobody about an entry that is no address, and names it", async () => {
    await expect(resolveHostedRecipients(["bob@out.test", "bob@out.test eve@far.test"], true, [])).rejects.toThrow(/^bob@out\.test eve@far\.test can't be sent to.*Nothing was sent\./);
    expect(postJSON).not.toHaveBeenCalled();
  });

  it("never suggests a readable copy for someone on an own domain", async () => {
    saved.set("ann@home.test", [key(4, "O4")]);
    postJSON.mockImplementation(async (url, { addresses }) => ({ results: addresses.map((a) => (url.endsWith("/check") ? status(a, true) : { ...none, address: a })) }));
    await expect(resolveHostedRecipients(["ann@home.test"], true, ["home.test"])).rejects.toThrow(/none now\. Ask them about it\. Nothing was sent/);
  });

  it("gives an address here without a key no readable copy where the server takes none", async () => {
    const ask = async (more: object, addresses = ["none@home.test", "bob@home.test", "out@far.test"]) => {
      postJSON.mockImplementation(async (url, { addresses }) => ({ ...more, results: addresses.map((a) =>
        url.endsWith("/check") ? status(a, a.endsWith("@home.test")) : a === "none@home.test" ? { ...none, address: a } : { ...answer(6, "S6"), address: a }) }));
      return (await resolveHostedRecipients(addresses, true, [])).results.filter((r) => r.unreachable).map((r) => r.address);
    };
    expect(await ask({ encryptedOnly: true })).toEqual(["none@home.test"]);
    expect(await ask({ encryptedOnly: false })).toEqual([]);
    expect(await ask({})).toEqual([]);
    saved.set("none@home.test", [key(4, "OLD")]);
    await expect(ask({ encryptedOnly: true })).rejects.toThrow(/none now\. Ask them about it\. Nothing was sent/);
    await expect(ask({})).rejects.toThrow(/remove the saved key/);
  });

  describe("with a saved v4 key where the server chose v6", () => {
    const send = async (v4: object | undefined, v6: object = {}) => {
      saved.set("bob@home.test", [key(4, "S4")]);
      postJSON.mockImplementation(async (url, body) => ({ results: body.addresses.flatMap((a): object[] =>
        url.endsWith("/check") ? [status(a, true)]
          : (body as { acceptsV6?: boolean }).acceptsV6 ? [{ ...answer(6, "S6"), address: a, ...v6 }]
            : v4 ? [{ ...answer(4, "S4"), address: a, ...v4 }] : []) }));
      return (await resolveHostedRecipients(["bob@home.test"], true, [])).results[0].publicKey;
    };

    it("asks whether the saved key is current, and uses the server's copy of it", async () => {
      expect(await send({})).toBe("server S4");
      expect(postJSON.mock.calls.slice(-1)[0]).toEqual(["/api/pgp/recipients/resolve", { addresses: ["bob@home.test"], sign: true, acceptsV6: false }]);
    });

    it("sends nothing to a key that is no longer theirs", async () => {
      await expect(send({ publicKey: "server NEW", fingerprint: "NEW" })).rejects.toThrow(/changed/);
    });

    it("sends nothing without an answer, or when a key isn't the one the answer names", async () => {
      await expect(send(undefined)).rejects.toThrow("Could not check");
      await expect(send({ publicKey: "server OTHER" })).rejects.toThrow("Could not check");
      await expect(send({}, { publicKey: "server OTHER" })).rejects.toThrow("Could not check");
    });
  });

  describe("with a saved copy of the server's own key", () => {
    const send = async (version: 4 | 6, ...keys: SavedKey[]) => {
      saved.set("bob@home.test", keys);
      postJSON.mockImplementation(async (url, body) => ({ results: body.addresses.map((a) => url.endsWith("/check") ? status(a, true)
        : { ...((body as { acceptsV6?: boolean }).acceptsV6 && version === 6 ? answer(6, "S6") : answer(4, "S4")), address: a }) }));
      return (await resolveHostedRecipients(["bob@home.test"], true, [])).results[0].publicKey;
    };

    it("uses the server's renewed copy when the confirmed one expired", async () => {
      expect(await send(4, key(4, "S4", { encrypts: false }))).toBe("server S4");
      expect(await send(6, key(4, "S4", { encrypts: false }))).toBe("server S4");
    });

    it("sends nothing when the saved copy revokes what the server's copy still offers", async () => {
      for (const revoked of [["S4"], ["S4-sub"]]) {
        const gone = { encrypts: false, revoked };
        await expect(send(4, key(4, "S4", gone))).rejects.toThrow(/was revoked/);
        await expect(send(6, key(4, "S4", gone))).rejects.toThrow(/was revoked/);
        // Only the owner can revoke, so it counts in a copy nobody confirmed too.
        await expect(send(4, key(4, "S4", { ...gone, confirmed: false }))).rejects.toThrow(/was revoked/);
      }
    });

    it("sends when the saved copy revokes only a subkey that the server's copy has replaced", async () => {
      expect(await send(4, key(4, "S4", { encrypts: false, revoked: ["S4-older"] }))).toBe("server S4");
    });

    it("sends nothing when the server's own copy isn't valid now", async () => {
      for (const bad of [{ encryptionAlgorithm: 0, encryptionKey: "" }, { expires: 1 }]) {
        found.set("server S4", bad);
        await expect(send(4, key(4, "S4"))).rejects.toThrow(/can't be used/);
        await expect(send(6, key(4, "S4"))).rejects.toThrow(/can't be used/);
      }
    });
  });

  it.each(["check", "resolve"])("treats a recipient missing from the %s answer as unknown, not as keyless", async (missing) => {
    postJSON.mockImplementation(async (url, { addresses }) => ({ results: url.endsWith(`/${missing}`) ? [] : addresses.map((a) => status(a, true)) }));
    await expect(resolveHostedRecipients(["bob@home.test"], true, [])).rejects.toThrow("Could not check");
  });

  it("says what to do past the daily limit, and answers for nobody", async () => {
    postJSON.mockRejectedValueOnce(new HttpError("request failed: 429", 429, { code: "key_lookup_limit" }));
    await expect(resolveHostedRecipients(["a@x.test"], true, [])).rejects.toThrow(KEY_LOOKUP_LIMIT);
    postJSON.mockRejectedValueOnce(new HttpError("request failed: 429", 429, { error: "slow down" }));
    await expect(resolveHostedRecipients(["a@x.test"], true, [])).rejects.toThrow("request failed: 429");
  });

  it("gives nobody on the person's own mail domain a readable copy, whatever the server says of them", async () => {
    for (const says of [{ hosted: false }, { hosted: true }, {}]) {
      postJSON.mockImplementation(async (url, { addresses }) => ({ results: addresses.map((a) => (url.endsWith("/check") ? { address: a, hasKey: false, ...says } : { ...none, address: a })) }));
      const { results } = await resolveHostedRecipients(["Ann <Ann@Home.test>", "out@far.test", "x@not-home.test", "x@sub.home.test", "x@home.test.far.test"], true, ["home.TEST"]);
      expect(results.map((r) => [r.usable, r.unreachable ?? false])).toEqual([[false, true], [false, false], [false, false], [false, false], [false, false]]);
    }
    // A key the person confirmed still encrypts.
    saved.set("ann@home.test", [key(4, "O4")]);
    postJSON.mockImplementation(async (_url, { addresses }) => ({ results: addresses.map((a) => status(a, false)) }));
    expect((await resolveHostedRecipients(["ann@home.test"], true, ["home.test"])).results[0]).toMatchObject({ usable: true, publicKey: "key O4" });
    // One that can't be used now asks no question whose answer would be readable.
    saved.set("ann@home.test", [key(4, "O4", { encrypts: false })]);
    expect((await resolveHostedRecipients(["ann@home.test"], true, ["home.test"])).results[0]).toEqual({ address: "ann@home.test", tier: "none", usable: false, unreachable: true });
  });

  it("fails when the server can't tell", async () => {
    postJSON.mockRejectedValue(new Error("503"));
    await expect(resolveHostedRecipients(["bob@home.test"], true, [])).rejects.toThrow("503");
  });
});
