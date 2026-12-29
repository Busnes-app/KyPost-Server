// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";
import type { PGPBootstrap } from "../api/pgp";
import { handoffTranscript, type CachedKek, type KeyringStore } from "../ky-ui/keyring.js";
import { loadBridge, wasmEngine } from "./pgpEngineWasm";
import { parseKeyring } from "./pgpKeyring";
import { clearPGPSession } from "./pgpSession";

const ISSUER = "https://id.example.test";
const SCOPE = { issuer: ISSUER, orgId: "1a2b3c4d-0000-4000-8000-00000000000a", userId: "member-1", clientId: "kypost-client" };
const REDIRECT = "https://mail.example.test/api/auth/oidc/callback";

// In-memory IndexedDB stand-in that outlives a simulated reload.
const seeds = new Map<string, { keyring_pk: string; seed: Uint8Array; expiresAt: number }>();
let kekRecord: CachedKek | undefined;
const memStore: KeyringStore = {
  putSeed: async (r) => { onSeed(); seeds.set(r.keyring_pk, r); },
  getSeed: async (pk) => seeds.get(pk),
  deleteSeed: async (pk) => void seeds.delete(pk),
  purgeSeeds: async (now) => { for (const [k, v] of seeds) if (v.expiresAt <= now) seeds.delete(k); },
  putKek: async (r) => void (kekRecord = r),
  getKek: async () => kekRecord,
  deleteKek: async () => void (kekRecord = undefined),
};
vi.mock("../ky-ui/keyring.js", async (original) => ({ ...(await original<object>()), openKeyringStore: () => memStore }));

// The engine's chunk fetch failing (offline, or an old tab after a deploy), as engineModule reports it.
const engine = vi.hoisted(() => ({ fails: false }));
vi.mock("./pgpEngine", async (original) => {
  const real = await original<typeof import("./pgpEngine")>();
  return { ...real, engineModule: () => (engine.fails ? Promise.reject(new real.PgpEngineLoadError()) : real.engineModule()) };
});

type Call = { path: string; body: Record<string, unknown> };
let calls: Call[];
let user: PGPBootstrap;
let binding: Record<string, unknown> | null;
let failPqc: boolean;
let failClient: boolean;
let onWrite: () => void;
let beforePqc: () => void;
let onLogin: () => void;
let onSeed: () => void;
let challenge: boolean;
let onConfirm: (signal?: AbortSignal) => void;
let refusal: Error | null;

// The person's confirmation, without its dialog: onConfirm runs while that is open.
vi.mock("../api/stepup", async (original) => ({
  ...(await original<object>()),
  withSSOStepUp: async (run: (h: Record<string, string>) => Promise<unknown>, _purpose?: string, scope?: { signal: AbortSignal }) => {
    try {
      return await run({});
    } catch (e) {
      if (!(e instanceof HttpError) || e.status !== 403) throw e;
      onConfirm(scope?.signal);
      return run({ "X-Kypost-Step-Up": "granted" });
    }
  },
}));

vi.mock("../api/client", async (original) => ({
  ...(await original<object>()),
  postJSON: vi.fn(async (path: string, body: Record<string, unknown>) => {
    calls.push({ path, body });
    if (path === "/api/auth/oidc/login") { onLogin(); return { authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=${body.keyring_pk}` }; }
    if (path === "/api/auth/sso/keyring-binding") {
      if (!binding) throw new HttpError("gone", 404, null);
      const b = binding;
      binding = null; // single use
      return b;
    }
    if (path === "/api/pgp/identity/client") {
      onWrite();
      if (challenge) { challenge = false; throw new HttpError("confirm", 403, { error: "sso_step_up_required", challenge: "c" }); }
      if (failClient) throw new Error("network");
      const info = await wasmEngine.inspect(body.publicKey as string);
      user = { ...user, hasIdentity: true, protection: "client", fingerprint: info.fingerprint, publicKey: body.publicKey as string, wrappedPrivateKey: body.wrapped as string, pgpRevision: 1 };
      return { fingerprint: info.fingerprint, publicKey: body.publicKey, pgpRevision: 1 };
    }
    throw new Error(`unexpected ${path}`);
  }),
}));
vi.mock("../api/pgp", async (original) => ({
  ...(await original<object>()),
  getPGPBootstrap: vi.fn(async () => {
    if (refusal) throw refusal;
    return user;
  }),
  upgradePGPToPQC: vi.fn(async (input: Record<string, unknown>) => {
    beforePqc();
    if (!(input.isCurrent as () => boolean)()) throw new Error("session changed"); // as the real one, right before it sends
    calls.push({ path: "/api/pgp/identity/pqc", body: input });
    if (failPqc) throw new Error("network");
    user = { ...user, publicKeyV6: (input.publicKeyV6 as string | undefined) ?? user.publicKeyV6, wrappedPrivateKey: input.wrapped as string, keyring: input.keyring as never, pgpRevision: 2 };
    return { ok: true, pgpRevision: 2 };
  }),
}));

const store = new Map<string, string>();
const loc = { origin: "https://mail.example.test", pathname: "/read", search: "", hash: "", replace: vi.fn() };

beforeEach(() => {
  vi.resetModules();
  calls = []; binding = null; failPqc = false; failClient = false; onWrite = () => {}; beforePqc = () => {}; onLogin = () => {}; onSeed = () => {}; challenge = false; onConfirm = () => {}; refusal = null; engine.fails = false;
  seeds.clear(); kekRecord = undefined; store.clear(); loc.hash = ""; loc.replace.mockClear();
  user = { hasIdentity: false, protection: "", fingerprint: "", keyId: "", publicKey: "", keySource: "", createdAt: "", wrappedPrivateKey: "", unlockRequired: false,
    canDecryptServerSide: false, migrationAvailable: false, signerKeys: [], suggestedUserIDs: ["member@example.test"], displayName: "Member", pgpRevision: 0 };
  vi.stubGlobal("location", loc);
  vi.stubGlobal("history", { state: null, replaceState: (_s: unknown, _t: string, url: string) => { loc.hash = url.includes("#") ? url.slice(url.indexOf("#")) : ""; } });
  vi.stubGlobal("sessionStorage", { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) });
});
afterEach(() => { clearPGPSession(); vi.unstubAllGlobals(); });

const WIPE = "kypost.signout-wipe";
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** Plays KyIdentity: seals `subkey` to the browser's key with the transcript the app will rebuild. */
async function handoff(opts: { subkey?: Uint8Array; khPk?: string; tamperCode?: boolean; omitFragment?: boolean } = {}) {
  const { startHostedSignIn } = await import("./hostedKeyring");
  await startHostedSignIn("/read#/settings/devices", ISSUER);
  const pk = String(calls[0].body.keyring_pk);
  const publicKey = Uint8Array.from(Buffer.from(pk, "base64url"));
  const subkey = opts.subkey ?? crypto.getRandomValues(new Uint8Array(32));
  const coordinates = { issuer: ISSUER, org_id: SCOPE.orgId, user_id: SCOPE.userId, client_id: SCOPE.clientId, redirect_uri: REDIRECT, code: "the-code", nonce: "the-nonce", keyring_pk: pk };
  const kh_rv = "11111111-2222-4333-8444-555555555555";
  const { info, aad } = handoffTranscript({ ...coordinates, handoff_expected: true } as never, { kh_kv: 1, kh_rv });
  const sealed = (await loadBridge()).xwingSeal({ publicKey, info, aad, plaintext: subkey }) as { enc: Uint8Array; ct: Uint8Array };
  const packet = Buffer.concat([Buffer.from([1]), sealed.enc, sealed.ct]);
  binding = { ...coordinates, code: opts.tamperCode ? "other-code" : "the-code", handoff_expected: true };
  loc.hash = opts.omitFragment ? "" : `#kh=${packet.toString("base64url")}&kh_pk=${encodeURIComponent(opts.khPk ?? "xwing:1")}&kh_kv=1&kh_rv=${kh_rv}`;
  const mod = await import("./hostedKeyring");
  mod.captureHandoffFragment();
  expect(loc.hash).toBe("");
  return { mod, subkey };
}

describe("hosted keyring", () => {
  it("opens, writes the v4/v6 pair under keyring/1, and reloads from the cached key with no KyIdentity call", async () => {
    const { mod, subkey } = await handoff();
    expect(calls[0].body).toMatchObject({ returnTo: "/read" }); // the hash waits in sessionStorage
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });

    const paths = calls.map((c) => c.path);
    expect(paths).toEqual(["/api/auth/oidc/login", "/api/auth/sso/keyring-binding", "/api/pgp/identity/client", "/api/pgp/identity/pqc"]);
    const pqc = calls[3].body as { wrapped: string; recoveryEnvelope: string; publicKeyV6: string };
    expect(calls[2].body.wrapped).toMatch(/^keyring\/1:/);
    expect(pqc.wrapped).toMatch(/^keyring\/1:/);
    expect(pqc.recoveryEnvelope).toMatch(/^keyring\/1:/);
    expect(pqc.publicKeyV6).toContain("BEGIN PGP PUBLIC KEY");
    expect(calls[2].body.source).toBe("generated");

    // §7.2: no raw subkey in any request, and the cached key is not extractable.
    const wire = JSON.stringify(calls);
    for (const form of [b64(subkey), Buffer.from(subkey).toString("base64url"), hex(subkey)]) expect(wire).not.toContain(form);
    expect(wire).not.toContain("#kh=");
    expect(kekRecord!.kek.extractable).toBe(false);
    expect([...store.values()].join()).not.toContain(Buffer.from(subkey).toString("base64url"));

    // The stored copies open to v4+v6 and fail under a wrong user or key version.
    const ring = await parseKeyring(await mod.openWrapped(SCOPE, kekRecord!, pqc.wrapped));
    expect(ring.activeKeys.map((k) => k.info.version).sort()).toEqual([4, 6]);
    // The secret for hidden addresses is there from the start, named, and in no list of mail keys.
    expect(ring.addressSecrets.map((k) => k.info.fingerprint)).toEqual([user.keyring!.addressSecret]);
    expect(ring.keys).toHaveLength(2);
    expect(await mod.openWrapped(SCOPE, kekRecord!, pqc.recoveryEnvelope, "mail-recovery")).toBe(await mod.openWrapped(SCOPE, kekRecord!, pqc.wrapped));
    await expect(mod.openWrapped({ ...SCOPE, userId: "someone-else" }, kekRecord!, pqc.wrapped)).rejects.toThrow();
    await expect(mod.openWrapped(SCOPE, { ...kekRecord!, key_version: 2 }, pqc.wrapped)).rejects.toThrow();
    await expect(mod.openWrapped(SCOPE, kekRecord!, pqc.recoveryEnvelope)).rejects.toThrow(); // purposes differ

    // Reload: nothing in the address bar, no pending flag, key cached.
    const before = calls.length;
    clearPGPSession();
    vi.resetModules();
    const again = await import("./hostedKeyring");
    await again.bringUpHostedKeyring(SCOPE);
    expect(again.keyringStatus()).toEqual({ status: "ready" });
    expect(calls.length).toBe(before);
    const vault = await import("./keyVault");
    const reopened = await parseKeyring(vault.requireUnlockedKeyMaterial());
    expect(reopened.activeKeys.map((k) => k.info.version).sort()).toEqual([4, 6]);
    expect((await import("./pgpSession")).pgpSessionState().unlocked).toBe(true);
  });

  it("never adds the address secret to an existing account by itself, and adds it once when asked", async () => {
    const { mod } = await handoff();
    await mod.bringUpHostedKeyring(SCOPE);
    // As an earlier version, or a phone app, left it.
    const full = JSON.parse(await mod.openWrapped(SCOPE, kekRecord!, user.wrappedPrivateKey)) as { keys: { fingerprint: string }[]; keyFingerprints: string[] };
    const secret = user.keyring!.addressSecret!;
    const without = JSON.stringify({ ...full, keys: full.keys.filter((k) => k.fingerprint !== secret), keyFingerprints: full.keyFingerprints.filter((f) => f !== secret) });
    const old = await parseKeyring(without);
    if (old.kind !== "keyring") throw new Error("ring required");
    user = { ...user, wrappedPrivateKey: await mod.sealWrapped(SCOPE, kekRecord!, without), keyring: old.metadata };
    calls = [];
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });
    expect(calls).toEqual([]);

    failPqc = true;
    await expect(mod.addHostedAddressSecret(SCOPE)).rejects.toThrow("network");
    expect(user.keyring!.addressSecret).toBeUndefined();
    failPqc = false;
    calls = [];
    await mod.addHostedAddressSecret(SCOPE);
    expect(calls).toHaveLength(1);
    expect(calls[0].body.publicKeyV6).toBeUndefined();
    const ring = await parseKeyring(await mod.openWrapped(SCOPE, kekRecord!, user.wrappedPrivateKey));
    expect(ring.keys.map((k) => k.armored)).toEqual(old.keys.map((k) => k.armored));
    expect(ring.addressSecrets.map((k) => k.info.fingerprint)).toEqual([user.keyring!.addressSecret]);
    expect(await mod.openWrapped(SCOPE, kekRecord!, calls[0].body.recoveryEnvelope as string, "mail-recovery")).toBe(await mod.openWrapped(SCOPE, kekRecord!, user.wrappedPrivateKey));
    // A second tab finds it done.
    await mod.addHostedAddressSecret(SCOPE);
    expect(calls).toHaveLength(1);
  });

  it("keeps the first browser's secret when two set the account up at once", async () => {
    const { mod } = await handoff();
    await mod.bringUpHostedKeyring(SCOPE);
    const winner = user;
    const { upgradePGPToPQC } = await import("../api/pgp");
    // This browser still sees the account without its v6 certificate; its write comes second.
    const v4Only = { ...user, publicKeyV6: undefined, keyring: undefined, pgpRevision: 1, wrappedPrivateKey: calls[2].body.wrapped as string };
    user = v4Only;
    vi.mocked(upgradePGPToPQC).mockImplementationOnce(async () => { user = winner; throw new HttpError("revision changed", 409, null); });
    await mod.ensureMailKey(SCOPE, kekRecord!).catch(() => undefined);
    expect(user).toBe(winner);
    await mod.ensureMailKey(SCOPE, kekRecord!);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });
    const { requireUnlockedKeyMaterial } = await import("./keyVault");
    expect((await parseKeyring(requireUnlockedKeyMaterial())).addressSecrets[0].info.fingerprint).toBe(winner.keyring!.addressSecret);
  });

  it("keeps the key handed over for an export in the page's memory only, and sets nothing up", async () => {
    const { mod } = await handoff();
    expect(await mod.bringUpExportKey(SCOPE)).toBe(true);
    expect(mod.hasPresentExportKey()).toBe(true);
    expect(kekRecord).toBeUndefined();
    expect(seeds.size).toBe(0);
    expect(calls.map((c) => c.path)).toEqual(["/api/auth/oidc/login", "/api/auth/sso/keyring-binding"]);
    // Dropped once access has ended, and gone with the page.
    mod.dropExportKey();
    expect(await mod.bringUpExportKey(SCOPE)).toBe(false);
    expect(mod.hasPresentExportKey()).toBe(false);
  }, 30_000);

  it("drops the key of an export at a sign-out and with the page, also one still being claimed", async () => {
    const heard = new Map<string, () => void>();
    vi.stubGlobal("addEventListener", (type: string, listener: () => void) => heard.set(type, listener));
    for (const drop of [(mod: typeof import("./hostedKeyring")) => mod.wipeForSignOut(), () => heard.get("pagehide")!()]) {
      calls = [];
      const { mod } = await handoff();
      expect(await mod.bringUpExportKey(SCOPE)).toBe(true);
      await drop(mod);
      expect(mod.hasPresentExportKey()).toBe(false);
      calls = [];
      const { mod: next } = await handoff();
      const claiming = next.bringUpExportKey(SCOPE);
      await drop(next);
      expect(await claiming).toBe(false);
    }
  }, 30_000);

  it("leaves a key from before in this browser, whatever an export's sign-in brings", async () => {
    const kept = { scope: [SCOPE.issuer, SCOPE.orgId, SCOPE.userId, SCOPE.clientId], keyring_version: "1", key_version: 1, cachedAt: 1,
      kek: await crypto.subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveKey", "deriveBits"]) } as CachedKek;
    kekRecord = kept;
    const { mod } = await handoff();
    expect(await mod.bringUpExportKey(SCOPE)).toBe(true);
    expect(mod.hasPresentExportKey()).toBe(true);
    mod.dropExportKey();
    expect(kekRecord).toBe(kept);
    calls = [];
    const again = await handoff({ tamperCode: true });
    expect(await again.mod.bringUpExportKey(SCOPE)).toBe(true);
    expect(again.mod.hasPresentExportKey()).toBe(false);
    expect(kekRecord).toBe(kept);
  }, 30_000);

  it("opens the mail key for an export with the key in memory, or one this browser had", async () => {
    const { mod, subkey } = await handoff();
    await mod.bringUpHostedKeyring(SCOPE);
    const { wrapped } = calls[3].body as { wrapped: string };
    // The account's present key is another one: the older key still opens it.
    calls = [];
    const later = (await handoff()).mod;
    expect(await later.bringUpExportKey(SCOPE)).toBe(true);
    const ring = await later.openExportRing(SCOPE, wrapped);
    expect(ring!.keys).toHaveLength(2);
    expect(ring!.addressSecrets).toHaveLength(1);
    kekRecord = undefined;
    expect(await later.openExportRing(SCOPE, wrapped)).toBeNull();
    // On a borrowed computer only the key in memory does, until it is dropped.
    calls = [];
    const borrowed = (await handoff({ subkey })).mod;
    expect(await borrowed.bringUpExportKey(SCOPE)).toBe(true);
    expect(await borrowed.openExportRing(SCOPE, wrapped)).toEqual(ring);
    // A key of a private address that is being calculated right then isn't given out either.
    const stillOpen = (await import("./keyVault")).keySession();
    borrowed.dropExportKey();
    expect(stillOpen).toThrow();
    expect(await borrowed.openExportRing(SCOPE, wrapped)).toBeNull();
    expect(kekRecord).toBeUndefined();
  }, 60_000);

  it("says why a sign-in for the key could not start", async () => {
    const mod = await import("./hostedKeyring");
    const { KeyringError } = await import("../ky-ui/keyring.js");
    const { PgpEngineLoadError } = await import("./pgpEngine");
    for (const e of [new KeyringError("storage_unavailable"), new DOMException("no", "SecurityError")]) expect(mod.signInFailure(e)).toMatch(/Allow site storage/);
    expect(mod.signInFailure(new PgpEngineLoadError())).toMatch(/engine could not load/);
    for (const e of [new TypeError("Failed to fetch"), new HttpError("no", 503, null)]) expect(mod.signInFailure(e)).toMatch(/Check your connection/);
  });

  it("stops on the engine's own message, claiming and saving nothing, when the engine cannot load; a later try finishes", async () => {
    const { mod } = await handoff();
    engine.fails = true;
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "retry", message: "The encryption engine could not load. Check your connection and reload the page." });
    // Nothing spent or half-written: no binding claimed, the seed kept, no key cached or sent.
    expect(calls.map((c) => c.path)).toEqual(["/api/auth/oidc/login"]);
    expect(seeds.size).toBe(1);
    expect(kekRecord).toBeUndefined();
    expect(loc.replace).toHaveBeenCalledTimes(1); // the sign-in only, no restart

    engine.fails = false;
    await mod.retryHostedSetup(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });
    expect(calls.map((c) => c.path)).toEqual(["/api/auth/oidc/login", "/api/auth/sso/keyring-binding", "/api/pgp/identity/client", "/api/pgp/identity/pqc"]);
  });

  it("goes straight to the retry screen after a failure between the two writes, with no restart", async () => {
    const { mod } = await handoff();
    failPqc = true;
    await mod.bringUpHostedKeyring(SCOPE);
    expect(user.hasIdentity && !user.publicKeyV6).toBe(true);
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
    expect(loc.replace).toHaveBeenCalledTimes(1); // the sign-in only
    // The retry screen runs step 2 alone, and finishes.
    failPqc = false;
    await mod.retryHostedSetup(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });
    expect(user.publicKeyV6).toBeTruthy();
    expect(calls.filter((c) => c.path === "/api/pgp/identity/client")).toHaveLength(1);
  });

  // A mailbox still being set up, and the server's answers from then on.
  function pendingMailbox() { refusal = new HttpError("not ready", 503, { code: "mailbox_pending" }); }
  function readyMailbox() { refusal = null; user = { ...user, suggestedUserIDs: ["member@example.test"], mailbox: "ready" }; }
  const waiting = { status: "checking", waiting: true };
  const settle = () => new Promise((r) => setImmediate(r));
  const timers = () => vi.useFakeTimers({ toFake: ["setTimeout", "Date"] });
  // The clock moves in the page's own steps, so that every answer is taken.
  async function pass(ms: number) {
    for (let t = 0; t < ms; t += 1000) { await vi.advanceTimersByTimeAsync(1000); await settle(); }
  }

  it("waits for a mailbox still being set up and goes on by itself", async () => {
    const { mod } = await handoff();
    pendingMailbox();
    timers();
    try {
      const run = mod.bringUpHostedKeyring(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      await pass(30_000); // longer than for any other missing address
      expect(mod.keyringStatus()).toEqual(waiting);
      readyMailbox();
      await pass(3000);
      vi.useRealTimers();
      await run;
      expect(mod.keyringStatus()).toEqual({ status: "ready" });
      expect(loc.replace).toHaveBeenCalledTimes(1); // the sign-in only
    } finally { vi.useRealTimers(); }
  });

  it("signs in again after a long wait instead of asking for a confirmation", async () => {
    const { mod } = await handoff();
    pendingMailbox();
    timers();
    try {
      const run = mod.bringUpHostedKeyring(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      await pass(200_000);
      expect(mod.keyringStatus()).toEqual(waiting);
      expect(loc.replace).toHaveBeenCalledTimes(1);
      readyMailbox();
      await pass(11_000);
      vi.useRealTimers();
      await run;
      expect(loc.replace).toHaveBeenCalledTimes(2);
      expect(calls.some((c) => c.path === "/api/pgp/identity/client")).toBe(false);
    } finally { vi.useRealTimers(); }
  });

  it("waits again after a reload, any number of times, and only then restarts the sign-in", async () => {
    const first = await handoff();
    await first.mod.bringUpHostedKeyring(SCOPE);
    user = { ...user, hasIdentity: false, publicKeyV6: undefined, wrappedPrivateKey: "" };
    loc.replace.mockClear();
    pendingMailbox();
    timers();
    try {
      for (let reload = 0; reload < 3; reload++) {
        vi.resetModules();
        const mod = await import("./hostedKeyring");
        void mod.bringUpHostedKeyring(SCOPE);
        await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
        await pass(5000);
        expect(loc.replace).not.toHaveBeenCalled();
        if (reload === 2) break;
        // The page that was left asks no more, and the browser keeps its key.
        const kept = kekRecord;
        await mod.forgetHostedKeyring();
        kekRecord = kept;
      }
      readyMailbox();
      await pass(3000);
      vi.useRealTimers();
      await vi.waitFor(() => expect(loc.replace).toHaveBeenCalledTimes(1));
    } finally { vi.useRealTimers(); }
  });

  it.each([
    ["the server stops answering", 15_000, () => { refusal = new Error("network"); }],
    ["the mailbox never gets ready", 620_000, () => {}],
  ])("stops waiting when %s, and goes on from the retry button", async (_name, ms, change) => {
    const { mod } = await handoff();
    pendingMailbox();
    timers();
    try {
      const run = mod.bringUpHostedKeyring(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      change();
      await pass(ms);
      await run;
      expect(mod.keyringStatus()).toEqual({ status: "retry", message: "Your mailbox is not ready yet. Try again in a few minutes." });
      expect(loc.replace).toHaveBeenCalledTimes(1); // no second sign-in
      pendingMailbox();
      const again = mod.retryHostedSetup(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      readyMailbox();
      await pass(3000);
      vi.useRealTimers();
      await again;
      expect(loc.replace).toHaveBeenCalledTimes(2); // the write needs a new sign-in
    } finally { vi.useRealTimers(); }
  });

  it("stops waiting at a sign-out", async () => {
    const { mod } = await handoff();
    pendingMailbox();
    timers();
    try {
      const run = mod.bringUpHostedKeyring(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      await mod.forgetHostedKeyring();
      readyMailbox();
      await pass(3000);
      vi.useRealTimers();
      await run;
      expect(mod.keyringStatus()).toEqual({ status: "checking" });
      expect(calls.some((c) => c.path === "/api/pgp/identity/client")).toBe(false);
      expect(loc.replace).toHaveBeenCalledTimes(1);
    } finally { vi.useRealTimers(); }
  });

  it("stops as soon as a sign-out begins, and goes on if the person comes back", async () => {
    const { mod } = await handoff();
    pendingMailbox();
    timers();
    try {
      const run = mod.bringUpHostedKeyring(SCOPE);
      await vi.waitFor(() => expect(mod.keyringStatus()).toEqual(waiting));
      mod.stopHostedSetup();
      readyMailbox();
      await pass(3000);
      vi.useRealTimers();
      await run;
      expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
      expect(calls.some((c) => c.path === "/api/pgp/identity/client")).toBe(false);
      expect(loc.replace).toHaveBeenCalledTimes(1);
      await mod.retryHostedSetup(SCOPE); // the key it had is still there
      expect(mod.keyringStatus()).toEqual({ status: "ready" });
    } finally { vi.useRealTimers(); }
  });

  it("starts no new sign-in when a write fails after a sign-out began", async () => {
    const { mod } = await handoff();
    failClient = true;
    onWrite = mod.stopHostedSetup;
    await mod.bringUpHostedKeyring(SCOPE);
    expect(loc.replace).toHaveBeenCalledTimes(1);
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
  });

  it("doesn't leave for a new sign-in when a sign-out begins while that starts", async () => {
    const { mod } = await handoff();
    failClient = true;
    let logins = 0;
    onLogin = () => { if (++logins) mod.stopHostedSetup(); };
    await mod.bringUpHostedKeyring(SCOPE);
    expect(logins).toBe(1);
    expect(loc.replace).toHaveBeenCalledTimes(1); // the handoff's own
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
  });

  it("starts no sign-in, and keeps no seed, when a sign-out begins while its key is stored", async () => {
    const { mod } = await handoff();
    failClient = true;
    onSeed = mod.stopHostedSetup;
    calls = [];
    await mod.bringUpHostedKeyring(SCOPE);
    expect(calls.map((c) => c.path)).toEqual(["/api/auth/sso/keyring-binding", "/api/pgp/identity/client"]);
    expect(seeds.size).toBe(0);
    expect(store.get("kypost-keyring-restarted")).toBeUndefined(); // the one new sign-in is still there to use
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
  });

  it("writes no key when a sign-out begins while the confirmation is open", async () => {
    const { mod } = await handoff();
    failClient = true;
    onWrite = mod.stopHostedSetup;
    await mod.bringUpHostedKeyring(SCOPE); // leaves the first key owed
    failClient = false;
    onWrite = () => {};
    challenge = true;
    let closed: boolean | undefined;
    onConfirm = (signal) => { mod.stopHostedSetup(); closed = signal?.aborted; };
    calls = [];
    await mod.retryHostedSetup(SCOPE);
    expect(calls.map((c) => c.path)).toEqual(["/api/pgp/identity/client"]); // only the refused one
    expect(user.hasIdentity).toBe(false);
    expect(closed).toBe(true);
    challenge = true;
    onConfirm = () => {};
    await mod.retryHostedSetup(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "ready" });
  });

  it("writes no second key when a sign-out begins during the set-up", async () => {
    for (const when of ["first write", "second write"]) {
      calls = [];
      user = { ...user, hasIdentity: false, publicKeyV6: undefined, wrappedPrivateKey: "", pgpRevision: 0 };
      const { mod } = await handoff();
      if (when === "first write") onWrite = mod.stopHostedSetup;
      else { onWrite = () => {}; beforePqc = mod.stopHostedSetup; }
      const starts = loc.replace.mock.calls.length;
      await mod.bringUpHostedKeyring(SCOPE);
      expect(calls.filter((c) => c.path.startsWith("/api/pgp/")).map((c) => c.path), when).toEqual(["/api/pgp/identity/client"]);
      expect(loc.replace, when).toHaveBeenCalledTimes(starts);
      expect(mod.keyringStatus(), when).toMatchObject({ status: "retry" });
      beforePqc = () => {};
      await mod.retryHostedSetup(SCOPE); // back without a sign-out: what is owed is written
      expect(mod.keyringStatus(), when).toEqual({ status: "ready" });
      user = { ...user, keyring: { ...user.keyring!, addressSecret: undefined } };
      calls = [];
      beforePqc = mod.stopHostedSetup;
      await expect(mod.addHostedAddressSecret(SCOPE), when).rejects.toThrow();
      expect(calls, when).toEqual([]);
      vi.resetModules();
    }
  });

  it("restarts sign-in once when the first write itself fails, then stops on the retry screen", async () => {
    const { mod } = await handoff();
    failClient = true;
    await mod.bringUpHostedKeyring(SCOPE);
    expect(loc.replace).toHaveBeenCalledTimes(2); // the sign-in, then the restart
    const { mod: again } = await handoff();
    await again.bringUpHostedKeyring(SCOPE);
    expect(again.keyringStatus()).toMatchObject({ status: "retry" });
  });

  it("lands on the retry screen, not a stuck check, when the restart itself fails", async () => {
    const { mod } = await handoff();
    failClient = true;
    loc.replace.mockImplementationOnce(() => {
      throw new Error("navigation blocked");
    });
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
  });

  it("shows the retry screen, and writes nothing, on a cached-key reload with v4 and no v6", async () => {
    const { mod } = await handoff();
    failPqc = true;
    await mod.bringUpHostedKeyring(SCOPE);
    failPqc = false;
    calls.length = 0;
    clearPGPSession();
    vi.resetModules();
    const again = await import("./hostedKeyring");
    await again.bringUpHostedKeyring(SCOPE);
    expect(again.keyringStatus()).toMatchObject({ status: "retry", message: "Finish email encryption setup." });
    expect(calls).toEqual([]);
  });

  it.each([
    ["continued without key", { omitFragment: true }, "continued_without_key"],
    ["downgrade", { khPk: "xwing:2" }, "downgrade_refused"],
    ["tampered coordinate", { tamperCode: true }, "decrypt_failed"],
  ])("stays locked and writes nothing: %s", async (_name, opts, code) => {
    const { mod } = await handoff(opts);
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "locked", code });
    expect(calls.some((c) => c.path.startsWith("/api/pgp/"))).toBe(false);
    expect(kekRecord).toBeUndefined();
    expect(seeds.size).toBe(0);
  });

  it("refuses a replayed binding and an expired seed", async () => {
    const { mod } = await handoff();
    binding = null; // already claimed
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "locked", code: "binding_expired" });
    expect(kekRecord).toBeUndefined();
    expect(seeds.size).toBe(0);
    expect(calls.some((c) => c.path.startsWith("/api/pgp/"))).toBe(false);
  });

  it("never writes a first key from a cached key alone: it restarts sign-in once, then stops", async () => {
    const { mod } = await handoff({ omitFragment: true });
    // A key cached from an earlier sign-in, but nothing on the server and no delivered handoff.
    kekRecord = { scope: [SCOPE.issuer, SCOPE.orgId, SCOPE.userId, SCOPE.clientId], keyring_version: "k", key_version: 1,
      kek: await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveKey", "deriveBits"]), cachedAt: 1 };
    binding = null;
    calls.length = 0;
    store.delete("kypost-keyring-pending");
    await mod.bringUpHostedKeyring(SCOPE);
    expect(calls.some((c) => c.path.startsWith("/api/pgp/"))).toBe(false);
    expect(calls.map((c) => c.path)).toEqual(["/api/auth/oidc/login"]); // the one restart
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toMatchObject({ status: "retry" });
    expect(calls.some((c) => c.path.startsWith("/api/pgp/"))).toBe(false);
  });

  it("shows the locked screen, never a passphrase, for a key it did not wrap", async () => {
    const { mod } = await handoff();
    user = { ...user, hasIdentity: true, protection: "client", fingerprint: "F", wrappedPrivateKey: '{"v":2,"kdf":"PBKDF2-SHA256"}', pgpRevision: 1 };
    await mod.bringUpHostedKeyring(SCOPE);
    expect(mod.keyringStatus()).toEqual({ status: "locked", code: "decrypt_failed" });
    expect((await import("./keyVault")).isUnlocked()).toBe(false);
  });

  it("binds the X-Wing packet to its AAD in the shared WASM", async () => {
    const bridge = await loadBridge();
    const pair = bridge.xwingGenerate({}) as { seed: Uint8Array; publicKey: Uint8Array };
    const info = new TextEncoder().encode("info");
    const sealed = bridge.xwingSeal({ publicKey: pair.publicKey, info, aad: new TextEncoder().encode("one"), plaintext: new Uint8Array(32).fill(7) }) as { enc: Uint8Array; ct: Uint8Array };
    const open = (aad: string) => bridge.xwingOpen({ seed: new Uint8Array(pair.seed), info, aad: new TextEncoder().encode(aad), enc: sealed.enc, ct: sealed.ct });
    expect(open("two").error).toBeTruthy();
    expect((open("one").plaintext as Uint8Array)[0]).toBe(7);
  });

  it("forgets the key on sign-out", async () => {
    const { mod } = await handoff();
    await mod.bringUpHostedKeyring(SCOPE);
    expect(kekRecord).toBeDefined();
    await mod.forgetHostedKeyring();
    expect(kekRecord).toBeUndefined();
  });

  it("wipes the key and every held sign-in seed on sign-out, slow or not, before it returns", async () => {
    const { startHostedSignIn, wipeForSignOut } = await import("./hostedKeyring");
    await startHostedSignIn("/read", ISSUER);
    expect(seeds.size).toBe(1);
    kekRecord = {} as CachedKek;
    let release = () => {};
    const slow = vi.spyOn(memStore, "deleteKek").mockImplementationOnce(() => new Promise<void>((r) => (release = () => r(void (kekRecord = undefined)))));
    let done = false;
    const wiping = wipeForSignOut().then(() => (done = true));
    await new Promise((r) => setTimeout(r, 20));
    expect(done).toBe(false); // waits for the slow wipe
    release();
    await wiping;
    expect(kekRecord).toBeUndefined();
    expect(seeds.size).toBe(0);
    expect(store.get(WIPE)).toBeUndefined(); // done: nothing left to retry
    slow.mockRestore();
  });

  it("moves on after the limit when the wipe never ends, and the next signed-out page wipes what existed at sign-out only", async () => {
    vi.useFakeTimers();
    try {
      const { wipeForSignOut, finishSignOutWipe, SIGN_OUT_WIPE_LIMIT_MS } = await import("./hostedKeyring");
      const { SEED_TTL_MS } = await import("../ky-ui/keyring.js");
      const signOutAt = Date.now();
      seeds.set("held", { keyring_pk: "held", seed: new Uint8Array(32), expiresAt: signOutAt - 1000 + SEED_TTL_MS });
      kekRecord = {} as CachedKek;
      const stuck = vi.spyOn(memStore, "purgeSeeds").mockImplementationOnce(() => new Promise<void>(() => {}));
      let done = false;
      const wiping = wipeForSignOut().then(() => (done = true));
      await vi.advanceTimersByTimeAsync(SIGN_OUT_WIPE_LIMIT_MS - 1);
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await wiping;
      expect(seeds.has("held")).toBe(true);
      expect(store.get(WIPE)).toBe(String(signOutAt));
      stuck.mockRestore();

      // Another tab starts a sign-in after the sign-out: its seed must stay.
      await vi.advanceTimersByTimeAsync(1000);
      seeds.set("later", { keyring_pk: "later", seed: new Uint8Array(32), expiresAt: Date.now() + SEED_TTL_MS });
      kekRecord = {} as CachedKek;
      await finishSignOutWipe();
      expect([...seeds.keys()]).toEqual(["later"]);
      expect(kekRecord).toBeUndefined();
      expect(store.get(WIPE)).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps a failed sign-out wipe marked, and the next signed-out page finishes it; with nothing marked it wipes nothing", async () => {
    const { wipeForSignOut, finishSignOutWipe } = await import("./hostedKeyring");
    kekRecord = {} as CachedKek;
    const failing = vi.spyOn(memStore, "deleteKek").mockRejectedValueOnce(new Error("IndexedDB failed"));
    await wipeForSignOut();
    expect(kekRecord).toBeDefined();
    expect(store.get(WIPE)).toBeTruthy();
    failing.mockRestore();
    await finishSignOutWipe();
    expect(kekRecord).toBeUndefined();
    expect(store.get(WIPE)).toBeUndefined();

    kekRecord = {} as CachedKek;
    seeds.set("in-flight", { keyring_pk: "in-flight", seed: new Uint8Array(32), expiresAt: 1 });
    await finishSignOutWipe();
    expect(kekRecord).toBeDefined();
    expect(seeds.has("in-flight")).toBe(true);
  });

  it("sweeps only expired seeds at start, so a sign-in in flight still completes, and creates no database to do it", async () => {
    const databases = vi.fn(async () => [{ name: "ky-kypost-keyring", version: 1 }]);
    vi.stubGlobal("indexedDB", { databases });
    const old = { keyring_pk: "abandoned", seed: new Uint8Array(32).fill(7), expiresAt: Date.now() - 1 };
    const { mod } = await handoff();
    // Left by an abandoned sign-in after this one began (starting one sweeps them too).
    seeds.set(old.keyring_pk, old);
    await mod.sweepExpiredSeeds();
    expect([...seeds.keys()]).toEqual([String(calls[0].body.keyring_pk)]);
    await mod.bringUpHostedKeyring(SCOPE);
    expect(kekRecord).toBeDefined();
    expect(mod.keyringStatus()).toEqual({ status: "ready" });

    // No keyring database in this browser: nothing is opened, so nothing is created.
    databases.mockResolvedValueOnce([]);
    seeds.set(old.keyring_pk, old);
    await mod.sweepExpiredSeeds();
    expect(seeds.has("abandoned")).toBe(true);
  });

  it("aborts a sign-in whose authorize URL names another origin or key", async () => {
    const { postJSON } = await import("../api/client");
    const { startHostedSignIn } = await import("./hostedKeyring");
    vi.mocked(postJSON).mockResolvedValueOnce({ authorizeUrl: "https://evil.example.test/oauth/authorize?keyring_pk=x" });
    await expect(startHostedSignIn("/read", ISSUER)).rejects.toMatchObject({ code: "invalid_authorize_url" });
    vi.mocked(postJSON).mockResolvedValueOnce({ authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=other` });
    await expect(startHostedSignIn("/read", ISSUER)).rejects.toMatchObject({ code: "invalid_authorize_url" });
    expect(loc.replace).not.toHaveBeenCalled();
    await expect(startHostedSignIn("https://evil.example.test/", ISSUER)).rejects.toMatchObject({ code: "invalid_return_to" });
  });
});
