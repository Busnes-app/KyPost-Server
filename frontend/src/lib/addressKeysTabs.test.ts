// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";

const kek = crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveBits", "deriveKey"]);
const session = { scope: { orgId: "1a2b3c4d-0000-4000-8000-00000000000a", userId: "member-1" }, load: async () => ({ kek: await kek, key_version: 1 }) };
vi.mock("./contactBook", () => ({ hostedSession: () => session }));
vi.mock("../ky-ui/keyring.js", async (original) => {
  const real = await original<typeof import("../ky-ui/keyring.js")>();
  return { ...real, sealEnvelope: vi.fn(real.sealEnvelope) };
});

afterEach(() => vi.unstubAllGlobals());

const record = (address: string) => {
  const pair = (n: number) => ({ fingerprint: "A".repeat(n), subkey: "B".repeat(n) });
  return { version: "v1", address, secret: "C".repeat(64), v4: pair(40), v6: pair(64) };
};

/** A tab: modules of its own. The storage and the lock are the browser's. */
async function tab() {
  vi.resetModules();
  const { sealEnvelope } = await import("../ky-ui/keyring.js");
  const { learnAddressRecord } = await import("./addressKeys");
  await learnAddressRecord(null); // it has read what is kept
  return {
    learn: (address: string) => learnAddressRecord(record(address)),
    lastKept: () => {
      const sealed = vi.mocked(sealEnvelope).mock.lastCall![2] as Uint8Array;
      return (JSON.parse(new TextDecoder().decode(sealed)) as { address: string }[]).map((r) => r.address).sort();
    },
  };
}

it("keeps what two tabs learned at the same time", async () => {
  const kept = new Map<string, string>();
  vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v) });
  let last: Promise<unknown> = Promise.resolve();
  vi.stubGlobal("navigator", { locks: { request: (_: string, work: () => Promise<void>) => (last = last.then(work)) } });
  const a = await tab(), b = await tab();
  await Promise.all([a.learn("quiet.fox@example.test"), b.learn("brave.lynx@example.test")]);

  // A third tab starts from what the browser kept.
  const c = await tab();
  await c.learn("calm.owl@example.test");
  expect(c.lastKept()).toEqual(["brave.lynx@example.test", "calm.owl@example.test", "quiet.fox@example.test"]);
});
