// The unlocked mail key belongs to one account. When its session ends and
// another account signs in in the same tab, that account starts locked, and
// nothing it writes is made with the earlier account's key. Real key vault,
// PGP session and engine; only the server and the pages are stand-ins.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import * as openpgp from "openpgp";

// jsdom's Uint8Array is not the one TextEncoder and WebCrypto return, which openpgp refuses.
vi.hoisted(() => { globalThis.Uint8Array = new TextEncoder().encode("").constructor as Uint8ArrayConstructor; });
const compose = vi.hoisted(() => ({ current: null as null | ReturnType<typeof import("./hooks/useCompose").useCompose> }));
vi.mock("./hooks/useCompose", async (original) => {
  const real = await original<typeof import("./hooks/useCompose")>();
  return { ...real, useCompose: (...args: Parameters<typeof real.useCompose>) => (compose.current = real.useCompose(...args)) };
});
// The interop stand-in for the WebAssembly engine, which does not start under jsdom.
vi.mock("./lib/pgpEngine", async (original) => ({ ...(await original<object>()), pgpEngine: async () => (await import("./test/openpgpEngine")).openpgpEngine }));
vi.mock("./pages/EncryptionSetupPage", () => ({
  EncryptionSetupPage: ({ onRefresh }: { onRefresh: () => Promise<void> }) => <><p>Mailbox open</p><button type="button" onClick={() => void onRefresh()}>Check sign-in</button></>,
}));
vi.mock("./pages/LoginPage", async () => {
  const { Navigate } = await import("react-router");
  return {
    LoginPage: ({ auth, onAuthChanged }: { auth: { authenticated: boolean }; onAuthChanged: () => void }) =>
      auth.authenticated ? <Navigate to="/read" replace /> : <><p>Sign-in page</p><button type="button" onClick={onAuthChanged}>Sign in</button></>,
  };
});

type Person = { id: string; privateKey: string; bootstrap: Record<string, unknown> };
const people: Record<string, Person> = {};
async function person(id: string): Promise<Person> {
  if (people[id]) return people[id];
  const { wrapPrivateKey } = await import("./lib/keyVault");
  const { privateKey, publicKey } = await openpgp.generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ name: id, email: `${id}@example.com` }], format: "armored" });
  const fingerprint = (await openpgp.readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase();
  return (people[id] = {
    id, privateKey,
    bootstrap: {
      pgpRevision: 1, hasIdentity: true, protection: "client", fingerprint, publicKey, keySource: "generated", unlockRequired: true,
      wrappedPrivateKey: JSON.stringify(await wrapPrivateKey(privateKey, `${id}-password`)), signerKeys: [], suggestedUserIDs: [`${id}@example.com`], displayName: id,
    },
  });
}

const json = (status: number, body: unknown) => ({
  ok: status >= 200 && status < 300, status, headers: { get: () => "application/json" }, json: async () => body, text: async () => JSON.stringify(body),
}) as unknown as Response;
let me: string | null | 503 | 401;

beforeEach(async () => {
  vi.resetModules();
  await person("user-a");
  await person("user-b");
  me = "user-a";
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url === "/api/auth/me") {
      if (me === 503 || me === 401) return json(me, { error: "refused" });
      return json(200, me ? { authenticated: true, userId: me, username: me, role: "user", sessionMark: (me === "user-a" ? "a" : "b").repeat(32), encryptionSetup: { required: true } } : { authenticated: false });
    }
    if (url === "/api/pgp/bootstrap" && typeof me === "string") return json(200, people[me].bootstrap);
    if (url === "/api/mailboxes") return json(200, { mailboxes: [] });
    return json(200, {});
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
});

async function start() {
  const { App } = await import("./App");
  const session = await import("./lib/pgpSession");
  const client = await import("./lib/pgpClient");
  render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  await waitFor(() => expect(session.pgpCustody()).toBe("client"));
  return { session, client };
}
async function expire(how: null | 401 = null) {
  me = how;
  await userEvent.click(screen.getByRole("button", { name: "Check sign-in", hidden: true }));
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
}
async function signIn(id: string, session: typeof import("./lib/pgpSession")) {
  me = id;
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByText("Mailbox open")).toBeTruthy();
  await waitFor(() => expect(session.pgpSessionState().bootstrap?.fingerprint).toBe(people[id].bootstrap.fingerprint));
}
const opensWith = async (armored: string, id: string) =>
  openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: armored }), decryptionKeys: await openpgp.readPrivateKey({ armoredKey: people[id].privateKey }) })
    .then(() => true, () => false);

it.each([["a signed-out answer", null], ["a refusal", 401]] as const)("starts another account locked after %s, and encrypts nothing to the earlier account's key", async (_name, how) => {
  const { session, client } = await start();
  await act(() => session.unlockPGPSession("user-a-password"));
  expect(session.needsUnlock()).toBe(false);
  await expire(how);
  expect(session.pgpSessionState().unlocked).toBe(false);
  await signIn("user-b", session);
  const sealed = await client.sealToSelf("Bea's draft").catch(() => null);
  expect({ locked: session.needsUnlock(), sealedToA: sealed !== null && (await opensWith(sealed, "user-a")) }).toEqual({ locked: true, sealedToA: false });
}, 20000);

it("drops an unlock that finishes after another account signed in", async () => {
  const { session, client } = await start();
  let release = () => {};
  const real = crypto.subtle.decrypt.bind(crypto.subtle);
  const held = vi.spyOn(crypto.subtle, "decrypt").mockImplementationOnce(async (...args) => {
    const opened = await real(...(args as Parameters<typeof real>));
    await new Promise<void>((r) => (release = r));
    return opened;
  });
  const unlocking = session.unlockPGPSession("user-a-password").catch(() => "dropped");
  await waitFor(() => expect(held).toHaveBeenCalled());
  await expire();
  await signIn("user-b", session);
  await new Promise((r) => setTimeout(r, 50));
  await act(async () => { release(); await unlocking; });
  held.mockRestore();
  const sealed = await client.sealToSelf("Bea's draft").catch(() => null);
  expect({ locked: session.needsUnlock(), sealedToA: sealed !== null && (await opensWith(sealed, "user-a")) }).toEqual({ locked: true, sealedToA: false });
}, 20000);

it("clears the key again at another account's sign-in, whatever arrived in between", async () => {
  const { session } = await start();
  await expire();
  const { keySession } = await import("./lib/keyVault");
  const { privateContacts, setContactSession } = await import("./lib/contactBook");
  session.acceptCommittedPGPKey(people["user-a"].privateKey, { fingerprint: String(people["user-a"].bootstrap.fingerprint), pgpRevision: 1 });
  setContactSession({ scope: { issuer: "https://id.example.com", orgId: "o", userId: "user-a", clientId: "c" }, load: async () => null });
  const stillOpen = keySession();
  await signIn("user-b", session);
  expect(stillOpen).toThrow();
  expect(privateContacts()).toBe(false);
  expect(session.needsUnlock()).toBe(true);
}, 20000);

it("gives the same person their text back, and asks for the unlock again", async () => {
  const { session } = await start();
  await act(() => session.unlockPGPSession("user-a-password"));
  act(() => compose.current!.openComposeWindow());
  act(() => compose.current!.setComposeSubject("Ann's unsent draft"));
  await expire();
  expect(session.pgpSessionState().unlocked).toBe(false);
  await signIn("user-a", session);
  expect(screen.getByDisplayValue("Ann's unsent draft")).toBeTruthy();
  expect(session.needsUnlock()).toBe(true);
  await act(() => session.unlockPGPSession("user-a-password"));
  expect(session.needsUnlock()).toBe(false);
}, 20000);

it("locks the key when another tab signs out, on every page", async () => {
  const { session } = await start(); // not the export page: the key outlives it
  await act(() => session.unlockPGPSession("user-a-password"));
  const { keySession } = await import("./lib/keyVault");
  const heard = vi.spyOn(Storage.prototype, "setItem");
  (await import("./lib/exportProgress")).forgetProgress();
  const [key, newValue] = heard.mock.lastCall!;
  heard.mockRestore();
  const tell = (k: string) => act(() => void window.dispatchEvent(new StorageEvent("storage", { key: k, newValue }))); // as the browser tells the other tabs
  tell("kypost-theme");
  expect(session.needsUnlock()).toBe(false);
  const stillOpen = keySession();
  tell(key);
  expect(session.needsUnlock()).toBe(true);
  expect(stillOpen).toThrow();
}, 20000);

it("keeps the key through an outage, which says nothing about the session", async () => {
  const { session } = await start();
  await act(() => session.unlockPGPSession("user-a-password"));
  me = 503;
  await userEvent.click(screen.getByRole("button", { name: "Check sign-in", hidden: true }));
  expect(await screen.findByText(/temporarily unavailable/)).toBeTruthy();
  expect(session.needsUnlock()).toBe(false);
}, 20000);
