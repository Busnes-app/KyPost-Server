// Signing out is done only when the server confirms it (a 2xx, or a 401 that
// /api/auth/me confirms). The tab closes its mail and key at once; any other
// outcome leaves the session possibly live, so it wipes nothing shared and
// never says signed out, and a flag cookie holding the session's mark makes a
// reload, or another tab, finish that sign-out and nothing else.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

const { wipeSeedByScan, forgetHostedKeyring, clearPGPSession, clearDraftSnapshot } = vi.hoisted(() => ({
  wipeSeedByScan: vi.fn(async () => {}),
  forgetHostedKeyring: vi.fn(async () => {}),
  clearPGPSession: vi.fn(),
  clearDraftSnapshot: vi.fn(),
}));
vi.mock("./app/draftAutosave", async (original) => ({ ...(await original<object>()), clearDraftSnapshot }));
vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession,
  isClientProtected: () => false,
  isUnlocked: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  accountAddress: () => "",
}));
vi.mock("./lib/hostedKeyring", async (original) => ({ ...(await original<object>()), wipeSeedByScan, forgetHostedKeyring }));
vi.mock("./pages/EncryptionSetupPage", () => ({ EncryptionSetupPage: () => <p>Mailbox open</p> }));
// Like the real page, it sends a signed-in visitor on to the mail.
vi.mock("./pages/LoginPage", async () => {
  const { Navigate } = await import("react-router");
  return { LoginPage: ({ auth }: { auth: { authenticated: boolean } }) => auth.authenticated ? <Navigate to="/read" replace /> : <p>Sign-in page</p> };
});

const json = (status: number, body: unknown) => ({
  ok: status >= 200 && status < 300, status, headers: { get: () => "application/json" },
  json: async () => body, text: async () => JSON.stringify(body),
}) as unknown as Response;

type Call = { url: string; headers: Record<string, string> };
const markA = "a".repeat(32);
const markA2 = "c".repeat(32); // the same person, signed in again
const asA = { authenticated: true, userId: "user-a", username: "ann", role: "user", sessionMark: markA, encryptionSetup: { required: true } };
const asB = { authenticated: true, userId: "user-b", username: "bea", role: "user", sessionMark: "b".repeat(32), encryptionSetup: { required: true } };
let me: Record<string, unknown> | "down" | 403;
let logout: (headers: Record<string, string>) => Response | "down" | "never";
let calls: Call[];

beforeEach(() => {
  vi.resetModules(); // the client's binding is module state; each test starts a fresh tab
  me = asA;
  logout = () => json(200, { ok: true });
  calls = [];
  wipeSeedByScan.mockClear();
  forgetHostedKeyring.mockClear();
  clearPGPSession.mockClear();
  clearDraftSnapshot.mockClear();
  document.cookie = "csrf_token=csrf; Path=/";
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({ url, headers });
    if (url === "/api/auth/me") {
      if (me === "down") throw new TypeError("Failed to fetch");
      if (me === 403) return json(403, { error: "blocked by a proxy" });
      return json(200, me);
    }
    if (url === "/api/auth/logout") {
      const answer = logout(headers);
      if (answer === "down") throw new TypeError("Failed to fetch");
      if (answer === "never") return new Promise<Response>(() => {});
      return answer;
    }
    if (me === "down" || me === 403) throw new TypeError("Failed to fetch");
    // Like the server: /api/auth/csrf reads the session and checks no account header.
    if (url === "/api/auth/csrf") return json(200, { csrfToken: "csrf" });
    if (headers["X-KyPost-User"] && headers["X-KyPost-User"] !== me.userId) return json(409, { error: "another account", sessionChanged: true });
    if (url === "/api/mailboxes") return json(200, { mailboxes: [] });
    return json(200, {});
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
  document.cookie = "kypost_signout=; Path=/; Max-Age=0";
  document.cookie = "csrf_token=; Path=/; Max-Age=0";
});

async function renderApp() {
  const { App } = await import("./App");
  render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
}

const flag = () => /(?:^|; )kypost_signout=([0-9a-f]+)/.exec(document.cookie)?.[1] ?? "";
const signOut = async () => userEvent.click((await screen.findAllByRole("button", { name: "Sign out", hidden: true }, { timeout: 5000 }))[0]);
const logoutCalls = () => calls.filter((c) => c.url === "/api/auth/logout");
const nothingSharedWiped = () => {
  expect(wipeSeedByScan).not.toHaveBeenCalled();
  expect(forgetHostedKeyring).not.toHaveBeenCalled();
  expect(clearDraftSnapshot).not.toHaveBeenCalled();
};

for (const [name, failure] of [["a 503", () => json(503, { error: "unavailable" })], ["no answer", () => "down" as const]] as const) {
  it(`says "Not signed out yet" on ${name}, wipes nothing shared, and finishes on Try again`, async () => {
    logout = failure;
    await renderApp();
    await signOut();
    expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
    expect(screen.queryByText("Sign-in page")).toBeNull();
    expect(screen.queryByText("Mailbox open")).toBeNull();
    expect(clearPGPSession).toHaveBeenCalled(); // this tab's key closes
    nothingSharedWiped();
    expect(flag()).toBe(markA);
    expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);

    logout = () => json(200, { ok: true });
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Sign-in page")).toBeTruthy();
    const retry = logoutCalls()[1];
    expect(retry.headers["X-KyPost-User"]).toBe("user-a"); // still bound until confirmed
    expect(retry.headers["X-KyPost-Session"]).toBe(markA);
    expect(wipeSeedByScan).toHaveBeenCalledTimes(1);
    expect(forgetHostedKeyring).toHaveBeenCalled();
    expect(clearDraftSnapshot).toHaveBeenCalledWith("user-a");
    expect(flag()).toBe("");
  });
}

it("is signed out on a 401 that /api/auth/me confirms", async () => {
  logout = () => {
    me = { authenticated: false };
    return json(401, { error: "unauthorized" });
  };
  await renderApp();
  await signOut();
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
  expect(wipeSeedByScan).toHaveBeenCalledTimes(1);
  expect(clearDraftSnapshot).toHaveBeenCalledWith("user-a");
  expect(flag()).toBe("");
});

// A proxy in front can answer 401 while the session lives.
it("is not signed out on a 401 while /api/auth/me is still signed in", async () => {
  logout = () => json(401, { error: "unauthorized" });
  await renderApp();
  await signOut();
  expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
  expect(calls[calls.length - 1].url).toBe("/api/auth/me");
  nothingSharedWiped();
  expect(flag()).toBe(markA);
});

it("closes the mail at once and says not yet when the sign-out never answers", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    logout = () => "never";
    await renderApp();
    expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
    await signOut();
    expect(await screen.findByText("Signing out…")).toBeTruthy();
    expect(screen.queryByText("Mailbox open")).toBeNull();
    expect(clearPGPSession).toHaveBeenCalled();
    await waitFor(() => expect(logoutCalls()).toHaveLength(1));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
    nothingSharedWiped();
    expect(flag()).toBe(markA);
  } finally {
    vi.useRealTimers();
  }
});

it("keeps B's key and seed when A's tab fails to sign out after B signed in elsewhere, then touches nothing of B's", async () => {
  await renderApp();
  await screen.findAllByRole("button", { name: "Sign out", hidden: true }, { timeout: 5000 });
  me = asB; // another tab signed this browser in as B
  logout = () => json(503, { error: "unavailable" });
  await signOut();
  expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
  nothingSharedWiped();
  logout = (headers) => headers["X-KyPost-User"] === "user-b" ? json(200, { ok: true }) : json(409, { error: "another account", sessionChanged: true });
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("Not signed out.")).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  nothingSharedWiped();
  expect(flag()).toBe("");
});

it("finishes an unfinished sign-out on reload, for that session only", async () => {
  document.cookie = `kypost_signout=${markA}; Path=/`;
  await renderApp();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(logoutCalls()).toHaveLength(1);
  expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
  expect(wipeSeedByScan).toHaveBeenCalledTimes(1);
  expect(flag()).toBe("");
});

it("never signs out a later sign-in, the same person's included: another mark drops the flag", async () => {
  document.cookie = `kypost_signout=${markA}; Path=/`;
  me = { ...asA, sessionMark: markA2 };
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  expect(logoutCalls()).toHaveLength(0);
  expect(flag()).toBe("");
  nothingSharedWiped();
});

for (const [name, answer] of [["no answer", "down" as const], ["a 403 from something in front", 403 as const], ["a signed-in answer without a mark", { ...asA, sessionMark: undefined }]] as const) {
  it(`stays on "Not signed out yet" after a reload with ${name}`, async () => {
    document.cookie = `kypost_signout=${markA}; Path=/`;
    me = answer;
    await renderApp();
    expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByText("Mailbox open")).toBeNull();
    expect(flag()).toBe(markA);
    me = asA;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Sign-in page")).toBeTruthy();
    expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
  });
}

it("signs out even when dropping the push subscription hangs", async () => {
  vi.stubGlobal("navigator", { ...navigator, serviceWorker: { getRegistration: () => new Promise(() => {}) } });
  await renderApp();
  await signOut();
  await waitFor(() => expect(logoutCalls()).toHaveLength(1), { timeout: 6000 });
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
}, 10000);

it("does not stay signed out over a live session: it asks again when the tab is shown", async () => {
  await renderApp();
  await signOut();
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
  me = { ...asA, sessionMark: markA2 }; // signed in again in another tab
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  expect(await screen.findByText("Mailbox open")).toBeTruthy();
});

it("closes another open tab of the session being signed out when it is shown", async () => {
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  document.cookie = `kypost_signout=${"b".repeat(32)}; Path=/`; // another session's: not this tab's
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });
  expect(screen.getByText("Mailbox open")).toBeTruthy();
  document.cookie = `kypost_signout=${markA}; Path=/`; // a sign-out of this tab's session, unfinished
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });
  expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  expect(clearPGPSession).toHaveBeenCalled();
  nothingSharedWiped();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
  expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
});
