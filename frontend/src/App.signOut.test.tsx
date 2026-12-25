// Signing out is done only when the server confirms it (a 2xx, or a 401 that
// /api/auth/me confirms). The tab closes its mail and key at once; any other
// outcome leaves the session possibly live, so it wipes nothing shared and
// never says signed out, and a flag cookie holding the session's mark makes a
// reload, or another tab, finish that sign-out and nothing else.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

const { startHostedSignIn, wipeForSignOut, finishSignOutWipe, forgetHostedKeyring, clearPGPSession, clearDraftSnapshot, compose, renders, custody } = vi.hoisted(() => ({
  startHostedSignIn: vi.fn(async (_returnTo: string, _issuer: string) => { throw new Error("no site storage"); }),
  custody: { value: "other" },
  renders: [] as { userId?: string; subject: string; open: boolean }[], // what compose held in each App render
  compose: { current: null as null | ReturnType<typeof import("./hooks/useCompose").useCompose> },
  wipeForSignOut: vi.fn(async () => {}),
  finishSignOutWipe: vi.fn(async () => {}),
  forgetHostedKeyring: vi.fn(async () => {}),
  clearPGPSession: vi.fn(),
  clearDraftSnapshot: vi.fn((_userId: string) => {}),
}));
// Watched, and still clearing.
vi.mock("./app/draftAutosave", async (original) => {
  const real = await original<typeof import("./app/draftAutosave")>();
  clearDraftSnapshot.mockImplementation(real.clearDraftSnapshot);
  return { ...real, clearDraftSnapshot };
});
// The real compose hook, kept where a test can fill in a draft.
vi.mock("./hooks/useCompose", async (original) => {
  const real = await original<typeof import("./hooks/useCompose")>();
  return {
    ...real,
    useCompose: (...args: Parameters<typeof real.useCompose>) => {
      const c = (compose.current = real.useCompose(...args));
      renders.push({ userId: args[0].userId, subject: c.composeSubject, open: c.composeOpen });
      return c;
    },
  };
});
vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession,
  isClientProtected: () => false,
  isUnlocked: () => false,
  pgpCustody: () => custody.value,
  needsUnlock: () => false,
  accountAddress: () => "",
}));
vi.mock("./lib/hostedKeyring", async (original) => ({ ...(await original<object>()), startHostedSignIn, wipeForSignOut, finishSignOutWipe, forgetHostedKeyring }));
// Check sign-in reads /api/auth/me again, as the real page does when it finishes.
vi.mock("./pages/EncryptionSetupPage", () => ({
  EncryptionSetupPage: ({ onRefresh }: { onRefresh: () => Promise<void> }) => <><p>Mailbox open</p><button type="button" onClick={() => void onRefresh()}>Check sign-in</button></>,
}));
// Like the real page, it sends a signed-in visitor on to the mail; Sign in
// stands for a sign-in through its form.
vi.mock("./pages/LoginPage", async () => {
  const { Navigate } = await import("react-router");
  return {
    LoginPage: ({ auth, onAuthChanged }: { auth: { authenticated: boolean }; onAuthChanged: () => void }) =>
      auth.authenticated ? <Navigate to="/read" replace /> : <><p>Sign-in page</p><button type="button" onClick={onAuthChanged}>Sign in</button></>,
  };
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
let logout: (headers: Record<string, string>) => Response | Promise<Response> | "down" | "never";
let calls: Call[];
let assign: ReturnType<typeof vi.fn>;
let reload: ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.resetModules(); // the client's binding is module state; each test starts a fresh tab
  me = asA;
  logout = () => json(200, { ok: true });
  calls = [];
  renders.length = 0;
  wipeForSignOut.mockReset().mockResolvedValue(undefined);
  finishSignOutWipe.mockClear();
  forgetHostedKeyring.mockClear();
  clearPGPSession.mockClear();
  clearDraftSnapshot.mockClear();
  document.cookie = "csrf_token=csrf; Path=/";
  // A confirmed sign-out, and a signed-out page over a live session, load a fresh page.
  assign = vi.fn();
  reload = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign, reload });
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
  custody.value = "other";
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
  for (const m of signOutMarks()) document.cookie = `kypost_signout_${m}=; Path=/; Max-Age=0`;
  document.cookie = "csrf_token=; Path=/; Max-Age=0";
});

async function renderApp() {
  const { App } = await import("./App");
  render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
}

function signOutMarks() {
  return [...document.cookie.matchAll(/(?:^|; )kypost_signout_([0-9a-f]+)=1/g)].map((m) => m[1]);
}
const flag = () => signOutMarks().join(".");
// Another tab's unfinished sign-out, or this one's from before a reload.
const setFlags = (...marks: string[]) => marks.forEach((m) => (document.cookie = `kypost_signout_${m}=1; Path=/`));
const signOut = async () => userEvent.click((await screen.findAllByRole("button", { name: "Sign out", hidden: true }, { timeout: 5000 }))[0]);
const logoutCalls = () => calls.filter((c) => c.url === "/api/auth/logout");
const nothingSharedWiped = () => {
  expect(wipeForSignOut).not.toHaveBeenCalled();
  expect(forgetHostedKeyring).not.toHaveBeenCalled();
  expect(clearDraftSnapshot).not.toHaveBeenCalled();
};

for (const [name, failure] of [["a 503", () => json(503, { error: "unavailable" })], ["no answer", () => "down" as const]] as const) {
  it(`says "Not signed out yet" on ${name}, wipes nothing shared, and finishes on Try again`, async () => {
    logout = failure;
    await renderApp();
    await signOut();
    expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByText("Sign-in page")).toBeNull();
    expect(screen.queryByText("Mailbox open")).toBeNull();
    expect(clearPGPSession).toHaveBeenCalled(); // this tab's key closes
    nothingSharedWiped();
    expect(flag()).toBe(markA);
    expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);

    logout = () => json(200, { ok: true });
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
    expect(assign).toHaveBeenCalledWith("/login?signedOut=1");
    const retry = logoutCalls()[1];
    expect(retry.headers["X-KyPost-User"]).toBe("user-a"); // still bound until confirmed
    expect(retry.headers["X-KyPost-Session"]).toBe(markA);
    expect(wipeForSignOut).toHaveBeenCalledTimes(1);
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
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(wipeForSignOut).toHaveBeenCalledTimes(1);
  expect(clearDraftSnapshot).toHaveBeenCalledWith("user-a");
  expect(flag()).toBe("");
});

// A proxy in front can answer 401 while the session lives.
it("is not signed out on a 401 while /api/auth/me is still signed in", async () => {
  logout = () => json(401, { error: "unauthorized" });
  await renderApp();
  await signOut();
  expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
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
    expect(await screen.findByText("Signing out…", {}, { timeout: 5000 })).toBeTruthy();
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
  logout = () => {
    // Another tab signed this browser in as B. Only the sign-out meets it: a request of
    // the page's own that did would mark the tab moved, and Sign out would then reload it.
    me = asB;
    return json(503, { error: "unavailable" });
  };
  await signOut();
  expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
  nothingSharedWiped();
  logout = (headers) => headers["X-KyPost-User"] === "user-b" ? json(200, { ok: true }) : json(409, { error: "another account", sessionChanged: true });
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("Not signed out.", {}, { timeout: 5000 })).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  nothingSharedWiped();
  expect(flag()).toBe("");
});

it("finishes an unfinished sign-out on reload, for that session only", async () => {
  const older = "d".repeat(32); // an earlier session's, listed first
  setFlags(older, markA);
  await renderApp();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(logoutCalls()).toHaveLength(1);
  expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
  expect(wipeForSignOut).toHaveBeenCalledTimes(1);
  expect(flag()).toBe(older);
});

it("never signs out a later sign-in, the same person's included: another mark drops the flag", async () => {
  setFlags(markA);
  me = { ...asA, sessionMark: markA2 };
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  expect(logoutCalls()).toHaveLength(0);
  expect(flag()).toBe("");
  nothingSharedWiped();
});

for (const [name, answer] of [["no answer", "down" as const], ["a 403 from something in front", 403 as const], ["a signed-in answer without a mark", { ...asA, sessionMark: undefined }]] as const) {
  it(`stays on "Not signed out yet" after a reload with ${name}`, async () => {
    setFlags(markA);
    me = answer;
    await renderApp();
    expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByText("Mailbox open")).toBeNull();
    expect(flag()).toBe(markA);
    me = asA;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
    expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
  });
}

it("signs out even when dropping the push subscription hangs", async () => {
  vi.stubGlobal("navigator", { ...navigator, serviceWorker: { getRegistration: () => new Promise(() => {}) } });
  await renderApp();
  await signOut();
  await waitFor(() => expect(logoutCalls()).toHaveLength(1), { timeout: 6000 });
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
}, 10000);

it("does not stay signed out over a live session: it reloads when the tab is shown", async () => {
  logout = () => {
    me = { authenticated: false };
    return json(200, { ok: true });
  };
  await renderApp();
  await signOut();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await new Promise((r) => setTimeout(r, 50));
  expect(reload).not.toHaveBeenCalled(); // still signed out: stays
  me = { ...asA, sessionMark: markA2 }; // signed in again in another tab
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await waitFor(() => expect(reload).toHaveBeenCalled());
});

it("closes a message that can't be stored, without waiting or asking", async () => {
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  act(() => compose.current!.openComposeWindow());
  act(() => compose.current!.setComposeSubject("Alice's unsent draft"));
  custody.value = "unknown"; // the sign-out has just dropped the key
  await act(() => compose.current!.closeComposeWindow());
  expect(compose.current!.composeCloseBlocked).toBe("loading");
  await signOut();
  expect(await screen.findByText("Sign-in page")).toBeTruthy();
  expect(compose.current!.composeOpen).toBe(false);
  expect(compose.current!.composeSubject).toBe("");
}, 10000);

const draftKeys = () => Object.keys(window.sessionStorage).filter((k) => /user-[ab]/.test(k));

// A confirmed sign-out leaves nothing of the account's compose (text,
// attachment) to show or to autosave under whoever signs in next: through
// another tab, through this tab's sign-in form, or the same person again.
for (const [name, next, viaForm] of [
  ["another account through a second tab", asB, false],
  ["another account through this tab's sign-in form", asB, true],
  ["the same person signing in again", { ...asA, sessionMark: markA2 }, true],
] as const) {
  it(`keeps no draft or attachment of the account signed out for ${name}`, async () => {
    await renderApp();
    expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
    act(() => compose.current!.openComposeWindow());
    act(() => compose.current!.setComposeSubject("Alice's unsent draft"));
    const files = [new File(["secret"], "secret.txt", { type: "text/plain" })];
    await act(async () => {
      await compose.current!.handleAttachmentPick({ target: { files, value: "" } } as never);
    });
    expect(compose.current!.composeAttachments).toHaveLength(1);
    await signOut();
    expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
    expect(assign).toHaveBeenCalledWith("/login?signedOut=1");
    expect(compose.current!.composeOpen).toBe(false);
    expect(compose.current!.composeSubject).toBe("");
    expect(compose.current!.composeAttachments).toHaveLength(0);

    me = next;
    if (viaForm) {
      await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
      expect(await screen.findByText("Mailbox open")).toBeTruthy();
    } else {
      act(() => {
        window.dispatchEvent(new Event("focus"));
      });
      await waitFor(() => expect(reload).toHaveBeenCalled());
    }
    await new Promise((r) => setTimeout(r, 1200)); // past compose autosave's 1 s
    expect(compose.current!.composeOpen).toBe(false);
    expect(compose.current!.composeSubject).toBe("");
    expect(screen.queryByText("secret.txt")).toBeNull();
    expect(draftKeys()).toEqual([]);
  }, 15000);
}

// A session that expires leaves the open message for the same person signing in
// again, and for nobody else.
describe("a message open when the session expires", () => {
  const TEXT = "Alice's unsent draft";
  const editor = () => document.querySelector<HTMLElement>(".ql-editor");

  async function expireWhileWriting(refusal: typeof me) {
    await renderApp();
    expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
    act(() => compose.current!.openComposeWindow());
    await waitFor(() => expect(editor()).toBeTruthy(), { timeout: 5000 });
    await act(async () => {
      compose.current!.setComposeSubject(TEXT);
      editor()!.innerHTML = "<p>Alice's words</p>";
      await new Promise((r) => setTimeout(r, 1200)); // past compose autosave's 1 s
    });
    expect(draftKeys()).toEqual(["kypost-compose-draft:user-a"]);
    me = refusal;
    await userEvent.click(screen.getByRole("button", { name: "Check sign-in", hidden: true }));
    expect(await screen.findByText("Sign-in page")).toBeTruthy();
    expect(screen.queryByDisplayValue(TEXT)).toBeNull();
    expect(editor()).toBeNull();
  }
  const signIn = async () => {
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Mailbox open")).toBeTruthy();
  };

  for (const [name, refusal] of [["a signed-out answer", { authenticated: false }], ["a refusal", 403 as const]] as const) {
    it(`is never shown to or stored for another account signing in after ${name}`, async () => {
      await expireWhileWriting(refusal);
      const replyStillLoading = compose.current!.openDraftInCompose;
      const stored = vi.spyOn(Storage.prototype, "setItem");
      try {
        me = asB;
        await signIn();
        await new Promise((r) => setTimeout(r, 1200));
        expect(renders.filter((r) => r.userId === "user-b" && (r.open || r.subject))).toEqual([]);
        expect(screen.queryByDisplayValue(TEXT)).toBeNull();
        expect(editor()).toBeNull();
        expect(stored.mock.calls.filter(([key]) => key.startsWith("kypost-compose-draft:"))).toEqual([]);
        expect(draftKeys()).toEqual([]);
        // A reply Alice started, whose message arrives only now.
        act(() => replyStillLoading({ sentTo: "bob@example.com", subject: TEXT, body: "" }));
        expect(compose.current!.composeOpen).toBe(false);
      } finally {
        stored.mockRestore();
      }
    }, 15000);
  }

  it("is not stored for another account whose unfinished sign-out this tab picks up", async () => {
    await expireWhileWriting({ authenticated: false });
    setFlags(asB.sessionMark);
    me = asB;
    logout = () => json(503, { error: "unavailable" });
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
    await new Promise((r) => setTimeout(r, 1200));
    expect(renders.filter((r) => r.userId === "user-b" && (r.open || r.subject))).toEqual([]);
    expect(draftKeys()).toEqual([]);
  }, 15000);

  it("is there again, body included, when the same person signs in", async () => {
    await expireWhileWriting({ authenticated: false });
    me = { ...asA, sessionMark: markA2 };
    await signIn();
    expect(screen.getByDisplayValue(TEXT)).toBeTruthy();
    await waitFor(() => expect(editor()?.textContent).toBe("Alice's words"));
    expect(draftKeys()).toEqual(["kypost-compose-draft:user-a"]);
  }, 15000);
});

it("closes another open tab of the session being signed out when it is shown", async () => {
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  setFlags("b".repeat(32)); // another session's: not this tab's
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });
  expect(screen.getByText("Mailbox open")).toBeTruthy();
  setFlags(markA); // and one of this tab's session, unfinished
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });
  expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  expect(clearPGPSession).toHaveBeenCalled();
  nothingSharedWiped();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(logoutCalls()[0].headers["X-KyPost-Session"]).toBe(markA);
});

it("waits for the wipe before it leaves the page", async () => {
  let wiped = () => {};
  wipeForSignOut.mockImplementationOnce(() => new Promise<void>((r) => (wiped = r)));
  await renderApp();
  await signOut();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  await waitFor(() => expect(wipeForSignOut).toHaveBeenCalledTimes(1));
  await new Promise((r) => setTimeout(r, 50));
  expect(assign).not.toHaveBeenCalled();
  wiped();
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?signedOut=1"));
});

it("finishes an earlier sign-out's wipe on a signed-out load, and never on a signed-in one", async () => {
  await renderApp();
  expect(await screen.findByText("Mailbox open", {}, { timeout: 5000 })).toBeTruthy();
  expect(finishSignOutWipe).not.toHaveBeenCalled();
  cleanup();
  vi.resetModules();
  me = { authenticated: false };
  await renderApp();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(finishSignOutWipe).toHaveBeenCalledTimes(1);
});

// A late answer about one session drops that session's mark only: another
// tab's unfinished sign-out of the session now held still finishes on reload.
it("keeps another session's unfinished sign-out when a held answer comes back refused", async () => {
  const markB = asB.sessionMark;
  let answer = (_: Response) => {};
  logout = () => new Promise<Response>((r) => (answer = r));
  await renderApp();
  await signOut();
  await waitFor(() => expect(logoutCalls()).toHaveLength(1), { timeout: 5000 });
  // Meanwhile another tab signs in as B and starts signing B out, unfinished.
  me = asB;
  setFlags(markB);
  answer(json(409, { error: "another account", sessionChanged: true }));
  expect(await screen.findByText("Not signed out.", {}, { timeout: 5000 })).toBeTruthy();
  expect(flag()).toBe(markB);

  cleanup();
  vi.resetModules();
  logout = () => json(200, { ok: true });
  await renderApp();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  expect(logoutCalls()[1].headers["X-KyPost-Session"]).toBe(markB);
  expect(flag()).toBe("");
});

// Two tabs sign out at once, the other one writing from what it read before
// this one wrote: this tab's sign-out fails, and its reload still finishes it.
it("finishes its own failed sign-out on reload after another tab's sign-out ran at the same time", async () => {
  const markB = asB.sessionMark;
  const before = document.cookie; // what the other tab read
  await renderApp();
  const flags = await import("./app/signOut");
  logout = () => {
    // This tab's mark is set now. The other tab, from its earlier read, starts and ends its own sign-out.
    const read = vi.spyOn(document, "cookie", "get").mockReturnValue(before);
    try {
      flags.setSignOutFlag(markB);
      flags.clearSignOutFlag(markB);
    } finally {
      read.mockRestore();
    }
    return json(503, { error: "unavailable" });
  };
  await signOut();
  expect(await screen.findByText("Not signed out yet.", {}, { timeout: 5000 })).toBeTruthy();
  expect(flag()).toBe(markA);

  cleanup();
  vi.resetModules();
  logout = () => json(200, { ok: true });
  await renderApp();
  expect(await screen.findByText("Sign-in page", {}, { timeout: 5000 })).toBeTruthy();
  expect(screen.queryByText("Mailbox open")).toBeNull();
  expect(logoutCalls()[1].headers["X-KyPost-Session"]).toBe(markA);
  expect(flag()).toBe("");
});

describe("while the app is turned off", () => {
  const off = { code: "org_not_active", error: "turned off", userId: "user-a", sessionMark: markA };
  const turnOff = (body: object) => {
    const answer = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => (url === "/api/auth/me" ? json(403, body) : answer(url, init))));
  };

  it("signs out from the page that says so", async () => {
    turnOff(off);
    await renderApp();
    expect(await screen.findByText(/is turned off for your organisation/, {}, { timeout: 5000 })).toBeTruthy();
    await signOut();
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?signedOut=1"), { timeout: 5000 });
    expect(logoutCalls().map((c) => c.headers["X-KyPost-Session"])).toEqual([markA]);
    expect(clearDraftSnapshot).toHaveBeenCalledWith("user-a");
    expect(screen.queryByText(/is turned off for your organisation/)).toBeNull();
    expect(flag()).toBe("");
  });

  it("offers the download only where the server says so, and starts its sign-in", async () => {
    let start: () => Response = () => json(503, {});
    const starts: unknown[] = [];
    turnOff({ ...off, export: true });
    const answer = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url !== "/api/auth/oidc/login") return answer(url, init);
      starts.push(JSON.parse(String(init?.body)));
      return start();
    }));
    await renderApp();
    const button = await screen.findByRole("button", { name: "Download your data" }, { timeout: 5000 });
    expect(button.getAttribute("aria-describedby")).toBe("off-export-note");
    expect(document.getElementById("off-export-note")?.textContent).toMatch(/sign in again/);
    fireEvent.click(button);
    expect(await screen.findByText("Could not open single sign-on. Try again.")).toBeTruthy();
    start = () => json(200, { authorizeUrl: "javascript:alert(1)" });
    fireEvent.click(button);
    await waitFor(() => expect(starts).toHaveLength(2));
    expect(await screen.findByText("Could not open single sign-on. Try again.")).toBeTruthy();
    expect(assign).not.toHaveBeenCalled();
    start = () => json(200, { authorizeUrl: "https://identity.example.test/authorize" });
    fireEvent.click(button);
    await waitFor(() => expect(assign).toHaveBeenCalledWith("https://identity.example.test/authorize"));
    expect(starts).toEqual(Array(3).fill({ returnTo: "/settings/account?tab=export" }));
  });

  it("asks for the key of the contacts with that sign-in", async () => {
    turnOff({ ...off, export: true });
    const answer = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) =>
      (url === "/api/auth/sso-config?browser=1" ? json(200, { enabled: true, hosted: true, issuerUrl: "https://identity.example.test" }) : answer(url, init))));
    startHostedSignIn.mockImplementationOnce(async () => undefined as never);
    await renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Download your data" }, { timeout: 5000 }));
    await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledWith("/settings/account?tab=export", "https://identity.example.test"));
    expect(assign).not.toHaveBeenCalled();
    expect(screen.queryByText("Could not open single sign-on. Try again.")).toBeNull();
  });

  it("offers no download otherwise", async () => {
    turnOff(off);
    await renderApp();
    expect(await screen.findByRole("button", { name: "Sign out" }, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Download your data" })).toBeNull();
  });

  it("finishes a sign-out begun before", async () => {
    setFlags(markA);
    turnOff(off);
    await renderApp();
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/login?signedOut=1"), { timeout: 5000 });
    expect(logoutCalls()).toHaveLength(1);
  });

  it("offers no sign-out without a session to name", async () => {
    turnOff({ code: "org_not_active" });
    await renderApp();
    expect(await screen.findByText(/is turned off for your organisation/, {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });
});
