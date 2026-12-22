// A tab signed in as one account whose cookie another tab has since given to a
// different account (two tabs, one browser): it keeps the first account's
// binding, so the server refuses its writes, and sends, saves and loads
// nothing more, keeping what is on screen until it is reloaded.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession: () => {},
  isClientProtected: () => false,
  isUnlocked: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  accountAddress: () => "",
}));

// Two of the places that read /api/auth/me again while the app is open.
const { wipeSeedByScan } = vi.hoisted(() => ({ wipeSeedByScan: vi.fn(async () => {}) }));
vi.mock("./lib/hostedKeyring", async (original) => ({ ...(await original<object>()), wipeSeedByScan }));

vi.mock("./pages/EncryptionSetupPage", () => ({
  EncryptionSetupPage: ({ onRefresh }: { onRefresh: () => Promise<void> }) => <button type="button" onClick={() => void onRefresh()}>Finish setup</button>,
}));
vi.mock("./pages/LoginPage", () => ({
  LoginPage: ({ onAuthChanged }: { onAuthChanged: () => Promise<void> }) => <button type="button" onClick={() => void onAuthChanged()}>Sign in</button>,
}));

const json = (status: number, body: unknown) => ({
  ok: status >= 200 && status < 300, status, headers: { get: () => "application/json" },
  json: async () => body, text: async () => JSON.stringify(body),
}) as unknown as Response;

type Call = { url: string; method: string; headers: Record<string, string>; body: string };
let me: Record<string, unknown>;
let calls: Call[];

const asA = { authenticated: true, userId: "user-a", username: "ann", role: "user", encryptionSetup: { required: true } };
const asB = { authenticated: true, userId: "user-b", username: "bea", role: "user" };

beforeEach(() => {
  vi.resetModules(); // the client's binding is module state; each test starts a fresh tab
  me = asA;
  calls = [];
  wipeSeedByScan.mockClear();
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? "GET", headers: (init?.headers ?? {}) as Record<string, string>, body: String(init?.body ?? "") });
    if (url === "/api/auth/me") return json(200, me);
    const who = ((init?.headers ?? {}) as Record<string, string>)["X-KyPost-User"];
    if (who && who !== me.userId) return json(409, { error: "another account", sessionChanged: true });
    if (url === "/api/mailboxes") return json(200, { mailboxes: [] });
    if (url.startsWith("/api/inbox/folders")) return json(200, { folders: [] });
    return json(200, {});
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
});

async function renderApp(path: string) {
  const { App } = await import("./App");
  render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
}

const link = "/compose?" + new URLSearchParams({ to: "ann@example.com", subject: "Report", body: "only for ann" });
const moved = /This tab is now signed in as a different account/;

it("keeps an open draft on screen and sends, saves and loads nothing once /api/auth/me names another account", async () => {
  await renderApp(link);
  expect(await screen.findByDisplayValue("Report", {}, { timeout: 5000 })).toBeTruthy();
  await new Promise((r) => setTimeout(r, 1600)); // A's own autosave, as before
  expect(window.sessionStorage.getItem("kypost-compose-draft:user-a")).not.toBeNull();

  me = asB;
  const before = calls.length;
  await userEvent.click(screen.getByRole("button", { name: "Finish setup" }));
  expect((await screen.findAllByText(moved)).length).toBeGreaterThan(0);
  expect(screen.getByDisplayValue("Report")).toBeTruthy();

  await userEvent.click(screen.getByRole("button", { name: "Save Draft" }));
  await new Promise((r) => setTimeout(r, 1600)); // past the next autosave and any poll
  expect(screen.getByDisplayValue("Report")).toBeTruthy();
  expect(window.sessionStorage.getItem("kypost-compose-draft:user-b")).toBeNull();
  const after = calls.slice(before);
  expect(after.map((c) => c.url)).toEqual(["/api/auth/me"]);
  expect(JSON.stringify(calls.slice(before + 1))).not.toContain("user-b");
});

it("signs out and in again as another account in the same tab", async () => {
  me = { ...asA, encryptionSetup: undefined };
  await renderApp("/read");
  await userEvent.click((await screen.findAllByRole("button", { name: "Sign out" }, { timeout: 5000 }))[0]);
  me = asB;
  await userEvent.click(await screen.findByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(calls.some((c) => c.url === "/api/mailboxes" && calls.indexOf(c) > calls.findIndex((x) => x.url === "/api/auth/logout"))).toBe(true));
  expect(screen.queryByText(moved)).toBeNull();
  const { postJSON } = await import("./api/client");
  await postJSON("/api/mail/draft", {});
  expect(calls[calls.length - 1].headers["X-KyPost-User"]).toBe("user-b");
});

it("does not sign out the account another tab signed in, and keeps its sign-in seed", async () => {
  me = { ...asA, encryptionSetup: undefined };
  await renderApp("/read");
  const signOut = (await screen.findAllByRole("button", { name: "Sign out" }, { timeout: 5000 }))[0];
  me = asB; // another tab signs in as B; this one has not noticed yet
  await userEvent.click(signOut);
  expect((await screen.findAllByText(moved)).length).toBeGreaterThan(0);
  const logout = calls.filter((c) => c.url === "/api/auth/logout");
  expect(logout.every((c) => c.headers["X-KyPost-User"] === "user-a")).toBe(true);
  expect(wipeSeedByScan).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Sign in" })).toBeNull();
});

it("stays on the notice, with its text and Reload, when /api/auth/me then says signed out", async () => {
  await renderApp(link);
  expect(await screen.findByDisplayValue("Report", {}, { timeout: 5000 })).toBeTruthy();
  me = asB;
  await userEvent.click(await screen.findByRole("button", { name: "Finish setup", hidden: true }));
  expect((await screen.findAllByText(moved)).length).toBeGreaterThan(0);
  for (const signedOut of [{ authenticated: false }, null]) {
    me = signedOut === null ? { userId: "" } : signedOut; // null: a 401 below
    if (signedOut === null) {
      vi.mocked(fetch).mockImplementationOnce(async () => json(401, { error: "unauthorized" }));
    }
    await userEvent.click(await screen.findByRole("button", { name: "Finish setup", hidden: true }));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("button", { name: "Sign in" })).toBeNull();
    expect(screen.getByDisplayValue("Report")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Reload" }).length).toBeGreaterThan(0);
  }
});
