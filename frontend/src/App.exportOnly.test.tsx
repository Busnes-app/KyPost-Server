import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

// Hosted mode, while the account's organisation is scheduled for deletion: an export-only
// session sees only the export page, and the app asks the server for nothing but the export.

const { getJSON, postJSON, bound, HttpError } = vi.hoisted(() => ({
  getJSON: vi.fn(), postJSON: vi.fn(async (..._args: unknown[]) => ({})), bound: [] as string[],
  HttpError: class HttpError extends Error {
    status = 0;
    body: unknown = null;
  },
}));
vi.mock("./api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  postJSON: () => postJSON(),
  postSignOut: (mark: string) => postJSON(mark),
  putJSON: async () => ({}),
  deleteJSON: async () => ({}),
  HttpError,
  isSessionChanged: (e: unknown) => (e as { sessionChanged?: boolean }).sessionChanged === true,
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectMailbox: () => {},
  bindSessionUser: (id: string) => bound.push(id) > 0,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  selectedMailboxId: () => "",
  onMailboxGone: () => {},
  mailboxHeaders: () => ({})
}));

const { wipeForSignOut, forgetHostedKeyring, bringUpHostedKeyring, bringUpExportKey, dropExportKey } = vi.hoisted(() => ({
  wipeForSignOut: vi.fn(async () => {}), forgetHostedKeyring: vi.fn(async () => {}), bringUpHostedKeyring: vi.fn(async () => {}), bringUpExportKey: vi.fn(async () => true), dropExportKey: vi.fn(),
}));
vi.mock("./lib/hostedKeyring", async (original) => ({ ...(await original<object>()), wipeForSignOut, forgetHostedKeyring, bringUpHostedKeyring, bringUpExportKey, dropExportKey }));
const { clearDraftSnapshot } = vi.hoisted(() => ({ clearDraftSnapshot: vi.fn() }));
vi.mock("./app/draftAutosave", async (original) => ({ ...(await original<object>()), clearDraftSnapshot }));

import { App } from "./App";

afterEach(() => {
  cleanup();
  bound.length = 0;
  getJSON.mockReset();
  postJSON.mockReset();
  postJSON.mockImplementation(async () => ({}));
  wipeForSignOut.mockReset().mockResolvedValue(undefined);
  forgetHostedKeyring.mockClear();
  clearDraftSnapshot.mockClear();
  for (const [, m] of document.cookie.matchAll(/(?:^|; )(kypost_signout_[0-9a-f]+)=/g)) document.cookie = `${m}=; Path=/; Max-Age=0`;
});

describe("App for an export-only session", () => {
  // Someone who never set up encryption can't do it here, and their mail is stored as it came: no setup, no key asked for.
  it.each([
    ["with", undefined],
    ["without", { required: true, offered: false, hasKey: false, hasRecovery: false, incomingEnabled: false, keyPolicy: "required", incomingPolicy: "required" }],
  ])("shows only the export to a person %s encryption, and requests only what the server admits", async (_, encryptionSetup) => {
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") return { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16), encryptionSetup };
      if (url === "/api/mailboxes") return { mailboxes: [{ id: "u1", addresses: [{ address: "alice@example.test" }] }] };
      if (url === "/api/export/folders") return { folders: ["INBOX"] };
      throw new Error("unexpected request " + url);
    });
    render(
      <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
        <App />
      </MemoryRouter>
    );
    expect(await screen.findByText("Download your data")).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Export mail" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy();
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(screen.queryByText(/set up|unlock/i)).toBeNull();
    // The form renders before the mailbox-dependent folders effect settles.
    expect(await screen.findByRole("option", { name: "INBOX" })).toBeTruthy();
    const asked = new Set(getJSON.mock.calls.map(([u]) => u as string));
    expect([...asked].sort()).toEqual(["/api/auth/me", "/api/export/folders", "/api/mailboxes"]);
    // Its requests name its account, so its sign-out cannot end another's session.
    expect(bound).toEqual(["u1"]);
  });

  it("offers the contacts to a member, whose key it opens and never sets up", async () => {
    const keyring = { issuer: "https://id.example.test", orgId: "o1", userId: "s1", clientId: "mail" };
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") return { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16), keyring };
      if (url === "/api/mailboxes") return { mailboxes: [] };
      throw new Error("unexpected request " + url);
    });
    render(
      <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
        <App />
      </MemoryRouter>
    );
    expect(await screen.findByRole("button", { name: "Download contacts (vCard)" })).toBeTruthy();
    await waitFor(() => expect(bringUpExportKey).toHaveBeenCalledWith(keyring));
    expect(bringUpHostedKeyring).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
    // Another tab signs out.
    expect(dropExportKey).not.toHaveBeenCalled();
    window.dispatchEvent(new StorageEvent("storage", { key: "kypost-mail-export:signed-out", newValue: "1" }));
    expect(dropExportKey).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/this page can't read anything more/)).toBeTruthy();
  });

  it("forgets the hosted key, wipes a held sign-in seed and clears the draft snapshot on sign-out", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") return { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16) };
      if (url === "/api/mailboxes") return { mailboxes: [] };
      return { folders: [] };
    });
    render(
      <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
        <App />
      </MemoryRouter>
    );
    let wiped = () => {};
    wipeForSignOut.mockImplementationOnce(() => new Promise<void>((r) => (wiped = r)));
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(wipeForSignOut).toHaveBeenCalledTimes(1));
    await new Promise((r) => setTimeout(r, 50));
    expect(assign).not.toHaveBeenCalled(); // the page waits for the wipe
    wiped();
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
    expect(clearDraftSnapshot).toHaveBeenCalledWith("u1");
    vi.unstubAllGlobals();
  });

  it("keeps the other account's session, key and seed when its sign-out is refused", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") return { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16) };
      if (url === "/api/mailboxes") return { mailboxes: [] };
      return { folders: [] };
    });
    postJSON.mockImplementation(async () => { throw Object.assign(new Error("refused"), { sessionChanged: true }); });
    render(
      <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
        <App />
      </MemoryRouter>
    );
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(postJSON).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Not signed out.")).toBeTruthy(); // the export stays closed
    expect(assign).not.toHaveBeenCalled();
    expect(wipeForSignOut).not.toHaveBeenCalled();
    expect(forgetHostedKeyring).not.toHaveBeenCalled();
    expect(clearDraftSnapshot).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("is signed out only when the server confirms: a 503 or no answer says Not signed out yet and wipes nothing", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") return { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16) };
      if (url === "/api/mailboxes") return { mailboxes: [] };
      return { folders: [] };
    });
    for (const failure of [() => Object.assign(new HttpError("unavailable"), { status: 503 }), () => new TypeError("Failed to fetch")]) {
      postJSON.mockImplementation(async () => { throw failure(); });
      render(
        <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
          <App />
        </MemoryRouter>
      );
      fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
      expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
      expect(postJSON).toHaveBeenLastCalledWith("0f".repeat(16)); // names the session it ends
      expect(assign).not.toHaveBeenCalled();
      expect(wipeForSignOut).not.toHaveBeenCalled();
      expect(forgetHostedKeyring).not.toHaveBeenCalled();
      expect(clearDraftSnapshot).not.toHaveBeenCalled();
      // Try again, now confirmed, finishes it.
      postJSON.mockImplementation(async () => ({}));
      fireEvent.click(screen.getByRole("button", { name: "Try again" }));
      await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
      expect(wipeForSignOut).toHaveBeenCalledTimes(1);
      expect(clearDraftSnapshot).toHaveBeenCalledWith("u1");
      cleanup();
      assign.mockClear();
      wipeForSignOut.mockClear();
      forgetHostedKeyring.mockClear();
      clearDraftSnapshot.mockClear();
    }
    vi.unstubAllGlobals();
  });

  // Something in front of KyPost can answer 401 while the session lives: only
  // /api/auth/me saying signed out confirms it.
  for (const [after, signedOut] of [[{ authenticated: false }, true], [{ authenticated: true, userId: "u1", exportOnly: true, sessionMark: "0f".repeat(16) }, false]] as const) {
    it(`on a 401 is ${signedOut ? "signed out when /me says so" : "not signed out yet while /me is still signed in"}`, async () => {
      const assign = vi.fn();
      vi.stubGlobal("location", { ...window.location, assign });
      let signingOut = false;
      getJSON.mockImplementation(async (url: string) => {
        if (url === "/api/auth/me") return signingOut ? after : { authenticated: true, userId: "u1", role: "user", ssoSession: true, exportOnly: true, sessionMark: "0f".repeat(16) };
        if (url === "/api/mailboxes") return { mailboxes: [] };
        return { folders: [] };
      });
      postJSON.mockImplementation(async () => {
        signingOut = true;
        throw Object.assign(new HttpError("unauthorized"), { status: 401 });
      });
      render(
        <MemoryRouter initialEntries={["/settings/account?tab=export"]}>
          <App />
        </MemoryRouter>
      );
      fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
      if (signedOut) {
        await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
        expect(wipeForSignOut).toHaveBeenCalledTimes(1);
      } else {
        expect(await screen.findByText("Not signed out yet.")).toBeTruthy();
        expect(assign).not.toHaveBeenCalled();
        expect(wipeForSignOut).not.toHaveBeenCalled();
      }
      vi.unstubAllGlobals();
    });
  }
});
