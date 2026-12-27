import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { setContactSession } from "../lib/contactBook";
import { holdReload } from "../lib/reloadHold";

// The real API client, so that a request which finds the session gone does here what it does in the browser.
const { bringUpExportKey, dropExportKey } = vi.hoisted(() => ({ bringUpExportKey: vi.fn(async () => true), dropExportKey: vi.fn() }));
vi.mock("../lib/hostedKeyring", async original => ({ ...await original<object>(), bringUpExportKey, dropExportKey }));

import { ExportOnlyPage } from "./ExportOnlyPage";

const scope = { issuer: "https://id.example.test", orgId: "org", userId: "member", clientId: "mail" };
afterEach(() => { cleanup(); dropExportKey.mockClear(); setContactSession(); vi.unstubAllGlobals(); });

it.each(["the address book", "a photo"])("says that access has ended, saves no file and doesn't reload when the session is gone at %s", async at => {
  const kek = await crypto.subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveBits", "deriveKey"]);
  const book = JSON.stringify({ rows: [{ uid: "a", fn: "Ann", photoRef: "a".repeat(64) + ".enc" }], groups: [] });
  const envelope = await sealEnvelope(kek, { app: "kypost", orgId: "org", userId: "member", purpose: "contacts/1/1", keyVersion: 1 }, new TextEncoder().encode(book));
  setContactSession({ scope, load: async () => ({ kek, key_version: 1 }) as CachedKek });
  const reload = vi.fn(), save = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  vi.stubGlobal("location", { ...window.location, reload });
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url === "/api/mailboxes") return Response.json({ mailboxes: [] });
    if (url === "/api/contact-book" && at === "a photo") return Response.json({ revision: 1, subject: "member", org: "org", book: { photos: [], index: [], envelope: btoa(String.fromCharCode(...new Uint8Array(envelope))) } });
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }));
  render(<MemoryRouter><ExportOnlyPage auth={{ authenticated: false, exportOnly: true, userId: "u1", ssoSession: true, keyring: scope }} /></MemoryRouter>);
  const button = await screen.findByRole<HTMLButtonElement>("button", { name: "Download contacts (vCard)" });
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
  expect(await screen.findByText(/^Your access has ended\. No file was saved/)).toBeTruthy();
  expect(fetch).toHaveBeenCalledTimes(at === "a photo" ? 3 : 2);
  expect(save).not.toHaveBeenCalled();
  expect(dropExportKey).toHaveBeenCalled();
  expect(reload).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Sign in again" }));
  expect(reload).toHaveBeenCalledTimes(1);
});

describe("while the page is open", () => {
  let me: unknown, photo: () => Promise<Response>;
  const replace = vi.fn();
  const focus = () => act(async () => { window.dispatchEvent(new Event("focus")); await new Promise(r => setTimeout(r, 20)); });
  beforeEach(async () => {
    me = { authenticated: true, exportOnly: true, userId: "u1" };
    replace.mockClear();
    const kek = await crypto.subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveBits", "deriveKey"]);
    const book = JSON.stringify({ rows: [{ uid: "a", fn: "Ann", photoRef: "a".repeat(64) + ".enc" }], groups: [] });
    const envelope = await sealEnvelope(kek, { app: "kypost", orgId: "org", userId: "member", purpose: "contacts/1/1", keyVersion: 1 }, new TextEncoder().encode(book));
    setContactSession({ scope, load: async () => ({ kek, key_version: 1 }) as CachedKek });
    vi.stubGlobal("location", { ...window.location, replace, reload: vi.fn() });
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url === "/api/auth/me") return Response.json(me);
      if (url === "/api/mailboxes") return Response.json({ mailboxes: [] });
      if (url === "/api/contact-book") return Response.json({ revision: 1, subject: "member", org: "org", book: { photos: [], index: [], envelope: btoa(String.fromCharCode(...new Uint8Array(envelope))) } });
      return photo();
    }));
    render(<MemoryRouter><ExportOnlyPage auth={{ authenticated: false, exportOnly: true, userId: "u1", ssoSession: true, keyring: scope }} /></MemoryRouter>);
  });

  it("goes into the app by itself once the organisation is active, also when another tab signed in", async () => {
    await focus();
    expect(replace).not.toHaveBeenCalled();
    me = { authenticated: false, exportOver: true };
    await focus();
    expect(replace).toHaveBeenLastCalledWith("/read");
    me = { authenticated: true, userId: "u1" };
    await focus();
    expect(replace).toHaveBeenCalledTimes(2);
    expect(screen.queryByText(/access has ended/)).toBeNull();
  });

  it("asks by itself every few seconds", async () => {
    cleanup();
    vi.useFakeTimers();
    try {
      me = { authenticated: false, exportOver: true };
      render(<MemoryRouter><ExportOnlyPage auth={{ authenticated: false, exportOnly: true, userId: "u1", ssoSession: true }} /></MemoryRouter>);
      await act(async () => { await vi.advanceTimersByTimeAsync(15_100); });
      expect(replace).toHaveBeenCalledWith("/read");
    } finally { vi.useRealTimers(); }
  });

  it("never leaves a download under way, nor what it says about one that was stopped", async () => {
    let answer = (_: Response) => {};
    photo = () => new Promise(r => { answer = r; });
    const button = await screen.findByRole<HTMLButtonElement>("button", { name: "Download contacts (vCard)" });
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(fetch).toHaveBeenCalledWith(expect.stringContaining("/photos/"), expect.anything()));
    me = { authenticated: false, exportOver: true };
    await focus();
    expect(fetch).not.toHaveBeenCalledWith("/api/auth/me", expect.anything());
    answer(Response.json({ error: "unauthorized" }, { status: 401 }));
    expect(await screen.findByText(/^Your access has ended\. No file was saved/)).toBeTruthy();
    await focus();
    expect(replace).not.toHaveBeenCalled();
  });

  it("asks once at a time, and goes later when the tab is hidden before the answer comes", async () => {
    let answer = (_: Response) => {};
    const visible = vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
    try {
      const asked = vi.fn(() => new Promise<Response>(r => { answer = r; }));
      vi.stubGlobal("fetch", asked);
      document.dispatchEvent(new Event("visibilitychange"));
      await focus();
      expect(asked).toHaveBeenCalledTimes(1);
      visible.mockReturnValue("hidden");
      await act(async () => { answer(Response.json({ authenticated: false, exportOver: true })); await new Promise(r => setTimeout(r, 20)); });
      expect(replace).not.toHaveBeenCalled();
      expect(screen.queryByText(/access has ended/)).toBeNull();
      expect(dropExportKey).not.toHaveBeenCalled();
      visible.mockReturnValue("visible");
      await focus();
      expect(replace).toHaveBeenCalledExactlyOnceWith("/read");
      expect(asked).toHaveBeenCalledTimes(1);
    } finally { visible.mockRestore(); }
  });

  it("leaves the key to a download that starts before the answer comes, and goes only when nothing holds the page", async () => {
    let answer = (_: Response) => {};
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(r => { answer = r; })));
    await focus();
    const release = holdReload();
    try {
      await act(async () => { answer(Response.json({ authenticated: true, userId: "u1" })); await new Promise(r => setTimeout(r, 20)); });
      await focus();
      expect(replace).not.toHaveBeenCalled();
      expect(dropExportKey).not.toHaveBeenCalled();
    } finally { release(); }
    await focus();
    expect(replace).toHaveBeenCalledExactlyOnceWith("/read");
  });

  it("doesn't leave over a sign-out that starts before the answer comes", async () => {
    let answer = (_: Response) => {};
    vi.stubGlobal("fetch", vi.fn((url: string) => new Promise<Response>(r => { if (url === "/api/auth/me") answer = r; })));
    await focus();
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await act(async () => { answer(Response.json({ authenticated: false, exportOver: true })); await new Promise(r => setTimeout(r, 20)); });
    expect(replace).not.toHaveBeenCalled();
  });

  it("says that access has ended when it is over for another reason", async () => {
    me = { authenticated: false };
    await focus();
    expect(screen.getByText(/this page can't read anything more/)).toBeTruthy();
    expect(dropExportKey).toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
  });

  it("forgets its keys and says that access has ended when another tab signs out", async () => {
    await focus();
    window.dispatchEvent(new StorageEvent("storage", { key: "kypost-mail-export:signed-out", newValue: "1" }));
    expect(await screen.findByText(/this page can't read anything more/)).toBeTruthy();
    expect(dropExportKey).toHaveBeenCalled();
  });
});
