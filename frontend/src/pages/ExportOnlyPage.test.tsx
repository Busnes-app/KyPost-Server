import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";
import { setContactSession } from "../lib/contactBook";

// The real API client, so that a request which finds the session gone does here what it does in the browser.
const { bringUpExportKey, dropExportKey } = vi.hoisted(() => ({ bringUpExportKey: vi.fn(async () => true), dropExportKey: vi.fn() }));
vi.mock("../lib/hostedKeyring", async original => ({ ...await original<object>(), bringUpExportKey, dropExportKey }));

import { ExportOnlyPage } from "./ExportOnlyPage";

const scope = { issuer: "https://id.example.test", orgId: "org", userId: "member", clientId: "mail" };
afterEach(() => { cleanup(); setContactSession(); vi.unstubAllGlobals(); });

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
