import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

// Another tab signing in or out: this tab checks who is signed in now and, if
// that is not the account it shows, drops its vault and reloads (lib/sessionSync.ts).

const { HttpError, getJSON } = vi.hoisted(() => {
  class HttpError extends Error {
    status: number;
    body: unknown = null;
    constructor(status: number) {
      super(`request failed: ${status}`);
      this.status = status;
    }
  }
  return { HttpError, getJSON: vi.fn() };
});
vi.mock("./api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  postJSON: async () => ({}),
  putJSON: async () => ({}),
  deleteJSON: async () => ({}),
  HttpError,
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectMailbox: () => {},
  selectedMailboxId: () => "",
  onMailboxGone: () => {},
  mailboxHeaders: () => ({})
}));
const clearPGPSession = vi.fn();
vi.mock("./lib/pgpSession", async (original) => ({ ...(await original<object>()), clearPGPSession: () => clearPGPSession() }));

import { App } from "./App";

const reload = vi.fn();
afterEach(() => {
  cleanup();
  getJSON.mockReset();
  vi.unstubAllGlobals();
});

it("announces its account, and reloads without its vault when another tab signs someone in", async () => {
  vi.stubGlobal("location", { ...window.location, reload });
  let signedIn: string | null = null;
  getJSON.mockImplementation(async (url: string) => {
    if (url === "/api/auth/me") return signedIn ? { authenticated: true, userId: signedIn } : { authenticated: false };
    if (url === "/api/auth/sso-config?browser=1") return { enabled: false };
    return {};
  });
  localStorage.removeItem("kypost-session-changed");
  render(<MemoryRouter initialEntries={["/"]}><App /></MemoryRouter>);
  await screen.findByRole("button", { name: /sign in/i });
  expect(localStorage.getItem("kypost-session-changed")).toMatch(/^[0-9a-f-]{36}$/);

  // The other tab's sign-in, as this tab sees it.
  signedIn = "u2";
  window.dispatchEvent(new StorageEvent("storage", { key: "kypost-session-changed", newValue: crypto.randomUUID() }));
  await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  expect(clearPGPSession).toHaveBeenCalled();
});
