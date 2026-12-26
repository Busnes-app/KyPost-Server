import { afterEach, describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("./ky-ui/brand.json", async () => ({ default: (await import("./ky-ui/brand-krotri.json")).default }));
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// AC6: when the session lookup gets no answer, a 5xx or a 429, the shell says Krotri Mail is
// unavailable and offers Try again, never the sign-in form; a real signed-out answer still
// renders sign-in.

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
  bindSessionUser: () => true,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  selectedMailboxId: () => "",
  onMailboxGone: () => {},
  mailboxHeaders: () => ({})
}));

import { App } from "./App";

function renderApp() {
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <App />
    </MemoryRouter>
  );
}

afterEach(() => {
  cleanup();
  getJSON.mockReset();
  vi.unstubAllGlobals();
});

describe("App when KyPost is unavailable", () => {
  it("says that the app is turned off, not that the person is signed out", async () => {
    const off = new HttpError(403);
    off.body = { code: "org_not_active" };
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") throw off;
      return {};
    });
    renderApp();
    expect(await screen.findByText("Krotri Mail is turned off for your organisation")).toBeTruthy();
    expect(screen.getByText(/Nothing was deleted, and you have not been signed out/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /sign in/i })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Still turned off.")).toBeTruthy();
  });

  for (const [name, failure] of [
    ["a 503", new HttpError(503)],
    ["a 429", new HttpError(429)],
    ["no answer", new TypeError("Failed to fetch")]
  ] as const) {
    it(`shows the unavailable state for ${name}, and Try again re-requests`, async () => {
      getJSON.mockImplementation(async (url: string) => {
        if (url === "/api/auth/me") throw failure;
        return {};
      });
      renderApp();
      expect(await screen.findByText("Krotri Mail is temporarily unavailable")).toBeTruthy();
      expect(screen.getByText(/You have not been signed out/)).toBeTruthy();
      expect(screen.queryByLabelText(/password/i)).toBeNull();
      expect(screen.queryByRole("button", { name: /sign in/i })).toBeNull();
      const calls = getJSON.mock.calls.filter(([u]) => u === "/api/auth/me").length;
      const retry = screen.getByRole("button", { name: "Try again" });
      await userEvent.click(retry);
      await waitFor(() => expect(getJSON.mock.calls.filter(([u]) => u === "/api/auth/me").length).toBe(calls + 1));
      expect(retry.hasAttribute("disabled")).toBe(false);
    });
  }

  it("renders sign-in for a real signed-out answer, and after a successful retry", async () => {
    let down = true;
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") {
        if (down) throw new HttpError(503);
        return { authenticated: false };
      }
      if (url === "/api/auth/sso-config?browser=1") return { enabled: false };
      return {};
    });
    renderApp();
    await screen.findByText("Krotri Mail is temporarily unavailable");
    down = false;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(screen.queryByText("Krotri Mail is temporarily unavailable")).toBeNull());
    expect(await screen.findByRole("button", { name: /sign in/i })).toBeTruthy();
  });

  it("keeps focus on Try again while it retries, then says it is still unavailable", async () => {
    let fail: (e: unknown) => void = () => {};
    let held = false;
    getJSON.mockImplementation((url: string) => {
      if (url !== "/api/auth/me") return Promise.resolve({});
      if (!held) return Promise.reject(new HttpError(503));
      return new Promise((_, reject) => { fail = reject; });
    });
    renderApp();
    await screen.findByText("Krotri Mail is temporarily unavailable");
    // The sign-in page's brand and card, and an alert that does not re-announce the button.
    expect(screen.getByRole("heading", { name: "Krotri Mail" }).closest(".ky-auth-brand")).toBeTruthy();
    const alert = screen.getByRole("alert");
    expect(alert.closest(".ky-auth-card")).toBeTruthy();
    expect(alert.querySelector("button")).toBeNull();
    held = true;
    const retry = screen.getByRole("button", { name: "Try again" });
    retry.focus();
    await userEvent.click(retry);
    const busy = await screen.findByRole("button", { name: "Trying…" });
    expect(busy.getAttribute("aria-disabled")).toBe("true");
    expect(busy.hasAttribute("disabled")).toBe(false);
    expect(document.activeElement).toBe(busy);
    fail(new HttpError(503));
    expect(await screen.findByText("Still unavailable.")).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Try again" }));
  });

  it("treats a proxy's 401 as signed out", async () => {
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/auth/me") throw new HttpError(401);
      if (url === "/api/auth/sso-config?browser=1") return { enabled: false };
      return {};
    });
    renderApp();
    expect(await screen.findByRole("button", { name: /sign in/i })).toBeTruthy();
    expect(screen.queryByText("Krotri Mail is temporarily unavailable")).toBeNull();
  });
});

const startHostedSignIn = vi.hoisted(() => vi.fn());
vi.mock("./lib/hostedKeyring", async (original) => ({ ...(await original<object>()), startHostedSignIn }));

it("carries the original protected route through the hosted sign-in hand-off", async () => {
  const replace = vi.fn();
  vi.stubGlobal("location", { ...window.location, replace });
  getJSON.mockImplementation(async (url: string) => {
    if (url === "/api/auth/me") throw new HttpError(401);
    if (url === "/api/auth/sso-config?browser=1") return { enabled: true, hosted: true };
    return {};
  });
  render(
    <MemoryRouter initialEntries={["/settings/account?tab=export#history"]}>
      <App />
    </MemoryRouter>
  );
  await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledWith("/settings/account?tab=export#history", ""));
  expect(replace).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Password")).toBeNull();
});
