import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router";
import type { KeyringStatus } from "./lib/hostedKeyring";

// A hosted member's setup is finished in the browser first; the server's answer to /api/auth/me
// follows a round trip later. Until then the mail pages still send the member back to setup.

const { getJSON, keyring } = vi.hoisted(() => ({ getJSON: vi.fn(), keyring: { set: (_: KeyringStatus) => {} } }));
vi.mock("./api/client", async (original) => ({ ...(await original<object>()), getJSON: (url: string) => getJSON(url), postJSON: async () => ({}) }));
vi.mock("./lib/hostedKeyring", async (original) => ({
  ...(await original<object>()),
  bringUpHostedKeyring: async () => {},
  subscribeKeyring: (listener: (s: KeyringStatus) => void) => {
    keyring.set = listener;
    listener({ status: "checking" });
    return () => {};
  },
}));

import { App } from "./App";

afterEach(cleanup);

let required = true;
let asked = 0;
let moves = 0;
let path = "";

function Where() {
  const now = useLocation().pathname;
  if (now !== path && ++moves > 20) throw new Error("the pages send each other back and forth");
  path = now;
  return null;
}

/** Opens Mail for a member who owes setup, then reports the browser's part of it as finished. */
async function finishSetup(serverAgrees: boolean) {
  required = true;
  asked = moves = 0;
  getJSON.mockImplementation(async (url: string) => {
    if (url !== "/api/auth/me") return {};
    asked++;
    await new Promise((r) => setTimeout(r, 100)); // a round trip
    return {
      authenticated: true, userId: "u1", username: "ann", role: "user", nativeOnly: true, sessionMark: "m1",
      keyring: { issuer: "https://id.test", orgId: "org_a", userId: "ann", clientId: "kypost" },
      encryptionSetup: { required, offered: false, hasKey: !required, hasRecovery: !required, incomingEnabled: true, keyPolicy: "required", incomingPolicy: "required" },
    };
  });
  render(<MemoryRouter initialEntries={["/read"]}><App /><Where /></MemoryRouter>);
  await screen.findByText("Opening your mailbox…");
  required = !serverAgrees;
  asked = 0;
  act(() => keyring.set({ status: "ready" }));
  await act(() => new Promise((r) => setTimeout(r, 400)));
}

it("asks the server once when setup finishes, then opens the mailbox", async () => {
  await finishSetup(true);
  await waitFor(() => expect(path).toBe("/read"));
  expect(asked).toBe(1);
  expect(screen.queryByText(/temporarily unavailable/)).toBeNull();
});

it("waits on the setup page while the server still wants setup, and asks again on request", async () => {
  await finishSetup(false);
  expect(path).toBe("/setup/encryption");
  expect(asked).toBe(1);
  required = false;
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  await waitFor(() => expect(path).toBe("/read"));
  expect(asked).toBe(2);
});

it("shows a mailbox that is still being set up, and asks for its mail only afterwards", async () => {
  getJSON.mockImplementation(async (url: string) => (url !== "/api/auth/me" ? {} : {
    authenticated: true, userId: "u1", username: "ann", role: "user", nativeOnly: true, sessionMark: "m1",
    keyring: { issuer: "https://id.test", orgId: "org_a", userId: "ann", clientId: "kypost" },
  }));
  getJSON.mockClear();
  render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
  await screen.findByText("Opening your mailbox…");
  act(() => keyring.set({ status: "checking", waiting: true }));
  await screen.findByRole("heading", { name: "Setting up your mailbox" });
  const needMailbox = ["/api/status", "/api/mailboxes", "/api/inbox/folders"];
  const asked = () => needMailbox.filter((path) => getJSON.mock.calls.some(([url]) => url === path));
  expect(asked()).toEqual([]);
  act(() => keyring.set({ status: "ready" }));
  await waitFor(() => expect(asked()).toEqual(needMailbox));
  expect(screen.queryByRole("heading", { name: "Setting up your mailbox" })).toBeNull();
});
