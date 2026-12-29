import { expect, it, vi } from "vitest";
import { fireEvent, render, renderHook, screen } from "@testing-library/react";
import type { AuthState } from "../auth";

const bringUpHostedKeyring = vi.hoisted(() => vi.fn(async () => {}));
vi.mock("../lib/hostedKeyring", async (original) => ({ ...(await original<object>()), bringUpHostedKeyring }));

import { MailboxWaitPage, useHostedKeyring } from "./HostedKeyring";

// The unlocked key goes with an ended session, and a hosted member has no
// unlock form: the same person signing in again needs the key brought up again.
it("brings the mail key up again when the same member signs in after a sign-out", () => {
  const keyring = { issuer: "https://id.example.com", orgId: "o", userId: "u", clientId: "c" };
  const member = { authenticated: true, userId: "u", keyring } as unknown as AuthState;
  const { rerender } = renderHook(({ auth }) => useHostedKeyring(auth), { initialProps: { auth: member } });
  rerender({ auth: { ...member } });
  expect(bringUpHostedKeyring).toHaveBeenCalledTimes(1);
  rerender({ auth: { authenticated: false } as AuthState });
  rerender({ auth: member });
  expect(bringUpHostedKeyring).toHaveBeenCalledTimes(2);
});

it("says that a mailbox is still being set up, and lets the member sign out", () => {
  const onSignOut = vi.fn();
  render(<MailboxWaitPage onSignOut={onSignOut} />);
  expect(screen.getByRole("heading", { name: "Setting up your mailbox" })).toBeTruthy();
  expect(screen.getByRole("status").textContent).toMatch(/opens your mail by itself/);
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(onSignOut).toHaveBeenCalledTimes(1);
});
