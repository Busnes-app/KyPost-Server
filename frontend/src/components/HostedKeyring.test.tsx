import { expect, it, vi } from "vitest";
import { renderHook } from "@testing-library/react";
import type { AuthState } from "../auth";

const bringUpHostedKeyring = vi.hoisted(() => vi.fn(async () => {}));
vi.mock("../lib/hostedKeyring", async (original) => ({ ...(await original<object>()), bringUpHostedKeyring }));

import { useHostedKeyring } from "./HostedKeyring";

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
