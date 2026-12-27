import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { AuthContext } from "../auth";

const mocks = vi.hoisted(() => ({ add: vi.fn(), load: vi.fn(async () => undefined), session: { bootstrap: null as unknown } }));
vi.mock("../lib/hostedKeyring", () => ({ addHostedAddressSecret: mocks.add }));
vi.mock("../lib/pgpSession", () => ({ loadPGPSession: mocks.load, pgpSessionState: () => mocks.session, subscribePGPSession: () => () => {} }));

import { AddressSecretNotice } from "./AddressSecretNotice";

const scope = { issuer: "https://id.example.test", orgId: "o", userId: "u", clientId: "c" };
const show = (boot: unknown, keyring: typeof scope | undefined = scope) => {
  mocks.session = { bootstrap: boot };
  render(<AuthContext.Provider value={{ authenticated: true, keyring } as ComponentProps<typeof AuthContext.Provider>["value"]}><AddressSecretNotice /></AuthContext.Provider>);
};
afterEach(() => { cleanup(); vi.clearAllMocks(); });

it("is shown only to a hosted account with complete keys and no address secret", () => {
  const show1 = (...args: Parameters<typeof show>) => { show(...args); const there = screen.queryByRole("button") !== null; cleanup(); return there; };
  expect(show1({ publicKeyV6: "v6", keyring: {} })).toBe(true);
  expect(show1({ publicKeyV6: "v6", keyring: { addressSecret: "F" } })).toBe(false);
  expect(show1({ publicKeyV6: undefined, keyring: null })).toBe(false);
  expect(show1(null)).toBe(false);
  mocks.session = { bootstrap: { publicKeyV6: "v6", keyring: {} } };
  render(<AddressSecretNotice />); // a self-hosted account
  expect(screen.queryByRole("button")).toBeNull();
  expect(mocks.add).not.toHaveBeenCalled();
});

it("says what it means for paired phones before and after, and reports a failure", async () => {
  mocks.add.mockRejectedValueOnce(new Error("network"));
  show({ publicKeyV6: "v6", keyring: {} });
  expect(screen.getByRole("note").textContent).toContain("each paired phone needs a new code");
  await userEvent.click(screen.getByRole("button", { name: "Prepare my account" }));
  expect((await screen.findByRole("alert")).textContent).toBe("network");
  await userEvent.click(screen.getByRole("button", { name: "Prepare my account" }));
  expect((await screen.findByRole("status")).textContent).toContain("give each paired phone a new code");
  expect(mocks.add).toHaveBeenCalledWith(scope);
});
