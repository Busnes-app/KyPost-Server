import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";

type Session = { unlocked: boolean; bootstrap: { keyring: { addressSecret?: string } } | null };
const session = vi.hoisted(() => ({ tell: null as null | ((s: unknown) => void) }));
vi.mock("../lib/pgpSession", () => ({ subscribePGPSession: (listener: (s: unknown) => void) => { session.tell = listener; return () => { session.tell = null; }; } }));
const keys = vi.hoisted(() => ({ state: { changed: [] as { address: string; restored: boolean }[] }, check: vi.fn(async () => {}), dismiss: vi.fn() }));
vi.mock("../lib/addressKeyPublisher", () => ({ addressKeyState: () => keys.state, subscribeAddressKeys: () => () => {}, checkAddressKeys: keys.check, dismissChangedAddressKeys: keys.dismiss }));

import { AddressKeyNotice } from "./AddressKeyNotice";

afterEach(() => { cleanup(); vi.useRealTimers(); keys.check.mockClear(); keys.state = { changed: [] }; });
const tell = (s: Session) => act(() => session.tell!(s));

it("starts a check some seconds after an unlock, and none for an account without the secret or a locked one", () => {
  vi.useFakeTimers();
  render(<AddressKeyNotice />);
  const ready = { unlocked: true, bootstrap: { keyring: { addressSecret: "A" } } };
  for (const s of [{ ...ready, unlocked: false }, { unlocked: true, bootstrap: { keyring: {} } }, { unlocked: true, bootstrap: null }]) {
    tell(s);
    vi.advanceTimersByTime(60_000);
  }
  tell(ready);
  tell({ ...ready, unlocked: false });
  vi.advanceTimersByTime(60_000);
  expect(keys.check).not.toHaveBeenCalled();
  tell(ready);
  tell(ready);
  vi.advanceTimersByTime(1000);
  expect(keys.check).not.toHaveBeenCalled();
  vi.advanceTimersByTime(60_000);
  expect(keys.check).toHaveBeenCalledTimes(1);
  expect(keys.check).toHaveBeenCalledWith();
});

it("names the addresses whose key was another one, and says whether the right one is back", () => {
  render(<AddressKeyNotice />);
  expect(screen.queryByRole("alert")).toBeNull();
  cleanup();
  keys.state = { changed: [{ address: "a@example.test", restored: true }, { address: "b@example.test", restored: false }] };
  render(<AddressKeyNotice />);
  expect(screen.getByRole("alert").textContent).toMatch(/a@example\.test, b@example\.test.*not yours.*could not be put back yet/);
  cleanup();
  keys.state = { changed: [{ address: "a@example.test", restored: true }] };
  render(<AddressKeyNotice />);
  expect(screen.getByRole("alert").textContent).toMatch(/is back in place now/);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(keys.dismiss).toHaveBeenCalledTimes(1);
});
