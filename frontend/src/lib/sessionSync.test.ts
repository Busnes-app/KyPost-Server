import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";

const me = vi.fn();
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  getJSON: (url: string) => me(url)
}));

import { announceSessionChange, watchSessionChanges } from "./sessionSync";

let stop = () => {};
beforeEach(() => {
  me.mockReset();
  localStorage.clear();
});
afterEach(() => stop());

const otherTab = () => window.dispatchEvent(new StorageEvent("storage", { key: "kypost-session-changed", newValue: crypto.randomUUID() }));
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

it("marks a change with a fresh random value that names nobody", () => {
  announceSessionChange();
  const first = localStorage.getItem("kypost-session-changed");
  announceSessionChange();
  const second = localStorage.getItem("kypost-session-changed");
  expect(first).toMatch(/^[0-9a-f-]{36}$/);
  expect(second).not.toBe(first);
});

it("acts when another tab leaves a different account, or none, signed in", async () => {
  const changed = vi.fn();
  stop = watchSessionChanges(() => "u1", changed);

  me.mockResolvedValueOnce({ authenticated: true, userId: "u2" });
  otherTab();
  await settle();
  expect(changed).toHaveBeenCalledTimes(1);

  me.mockRejectedValueOnce(new HttpError("unauthorized", 401, null));
  otherTab();
  await settle();
  expect(changed).toHaveBeenCalledTimes(2);
});

it("does nothing for the same account, an unanswered check, another key, or before this tab knows its account", async () => {
  const changed = vi.fn();
  let shown: string | null | undefined = "u1";
  stop = watchSessionChanges(() => shown, changed);

  // A reloaded tab announcing the account every tab already shows: no loop.
  me.mockResolvedValueOnce({ authenticated: true, userId: "u1" });
  otherTab();
  await settle();
  me.mockRejectedValueOnce(new TypeError("Failed to fetch"));
  otherTab();
  await settle();
  me.mockRejectedValueOnce(new HttpError("unavailable", 503, null));
  otherTab();
  await settle();
  window.dispatchEvent(new StorageEvent("storage", { key: "ky-theme", newValue: "dark" }));
  await settle();
  shown = undefined;
  me.mockResolvedValueOnce({ authenticated: true, userId: "u2" });
  otherTab();
  await settle();
  expect(me).toHaveBeenCalledTimes(4);
  expect(changed).not.toHaveBeenCalled();
});
