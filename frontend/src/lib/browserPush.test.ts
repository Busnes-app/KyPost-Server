import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { deleteJSON, getJSON, postJSON } from "../api/client";
import { dropPushSubscription, enablePushSubscription, pushIsOn, renewPushSubscription } from "./browserPush";

const user = vi.hoisted(() => ({ id: "alice" }));
vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  getJSON: vi.fn(),
  postJSON: vi.fn(),
  deleteJSON: vi.fn(),
  sessionUserId: () => user.id
}));

// One browser, its push service and one server, for two accounts.
let held: PushSubscription | null;
let ended: string[]; // endpoints the push service no longer takes
let rows: Set<string>; // what the server stored: "<account> <endpoint>"
let made: number;

function subscriptionAt(endpoint: string): PushSubscription {
  return {
    endpoint,
    toJSON: () => ({ endpoint }),
    unsubscribe: async () => {
      held = null;
      ended.push(endpoint);
      return true;
    }
  } as unknown as PushSubscription;
}
const subscribe = vi.fn();
const push = { getSubscription: async () => held, subscribe } as unknown as PushManager;
/** Accounts whose mail notices still reach this browser. */
const reached = () => [...rows].filter((r) => !ended.includes(r.split(" ")[1])).sort();
const record = () => window.localStorage.getItem("kypost-push-owner");

beforeEach(() => {
  window.localStorage.clear();
  user.id = "alice";
  held = subscriptionAt("https://push/old");
  ended = [];
  rows = new Set();
  made = 0;
  subscribe.mockReset().mockImplementation(async () => (held = subscriptionAt(`https://push/new${++made}`)));
  vi.mocked(getJSON).mockReset().mockResolvedValue({ publicKey: "AAAA" });
  vi.mocked(postJSON).mockReset().mockImplementation(async (_, body) => {
    rows.add(`${user.id} ${(body as { endpoint: string }).endpoint}`);
    return { ok: true };
  });
  vi.mocked(deleteJSON).mockReset().mockImplementation(async (_, body) => ({ removed: rows.delete(`${user.id} ${(body as { endpoint: string }).endpoint}`) }));
  vi.stubGlobal("Notification", { permission: "granted" });
  vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => ({ pushManager: push }) } });
});
afterEach(() => vi.unstubAllGlobals());

describe("at a visit", () => {
  it("stores this account's again, also when the server has ended it", async () => {
    await enablePushSubscription(push);
    rows.clear();
    await renewPushSubscription();
    expect(reached()).toEqual(["alice https://push/new1"]);
    expect(subscribe).toHaveBeenCalledOnce();
    expect(await pushIsOn()).toBe(true);
  });

  it("replaces one without a record that two accounts stored, and only this account gets the new one", async () => {
    rows = new Set(["alice https://push/old", "bob https://push/old"]);
    await renewPushSubscription();
    expect(ended).toEqual(["https://push/old"]);
    expect(reached()).toEqual(["alice https://push/new1"]);
    expect(record()).toBe("alice https://push/new1");
    expect(await pushIsOn()).toBe(true);
  });

  it("only drops one without a record when this account had no notifications here", async () => {
    rows = new Set(["bob https://push/old"]);
    await renewPushSubscription();
    expect(reached()).toEqual([]);
    expect(subscribe).not.toHaveBeenCalled();
    expect(await pushIsOn()).toBe(false);
  });

  it("drops one recorded for somebody else and makes none", async () => {
    await enablePushSubscription(push);
    user.id = "bob";
    await renewPushSubscription();
    expect(reached()).toEqual([]);
    expect(held).toBeNull();
    expect(await pushIsOn()).toBe(false);
  });

  it("does not trust the record for one the browser replaced since", async () => {
    await enablePushSubscription(push);
    held = subscriptionAt("https://push/replaced");
    rows.add("bob https://push/replaced"); // while bob was signed in
    await renewPushSubscription();
    expect(ended).toContain("https://push/replaced");
    expect(held).toBeNull();
  });

  it.each([
    ["the browser makes none", () => subscribe.mockRejectedValue(new Error("no push service"))],
    ["the server doesn't take it", () => vi.mocked(postJSON).mockRejectedValue(new Error("offline"))]
  ])("is off, the old one gone, when %s", async (_, fail) => {
    rows = new Set(["alice https://push/old", "bob https://push/old"]);
    fail();
    await expect(renewPushSubscription()).rejects.toThrow();
    expect(reached()).toEqual([]);
    expect(held).toBeNull();
    expect(await pushIsOn()).toBe(false);
  });

  it("asks nobody for permission again", async () => {
    rows = new Set(["alice https://push/old"]);
    vi.stubGlobal("Notification", { permission: "default" });
    await renewPushSubscription();
    expect(subscribe).not.toHaveBeenCalled();
    expect(reached()).toEqual([]);
  });

  it("changes nothing while the server cannot be asked", async () => {
    rows = new Set(["alice https://push/old"]);
    vi.mocked(deleteJSON).mockRejectedValue(new Error("offline"));
    await expect(renewPushSubscription()).rejects.toThrow("offline");
    expect(held).not.toBeNull();
    expect(await pushIsOn()).toBe(false); // no record: not shown as on
  });

  it("keeps this account's record when storing it again fails", async () => {
    await enablePushSubscription(push);
    vi.mocked(postJSON).mockRejectedValueOnce(new Error("offline"));
    await expect(renewPushSubscription()).rejects.toThrow("offline");
    expect(await pushIsOn()).toBe(true);
  });

  it("lets only one tab at a time replace it", async () => {
    rows = new Set(["alice https://push/old"]);
    let last: Promise<unknown> = Promise.resolve();
    const locks = { request: (_: string, work: () => Promise<unknown>) => (last = last.then(work, work)) };
    vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => ({ pushManager: push }) }, locks });
    await Promise.all([renewPushSubscription(), renewPushSubscription()]);
    expect(subscribe).toHaveBeenCalledOnce();
    expect(reached()).toEqual(["alice https://push/new1"]);
  });
});

describe("turning notifications on", () => {
  it("keeps this account's", async () => {
    await enablePushSubscription(push);
    const own = held;
    await enablePushSubscription(push);
    expect(held).toBe(own);
  });

  it.each(["recorded for somebody else", "without a record"])("never takes over one %s", async (kind) => {
    rows = new Set(["bob https://push/old", "alice https://push/old"]);
    if (kind !== "without a record") window.localStorage.setItem("kypost-push-owner", "bob https://push/old");
    await enablePushSubscription(push);
    expect(ended).toEqual(["https://push/old"]);
    expect(reached()).toEqual(["alice https://push/new1"]);
  });

  it("stops when the browser will not let go of it", async () => {
    held = { ...subscriptionAt("https://push/old"), unsubscribe: async () => false } as unknown as PushSubscription;
    await expect(dropPushSubscription(held)).rejects.toThrow("kept");
    await expect(enablePushSubscription(push)).rejects.toThrow("kept");
    expect(subscribe).not.toHaveBeenCalled();
  });
});
