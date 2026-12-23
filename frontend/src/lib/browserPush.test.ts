import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HttpError, postJSON } from "../api/client";
import { dropPushSubscription, ownPushSubscription, renewPushSubscription, storePushSubscription } from "./browserPush";

const user = vi.hoisted(() => ({ id: "alice" }));
vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  postJSON: vi.fn(),
  sessionUserId: () => user.id
}));

const path = "/api/notifications/subscriptions";
// One browser and one server for two accounts.
let held: PushSubscription | null;
let rows: Set<string>;
let older: boolean;

function subscriptionAt(endpoint: string): PushSubscription {
  return { endpoint, toJSON: () => ({ endpoint }), unsubscribe: async () => { held = null; return true; } } as unknown as PushSubscription;
}
const push = { getSubscription: async () => held } as unknown as PushManager;

beforeEach(() => {
  window.localStorage.clear();
  user.id = "alice";
  held = subscriptionAt("https://push/1");
  rows = new Set();
  older = false;
  vi.mocked(postJSON).mockReset().mockImplementation(async (url, body) => {
    const row = `${user.id} ${(body as { endpoint: string }).endpoint}`;
    if (url === `${path}/renew`) {
      if (older) throw new HttpError("unknown api endpoint", 404, null);
      return { known: rows.has(row) };
    }
    rows.add(row);
    return { ok: true };
  });
  vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => ({ pushManager: push }) } });
});
afterEach(() => vi.unstubAllGlobals());

const alices = "alice https://push/1";

describe("renewing at a visit", () => {
  it("stores this account's again, also when the server has ended it", async () => {
    await storePushSubscription(held!);
    rows.clear();
    await renewPushSubscription();
    expect([...rows]).toEqual([alices]);
    expect(held).not.toBeNull();
  });

  it("keeps one from before owners were recorded when the server knows it", async () => {
    rows.add(alices);
    await renewPushSubscription();
    expect(held).not.toBeNull();
    expect(window.localStorage.getItem("kypost-push-owner")).toBe(alices);
  });

  it.each([false, true])("drops somebody else's and stores nothing (older server: %s)", async (isOlder) => {
    await storePushSubscription(held!);
    older = isOlder;
    user.id = "bob";
    await renewPushSubscription();
    expect(held).toBeNull();
    expect([...rows]).toEqual([alices]); // ended at the push service, which tells the server
  });

  it("drops one nobody recorded when the server says it is not this account's", async () => {
    await renewPushSubscription();
    expect(held).toBeNull();
    expect(rows.size).toBe(0);
  });

  it("changes nothing when neither the browser nor an older server can say", async () => {
    older = true;
    await renewPushSubscription();
    expect(held).not.toBeNull();
    expect(rows.size).toBe(0);
  });

  it("does not trust the record for one the browser replaced since", async () => {
    await storePushSubscription(held!);
    held = subscriptionAt("https://push/2");
    rows = new Set(["bob https://push/2"]); // replaced while bob was signed in
    await renewPushSubscription();
    expect(held).toBeNull();
    expect([...rows]).toEqual(["bob https://push/2"]);
  });

  it("records no owner when storing fails", async () => {
    await storePushSubscription(held!);
    user.id = "bob";
    vi.mocked(postJSON).mockRejectedValueOnce(new Error("offline"));
    await expect(storePushSubscription(held!)).rejects.toThrow("offline");
    expect(window.localStorage.getItem("kypost-push-owner")).toBeNull();
  });
});

describe("turning notifications on", () => {
  it("keeps this account's", async () => {
    await storePushSubscription(held!);
    expect(await ownPushSubscription(push)).toBe(held);
  });

  it.each([
    ["recorded", false],
    ["recorded, older server", true]
  ])("never takes over somebody else's (%s)", async (_, isOlder) => {
    await storePushSubscription(held!);
    older = isOlder;
    user.id = "bob";
    expect(await ownPushSubscription(push)).toBeNull();
    expect(held).toBeNull();
  });

  it.each([false, true])("makes a new one when it cannot be shown to be this account's (older server: %s)", async (isOlder) => {
    older = isOlder;
    expect(await ownPushSubscription(push)).toBeNull();
    expect(held).toBeNull();
  });

  it("stops when the browser will not let go of it", async () => {
    held = { ...subscriptionAt("https://push/1"), unsubscribe: async () => false } as unknown as PushSubscription;
    await expect(dropPushSubscription(held)).rejects.toThrow("kept");
    await expect(ownPushSubscription(push)).rejects.toThrow("kept");
  });
});
