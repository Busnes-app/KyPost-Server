import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { bindSessionUser, postJSON } from "../api/client";
import { renewPushSubscription } from "./browserPush";

const user = vi.hoisted(() => ({ id: "alice" }));
vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  postJSON: vi.fn(),
  sessionUserId: () => user.id
}));

const subscription = { toJSON: () => ({ endpoint: "https://push/1" }), unsubscribe: vi.fn().mockResolvedValue(true) };
const path = "/api/notifications/subscriptions";

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
  user.id = "alice";
  vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => ({ pushManager: { getSubscription: async () => subscription } }) } });
});
afterEach(() => {
  vi.unstubAllGlobals();
  bindSessionUser("");
});

describe("renewPushSubscription", () => {
  it("stores this account's subscription again, also when the server has ended it", async () => {
    window.localStorage.setItem("kypost-push-owner", "alice");
    await renewPushSubscription();
    expect(postJSON).toHaveBeenCalledExactlyOnceWith(path, { endpoint: "https://push/1" });
    expect(subscription.unsubscribe).not.toHaveBeenCalled();
  });

  it("asks about one it cannot place, and keeps it when the server knows it", async () => {
    vi.mocked(postJSON).mockResolvedValue({ known: true });
    await renewPushSubscription();
    expect(postJSON).toHaveBeenNthCalledWith(1, path, { endpoint: "https://push/1", refresh: true });
    expect(window.localStorage.getItem("kypost-push-owner")).toBe("alice");
    expect(subscription.unsubscribe).not.toHaveBeenCalled();
  });

  it("drops somebody else's", async () => {
    window.localStorage.setItem("kypost-push-owner", "alice");
    user.id = "bob";
    vi.mocked(postJSON).mockResolvedValue({ known: false });
    await renewPushSubscription();
    expect(postJSON).toHaveBeenCalledExactlyOnceWith(path, { endpoint: "https://push/1", refresh: true });
    expect(subscription.unsubscribe).toHaveBeenCalledOnce();
    expect(window.localStorage.getItem("kypost-push-owner")).toBeNull();
  });

  it("leaves it alone when a server without this answer does not say", async () => {
    vi.mocked(postJSON).mockResolvedValue({ ok: true });
    await renewPushSubscription();
    expect(subscription.unsubscribe).not.toHaveBeenCalled();
  });
});
