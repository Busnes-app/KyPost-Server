import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { getJSON, postJSON } from "../../api/client";
import { NotificationPrefs } from "./NotificationPrefs";

vi.mock("../../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../api/client")>()),
  getJSON: vi.fn(),
  postJSON: vi.fn(),
  sessionUserId: () => "bob"
}));

const at = (endpoint: string, unsubscribe = vi.fn()) => ({ endpoint, toJSON: () => ({ endpoint }), unsubscribe }) as unknown as PushSubscription;

beforeEach(() => {
  vi.mocked(getJSON).mockImplementation(async (path) => (path === "/api/notifications/vapid-public-key" ? { publicKey: "AAAA" } : {}));
  vi.mocked(postJSON).mockResolvedValue({ ok: true, sent: 1, subscriptions: 1 });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

it("a test notification never registers the subscription an earlier account left in this browser", async () => {
  let held: PushSubscription | null = null;
  const unsubscribe = vi.fn(async () => { held = null; return true; });
  held = at("https://push/alice", unsubscribe);
  window.localStorage.setItem("kypost-push-owner", "alice https://push/alice");
  const pushManager = { getSubscription: async () => held, subscribe: async () => (held = at("https://push/bob")) };
  const registration = { pushManager };
  vi.stubGlobal("Notification", { permission: "granted" });
  vi.stubGlobal("PushManager", class {});
  Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: { register: async () => registration, ready: Promise.resolve(registration), getRegistration: async () => registration } });

  render(<NotificationPrefs />);
  expect(await screen.findByText(/Notifications are off in this browser/)).toBeTruthy();
  fireEvent.click(await screen.findByRole("button", { name: "Send Test Notification" }));
  await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/notifications/test", expect.anything()));

  expect(await screen.findByText("Notifications are set up in this browser.")).toBeTruthy();
  expect(unsubscribe).toHaveBeenCalledOnce();
  expect(vi.mocked(postJSON).mock.calls.filter(([path]) => path === "/api/notifications/subscriptions")).toEqual([["/api/notifications/subscriptions", { endpoint: "https://push/bob" }]]);
  expect(window.localStorage.getItem("kypost-push-owner")).toBe("bob https://push/bob");
  Reflect.deleteProperty(navigator, "serviceWorker");
});
