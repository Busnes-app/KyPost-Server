// The inbox refreshes on a 30 s timer only while the tab is visible, and at
// once when a hidden tab is shown again.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";

const getJSON = vi.fn();

vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  selectedMailboxId: () => "",
  postJSON: vi.fn(),
  downloadFile: vi.fn(),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));
vi.mock("../api/pgp", () => ({ getPGPMessagePayload: vi.fn() }));
vi.mock("../lib/pgpClient", () => ({ decryptMessage: vi.fn(), verifySignedMessage: vi.fn() }));
vi.mock("../lib/pgpSession", () => ({
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));
vi.mock("../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { ReadPage } from "./ReadPage";

let visibility: DocumentVisibilityState = "visible";
const inboxLoads = () => getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/inbox")).length;

function setVisibility(state: DocumentVisibilityState) {
  visibility = state;
  document.dispatchEvent(new Event("visibilitychange"));
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
  visibility = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility);
  getJSON.mockImplementation((url: string) =>
    Promise.resolve(url.startsWith("/api/inbox") ? { tabs: ["Primary"], byTab: { Primary: [] }, cursor: 1 } : {})
  );
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("ReadPage inbox refresh", () => {
  it("refreshes every 30 s while visible, pauses while hidden and refreshes on return", async () => {
    render(
      <MemoryRouter initialEntries={["/read"]}>
        <ReadPage />
      </MemoryRouter>
    );
    await act(async () => {});
    expect(inboxLoads()).toBe(1);

    await act(async () => vi.advanceTimersByTime(15_000));
    expect(inboxLoads()).toBe(1);
    await act(async () => vi.advanceTimersByTime(15_000));
    expect(inboxLoads()).toBe(2);

    act(() => setVisibility("hidden"));
    await act(async () => vi.advanceTimersByTime(120_000));
    expect(inboxLoads()).toBe(2);

    await act(async () => setVisibility("visible"));
    expect(inboxLoads()).toBe(3);
  });

  // 503: the server lost a race for the cache or has no free connection. Any other failure
  // empties the list, as nobody knows what it still describes.
  it.each([[503, true], [500, false]])("a refresh answered %i keeps the list: %s", async (status, kept) => {
    const row = { messageId: "7", mailbox: "", sender: "Ada <ada@example.test>", subject: "Lunch on Friday", atUtc: "2026-12-29T10:00:00Z", status: "unread" };
    let failing = false;
    getJSON.mockImplementation((url: string) => {
      if (!url.startsWith("/api/inbox?")) return Promise.resolve({});
      if (failing) return Promise.reject(Object.assign(new Error("failed to sync mail cache"), { status }));
      return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [row] }, cursor: 41 });
    });
    render(
      <MemoryRouter initialEntries={["/read"]}>
        <ReadPage />
      </MemoryRouter>
    );
    await act(async () => {});
    expect(screen.getByText("Lunch on Friday")).toBeTruthy();

    failing = true;
    await act(async () => vi.advanceTimersByTime(30_000));
    expect(screen.getByText(/Failed to load inbox/)).toBeTruthy();
    expect(Boolean(screen.queryByText("Lunch on Friday"))).toBe(kept);

    // The next refresh asks for what changed since the list still shown, or for all of it.
    failing = false;
    await act(async () => vi.advanceTimersByTime(30_000));
    const asked = getJSON.mock.calls.map(([url]) => String(url)).filter((url) => url.startsWith("/api/inbox?"));
    expect(asked[asked.length - 1]).toContain(kept ? "since=41&" : "since=0&");
    expect(screen.queryByText(/Failed to load inbox/)).toBeNull();
    expect(screen.getByText("Lunch on Friday")).toBeTruthy();
  });

  it("a folder whose first load is answered 503 shows no other folder's list", async () => {
    getJSON.mockImplementation((url: string) =>
      url.startsWith("/api/inbox?") ? Promise.reject(Object.assign(new Error("busy"), { status: 503 })) : Promise.resolve({})
    );
    render(
      <MemoryRouter initialEntries={["/read?mailbox=Trash"]}>
        <ReadPage />
      </MemoryRouter>
    );
    await act(async () => {});
    expect(screen.getByText(/Failed to load inbox/)).toBeTruthy();
    await act(async () => vi.advanceTimersByTime(30_000));
    expect(getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/inbox?")).every(([url]) => String(url).includes("since=0&"))).toBe(true);
  });
});
