import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// Deleting a message felt slow because the row survived until a full inbox
// reload came back, and that reload could not be served from cache: the browser
// asks for limit=500, and mailcache.Snapshot only reports a window warm when it
// holds at least `limit` entries, so any mailbox under 500 messages re-fetched
// every body from IMAP on every load. These tests pin both halves of the fix —
// the row goes immediately, and the reload asks for a delta instead of the lot.

const getJSON = vi.fn();
const postJSON = vi.fn();

vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  selectedMailboxId: () => "",
  postJSON: (url: string, body: unknown) => postJSON(url, body),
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

afterEach(cleanup);

const keeper = {
  messageId: "10",
  sender: "a@example.com",
  subject: "Keep This",
  status: "read",
  atUtc: "2026-08-01T10:00:00Z"
};
const doomed = {
  messageId: "11",
  sender: "b@example.com",
  subject: "Delete This",
  status: "read",
  atUtc: "2026-08-01T11:00:00Z"
};

function inboxUrls(): string[] {
  return getJSON.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/api/inbox?"));
}

async function selectAndDelete(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByLabelText("Select email Delete This"));
  await user.click(screen.getByRole("button", { name: "Delete" }));
}

describe("deleting a message does not wait on a full inbox reload", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    postJSON.mockResolvedValue({ ok: true, action: "delete", processed: 1, failed: [] });
  });

  it("drops the row as soon as the server accepts the action", async () => {
    let loads = 0;
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        loads += 1;
        // The reload after the delete never comes back. The row must still go.
        if (loads > 1) return new Promise(() => {});
        return Promise.resolve({
          tabs: ["Primary"],
          byTab: { Primary: [keeper, doomed] },
          cursor: 100
        });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );

    await screen.findByText("Delete This");
    await selectAndDelete(user);

    await waitFor(() => expect(screen.queryByText("Delete This")).toBeNull());
    expect(screen.getByText("Keep This")).toBeDefined();
  });
});

describe("the inbox list syncs by cursor instead of refetching the window", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    postJSON.mockResolvedValue({ ok: true, action: "delete", processed: 1, failed: [] });
  });

  it("sends since=0 on the first load and the returned cursor after that", async () => {
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        return Promise.resolve({
          tabs: ["Primary"],
          byTab: { Primary: [keeper, doomed] },
          delta: false,
          cursor: 100,
          removed: []
        });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );

    await screen.findByText("Delete This");
    expect(inboxUrls()[0]).toContain("since=0");

    await selectAndDelete(user);

    await waitFor(() => expect(inboxUrls().length).toBeGreaterThan(1));
    expect(inboxUrls()[inboxUrls().length - 1]).toContain("since=100");
  });

  it("keeps the list on an unchanged answer, and asks for all of it after a change made here", async () => {
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        if (url.includes("version=v1")) return Promise.resolve({ unchanged: true, version: "v1" });
        return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [keeper, doomed] }, delta: false, cursor: 0, version: "v1" });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );
    await screen.findByText("Delete This");
    expect(inboxUrls()[0]).toMatch(/&version=$/);
    await user.click(screen.getByLabelText("Select email Keep This"));

    document.dispatchEvent(new Event("visibilitychange"));
    await waitFor(() => expect(inboxUrls().length).toBe(2));
    expect(inboxUrls()[1]).toContain("version=v1");
    expect(await screen.findByText("Delete This")).toBeDefined();
    expect(screen.getByText("Keep This")).toBeDefined();
    expect((screen.getByLabelText("Select email Keep This") as HTMLInputElement).checked).toBe(true);
    await user.click(screen.getByLabelText("Select email Keep This"));

    // The unchanged answer leaves the version in place: the next poll is as small.
    document.dispatchEvent(new Event("visibilitychange"));
    await waitFor(() => expect(inboxUrls().length).toBe(3));
    expect(inboxUrls()[2]).toContain("version=v1");

    await selectAndDelete(user);
    await waitFor(() => expect(inboxUrls().length).toBe(4));
    expect(inboxUrls()[3]).toMatch(/&version=$/);
  });

  it("does not let a list already on its way undo a message marked read", async () => {
    let late: (list: unknown) => void = () => {};
    let loads = 0;
    const list = (status: string) => ({ tabs: ["Primary"], byTab: { Primary: [{ ...keeper, status }, doomed] }, delta: false, cursor: 0 });
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        loads += 1;
        if (loads === 2) return new Promise((resolve) => { late = resolve; });
        return Promise.resolve(list(loads === 1 ? "unread" : "read"));
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });
    postJSON.mockResolvedValue({ ok: true, action: "read", processed: 1, failed: [] });
    const user = userEvent.setup();
    const { container } = render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );
    const unread = () => container.querySelectorAll(".inbox-row-unread").length;
    await screen.findByText("Keep This");
    const before = unread();
    document.dispatchEvent(new Event("visibilitychange"));
    await waitFor(() => expect(loads).toBe(2));

    await user.click(screen.getByLabelText("Select email Keep This"));
    await user.click(screen.getByRole("button", { name: /^mark read$/i }));
    await waitFor(() => expect(unread()).toBe(before - 1));
    await waitFor(() => expect(loads).toBe(3));
    await act(async () => late(list("unread")));
    expect(unread()).toBe(before - 1);
  });

  it("prunes rows the delta reports as removed and keeps the ones it does not mention", async () => {
    let loads = 0;
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        loads += 1;
        if (loads === 1) {
          return Promise.resolve({
            tabs: ["Primary"],
            byTab: { Primary: [keeper, doomed] },
            delta: false,
            cursor: 100,
            removed: []
          });
        }
        // A delta carries only what changed. "Keep This" is absent and must survive.
        return Promise.resolve({
          tabs: ["Primary"],
          byTab: { Primary: [] },
          delta: true,
          cursor: 101,
          removed: ["11"]
        });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );

    await screen.findByText("Delete This");
    await selectAndDelete(user);

    await waitFor(() => expect(screen.queryByText("Delete This")).toBeNull());
    expect(screen.getByText("Keep This")).toBeDefined();
  });
});

describe("a bulk delete removes rows before the server answers", () => {
  const third = { ...doomed, messageId: "12", subject: "Delete Too" };

  // Only the first load answers: rows that come back must come from the
  // rollback, not from a reload.
  function serveInbox() {
    let loads = 0;
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) {
        loads += 1;
        if (loads > 1) return new Promise(() => {});
        return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [keeper, doomed, third] }, delta: false, cursor: 100, removed: [] });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });
  }

  async function deleteBoth() {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadPage />
      </MemoryRouter>
    );
    await screen.findByText("Delete This");
    await user.click(screen.getByLabelText("Select email Delete This"));
    await user.click(screen.getByLabelText("Select email Delete Too"));
    await user.click(screen.getByRole("button", { name: "Delete" }));
  }

  beforeEach(() => {
    vi.clearAllMocks();
    serveInbox();
  });

  it("drops the rows while the request is still in flight", async () => {
    postJSON.mockReturnValue(new Promise(() => {}));
    await deleteBoth();
    expect(screen.queryByText("Delete This")).toBeNull();
    expect(screen.queryByText("Delete Too")).toBeNull();
    expect(screen.getByText("Keep This")).toBeDefined();
  });

  it("puts every row back and says so when the request fails", async () => {
    let fail: (e: Error) => void = () => {};
    postJSON.mockReturnValue(new Promise((_, reject) => (fail = reject)));
    await deleteBoth();
    expect(screen.queryByText("Delete This")).toBeNull();
    fail(new Error("offline"));
    expect(await screen.findByText("Delete This")).toBeDefined();
    expect(screen.getByText("Delete Too")).toBeDefined();
    expect(screen.getByRole("alert").textContent).toContain("2 messages could not be deleted");
  });

  it("puts back only the rows the server refused", async () => {
    postJSON.mockResolvedValue({ ok: false, action: "delete", processed: 1, failed: [{ messageId: "12", error: "imap said no" }] });
    await deleteBoth();
    expect(await screen.findByText("Delete Too")).toBeDefined();
    expect(screen.queryByText("Delete This")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("1 message could not be deleted");
  });
});
