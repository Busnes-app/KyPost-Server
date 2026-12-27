import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// The inbox list stopped carrying message bodies: 500 of them to render one
// measured 13.3 MiB per load against 184 KiB without, and the SPA re-requests
// that window every 15 seconds. These tests pin the two halves of the trade —
// the list must ask for no bodies, then warm the displayed messages after the
// metadata renders without fetching the same body again when it is opened.

const getJSON = vi.fn();
const postJSON = vi.fn();

vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  selectedMailboxId: () => "",
  postJSON: (url: string, body: unknown) => postJSON(url, body),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));

vi.mock("../api/pgp", () => ({
  getPGPMessagePayload: vi.fn()
}));

vi.mock("../lib/pgpClient", () => ({
  decryptMessage: vi.fn(),
  verifySignedMessage: vi.fn()
}));

vi.mock("../lib/pgpSession", () => ({
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));

vi.mock("../components/PgpUnlockDialog", () => ({
  PgpUnlockDialog: () => null
}));

import { ReadPage } from "./ReadPage";

afterEach(cleanup);

// As the server now sends it: metadata only, no body, no bodyMode.
const listed = {
  messageId: "41",
  sender: "news@publisher.example",
  subject: "Weekly Digest",
  status: "read",
  atUtc: "2026-07-27T10:00:00Z"
};

// Search has never carried bodies either (server_inbox.go builds its rows from
// Overview), so opening a result used to show "No message body available."
const found = {
  messageId: "77",
  sender: "someone@example.com",
  subject: "Invoice attached",
  status: "unread",
  atUtc: "2026-07-27T11:00:00Z"
};

function mockEndpoints(bodyResponse: () => Promise<unknown>) {
  getJSON.mockImplementation((url: string) => {
    if (url.startsWith("/api/inbox")) {
      return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [listed] } });
    }
    if (url.startsWith("/api/mail/body")) {
      return bodyResponse();
    }
    if (url.startsWith("/api/mail/search")) {
      return Promise.resolve({ results: [found] });
    }
    if (url.startsWith("/api/mail/attachments")) {
      return Promise.resolve({ ok: true, attachments: [] });
    }
    return Promise.resolve({});
  });
  postJSON.mockResolvedValue({ ok: true, results: [] });
}

function renderReadPage() {
  return render(
    <MemoryRouter>
      <ReadPage />
    </MemoryRouter>
  );
}

function readerBodyHtml(): string {
  const block = document.querySelector(".email-reader-body-frame, .email-reader-body-block");
  if (!block) throw new Error("no message body is rendered");
  return block instanceof HTMLIFrameElement ? (block.getAttribute("srcdoc") ?? "") : block.innerHTML;
}

function bodyRequests(): string[] {
  return getJSON.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/api/mail/body"));
}

describe("the inbox list no longer carries message bodies", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints(() => Promise.resolve({ body: "<p>Hello</p>", bodyMode: "html" }));
  });

  it("asks the server for a list without bodies", async () => {
    renderReadPage();
    await waitFor(() => expect(getJSON).toHaveBeenCalled());

    const inboxUrls = getJSON.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/api/inbox?"));
    expect(inboxUrls.length).toBeGreaterThan(0);
    for (const url of inboxUrls) {
      expect(url).toContain("bodies=0");
    }
  });

  it("preloads displayed message bodies after the inbox is loaded", async () => {
    renderReadPage();
    await screen.findByText("Weekly Digest");
    await waitFor(() => expect(bodyRequests()).toEqual(["/api/mail/body?messageId=41"]));
  });

  it("fetches a new body when restore reuses an ID in a new native generation", async () => {
    const oldID = "n1:11111111-1111-4111-8111-111111111111:41";
    const newID = "n1:22222222-2222-4222-8222-222222222222:41";
    let restored = false;
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox")) {
        return Promise.resolve({
          tabs: ["Primary"], delta: false, cursor: 0,
          byTab: { Primary: [{ ...listed, messageId: restored ? newID : oldID, subject: restored ? "After restore" : "Before restore" }] }
        });
      }
      if (url.startsWith("/api/mail/body")) {
        const id = new URL(url, "https://example.test").searchParams.get("messageId");
        return Promise.resolve({ body: id === newID ? "new message body" : "old cached body", bodyMode: "plain" });
      }
      return Promise.resolve({ ok: true, attachments: [] });
    });
    const user = userEvent.setup();
    renderReadPage();
    await screen.findByText("Before restore");
    await waitFor(() => expect(bodyRequests()).toContain(`/api/mail/body?messageId=${encodeURIComponent(oldID)}`));
    restored = true;
    window.dispatchEvent(new Event("mailbox-move-complete"));
    await user.click(await screen.findByText("After restore"));
    await waitFor(() => expect(readerBodyHtml()).toContain("new message body"));
    expect(readerBodyHtml()).not.toContain("old cached body");
    expect(bodyRequests()).toContain(`/api/mail/body?messageId=${encodeURIComponent(newID)}`);
  });

  it("fetches the opened message's body and renders it", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(readerBodyHtml()).toContain("Hello"));

    expect(bodyRequests()).toEqual(["/api/mail/body?messageId=41"]);
  });

  it("renders a body opened from search, which never carried one", async () => {
    const user = userEvent.setup();
    renderReadPage();
    await screen.findByText("Weekly Digest");

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await user.click(await screen.findByText("Invoice attached"));

    await waitFor(() => expect(readerBodyHtml()).toContain("Hello"));
    expect(bodyRequests()).toContain("/api/mail/body?messageId=77");
  });
});

describe("body preload scheduling", () => {
  beforeEach(() => vi.clearAllMocks());

  it("warms serially so opening a later row does not sit behind the whole page", async () => {
    const resolvers: Array<() => void> = [];
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox")) {
        const messages = Array.from({ length: 20 }, (_, index) => ({
          ...listed,
          messageId: String(index + 1),
          subject: `Message ${index + 1}`
        }));
        return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: messages } });
      }
      if (url.startsWith("/api/mail/body")) {
        return new Promise((resolve) => resolvers.push(() => resolve({ body: "loaded", bodyMode: "plain" })));
      }
      return Promise.resolve({});
    });

    const user = userEvent.setup();
    renderReadPage();
    await screen.findByText("Message 20");
    await waitFor(() => expect(bodyRequests()).toEqual(["/api/mail/body?messageId=1"]));

    await user.click(screen.getByText("Message 20"));
    await waitFor(() => expect(bodyRequests()).toEqual([
      "/api/mail/body?messageId=1",
      "/api/mail/body?messageId=20"
    ]));
    expect(resolvers).toHaveLength(2);
  });
});

describe("a body that will not load says so", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints(() => Promise.reject(new Error("boom")));
  });

  // A failed fetch must not be sticky: the message is reopenable and the
  // second attempt has to actually go out.
  it("retries when the same message is reopened", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(readerBodyHtml()).toContain("This message couldn't be loaded."));
    await user.click(screen.getByRole("button", { name: "Close" }));

    // The retry succeeds this time.
    mockEndpoints(() => Promise.resolve({ body: "recovered", bodyMode: "plain" }));
    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(readerBodyHtml()).toContain("recovered"));
  });

  // An empty pane reading "No message body available." would report the
  // message as empty when it is the fetch that failed — the one outcome this
  // change must not introduce.
  it("shows the failure rather than an empty message", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(readerBodyHtml()).toContain("This message couldn't be loaded."));
    expect(readerBodyHtml()).not.toContain("No message body available.");

    mockEndpoints(() => Promise.resolve({ body: "recovered", bodyMode: "plain" }));
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(readerBodyHtml()).toContain("recovered"));
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });

  it("says when the content is lost, and offers no other try", async () => {
    mockEndpoints(() => Promise.reject(Object.assign(new Error("request failed: 410"), { status: 410 })));
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(readerBodyHtml()).toContain("The content of this message was lost."));
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });
});
