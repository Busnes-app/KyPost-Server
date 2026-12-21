import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// A client-protected inbox lists the outer placeholder Subject the server holds.
// Rows on screen are decrypted in this browser: the real Subject, a snippet and
// the sender's name replace the envelope, and the placeholder stays only while
// a row waits or when it cannot be opened.

const PLACEHOLDER = "[Encrypted] Email sent by Krotri Mail";

const getJSON = vi.fn();
vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  mailboxHeaders: (id: string) => ({ "X-KyPost-Mailbox": id }),
  selectedMailboxId: () => "",
  postJSON: vi.fn().mockResolvedValue({ ok: true, results: [] }),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));

vi.mock("../api/pgp", () => ({
  getPGPMessagePayload: (_mailbox: string, id: string) => Promise.resolve({ encryptedPayload: `cipher:${id}`, signerKeys: [] })
}));

const decryptForList = vi.fn();
const decryptMessage = vi.fn();
vi.mock("../lib/pgpClient", () => ({
  decryptForList: (payload: string) => decryptForList(payload),
  decryptMessage: (...args: unknown[]) => decryptMessage(...args),
  verifySignedMessage: vi.fn()
}));

vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "me@example.com",
  isClientProtected: () => true,
  needsUnlock: () => false,
  subscribePGPSession: (l: (s: { unlocked: boolean }) => void) => {
    l({ unlocked: true });
    return () => {};
  }
}));

vi.mock("../lib/contactBook", () => ({ privateContacts: () => true }));
vi.mock("../api/contacts", () => ({
  listContacts: () => Promise.resolve([{ uid: "c1", fn: "Sam from contacts", emails: [{ value: "Sam@example.com" }] }])
}));

import { ReadPage } from "./ReadPage";
import { resetListHeaders } from "./read/listHeaders";

const encrypted = (id: string, sender: string) => ({
  messageId: id,
  sender,
  subject: PLACEHOLDER,
  status: "unread",
  atUtc: `2026-12-2${id}T10:00:00Z`,
  pgpEncrypted: true
});

const rows = [
  encrypted("1", "alex@example.com"),
  encrypted("2", "sam@example.com"),
  encrypted("3", "broken@example.com"),
  { messageId: "4", sender: "Pat <pat@example.com>", subject: "Plain hello", status: "read", atUtc: "2026-12-19T10:00:00Z", preview: "server snippet" }
];

const inner: Record<string, { subject: string; from?: string; body: string }> = {
  "cipher:1": { subject: "Quarterly plan", from: "Alex Doe <alex@example.com>", body: "<p>Numbers are</p><p>attached.</p>" },
  "cipher:2": { subject: "Lunch on Friday?", from: "Mallory <mallory@evil.example>", body: "<p>Noon works.</p>" }
};

let release: () => void = () => {};

beforeEach(() => {
  vi.clearAllMocks();
  resetListHeaders();
  const gate = new Promise<void>((resolve) => { release = resolve; });
  getJSON.mockImplementation((url: string) => {
    if (url.startsWith("/api/inbox?")) return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: rows } });
    if (url.startsWith("/api/mail/pgp-payload?")) {
      const id = new URL(url, "http://x").searchParams.get("messageId");
      return Promise.resolve({ encryptedPayload: `cipher:${id}` });
    }
    if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
    return Promise.resolve({});
  });
  decryptForList.mockImplementation(async (payload: string) => {
    await gate;
    const m = inner[payload];
    if (!m) throw new Error("no key opens this");
    return { protectedHeaders: { subject: m.subject, from: m.from }, body: m.body, bodyMode: "html" };
  });
});

afterEach(cleanup);

function rowFor(text: string) {
  return screen.getByText(text).closest("tr")!;
}

describe("encrypted rows in the inbox list", () => {
  it("show the placeholder while decrypting, then the real subject, snippet and sender name", async () => {
    render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);

    // Waiting: the envelope as the server listed it.
    await waitFor(() => expect(screen.getAllByText(PLACEHOLDER)).toHaveLength(3));
    expect(screen.getByText("Plain hello")).toBeTruthy();
    release();

    const alex = await screen.findByText("Quarterly plan");
    const alexRow = alex.closest("tr")!;
    // A protected From whose address is the sender's names the row.
    expect(within(alexRow).getByText("Alex Doe")).toBeTruthy();
    expect(within(alexRow).getByText("Numbers are attached.")).toBeTruthy();
    expect(within(alexRow).getByRole("checkbox", { name: "Select email Quarterly plan" })).toBeTruthy();

    // A protected From naming another address is ignored; the user's contact names it.
    const sam = rowFor("Lunch on Friday?");
    expect(within(sam).getByText("Sam from contacts")).toBeTruthy();
    expect(within(sam).queryByText("Mallory")).toBeNull();
    expect(within(sam).getByText("Noon works.")).toBeTruthy();

    // A row that cannot be opened keeps the placeholder.
    await waitFor(() => expect(decryptForList).toHaveBeenCalledTimes(3));
    expect(screen.getAllByText(PLACEHOLDER)).toHaveLength(1);
    expect(within(rowFor(PLACEHOLDER)).getByText("broken@example.com")).toBeTruthy();

    // Unencrypted rows are untouched and never fetched as ciphertext.
    expect(within(rowFor("Plain hello")).getByText("server snippet")).toBeTruthy();
    expect(getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/mail/pgp-payload?") && String(url).includes("messageId=4"))).toHaveLength(0);
  });

  it("sorts by the server's subject, as before", async () => {
    release();
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);
    await screen.findByText("Lunch on Friday?");
    await user.click(screen.getByRole("button", { name: /Subject/ }));
    const order = screen.getAllByRole("row").slice(1).map((r) => r.textContent ?? "");
    // Ascending by the listed Subject: every "[Encrypted]" placeholder before
    // "Plain hello". By the decrypted subjects "Lunch…" would come first and
    // "Quarterly…" last, so sorting keeps the server's fields and its paging.
    expect(order).toHaveLength(4);
    expect(order[3]).toContain("Plain hello");
  });
});
