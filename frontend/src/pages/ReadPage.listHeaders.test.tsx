import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// A client-protected inbox lists the outer placeholder Subject the server holds.
// Rows on screen are decrypted in this browser: the real Subject, a snippet and
// the sender's name replace the envelope, and the placeholder stays only while
// a row waits or when it cannot be opened.

const PLACEHOLDER = "[Encrypted] Email sent by Krotri Mail";

const getJSON = vi.fn();
vi.mock("../api/client", () => ({
  HttpError: class HttpError extends Error {},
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

// The vault and the session that mirrors it, locked and unlocked by each test.
const vault = vi.hoisted(() => ({
  unlocked: true,
  vaultListeners: new Set<(unlocked: boolean) => void>(),
  sessionListener: (_s: { unlocked: boolean }) => {},
  set(unlocked: boolean) {
    this.unlocked = unlocked;
    for (const l of this.vaultListeners) l(unlocked);
    this.sessionListener({ unlocked });
  }
}));
vi.mock("../lib/keyVault", async (original) => ({
  ...(await original<typeof import("../lib/keyVault")>()),
  isUnlocked: () => vault.unlocked,
  onVaultChange: (l: (unlocked: boolean) => void) => {
    vault.vaultListeners.add(l);
    return () => vault.vaultListeners.delete(l);
  }
}));
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "me@example.com",
  isClientProtected: () => true,
  pgpCustody: () => "client",
  needsUnlock: () => !vault.unlocked,
  subscribePGPSession: (l: (s: { unlocked: boolean }) => void) => {
    vault.sessionListener = l;
    l({ unlocked: vault.unlocked });
    return () => {};
  }
}));

vi.mock("../lib/contactBook", () => ({ privateContacts: () => true }));
// The address book opens only with the vault, like the hosted one.
vi.mock("../api/contacts", () => ({
  listContacts: () => vault.unlocked
    ? Promise.resolve([{ uid: "c1", fn: "Sam from contacts", emails: [{ value: "Sam@example.com" }] }])
    : Promise.reject(new Error("locked"))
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
  vault.unlocked = true;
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

/** The list row for a sender; the reader may show the same address. */
function listRow(sender: string) {
  return screen.getAllByText(sender).map((e) => e.closest("tr")).find(Boolean)!;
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

  it("cap and direction-isolate sender-written names and subjects, and give the address without hover", async () => {
    const sender = `"\u202Eevil\u202C ${"Long".repeat(50)}" <evil@example.com>`;
    const subject = `\u202Etxt.exe\u0000 ${"مرحبا ".repeat(60)}`;
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox?")) return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [{ messageId: "9", sender, subject, status: "read", atUtc: "2026-12-19T10:00:00Z" }] } });
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      return Promise.resolve({});
    });
    const user = userEvent.setup();
    const { container } = render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);
    const shown = await waitFor(() => container.querySelector<HTMLElement>(".inbox-subject") ?? Promise.reject(new Error("no row")));
    const row = shown.closest("tr")!;
    expect(shown.getAttribute("dir")).toBe("auto");
    expect(shown.textContent).toMatch(/^txt\.exe مرحبا/);
    expect(shown.textContent!.length).toBeLessThanOrEqual(200);
    const name = row.querySelector(".inbox-from bdi")!;
    expect(name.textContent).toMatch(/^evil LongLong.*…$/);
    expect(name.textContent!.length).toBe(80);
    expect(within(row).getByText(", evil@example.com").className).toBe("visually-hidden");
    expect(row.textContent).not.toMatch(/[\u0000\u202a-\u202e]/);

    await user.click(shown);
    const reader = await waitFor(() => container.querySelector<HTMLElement>(".email-reader-sender") ?? Promise.reject(new Error("no reader")));
    expect(reader.getAttribute("dir")).toBe("auto");
    expect(reader.textContent).toMatch(/^evil LongLong.*… <evil@example\.com>$/);
    expect(reader.textContent).not.toMatch(/[\u202a-\u202e]/);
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

  it("keep the placeholder when the vault locks while the reader is still decrypting", async () => {
    // The list's own decrypts never finish here: only the reader can fill a row.
    let finish: (v: unknown) => void = () => {};
    const done = new Promise((resolve) => { finish = resolve; });
    decryptMessage.mockReturnValue(done);
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);
    await user.click(await screen.findByText("alex@example.com"));
    await waitFor(() => expect(decryptMessage).toHaveBeenCalled());

    act(() => vault.set(false));
    await act(async () => {
      finish({ body: "<p>Numbers are attached.</p>", bodyMode: "html", protectedHeaders: { subject: "Quarterly plan" }, signed: false, verified: false, attachments: [] });
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    const alex = listRow("alex@example.com");
    expect(within(alex).getByText(PLACEHOLDER)).toBeTruthy();
    expect(within(alex).queryByText("Quarterly plan")).toBeNull();
    expect(within(alex).queryByText("Numbers are attached.")).toBeNull();
  });

  it("keep the placeholder when the vault locks and unlocks again before a reader decrypt finishes", async () => {
    // The list's own decrypts never finish here, and only the reader decrypts
    // started before the lock ever do: the row can fill only from a stale result.
    const finishes: ((v: unknown) => void)[] = [];
    let stale = true;
    decryptMessage.mockImplementation(() => new Promise((resolve) => { if (stale) finishes.push(resolve); }));
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);
    await user.click(await screen.findByText("alex@example.com"));
    await waitFor(() => expect(decryptMessage).toHaveBeenCalled());

    act(() => vault.set(false));
    stale = false;
    act(() => vault.set(true));
    await act(async () => {
      for (const finish of finishes) finish({ body: "<p>Numbers are attached.</p>", bodyMode: "html", protectedHeaders: { subject: "Quarterly plan" }, signed: false, verified: false, attachments: [] });
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    const alex = listRow("alex@example.com");
    expect(within(alex).getByText(PLACEHOLDER)).toBeTruthy();
    expect(within(alex).queryByText("Quarterly plan")).toBeNull();
    expect(within(alex).queryByText("Numbers are attached.")).toBeNull();
  });

  it("read the contact names once the vault unlocks, not only at mount", async () => {
    vault.unlocked = false;
    render(<MemoryRouter initialEntries={["/"]}><ReadPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getAllByText(PLACEHOLDER)).toHaveLength(3));
    expect(screen.queryByText("Sam from contacts")).toBeNull();
    act(() => vault.set(true));
    release();
    expect(within(await screen.findByText("Lunch on Friday?").then((e) => e.closest("tr")!)).getByText("Sam from contacts")).toBeTruthy();
  });
});
