// Rows from search, from below the list's window or woken from snooze may not say that a
// message is encrypted, signed or has files. The answer to opening it does.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

const getJSON = vi.fn();
const postJSON = vi.fn();
vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  getBytes: async () => new TextEncoder().encode("ciphertext part"),
  apiURL: (url: string) => url,
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({}),
  postJSON: (url: string, body: unknown) => postJSON(url, body),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));
const getPGPMessagePayload = vi.fn();
vi.mock("../api/pgp", () => ({ getPGPMessagePayload: (mailbox: string, id: string) => getPGPMessagePayload(mailbox, id) }));
const decryptMessage = vi.fn();
const verifySignedMessage = vi.fn();
vi.mock("../lib/pgpClient", () => ({
  decryptMessage: (...args: unknown[]) => decryptMessage(...args),
  verifySignedMessage: (...args: unknown[]) => verifySignedMessage(...args)
}));
const session = vi.hoisted(() => ({ clientProtected: true, custody: "client" as "client" | "other" | "unknown" }));
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "me@example.com",
  isClientProtected: () => session.clientProtected,
  needsUnlock: () => false,
  pgpCustody: () => session.custody,
  subscribePGPSession: () => () => {}
}));
vi.mock("../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { ReadPage } from "./ReadPage";

const PLACEHOLDER = "[Encrypted] Email Sent by KyPost";
const row = { messageId: "7", sender: "Ann <ann@example.com>", sentTo: "me@example.com", subject: PLACEHOLDER, status: "read", atUtc: "2026-09-14T10:00:00Z" };
const opened = {
  body: "<p>meet at noon</p>", bodyMode: "html", signed: false, verified: false, signerFingerprint: "", signerConflict: false,
  attachments: [], attachmentsOmitted: 0, protectedHeaders: { subject: "Lunch plans", to: "a@example.com" }
};
let body: Record<string, unknown>;

beforeEach(() => {
  vi.clearAllMocks();
  session.clientProtected = true;
  session.custody = "client";
  body = { body: "", bodyMode: "plain", pgpEncrypted: true, pgpSigned: false, hasAttachments: false };
  getJSON.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/inbox")) return { tabs: ["Primary"], byTab: { Primary: [] } };
    if (url.startsWith("/api/mail/search")) return { results: [row] };
    if (url.startsWith("/api/mail/body")) return body;
    if (url.startsWith("/api/mail/attachments")) return { ok: true, attachments: [{ index: 0, name: "plan.pdf", mimeType: "application/pdf", size: 3 }] };
    return {};
  });
  postJSON.mockResolvedValue({ ok: true, failed: [] });
  getPGPMessagePayload.mockResolvedValue({ messageId: 7, mailbox: "", encryptedPayload: "cipher", signedPartBase64: "cGFydA==", signaturePayload: "sig", signerKeys: [] });
  decryptMessage.mockResolvedValue(opened);
});
afterEach(() => { cleanup(); document.querySelector("iframe.print-frame")?.remove(); });

async function openFromSearch(at = "/", onOpenDraft: (p: unknown) => void = () => {}) {
  const user = userEvent.setup();
  render(<MemoryRouter initialEntries={[at]}><ReadPage onOpenDraft={onOpenDraft} /></MemoryRouter>);
  await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "plans{Enter}");
  await user.click(await screen.findByText(PLACEHOLDER));
  return user;
}

describe("a message opened from search", () => {
  it("is decrypted once its body says it is encrypted", async () => {
    await openFromSearch();
    expect(await screen.findByRole("dialog", { name: "Lunch plans" })).toBeTruthy();
    expect(getPGPMessagePayload).toHaveBeenCalledWith("", "7");
    await waitFor(() => expect(document.querySelector<HTMLIFrameElement>(".email-reader-body-frame")?.srcdoc ?? "").toContain("meet at noon"));
  });

  it("has its signature checked and its files listed", async () => {
    body = { body: "text", bodyMode: "plain", pgpEncrypted: false, pgpSigned: true, hasAttachments: true };
    verifySignedMessage.mockRejectedValue(new Error("no key"));
    await openFromSearch();
    expect(await screen.findByText(/plan\.pdf/)).toBeTruthy();
    expect(verifySignedMessage).toHaveBeenCalledTimes(1);
    expect(decryptMessage).not.toHaveBeenCalled();
    expect(getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/mail/attachments"))).toHaveLength(1);
  });
});

describe("the sender of an opened encrypted message", () => {
  it.each([
    ["\"Ann Lee\" <ANN@example.com>", "Ann Lee <ann@example.com>"],
    ["\"Your Bank\" <alerts@bank.example>", "Ann <ann@example.com>"]
  ])("is named by a protected From %s as in the list", async (from, shown) => {
    decryptMessage.mockResolvedValue({ ...opened, protectedHeaders: { subject: "Lunch plans", from } });
    await openFromSearch();
    const reader = await screen.findByRole("dialog", { name: "Lunch plans" });
    expect(within(reader).getByText("Sender").parentElement?.querySelector(".email-reader-sender")?.textContent).toBe(shown);
  });
});

describe("an encrypted draft opened from search", () => {
  it("opens with its own text, never as an empty one with the encrypted parts as files", async () => {
    const onOpenDraft = vi.fn();
    await openFromSearch("/?mailbox=Drafts", onOpenDraft);
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0]).toMatchObject({ subject: "Lunch plans", sentTo: "a@example.com", body: "<p>meet at noon</p>", attachments: [] });
  });

  it("stays closed while this browser has no key for it", async () => {
    session.clientProtected = false;
    const onOpenDraft = vi.fn();
    await openFromSearch("/?mailbox=Drafts", onOpenDraft);
    expect(await screen.findByText(/this encrypted draft can't be opened/)).toBeTruthy();
    expect(onOpenDraft).not.toHaveBeenCalled();
  });
});

describe("a draft whose row wrongly says it is encrypted", () => {
  it("opens with its own text", async () => {
    body = { body: "<p>plain draft</p>", bodyMode: "html", pgpEncrypted: false, pgpSigned: false, hasAttachments: false };
    const other = getJSON.getMockImplementation()!;
    getJSON.mockImplementation(async (url: string) => {
      if (url.startsWith("/api/mail/search")) return { results: [{ ...row, pgpEncrypted: true }] };
      if (url.startsWith("/api/mail/attachments")) return { ok: true, attachments: [] };
      return other(url);
    });
    const onOpenDraft = vi.fn();
    await openFromSearch("/?mailbox=Drafts", onOpenDraft);
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0].body).toContain("plain draft");
    expect(decryptMessage).not.toHaveBeenCalled();
  });
});

describe("an opened encrypted message", () => {
  it.each([["Reply", "Re: Lunch plans"], ["Reply All", "Re: Lunch plans"], ["Forward", "Fwd: Lunch plans"]])("%s takes the subject inside it", async (action, subject) => {
    const onOpenDraft = vi.fn();
    const user = await openFromSearch("/", onOpenDraft);
    const reader = within(await screen.findByRole("dialog", { name: "Lunch plans" }));
    await user.click(reader.getByRole("button", { name: action }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const draft = onOpenDraft.mock.calls[0][0];
    expect(draft.subject).toBe(subject);
    expect(draft.body).toContain("Lunch plans");
    expect(draft.body).not.toContain("[Encrypted]");
  });

  it("prints with the subject inside it", async () => {
    const user = await openFromSearch();
    const reader = within(await screen.findByRole("dialog", { name: "Lunch plans" }));
    await user.click(reader.getByRole("button", { name: "Print", hidden: true }));
    const page = document.querySelector("iframe.print-frame")?.getAttribute("srcdoc") ?? "";
    expect(page).toContain("Lunch plans");
    expect(page).toContain("meet at noon");
    expect(page).not.toContain("[Encrypted]");
  });

  const off = async (...names: string[]) => {
    const reader = within(await screen.findByRole("dialog", { name: PLACEHOLDER }));
    return names.map((name) => reader.getByRole<HTMLButtonElement>("button", { name, hidden: true }).disabled);
  };

  it("can be answered but neither printed nor forwarded when it did not open", async () => {
    decryptMessage.mockRejectedValue(new Error("no key"));
    await openFromSearch();
    await waitFor(async () => expect(await off("Reply", "Reply All")).toEqual([false, false]));
    expect(decryptMessage).toHaveBeenCalled();
    expect(await off("Print", "Forward")).toEqual([true, true]);
  });

  it("waits with all of them until its text is there", async () => {
    let answer: (b: unknown) => void = () => {};
    let open: (r: unknown) => void = () => {};
    const other = getJSON.getMockImplementation()!;
    getJSON.mockImplementation((url: string) => url.startsWith("/api/mail/body") ? new Promise((done) => { answer = done; }) : other(url));
    decryptMessage.mockReturnValue(new Promise((done) => { open = done; }));
    await openFromSearch();
    expect(await off("Print", "Forward", "Reply", "Reply All")).toEqual([true, true, true, true]);
    answer(body);
    await waitFor(() => expect(decryptMessage).toHaveBeenCalled());
    expect(await off("Print", "Forward", "Reply", "Reply All")).toEqual([true, true, true, true]);
    open(opened);
    const reader = within(await screen.findByRole("dialog", { name: "Lunch plans" }));
    for (const name of ["Print", "Forward", "Reply"]) {
      expect(reader.getByRole<HTMLButtonElement>("button", { name, hidden: true }).disabled).toBe(false);
    }
  });

  it("is not printed or forwarded without its body, as any message", async () => {
    const other = getJSON.getMockImplementation()!;
    getJSON.mockImplementation((url: string) => url.startsWith("/api/mail/body") ? Promise.reject(new Error("offline")) : other(url));
    await openFromSearch();
    expect(await screen.findByText(/This message couldn't be loaded/)).toBeTruthy();
    expect(await off("Print", "Forward", "Reply")).toEqual([true, true, false]);
  });

  it.each([["other", false], ["unknown", true]] as const)("with no text at all, key custody %s: Print is off: %s", async (custody, closed) => {
    session.clientProtected = false;
    session.custody = custody;
    await openFromSearch();
    await waitFor(async () => expect(await off("Reply")).toEqual([false]));
    expect(await off("Print", "Forward")).toEqual([closed, closed]);
  });
});
