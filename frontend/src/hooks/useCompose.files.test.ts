import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, renderHook, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { ComposeWindow } from "../components/ComposeWindow";

// Links only: files never reach an encryptor or the server for outside recipients.

const postHeaders = vi.fn((_headers: Record<string, string>) => undefined);
const postJSON = vi.fn(async (_url: string, _body: unknown): Promise<Record<string, unknown>> => ({ scheduled: true }));
vi.mock("../api/client", () => ({
  isSessionChanged: (e: { status?: number; body?: { sessionChanged?: boolean } }) => e?.status === 409 && e.body?.sessionChanged === true,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  HttpError: class HttpError extends Error {
    constructor(message: string, public status: number, public body: unknown) { super(message); }
  },
  postJSON: (url: string, body: unknown, headers?: Record<string, string>) => { postHeaders(headers ?? {}); return postJSON(url, body); },
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({})
}));

const sendClientEncryptedMail = vi.fn(async (_req: Record<string, unknown>) => ({ scheduled: true }));
const resolveRecipientKeys = vi.fn(async (addresses: string[], _sign?: boolean) => ({ results: addresses.map((address) => ({ address, usable: true, publicKey: "key", tier: "verified" })) }));
vi.mock("../api/pgp", () => ({
  checkPGPRecipients: async () => ({ results: [] }),
  createSealedPickup: vi.fn(),
  getPGPDiscoverySettings: async () => null,
  resolveRecipientKeys: (addresses: string[], sign?: boolean) => resolveRecipientKeys(addresses, sign),
  sendClientEncryptedMail: (req: Record<string, unknown>) => sendClientEncryptedMail(req)
}));
vi.mock("../api/sendas", () => ({ listSendAsAliases: async () => [] }));

const getSendDelay = vi.fn(async () => 0);
const cancelScheduled = vi.fn(async (_mailbox: string, _id: string): Promise<{ ok: boolean; warning?: string }> => ({ ok: true }));
vi.mock("../api/scheduled", () => ({
  getSendDelay: () => getSendDelay(),
  cancelScheduled: (mailbox: string, id: string) => cancelScheduled(mailbox, id)
}));

const session: { clientProtected: boolean; custody?: string; locked?: boolean } = { clientProtected: false };
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "alice@example.com",
  isClientProtected: () => session.clientProtected,
  needsUnlock: () => session.locked ?? false,
  pgpCustody: () => session.custody ?? (session.clientProtected ? "client" : "none"),
  pgpSessionState: () => ({ bootstrap: { keyring: { materialGeneration: 1 } } }),
  subscribePGPSession: () => () => {}
}));
vi.mock("../lib/keyVault", () => ({ isUnlocked: () => true, keySession: () => () => {} }));

const buildEncryptedDeliveries = vi.fn(async (_envelope: { date?: Date }) => [{ recipients: ["bob@example.com"], ciphertext: "wire" }]);
const buildEncryptedDraft = vi.fn(async (_envelope: { date?: Date }) => "draft-ciphertext");
const sealToSelf = vi.fn(async (_text: string): Promise<string> => "sealed-test");
vi.mock("../lib/pgpClient", () => ({
  splitEncryptionGroups: async (groups: unknown[]) => groups,
  buildEncryptedDeliveries: (envelope: { date?: Date }) => buildEncryptedDeliveries(envelope),
  unlockedMaterialGeneration: async () => 1,
  buildEncryptedDraft: (envelope: { date?: Date }) => buildEncryptedDraft(envelope),
  buildEncryptedSentCopy: async () => "sent-ciphertext",
  buildSignedDelivery: vi.fn(),
  sealToSelf: (text: string) => sealToSelf(text),
  encryptedAttachmentBudget: () => 1 << 20,
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

import { HttpError } from "../api/client";
import { useCompose } from "./useCompose";
import type { OutboundFiles } from "../app/compose";

afterEach(() => {
  session.clientProtected = false;
  cleanup();
  vi.clearAllMocks();
  window.sessionStorage.clear();
});

const file = { name: "a.pdf", mimeType: "application/pdf", dataBase64: "cGRm", size: 3 };

function compose(outboundFiles: OutboundFiles | undefined, to: string, encrypt: boolean) {
  const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [], outboundFiles }));
  act(() => {
    result.current.openDraftInCompose({ sentTo: to, subject: "files", body: "hi", attachments: [file] });
    result.current.setComposeEncrypt(encrypt);
  });
  return result;
}

describe("outbound file rule", () => {
  const rule = { localDomains: ["krotri.test"], allowed: true };

  for (const encrypt of [false, true]) {
    it(`refuses files to an outside recipient before ${encrypt ? "encrypting" : "posting"}`, async () => {
      session.clientProtected = encrypt;
      const result = compose(rule, "bob@outside.test", encrypt);
      await act(() => result.current.sendComposeEmail());
      expect(postJSON).not.toHaveBeenCalled();
      expect(buildEncryptedDeliveries).not.toHaveBeenCalled();
      expect(sendClientEncryptedMail).not.toHaveBeenCalled();
      expect(result.current.composeError).toMatch(/outside recipients \(bob@outside.test\)/);
    });
  }

  it("refuses a mixed list, and keeps Krotri-to-Krotri files", async () => {
    const mixed = compose(rule, "ann@krotri.test, bob@outside.test", false);
    await act(() => mixed.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    const local = compose(rule, "ann@KROTRI.test", false);
    await act(() => local.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledTimes(1);
    expect((postJSON.mock.calls[0][1] as { attachments: unknown[] }).attachments).toHaveLength(1);
  });

  it("sends files anywhere while scanning is off", async () => {
    const result = compose(undefined, "bob@outside.test", false);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledTimes(1);
  });

  it("closes compose for a queued send and says why, so it can't go twice", async () => {
    postJSON.mockResolvedValueOnce({ ok: true, queued: true, outboxId: "o1", warning: "it can't be delivered right now." });
    const result = compose(undefined, "bob@outside.test", false);
    expect(result.current.composeOpen).toBe(true);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledTimes(1);
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeError).toBe("");
    expect(result.current.composeSubject).toBe("");
    render(createElement(ComposeWindow, { compose: result.current, mailboxes: [] }));
    expect(screen.getByRole("status").textContent).toContain("Queued — it can't be delivered right now.");
    act(() => screen.getByRole("button", { name: "Dismiss" }).click());
    expect(result.current.composeQueued).toBe("");
  });

  it("keeps compose open when nobody can tell whether it went out, in the server's words", async () => {
    postJSON.mockRejectedValueOnce(new HttpError("503 - x", 503, { ok: false, outboxId: "o1", error: "Mail can't tell whether this message went out." }));
    const result = compose(undefined, "bob@outside.test", false);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe("files");
    expect(result.current.composeQueued).toBe("");
    expect(result.current.composeError).toBe("Send failed: Mail can't tell whether this message went out.");
  });

  it("blocks files to everyone during warm-up and says why", async () => {
    const result = compose({ ...rule, allowed: false }, "ann@krotri.test", false);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toMatch(/first payment/);
    render(createElement(ComposeWindow, { compose: result.current, mailboxes: [] }));
    const attach = screen.getByRole("button", { name: "Attach", hidden: true });
    expect((attach as HTMLButtonElement).disabled).toBe(true);
    expect(attach.getAttribute("title")).toMatch(/first payment/);
  });

  for (const encrypt of [false, true]) {
    it(`refuses a picture in the text like a file, ${encrypt ? "encrypted" : "readable"}`, async () => {
      session.clientProtected = encrypt;
      const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [], outboundFiles: rule }));
      act(() => {
        result.current.openDraftInCompose({ sentTo: "bob@outside.test", subject: "s", body: '<p>hi<img src="data:image/png;base64,AAAA"></p>', attachments: [] });
        result.current.setComposeEncrypt(encrypt);
      });
      await act(() => result.current.sendComposeEmail());
      expect(postJSON).not.toHaveBeenCalled();
      expect(sendClientEncryptedMail).not.toHaveBeenCalled();
      expect(result.current.composeError).toMatch(/outside recipients \(bob@outside.test\)/);
    });
  }

  it("doesn't take a pasted or dropped picture during warm-up, but text", async () => {
    const { result, rerender } = renderHook(({ allowed }) => useCompose({ userId: "u1", mailboxes: [], outboundFiles: { ...rule, allowed } }), { initialProps: { allowed: false } });
    const host = document.createElement("div");
    document.body.append(host);
    act(() => { result.current.openDraftInCompose({ sentTo: "ann@krotri.test", subject: "s", body: "<p>hi</p>", attachments: [] }); result.current.quillEditorRef(host); });
    await waitFor(() => expect(host.querySelector(".ql-editor")).toBeTruthy(), { timeout: 10_000 });
    const editor = host.querySelector(".ql-editor")!;
    const picture = new File(["x"], "a.png", { type: "image/png" });
    const give = (type: "paste" | "drop", files: File[], html = "") => {
      const event = new Event(type, { bubbles: true, cancelable: true });
      Object.defineProperty(event, type === "paste" ? "clipboardData" : "dataTransfer", { value: { files, getData: (t: string) => (t === "text/html" ? html : "") } });
      const reached = vi.fn();
      editor.addEventListener(type, reached, { once: true });
      act(() => { editor.dispatchEvent(event); });
      editor.removeEventListener(type, reached);
      return reached.mock.calls.length > 0;
    };
    for (const [type, files, html] of [["paste", [picture], ""], ["drop", [picture], ""], ["paste", [], '<img src="data:image/png,x">']] as const) {
      expect(give(type, [...files], html), type).toBe(false);
      expect(result.current.composeError).toMatch(/first payment/);
    }
    expect(host.querySelector("img")).toBeNull();
    rerender({ allowed: true });
    expect(give("drop", [])).toBe(true);
    host.remove();
  });
});
