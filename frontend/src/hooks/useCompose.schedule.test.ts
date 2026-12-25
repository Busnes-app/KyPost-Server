import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, renderHook, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { HttpError } from "../api/client";
import { ComposeWindow } from "../components/ComposeWindow";

// A scheduled send carries its time to the server and, on the browser PGP
// path, into every Date header and the encrypted draft copy.

const postHeaders = vi.fn((_headers: Record<string, string>) => undefined);
const postJSON = vi.fn(async (_url: string, _body: unknown): Promise<Record<string, unknown>> => ({ scheduled: true }));
vi.mock("../api/client", () => ({
  isSessionChanged: (e: { status?: number; body?: { sessionChanged?: boolean } }) => e?.status === 409 && e.body?.sessionChanged === true,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  HttpError: class HttpError extends Error {
    constructor(message: string, public status: number, public body: unknown) { super(message); }
  },
  getJSON: async () => ({ contacts: [] }),
  postJSON: (url: string, body: unknown, headers?: Record<string, string>) => { postHeaders(headers ?? {}); return postJSON(url, body); },
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({})
}));

const sendClientEncryptedMail = vi.fn(async (_req: Record<string, unknown>) => ({ scheduled: true }));
const getPGPBootstrap = vi.fn(async (): Promise<{ protection: string }> => ({ protection: "" }));
const resolveRecipientKeys = vi.fn(async (addresses: string[], _sign?: boolean) => ({ results: addresses.map((address) => ({ address, usable: true, publicKey: "key", tier: "verified" })) }));
const getPGPDiscoverySettings = vi.fn(async (): Promise<{ autoEncryptWhenKeyKnown: boolean } | null> => null);
const checkPGPRecipients = vi.fn(async (_addresses: string[]): Promise<{ results: Record<string, unknown>[] }> => ({ results: [] }));
const createSealedPickup = vi.fn(async (_address: string, _sealed: unknown) => ({ url: "https://mail.example.com/p/1" }));
vi.mock("../api/pgp", () => ({
  checkPGPRecipients: (addresses: string[]) => checkPGPRecipients(addresses),
  createSealedPickup: (address: string, sealed: unknown) => createSealedPickup(address, sealed),
  getPGPBootstrap: () => getPGPBootstrap(),
  getPGPDiscoverySettings: () => getPGPDiscoverySettings(),
  resolveRecipientKeys: (addresses: string[], sign?: boolean) => resolveRecipientKeys(addresses, sign),
  sendClientEncryptedMail: (req: Record<string, unknown>) => sendClientEncryptedMail(req)
}));
const listSendAsAliases = vi.fn(async (): Promise<{ address: string; status: string }[]> => []);
vi.mock("../api/sendas", () => ({ listSendAsAliases: () => listSendAsAliases() }));

const getSendDelay = vi.fn(async () => 0);
const cancelScheduled = vi.fn(async (_mailbox: string, _id: string): Promise<{ ok: boolean; warning?: string }> => ({ ok: true }));
vi.mock("../api/scheduled", () => ({
  getSendDelay: () => getSendDelay(),
  cancelScheduled: (mailbox: string, id: string) => cancelScheduled(mailbox, id)
}));

const pgpListeners = new Set<() => void>();
const session: { clientProtected: boolean; custody?: string; locked?: boolean } = { clientProtected: false };
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "alice@example.com",
  isClientProtected: () => session.clientProtected,
  loadPGPSession: async () => { session.clientProtected = true; session.custody = undefined; },
  needsUnlock: () => session.locked ?? false,
  pgpCustody: () => session.custody ?? (session.clientProtected ? "client" : "other"),
  pgpSessionState: () => ({ bootstrap: { keyring: { materialGeneration: 1 } } }),
  subscribePGPSession: (listener: (s: object) => void) => {
    const call = () => listener({ unlocked: false });
    pgpListeners.add(call);
    call();
    return () => pgpListeners.delete(call);
  }
}));
vi.mock("../lib/keyVault", () => ({ isUnlocked: () => true, keySession: () => () => {} }));

const buildEncryptedDeliveries = vi.fn(async (_envelope: { date?: Date }) => [{ recipients: ["bob@example.com"], ciphertext: "wire" }]);
const buildEncryptedDraft = vi.fn(async (_envelope: { date?: Date }) => "draft-ciphertext");
const sealToSelf = vi.fn(async (_text: string): Promise<string> => "sealed-test");
const openSealedToSelf = vi.fn(async (_sealed: string): Promise<string> => "{}");
vi.mock("../lib/pgpClient", () => ({
  splitEncryptionGroups: async (groups: unknown[]) => groups,
  buildEncryptedDeliveries: (envelope: { date?: Date }) => buildEncryptedDeliveries(envelope),
  unlockedMaterialGeneration: async () => 1,
  buildEncryptedDraft: (envelope: { date?: Date }) => buildEncryptedDraft(envelope),
  buildEncryptedSentCopy: async () => "sent-ciphertext",
  buildSignedDelivery: vi.fn(),
  sealToSelf: (text: string) => sealToSelf(text),
  openSealedToSelf: (sealed: string) => openSealedToSelf(sealed),
  encryptedAttachmentBudget: () => 1 << 20,
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

import { loadDraftSnapshot, saveDraftSnapshot } from "../app/draftAutosave";
import { useCompose } from "./useCompose";

/** A promise and its resolver, both ready before anything awaits it. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

afterEach(() => {
  session.custody = undefined;
  session.locked = undefined;
  // Leftover one-shot answers must not leak into the next test.
  getSendDelay.mockReset().mockResolvedValue(0);
  cancelScheduled.mockReset().mockResolvedValue({ ok: true });
  openSealedToSelf.mockReset().mockResolvedValue("{}");
  getPGPDiscoverySettings.mockReset().mockResolvedValue(null);
  checkPGPRecipients.mockReset().mockResolvedValue({ results: [] });
  listSendAsAliases.mockReset().mockResolvedValue([]);
  cleanup();
  vi.clearAllMocks();
  vi.useRealTimers();
  window.sessionStorage.clear();
});

function composeTo(encrypt: boolean) {
  const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
  act(() => {
    result.current.setComposeTo({ tokens: [], draft: "bob@example.com" });
    result.current.setComposeSubject("later");
    result.current.setComposeEncrypt(encrypt);
  });
  return result;
}

describe("queued cell budget", () => {
  it.each([false,true])("reports queued, never Sent, without retaining a duplicate draft (encrypted=%s)",async(encrypted)=>{
    session.clientProtected=encrypted;
    const result=composeTo(encrypted);
    const response={scheduled:false,queued:true,message:"Queued: outside sending budget is full. Delivery will retry automatically."};
    if(encrypted)sendClientEncryptedMail.mockResolvedValueOnce(response);else postJSON.mockResolvedValueOnce(response);
    await act(()=>result.current.sendComposeEmail());
    expect(result.current.composeQueued).toContain("Queued:");
    expect(result.current.composeQueued).not.toContain("Sent");
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeTo.draft).toBe("");
    expect(result.current.composeSubject).toBe("");
    expect(result.current.composeError).toBe("");
  });
});

describe("payment-gated external send", () => {
  it.each([false, true])("keeps an unsent draft and explains billing (encrypted=%s)", async (encrypted) => {
    session.clientProtected = encrypted;
    const result = composeTo(encrypted);
    const error = new HttpError("request failed: 403", 403, {
      code: "external_send_blocked", error: "Sending outside Krotri unlocks when your subscription starts",
      billingUrl: "https://billing.krotri.app/billing",
      recipientErrors: [{ recipient: "bob@example.com", error: "subscription not started" }]
    });
    if (encrypted) sendClientEncryptedMail.mockRejectedValueOnce(error);
    else postJSON.mockRejectedValueOnce(error);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toContain("Sending outside Krotri unlocks when your subscription starts");
    expect(result.current.composeError).toContain("Not sent to: bob@example.com");
    expect(result.current.composeBillingURL).toBe("https://billing.krotri.app/billing");
    expect(result.current.composeTo.draft).toBe("bob@example.com");
    expect(result.current.composeSubject).toBe("later");
    expect(result.current.composeSending).toBe(false);
  });
});

describe("scheduled send", () => {
  const sendAt = new Date(Date.now() + 2 * 3_600_000);

  it("sends sendAt to /api/mail/send", async () => {
    session.clientProtected = false;
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail(sendAt));
    expect(postJSON).toHaveBeenCalledTimes(1);
    const [url, body] = postJSON.mock.calls[0] as [string, Record<string, unknown>];
    expect(url).toBe("/api/mail/send");
    expect(body.sendAt).toBe(sendAt.toISOString());
    expect(body.pgpDraft).toBeUndefined();
    expect(result.current.composeSuccess).toMatch(/^Scheduled for/);
  });

  it("gives a client-custody plain send an encrypted draft", async () => {
    session.clientProtected = true;
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail(sendAt));
    const body = postJSON.mock.calls[0][1] as Record<string, unknown>;
    expect(body.sendAt).toBe(sendAt.toISOString());
    expect(body.pgpDraft).toBe("draft-ciphertext");
  });

  it("dates browser-encrypted deliveries and the draft copy at sendAt", async () => {
    session.clientProtected = true;
    const result = composeTo(true);
    await act(() => result.current.sendComposeEmail(sendAt));
    expect(buildEncryptedDeliveries.mock.calls[0][0].date).toBe(sendAt);
    expect(buildEncryptedDraft.mock.calls[0][0].date).toBe(sendAt);
    const request = sendClientEncryptedMail.mock.calls[0][0];
    expect(request.sendAt).toBe(sendAt.toISOString());
    expect(request.draftCopy).toBe("draft-ciphertext");
  });

  // The server keeps a v4-only signer on keys it can sign for.
  it("tells recipient resolution whether the delivery is signed", async () => {
    session.clientProtected = true;
    for (const sign of [true, false]) {
      const result = composeTo(true);
      act(() => result.current.setComposeSign(sign));
      await act(() => result.current.sendComposeEmail());
      expect(resolveRecipientKeys).toHaveBeenLastCalledWith(["bob@example.com"], sign);
    }
  });

  it("an immediate send carries no schedule", async () => {
    session.clientProtected = true;
    const result = composeTo(true);
    await act(() => result.current.sendComposeEmail());
    expect(buildEncryptedDeliveries.mock.calls[0][0].date).toBeUndefined();
    const request = sendClientEncryptedMail.mock.calls[0][0];
    expect(request.sendAt).toBeUndefined();
    expect(request.sendDelay).toBeUndefined();
    expect(request.draftCopy).toBeUndefined();
    expect(buildEncryptedDraft).not.toHaveBeenCalled();
  });

  it("a scheduled send is not delayed on top", async () => {
    session.clientProtected = false;
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail(sendAt));
    const body = postJSON.mock.calls[0][1] as Record<string, unknown>;
    expect(body.sendAt).toBe(sendAt.toISOString());
    expect(body.sendDelay).toBeUndefined();
    expect(getSendDelay).not.toHaveBeenCalled();
  });
});

describe("send delay", () => {
  const heldAnswer = (seconds: number) => ({ scheduled: true, delayed: true, id: "held-1", sendAt: new Date(Date.now() + seconds * 1000).toISOString() });

  it("asks the server to hold a plain send, then Cancel sending reopens it", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValueOnce(20);
    postJSON.mockResolvedValueOnce(heldAnswer(20));
    const result = composeTo(false);
    const before = Date.now();
    await act(() => result.current.sendComposeEmail());
    const body = postJSON.mock.calls[0][1] as Record<string, unknown>;
    expect(body.sendDelay).toBe(true);
    expect(body.sendAt).toBeUndefined();
    const held = result.current.composeHolds[0];
    expect(held.id).toBe("held-1");
    expect(held.endsAt).toBeGreaterThan(before);
    expect(held.endsAt).toBeLessThanOrEqual(Date.now() + 20_000);
    expect(result.current.composeOpen).toBe(false);

    await act(() => result.current.cancelHeldSend("held-1"));
    expect(cancelScheduled).toHaveBeenCalledWith("", "held-1");
    expect(result.current.composeHolds).toEqual([]);
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe("later");
    expect(JSON.stringify(result.current.composeTo)).toContain("bob@example.com");
    expect(result.current.composeNotice).toMatch(/^Sending canceled\. Edit it and send again\. A copy is in Drafts\.$/);
    expect(result.current.composeNotice.toLowerCase()).not.toContain("undo");
  });

  it("with the delay Off sends at once and asks for no hold", async () => {
    session.clientProtected = false;
    postJSON.mockResolvedValueOnce({ ok: true } as never);
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    expect((postJSON.mock.calls[0][1] as Record<string, unknown>).sendDelay).toBeUndefined();
    expect(result.current.composeHolds).toEqual([]);
  });

  it("holds a browser-encrypted send with its encrypted draft, dated now, and restores Encrypt on cancel", async () => {
    session.clientProtected = true;
    getSendDelay.mockResolvedValueOnce(10);
    sendClientEncryptedMail.mockResolvedValueOnce(heldAnswer(10));
    const result = composeTo(true);
    await act(() => result.current.sendComposeEmail());
    const request = sendClientEncryptedMail.mock.calls[0][0];
    expect(request.sendDelay).toBe(true);
    expect(request.sendAt).toBeUndefined();
    expect(request.draftCopy).toBe("draft-ciphertext");
    expect(buildEncryptedDeliveries.mock.calls[0][0].date).toBeUndefined();
    expect(buildEncryptedDraft.mock.calls[0][0].date).toBeUndefined();
    await act(() => result.current.cancelHeldSend("held-1"));
    expect(result.current.composeEncrypt).toBe(true);
  });

  it("says it is too late when release already started", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValueOnce(10);
    postJSON.mockResolvedValueOnce(heldAnswer(10));
    cancelScheduled.mockRejectedValueOnce(new HttpError("request failed: 409", 409, {}));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    await act(() => result.current.cancelHeldSend("held-1"));
    expect(result.current.composeHolds[0].late).toBe(true);
    expect(result.current.composeOpen).toBe(false);
  });

  it("keeps the bar, not too late, when this tab's sign-in is another account's now", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValueOnce(10);
    postJSON.mockResolvedValueOnce(heldAnswer(10));
    cancelScheduled.mockRejectedValueOnce(new HttpError("request failed: 409", 409, { sessionChanged: true }));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    await act(() => result.current.cancelHeldSend("held-1"));
    const [held] = result.current.composeHolds;
    expect(held.late).toBeFalsy();
    expect(held.canceling).toBe(false);
    expect(held.error).toMatch(/only the account that sent this message can cancel it/);
  });

  it("keeps a bar for every message still held", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValue(60);
    postJSON.mockResolvedValueOnce({ ...heldAnswer(60), id: "a" }).mockResolvedValueOnce({ ...heldAnswer(60), id: "b" });
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    act(() => {
      result.current.setComposeTo({ tokens: [], draft: "carol@example.com" });
      result.current.setComposeSubject("second");
    });
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeHolds.map((h) => h.id)).toEqual(["a", "b"]);
    await act(() => result.current.cancelHeldSend("b"));
    expect(result.current.composeHolds.map((h) => h.id)).toEqual(["a"]);
    expect(result.current.composeSubject).toBe("second");
  });

  it("never reopens a canceled message after sign-out, even for the next user", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValueOnce(30);
    postJSON.mockResolvedValueOnce(heldAnswer(30));
    const cancel = deferred<{ ok: boolean }>();
    cancelScheduled.mockImplementationOnce(() => cancel.promise);
    const { result, rerender } = renderHook(({ userId }) => useCompose({ userId, mailboxes: [] }), { initialProps: { userId: "u1" } });
    act(() => {
      result.current.setComposeTo({ tokens: [], draft: "bob@example.com" });
      result.current.setComposeSubject("private plans");
    });
    await act(() => result.current.sendComposeEmail());
    let canceling: Promise<void> = Promise.resolve();
    act(() => { canceling = result.current.cancelHeldSend("held-1"); });
    await waitFor(() => expect(cancelScheduled).toHaveBeenCalledTimes(1));
    act(() => result.current.resetHeldSends());
    rerender({ userId: "u2" });
    await act(async () => { cancel.resolve({ ok: true }); await canceling; });
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeSubject).toBe("");
    expect(result.current.composeHolds).toEqual([]);
    for (let i = 0; i < window.sessionStorage.length; i++) {
      expect(window.sessionStorage.getItem(window.sessionStorage.key(i)!)).not.toContain("private plans");
    }
  });

  it("drops a send whose sign-in changed while it was pending, leaving compose alone", async () => {
    session.clientProtected = false;
    const delay = deferred<number>();
    getSendDelay.mockImplementationOnce(() => delay.promise);
    const { result, rerender } = renderHook(({ userId }) => useCompose({ userId, mailboxes: [] }), { initialProps: { userId: "u1" } });
    act(() => {
      result.current.setComposeTo({ tokens: [], draft: "bob@example.com" });
      result.current.setComposeSubject("private plans");
    });
    let sending: Promise<void> = Promise.resolve();
    act(() => { sending = result.current.sendComposeEmail(); });
    // The delay is read after earlier awaits; switch accounts only while it is pending.
    await waitFor(() => expect(getSendDelay).toHaveBeenCalledTimes(1));
    act(() => result.current.resetHeldSends());
    rerender({ userId: "u2" });
    await act(async () => { delay.resolve(0); await sending; });
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toBe("");
    expect(result.current.composeSuccess).toBe("");
    expect(result.current.composeHolds).toEqual([]);
  });

  it("names the account that pressed Send on the send request", async () => {
    session.clientProtected = false;
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    expect(postHeaders.mock.calls[0][0]).toMatchObject({ "X-KyPost-User": "u1" });
  });

  it("a secure-link send is not held, so it needs no unlock or encrypted draft", async () => {
    session.clientProtected = false;
    session.custody = "unknown";
    getSendDelay.mockResolvedValueOnce(30);
    const result = composeTo(true);
    act(() => result.current.setComposeSendLinkForKeyless(true));
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toBe("");
    const body = postJSON.mock.calls[0][1] as Record<string, unknown>;
    expect(body.allowPickupFallback).toBe(true);
    expect(body.sendDelay).toBeUndefined();
    expect(body.pgpDraft).toBeUndefined();
    expect(buildEncryptedDraft).not.toHaveBeenCalled();
  });

  it("with the key locked, shows only the unlock prompt and holds the send once unlocked", async () => {
    session.clientProtected = false;
    session.custody = "client";
    session.locked = true;
    getSendDelay.mockResolvedValue(10);
    postJSON.mockResolvedValueOnce(heldAnswer(10));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeUnlockOpen).toBe(true);
    expect(result.current.composeError).toBe("");
    session.locked = false;
    act(() => result.current.settleSendAfterUnlock(true));
    await waitFor(() => expect(result.current.composeHolds).toHaveLength(1));
    expect((postJSON.mock.calls[0][1] as Record<string, unknown>).sendDelay).toBe(true);
    expect(postJSON).toHaveBeenCalledTimes(1);
    expect(result.current.composeError).toBe("");
  });

  it("resumes with what compose holds when unlocked, not what it held at Send", async () => {
    session.clientProtected = false;
    session.custody = "client";
    session.locked = true;
    getSendDelay.mockResolvedValue(10);
    postJSON.mockResolvedValueOnce(heldAnswer(10));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    const settle = result.current.settleSendAfterUnlock; // as the dialog captured it at submit
    act(() => result.current.setComposeTo({ tokens: [], draft: "carol@example.com" }));
    session.locked = false;
    act(() => settle(true));
    await waitFor(() => expect(postJSON).toHaveBeenCalledTimes(1));
    expect((postJSON.mock.calls[0][1] as Record<string, unknown>).to).toBe("carol@example.com");
  });

  it("a canceled unlock sends nothing and says so", async () => {
    session.clientProtected = true;
    session.locked = true;
    getSendDelay.mockResolvedValue(10);
    const result = composeTo(true);
    await act(() => result.current.sendComposeEmail());
    act(() => result.current.settleSendAfterUnlock(false));
    expect(result.current.composeError).toBe("Not sent: your PGP key is still locked.");
    act(() => result.current.settleSendAfterUnlock(true));
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
  });

  it("sends nothing when the delay cannot be read", async () => {
    session.clientProtected = false;
    getSendDelay.mockRejectedValueOnce(new Error("The Send delay setting could not be read. Reload and try again."));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toBe("Send failed: The Send delay setting could not be read. Reload and try again.");
  });
});

describe("compose error labels", () => {
  it.each([false, true])("keeps compose open with the recipient correction (encrypted=%s)", async (encrypted) => {
    session.clientProtected = encrypted;
    const message = "The mail server rejected bob@example.com: the recipient domain could not be found. Check the recipient address and try again.";
    const error = new HttpError("request failed: 422", 422, { code: "invalid_recipient", error: message });
    if (encrypted) sendClientEncryptedMail.mockRejectedValueOnce(error);
    else postJSON.mockRejectedValueOnce(error);
    const result = composeTo(encrypted);
    act(() => {
      result.current.openComposeWindow();
      result.current.setComposeTo({ tokens: [], draft: "bob@example.com" });
      result.current.setComposeSubject("later");
      result.current.setComposeEncrypt(encrypted);
    });
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toBe(`Send failed: ${message}`);
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe("later");
    expect(result.current.composeTo.draft).toBe("bob@example.com");
  });

  it("labels a failed draft save as a draft failure, not a send failure", async () => {
    session.clientProtected = false;
    postJSON.mockRejectedValueOnce(new Error("IMAP is not configured"));
    const result = composeTo(false);
    await act(() => result.current.saveComposeDraft());
    expect(postJSON.mock.calls[0][0]).toBe("/api/mail/draft");
    expect(result.current.composeError).toBe("Draft not saved: IMAP is not configured");
  });

  it("labels a failed send as a send failure", async () => {
    session.clientProtected = false;
    postJSON.mockRejectedValueOnce(new Error("SMTP refused"));
    const result = composeTo(false);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toBe("Send failed: SMTP refused");
  });
});

describe("Encrypt ticked with no key to encrypt a draft to", () => {
  const drafts = () => postJSON.mock.calls.filter(([url]) => url === "/api/mail/draft");
  const stored = async () => {
    const got = await loadDraftSnapshot("u1");
    return got === "locked" ? null : got;
  };

  function openWith(encrypt: boolean) {
    session.clientProtected = false;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openComposeWindow());
    act(() => {
      result.current.setComposeTo({ tokens: [], draft: "bob@example.com" });
      result.current.setComposeSubject("private plans");
      result.current.setComposeEncrypt(encrypt);
    });
    return result;
  }

  it("refuses the draft without a request and keeps the text, once", async () => {
    vi.useFakeTimers();
    const result = openWith(true);
    await act(() => result.current.saveComposeDraft());
    expect(result.current.composeEncryptBlocked).toMatch(/can't be saved encrypted until you set up a key/);
    // Autosave goes on in this browser: no request, no second message, nothing lost.
    act(() => result.current.setComposeSubject("private plans, part two"));
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeError).toBe("");
    expect(await stored()).toMatchObject({ subject: "private plans, part two", encrypt: true });
  });

  it("keeps Encrypt ticked on a message restored after a reload", async () => {
    await saveDraftSnapshot("u1", { to: "bob@example.com", cc: "", bcc: "", subject: "private plans", body: "<p>x</p>", attachments: [], mailbox: "", from: "", encrypt: true });
    session.clientProtected = false;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("private plans"));
    expect(result.current.composeEncrypt).toBe(true);
    await act(() => result.current.saveComposeDraft());
    expect(postJSON).not.toHaveBeenCalled();
  });

  it("stores the Encrypt choice at once, so a reload within the second keeps it", async () => {
    vi.useFakeTimers();
    const result = openWith(false);
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(await stored()).toMatchObject({ subject: "private plans", encrypt: false });
    // More text is still waiting for its second when Encrypt is ticked.
    act(() => result.current.setComposeSubject("private plans, part two"));
    act(() => result.current.setComposeEncrypt(true));
    expect(await stored()).toMatchObject({ subject: "private plans, part two", encrypt: true });
    await act(() => vi.advanceTimersByTimeAsync(5000));
    expect(await stored()).toMatchObject({ encrypt: true });
    cleanup();
    const { result: reloaded } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => reloaded.current.openComposeWindow());
    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(reloaded.current.composeEncrypt).toBe(true);
  });

  it("stores a choice made before the PGP state had loaded, once it has", async () => {
    session.custody = "unknown";
    openWith(true);
    expect(await stored()).toBeNull();
    session.custody = "other";
    act(() => pgpListeners.forEach((tell) => tell()));
    expect(await stored()).toMatchObject({ subject: "private plans", encrypt: true });
  });

  // No further edit happens in any of these: the text must not wait for one.
  it.each([
    ["the PGP state loads with the key already open", "unknown", false],
    ["the PGP state loads, then the key is unlocked", "unknown", true],
    ["the key is unlocked", "client", true]
  ])("seals text typed before it could be stored as soon as %s", async (_when, custody, locked) => {
    vi.useFakeTimers();
    const key = "kypost-compose-draft:u1";
    const written = vi.spyOn(Storage.prototype, "setItem");
    const tell = () => act(async () => pgpListeners.forEach((call) => call()));
    try {
      session.custody = custody;
      session.locked = custody === "client" && locked;
      openWith(true);
      await act(() => vi.advanceTimersByTimeAsync(5000));
      expect(window.sessionStorage.getItem(key)).toBeNull();
      session.custody = "client";
      session.locked = locked;
      await tell();
      if (locked) {
        expect(window.sessionStorage.getItem(key)).toBeNull();
        session.locked = false;
        await tell();
      }
      expect(window.sessionStorage.getItem(key)).toContain("sealed-test");
      expect(sealToSelf.mock.calls.map(([text]) => JSON.parse(text))).toMatchObject([{ subject: "private plans", encrypt: true }]);
      expect(JSON.stringify(written.mock.calls)).not.toContain("private plans");
      // Written once: a later change of the PGP state has nothing left to do.
      await tell();
      expect(sealToSelf).toHaveBeenCalledTimes(1);
    } finally {
      written.mockRestore();
    }
  });

  it("leaves the waiting copy alone when the key opens behind a blank window", async () => {
    vi.useFakeTimers();
    const key = "kypost-compose-draft:u1";
    const waiting = JSON.stringify({ version: 2, savedAt: new Date().toISOString(), sealed: "earlier" });
    window.sessionStorage.setItem(key, waiting);
    session.custody = "client";
    session.locked = true;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openComposeWindow());
    await act(() => vi.advanceTimersByTimeAsync(5000));
    session.locked = false;
    await act(async () => pgpListeners.forEach((call) => call()));
    expect(window.sessionStorage.getItem(key)).toBe(waiting);
  });

  it("keeps the text when the window closes right after the refusal, or right after typing", async () => {
    const result = openWith(true);
    act(() => result.current.setComposeSubject("last words"));
    await act(() => result.current.saveComposeDraft());
    expect(await stored()).toMatchObject({ subject: "last words", encrypt: true });
    act(() => result.current.setComposeSubject("very last words"));
    await act(() => result.current.closeComposeWindow());
    expect(await stored()).toMatchObject({ subject: "very last words", encrypt: true });
  });

  it("does not bring a saved draft back as an unsent one", async () => {
    vi.useFakeTimers();
    const result = openWith(false);
    await act(() => result.current.saveComposeDraft());
    expect(drafts()).toHaveLength(1);
    await act(() => vi.advanceTimersByTimeAsync(5000));
    await act(() => result.current.closeComposeWindow());
    expect(await stored()).toBeNull();
  });

  it("holds Encrypt and the window still while a draft is being saved", async () => {
    vi.useFakeTimers();
    getPGPDiscoverySettings.mockResolvedValueOnce({ autoEncryptWhenKeyKnown: true });
    checkPGPRecipients.mockResolvedValue({ results: [{ address: "bob@example.com", hasKey: true, tier: "verified" }] });
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const result = openWith(false);
    await act(() => vi.advanceTimersByTimeAsync(0));
    const answer = deferred<Record<string, unknown>>();
    postJSON.mockReturnValueOnce(answer.promise);
    let saving!: Promise<unknown>;
    act(() => { saving = result.current.saveComposeDraft(); });
    const { unmount } = render(createElement(ComposeWindow, { compose: result.current, mailboxes: [] }));
    const encrypt = screen.getByRole("checkbox", { name: "Encrypt", hidden: true });
    act(() => encrypt.click());
    const dialog = document.querySelector("dialog.compose-backdrop")!;
    const escape = new Event("cancel", { cancelable: true });
    act(() => { dialog.dispatchEvent(escape); });
    act(() => { dialog.dispatchEvent(new MouseEvent("click", { bubbles: true })); });
    // Nor does the account's automatic Encrypt tick it meanwhile.
    await act(() => vi.advanceTimersByTimeAsync(2000));
    expect(escape.defaultPrevented).toBe(true);
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeEncrypt).toBe(false);
    expect(drafts()[0][1]).toMatchObject({ encrypt: false });
    unmount();
    await act(async () => { answer.resolve({ ok: true }); await saving; });
    expect(result.current.composeSuccess).toBe("Draft saved.");
    checkPGPRecipients.mockReset().mockResolvedValue({ results: [] });
  });

  it("seals a stored copy once the new key is unlocked, with no compose window open", async () => {
    openWith(true);
    const key = "kypost-compose-draft:u1";
    expect(window.sessionStorage.getItem(key)).toContain("private plans");
    cleanup();
    renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    session.clientProtected = true;
    await act(async () => pgpListeners.forEach((tell) => tell()));
    expect(window.sessionStorage.getItem(key)).not.toContain("private plans");
    expect(window.sessionStorage.getItem(key)).toContain("sealed-test");
  });

  it("saves the readable draft only after Turn off Encrypt, saying so", async () => {
    const result = openWith(true);
    await act(() => result.current.saveComposeDraft());
    act(() => result.current.turnOffComposeEncrypt());
    expect(result.current.composeEncryptBlocked).toBe("");
    expect(result.current.composeNotice).toBe("Encrypt is off. A draft saved now is stored as readable text.");
    expect(drafts()).toHaveLength(0);
    await act(() => result.current.saveComposeDraft());
    expect(drafts()).toHaveLength(1);
    expect(drafts()[0][1]).toMatchObject({ subject: "private plans", encrypt: false });
  });

  it("saves it encrypted once a key was set up in another tab", async () => {
    const result = openWith(true);
    await act(() => result.current.saveComposeDraft());
    getPGPBootstrap.mockResolvedValueOnce({ protection: "client" });
    await act(() => result.current.saveComposeDraft());
    expect(result.current.composeEncryptBlocked).toBe("");
    expect(drafts()).toHaveLength(1);
    expect(drafts()[0][1]).toMatchObject({ pgpDraft: "draft-ciphertext", body: "" });
    expect(JSON.stringify(postJSON.mock.calls)).not.toContain("private plans");
  });

  it("saves nothing once another account signed in during the key check", async () => {
    const result = openWith(true);
    const check = deferred<{ protection: string }>();
    getPGPBootstrap.mockImplementationOnce(() => check.promise);
    let saving: Promise<unknown> = Promise.resolve();
    act(() => { saving = result.current.saveComposeDraft(); });
    act(() => result.current.bindComposeAccount("u2"));
    session.locked = true; // the next account's key: no unlock prompt for this save
    await act(async () => { check.resolve({ protection: "client" }); await saving; });
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeUnlockOpen).toBe(false);
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeSubject).toBe("");
  });

  it("still refuses when the key check fails, and autosave goes on", async () => {
    const result = openWith(true);
    getPGPBootstrap.mockRejectedValueOnce(new Error("offline"));
    await act(() => result.current.saveComposeDraft());
    expect(result.current.composeEncryptBlocked).toMatch(/nothing was saved to Drafts/);
    expect(postJSON).not.toHaveBeenCalled();
    await waitFor(async () => expect(await stored()).toMatchObject({ subject: "private plans" }), { timeout: 3000 });
  });

  it.each([[undefined, "held for your send delay"], [new Date(Date.now() + 2 * 3_600_000), "scheduled"]] as const)(
    "offers the same choice when a send's Drafts copy is refused (%s)", async (sendAt, word) => {
      const result = openWith(true);
      getSendDelay.mockResolvedValue(30);
      postJSON.mockRejectedValueOnce(new HttpError("request failed: 409", 409, { code: "encrypted_draft_required", error: "x" }));
      await act(() => result.current.sendComposeEmail(sendAt));
      expect(result.current.composeEncryptBlocked).toContain(`can't be ${word} encrypted until you set up a key`);
      expect(result.current.composeError).toBe("");
      expect(result.current.composeSubject).toBe("private plans");
      // With the key now set up elsewhere, Send again encrypts here.
      getPGPBootstrap.mockResolvedValueOnce({ protection: "client" });
      await act(() => result.current.sendComposeEmail(sendAt));
      expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1);
      expect(sendClientEncryptedMail.mock.calls[0][0]).toMatchObject({ draftCopy: "draft-ciphertext" });
    });
});

// Close keeps the text for next time. When it cannot, the window stays.
describe("closing a message that cannot be stored", () => {
  const key = "kypost-compose-draft:u1";
  const TEXT = "private plans";
  const tell = () => act(async () => pgpListeners.forEach((call) => call()));

  function typed() {
    session.clientProtected = true;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openComposeWindow());
    act(() => result.current.setComposeSubject(TEXT));
    return result;
  }

  it.each([
    ["the PGP state is still loading", "loading", () => { session.custody = "unknown"; }],
    ["the key is locked", "locked", () => { session.locked = true; }],
    ["the seal fails", "failed", () => { sealToSelf.mockRejectedValueOnce(new Error("no engine")); }]
  ] as const)("stays open and says why when %s, right after typing", async (_when, why, arrange) => {
    arrange();
    const result = typed();
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe(TEXT);
    expect(result.current.composeCloseBlocked).toBe(why);
    expect(window.sessionStorage.getItem(key)).toBeNull();
    // Stored as soon as it can be; then closing works and the text comes back.
    session.custody = undefined;
    session.locked = undefined;
    await tell();
    if (why === "failed") await act(() => result.current.closeComposeWindow());
    else {
      expect(result.current.composeCloseBlocked).toBe("");
      expect(result.current.composeOpen).toBe(true);
      await act(() => result.current.closeComposeWindow());
    }
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeSubject).toBe("");
    expect(JSON.parse(sealToSelf.mock.lastCall![0])).toMatchObject({ subject: TEXT });
    expect(window.sessionStorage.getItem(key)).toContain("sealed-test");
  });

  it("stays open until a slow seal has succeeded, and stays when that fails", async () => {
    const seal = deferred<string>();
    sealToSelf.mockImplementationOnce(() => seal.promise.then(() => { throw new Error("late refusal"); }));
    const result = typed();
    let closing!: Promise<void>;
    act(() => { closing = result.current.closeComposeWindow(); });
    expect(result.current.composeOpen).toBe(true);
    await act(async () => { seal.resolve(""); await closing; });
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe(TEXT);
    expect(result.current.composeCloseBlocked).toBe("failed");
  });

  it("stores what was typed while it was closing, too", async () => {
    const seal = deferred<string>();
    sealToSelf.mockImplementationOnce(() => seal.promise);
    const result = typed();
    let closing!: Promise<void>;
    act(() => { closing = result.current.closeComposeWindow(); });
    act(() => result.current.setComposeSubject(`${TEXT}, part two`));
    await act(async () => { seal.resolve("sealed-old"); await closing; });
    expect(result.current.composeOpen).toBe(false);
    expect(JSON.parse(sealToSelf.mock.lastCall![0])).toMatchObject({ subject: `${TEXT}, part two` });
    expect(window.sessionStorage.getItem(key)).toContain("sealed-test");
  });

  it("names the locked key once the PGP state has loaded", async () => {
    session.custody = "unknown";
    const result = typed();
    await act(() => result.current.closeComposeWindow());
    session.custody = undefined;
    session.locked = true;
    await tell();
    expect(result.current.composeCloseBlocked).toBe("locked");
  });

  it("closes and loses the text only when that is chosen, leaving an older copy alone", async () => {
    session.locked = true;
    const waiting = JSON.stringify({ version: 2, savedAt: new Date().toISOString(), sealed: "earlier" });
    window.sessionStorage.setItem(key, waiting);
    const result = typed();
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeOpen).toBe(true);
    act(() => result.current.closeComposeAnyway());
    expect(result.current.composeOpen).toBe(false);
    expect(result.current.composeSubject).toBe("");
    expect(result.current.composeCloseBlocked).toBe("");
    expect(window.sessionStorage.getItem(key)).toBe(waiting);
  });

  it.each([
    ["Trash", (c: ReturnType<typeof useCompose>) => c.trashComposeDraft()],
    ["another account's sign-in", (c: ReturnType<typeof useCompose>) => c.bindComposeAccount("u2")]
  ])("never holds up %s, also while a close is waiting", async (_what, leave) => {
    session.locked = true;
    const blocked = typed();
    await act(() => blocked.current.closeComposeWindow());
    act(() => leave(blocked.current));
    expect(blocked.current.composeOpen).toBe(false);
    expect(blocked.current.composeSubject).toBe("");

    session.locked = undefined;
    const seal = deferred<string>();
    sealToSelf.mockImplementationOnce(() => seal.promise.then(() => { throw new Error("late"); }));
    const waiting = typed();
    let closing!: Promise<void>;
    act(() => { closing = waiting.current.closeComposeWindow(); });
    act(() => leave(waiting.current));
    act(() => waiting.current.openDraftInCompose({ sentTo: "", subject: "the next message", body: "" }));
    await act(async () => { seal.resolve(""); await closing; });
    expect(waiting.current.composeCloseBlocked).toBe("");
    expect(window.sessionStorage.getItem(key)).toBeNull();
  });

  it("asks nothing for a reply nobody typed in, and does once somebody has", async () => {
    session.clientProtected = true;
    session.locked = true;
    const reply = { sentTo: "bob@example.com", subject: "Re: hi", body: "<blockquote>  earlier\n text </blockquote>", intent: "reply" as const };
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openDraftInCompose(reply));
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeOpen).toBe(false);
    act(() => result.current.openDraftInCompose(reply));
    act(() => result.current.setComposeCc({ tokens: [], draft: "carol@example.com" }));
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeCloseBlocked).toBe("locked");
    expect(result.current.composeOpen).toBe(true);
  });

  it("asks when an earlier draft holds the one place", async () => {
    session.clientProtected = false;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: [] }));
    act(() => result.current.openDraftInCompose({ sentTo: "bob@example.com", subject: "Re: hi", body: "", keepSnapshot: true }));
    act(() => result.current.setComposeSubject("Re: hi there"));
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeCloseBlocked).toBe("kept");
    expect(result.current.composeOpen).toBe(true);
    // Save Draft keeps it, so closing has nothing left to lose.
    await act(() => result.current.saveComposeDraft());
    expect(result.current.composeCloseBlocked).toBe("");
    await act(() => result.current.closeComposeWindow());
    expect(result.current.composeOpen).toBe(false);
  });

  it("does not restore an old copy over text typed while it was being opened", async () => {
    window.sessionStorage.setItem(key, JSON.stringify({ version: 2, savedAt: new Date().toISOString(), sealed: "earlier" }));
    const open = deferred<string>();
    openSealedToSelf.mockImplementationOnce(() => open.promise);
    const result = typed();
    await act(async () => { open.resolve(JSON.stringify({ subject: "the old draft", body: "" })); });
    expect(result.current.composeSubject).toBe(TEXT);
  });
});

describe("autosave failure notice", () => {
  it("warns on sealing failure and clears only after a successful save", async () => {
    vi.useFakeTimers();
    session.clientProtected = true;
    sealToSelf.mockRejectedValueOnce(new Error("RSA key is too weak"));
    const { result } = renderHook(() => useCompose({ userId: "autosave", mailboxes: [] }));
    act(() => {
      result.current.openComposeWindow();
      result.current.setComposeSubject("Keep this private text");
    });
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(result.current.composeAutosaveFailed).toBe(true);
    expect(result.current.composeSubject).toBe("Keep this private text");
    expect(window.sessionStorage.getItem("kypost-compose-draft:autosave")).toBeNull();
    const view = render(createElement(ComposeWindow, { compose: result.current, mailboxes: [] }));
    const notice = screen.getByText(/Autosave unavailable/);
    expect(notice.closest("dialog")?.open).toBe(true);
    expect(getComputedStyle(notice).display).not.toBe("none");
    expect(notice.closest('[role="status"]')).not.toBeNull();
    act(() => result.current.setComposeSubject("Supported save"));
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(result.current.composeAutosaveFailed).toBe(false);
    view.rerender(createElement(ComposeWindow, { compose: result.current, mailboxes: [] }));
    expect(screen.queryByText(/Autosave unavailable/)).toBeNull();
  });

  it("ignores a late failure after the message was dropped", async () => {
    vi.useFakeTimers();
    session.clientProtected = true;
    let fail: (reason: Error) => void = () => {};
    sealToSelf.mockImplementationOnce(() => new Promise((_resolve, reject) => { fail = reject; }));
    const { result } = renderHook(() => useCompose({ userId: "autosave", mailboxes: [] }));
    act(() => {
      result.current.openComposeWindow();
      result.current.setComposeSubject("Pending save");
    });
    await act(() => vi.advanceTimersByTimeAsync(1000));
    act(() => result.current.trashComposeDraft());
    await act(async () => { fail(new Error("late refusal")); });
    expect(result.current.composeAutosaveFailed).toBe(false);
  });
});

// Something the first account started settles only after another one signed in:
// nothing of it may reach the second account's window, storage or requests.
describe("an answer that arrives after another account signed in", () => {
  const BOB = { tokens: [], draft: "bob@example.com" };
  function signedInAs(userId: string) {
    const view = renderHook((props: { userId: string }) => useCompose({ userId: props.userId, mailboxes: [] }), { initialProps: { userId } });
    const switchTo = (id: string) => {
      act(() => view.result.current.bindComposeAccount(id));
      view.rerender({ userId: id });
    };
    return { result: view.result, switchTo };
  }
  const storeSealed = (userId: string) =>
    window.sessionStorage.setItem(`kypost-compose-draft:${userId}`, JSON.stringify({ version: 2, savedAt: new Date().toISOString(), sealed: "sealed" }));
  const opened = (subject: string) => JSON.stringify({ to: "", cc: "", bcc: "", subject, body: "", attachmentNames: [], mailbox: "", from: "", encrypt: false });

  it("does not restore the earlier account's draft", async () => {
    vi.useFakeTimers();
    session.clientProtected = true;
    storeSealed("u1");
    const open = deferred<string>();
    openSealedToSelf.mockImplementationOnce(() => open.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.openComposeWindow());
    expect(openSealedToSelf).toHaveBeenCalledTimes(1);
    const lateUnlock = result.current.restoreComposeSnapshot;
    switchTo("u2");
    act(() => result.current.openComposeWindow());
    await act(async () => { open.resolve(opened("Alice's plans")); });
    storeSealed("u1"); // even with a copy there to read
    openSealedToSelf.mockResolvedValueOnce(opened("Alice's plans"));
    await act(() => lateUnlock());
    await act(() => vi.advanceTimersByTimeAsync(1500));
    expect(result.current.composeOpen).toBe(true);
    expect(result.current.composeSubject).toBe("");
    expect(result.current.composeNotice).toBe("");
    expect(window.sessionStorage.getItem("kypost-compose-draft:u2")).toBeNull();
    expect(sealToSelf).not.toHaveBeenCalled();
  });

  it("puts nothing of the earlier account's draft in place before the next window opens", async () => {
    session.clientProtected = true;
    storeSealed("u1");
    const open = deferred<string>();
    openSealedToSelf.mockImplementationOnce(() => open.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.openComposeWindow());
    switchTo("u2");
    await act(async () => { open.resolve(opened("Alice's plans")); });
    expect(result.current.composeSubject).toBe("");
    expect(result.current.composeNotice).toBe("");
  });

  it("lets only the newest restore fill the window", async () => {
    session.clientProtected = true;
    storeSealed("u1");
    const first = deferred<string>();
    openSealedToSelf.mockImplementationOnce(() => first.promise).mockResolvedValueOnce(opened("newest"));
    const { result } = signedInAs("u1");
    act(() => result.current.openComposeWindow());
    await act(() => result.current.restoreComposeSnapshot());
    await act(async () => { first.resolve(opened("older")); });
    expect(result.current.composeSubject).toBe("newest");
  });

  it.each(["read", "unreadable"])("attaches nothing the earlier account picked (%s)", async (outcome) => {
    session.clientProtected = false;
    const { result, switchTo } = signedInAs("u1");
    let reader!: FileReader;
    const read = vi.spyOn(FileReader.prototype, "readAsDataURL").mockImplementation(function (this: FileReader) { reader = this; });
    try {
      let picking: Promise<void> = Promise.resolve();
      act(() => { picking = result.current.handleAttachmentPick({ target: { files: [new File(["x"], "alice.txt")], value: "" } } as never); });
      switchTo("u2");
      act(() => result.current.openComposeWindow());
      await act(async () => {
        (outcome === "read" ? reader.onload : reader.onerror)!.call(reader, {} as never);
        await picking;
      });
      expect(result.current.composeAttachments).toEqual([]);
      expect(result.current.composeError).toBe("");
    } finally {
      read.mockRestore();
    }
  });

  it("keeps no From choice or encryption setting of the earlier account", async () => {
    session.clientProtected = false;
    const late = deferred<{ address: string; status: string }[]>();
    listSendAsAliases.mockResolvedValueOnce([{ address: "alice@example.com", status: "verified" }]);
    getPGPDiscoverySettings.mockResolvedValueOnce({ autoEncryptWhenKeyKnown: true });
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.sendAsOptions).toHaveLength(1));
    await act(() => result.current.closeComposeWindow());
    listSendAsAliases.mockImplementationOnce(() => late.promise);
    act(() => result.current.openComposeWindow());
    getPGPDiscoverySettings.mockImplementationOnce(() => new Promise(() => {}));
    checkPGPRecipients.mockResolvedValue({ results: [{ address: "bob@example.com", hasKey: true, tier: "verified" }] });
    listSendAsAliases.mockImplementationOnce(() => new Promise(() => {}));
    switchTo("u2");
    act(() => result.current.openComposeWindow());
    act(() => result.current.setComposeTo(BOB));
    expect(result.current.sendAsOptions).toEqual([]);
    await act(async () => { late.resolve([{ address: "alice@example.com", status: "verified" }]); });
    await act(() => new Promise((r) => setTimeout(r, 400))); // past the recipient check's 300 ms
    expect(result.current.sendAsOptions).toEqual([]);
    expect(result.current.composeEncrypt).toBe(false);
  });

  it("opens no unlock prompt for the earlier account's send", async () => {
    session.clientProtected = true;
    session.locked = true;
    const delay = deferred<number>();
    getSendDelay.mockImplementationOnce(() => delay.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => { result.current.setComposeTo(BOB); result.current.setComposeEncrypt(true); });
    let sending: Promise<void> = Promise.resolve();
    act(() => { sending = result.current.sendComposeEmail(); });
    await waitFor(() => expect(getSendDelay).toHaveBeenCalled());
    switchTo("u2");
    await act(async () => { delay.resolve(0); await sending; });
    expect(result.current.composeUnlockOpen).toBe(false);
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
  });

  it("names none of the earlier account's recipients, and leaves a send under way alone", async () => {
    session.clientProtected = true;
    const built = deferred<{ recipients: string[]; ciphertext: string }[]>();
    buildEncryptedDeliveries.mockImplementationOnce(() => built.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => { result.current.setComposeTo(BOB); result.current.setComposeEncrypt(true); });
    let sending: Promise<void> = Promise.resolve();
    act(() => { sending = result.current.sendComposeEmail(); });
    await waitFor(() => expect(buildEncryptedDeliveries).toHaveBeenCalled());
    switchTo("u2");
    expect(result.current.composeSending).toBe(false);
    act(() => { result.current.openComposeWindow(); });
    act(() => { result.current.setComposeTo({ tokens: [], draft: "carol@example.com" }); });
    getSendDelay.mockImplementationOnce(() => new Promise(() => {}));
    act(() => { void result.current.sendComposeEmail(); });
    expect(result.current.composeSending).toBe(true);
    await act(async () => { built.resolve([{ recipients: ["bob@example.com"], ciphertext: "wire" }]); await sending; });
    expect(result.current.composeQuantumWarning).toBe("");
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(result.current.composeSending).toBe(true);
  });

  it("stores no secure link for the earlier account's send", async () => {
    session.clientProtected = true;
    const keys = deferred<{ results: { address: string; usable: boolean; publicKey: string; tier: string }[] }>();
    resolveRecipientKeys.mockImplementationOnce(() => keys.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => { result.current.setComposeTo(BOB); result.current.setComposeEncrypt(true); result.current.setComposeSendLinkForKeyless(true); });
    let sending: Promise<void> = Promise.resolve();
    act(() => { sending = result.current.sendComposeEmail(); });
    await waitFor(() => expect(resolveRecipientKeys).toHaveBeenCalled());
    switchTo("u2");
    await act(async () => { keys.resolve({ results: [{ address: "bob@example.com", usable: false, publicKey: "", tier: "none" }] }); await sending; });
    expect(createSealedPickup).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toBe("");
  });

  it.each(["secure-link notice", "signed message", "scheduled message"])("posts no %s for the earlier account's send", async (kind) => {
    session.clientProtected = kind !== "scheduled message";
    session.custody = "client";
    const last = deferred<never>();
    const step = kind === "secure-link notice" ? createSealedPickup : buildEncryptedDraft;
    step.mockImplementationOnce(() => last.promise);
    if (kind === "secure-link notice") resolveRecipientKeys.mockResolvedValueOnce({ results: [{ address: "bob@example.com", usable: false, publicKey: "", tier: "none" }] });
    const { result, switchTo } = signedInAs("u1");
    act(() => {
      result.current.setComposeTo(BOB);
      if (kind === "secure-link notice") { result.current.setComposeEncrypt(true); result.current.setComposeSendLinkForKeyless(true); }
      if (kind === "signed message") result.current.setComposeSign(true);
    });
    let sending: Promise<void> = Promise.resolve();
    act(() => { sending = result.current.sendComposeEmail(kind === "secure-link notice" ? undefined : new Date(Date.now() + 7_200_000)); });
    await waitFor(() => expect(step).toHaveBeenCalled());
    switchTo("u2");
    await act(async () => { last.resolve((kind === "secure-link notice" ? { url: "https://mail.example.com/p/1" } : "draft") as never); await sending; });
    expect(postJSON).not.toHaveBeenCalled();
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(result.current.composeError).toBe("");
  });

  it("posts no draft, and says nothing, for the earlier account's save", async () => {
    session.clientProtected = true;
    const sealed = deferred<string>();
    buildEncryptedDraft.mockImplementationOnce(() => sealed.promise);
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.setComposeTo(BOB));
    let saving: Promise<unknown> = Promise.resolve();
    act(() => { saving = result.current.saveComposeDraft(); });
    switchTo("u2");
    expect(result.current.composeSavingDraft).toBe(false);
    act(() => result.current.openComposeWindow());
    await act(async () => { sealed.resolve("alice-draft"); await saving; });
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeSuccess).toBe("");
  });

  it.each(["saved", "refused"])("says nothing when the earlier account's draft is %s late, and leaves a save under way alone", async (outcome) => {
    session.clientProtected = false;
    let settle!: () => void;
    postJSON.mockImplementationOnce(() => new Promise((ok, no) => { settle = outcome === "saved" ? () => ok({}) : () => no(new Error("alice's refusal")); }));
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.setComposeTo(BOB));
    let saving: Promise<unknown> = Promise.resolve();
    act(() => { saving = result.current.saveComposeDraft(); });
    switchTo("u2");
    act(() => result.current.openComposeWindow());
    act(() => result.current.setComposeTo(BOB));
    postJSON.mockImplementationOnce(() => new Promise(() => {}));
    act(() => { void result.current.saveComposeDraft(); });
    await act(async () => { settle(); await saving; });
    expect(result.current.composeSuccess).toBe("");
    expect(result.current.composeError).toBe("");
    expect(result.current.composeSavingDraft).toBe(true);
  });

  it("does not reopen a canceled message once other accounts signed in between", async () => {
    session.clientProtected = false;
    getSendDelay.mockResolvedValueOnce(20);
    postJSON.mockResolvedValueOnce({ scheduled: true, delayed: true, id: "held-1", sendAt: new Date(Date.now() + 20_000).toISOString() });
    const { result, switchTo } = signedInAs("u1");
    act(() => result.current.setComposeTo(BOB));
    await act(() => result.current.sendComposeEmail());
    const canceled = deferred<{ ok: boolean }>();
    cancelScheduled.mockImplementationOnce(() => canceled.promise);
    let canceling: Promise<void> = Promise.resolve();
    act(() => { canceling = result.current.cancelHeldSend("held-1"); });
    switchTo("u2");
    switchTo("u1");
    await act(async () => { canceled.resolve({ ok: true }); await canceling; });
    expect(result.current.composeOpen).toBe(false);
  });
});
