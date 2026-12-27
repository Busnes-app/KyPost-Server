import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { loadDraftSnapshot, saveDraftSnapshot } from "../app/draftAutosave";

// A reply whose receiving address is unknown never sends from the primary:
// From stays empty and the send is refused until the user picks one.

const postJSON = vi.fn(async (_url: string, _body: unknown) => ({ scheduled: true }));
vi.mock("../api/client", () => ({
  HttpError: class HttpError extends Error {
    constructor(message: string, public status: number, public body: unknown) { super(message); }
  },
  postJSON: (url: string, body: unknown) => postJSON(url, body),
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({})
}));

const sendClientEncryptedMail = vi.fn(async (_req: Record<string, unknown>) => ({ scheduled: true }));
vi.mock("../api/pgp", () => ({
  checkPGPRecipients: async () => ({ results: [] }),
  createSealedPickup: vi.fn(),
  getPGPDiscoverySettings: async () => null,
  resolveRecipientKeys: async (addresses: string[]) => ({ results: addresses.map((address) => ({ address, usable: true, publicKey: "key", tier: "verified" })) }),
  sendClientEncryptedMail: (req: Record<string, unknown>) => sendClientEncryptedMail(req)
}));
const listSendAsAliases = vi.fn(async (): Promise<{ email: string; status: string }[]> => []);
vi.mock("../api/sendas", () => ({ listSendAsAliases: () => listSendAsAliases() }));
// Send delay Off: sends go straight out.
vi.mock("../api/scheduled", () => ({ getSendDelay: async () => 0, cancelScheduled: vi.fn() }));

const session = { clientProtected: false };
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "alice@example.com",
  isClientProtected: () => session.clientProtected,
  needsUnlock: () => false,
  pgpCustody: () => (session.clientProtected ? "client" : "none"),
  pgpSessionState: () => ({ bootstrap: { keyring: { materialGeneration: 1 } } }),
  subscribePGPSession: () => () => {}
}));
vi.mock("../lib/keyVault", () => ({ isUnlocked: () => true, keySession: () => () => {} }));

const buildEncryptedDeliveries = vi.fn(async (_envelope: { date?: Date }, _sign?: boolean) => [{ recipients: ["bob@example.com"], ciphertext: "wire" }]);
const buildEncryptedDraft = vi.fn(async (_envelope: { date?: Date }) => "draft-ciphertext");
const sealToSelf = vi.fn(async (_text: string): Promise<string> => "sealed-test");
vi.mock("../lib/pgpClient", () => ({
  splitEncryptionGroups: async (groups: unknown[]) => groups,
  buildEncryptedDeliveries: (envelope: { date?: Date }, _type: string, _body: string, _groups: unknown, sign: boolean) => buildEncryptedDeliveries(envelope, sign),
  unlockedMaterialGeneration: async () => 1,
  buildEncryptedDraft: (envelope: { date?: Date }) => buildEncryptedDraft(envelope),
  buildEncryptedSentCopy: async () => "sent-ciphertext",
  buildSignedDelivery: vi.fn(),
  sealToSelf: (text: string) => sealToSelf(text),
  encryptedAttachmentBudget: () => 1 << 20,
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

import { useCompose } from "./useCompose";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  window.sessionStorage.clear();
});

const mailboxes = [{ id: "", kind: "primary" as const, addresses: ["alice@example.com", "quiet.otter.4821@example.com"] }];

describe("reply identity", () => {
  it("never defaults to the primary when the receiving address is unknown", async () => {
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes }));
    act(() => result.current.openDraftInCompose({ from: null, sentTo: "bob@example.com", subject: "Re: hi", intent: "reply", mailbox: "" }));
    expect(result.current.composeFrom).toBe("");
    expect(result.current.composeFromRequired).toBe(true);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toMatch(/Choose the address to send from/);
    act(() => result.current.setComposeFrom("quiet.otter.4821@example.com"));
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: "quiet.otter.4821@example.com" }));
  });

  it("answers as the masked address it was delivered to", () => {
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes }));
    act(() => result.current.openDraftInCompose({ from: "quiet.otter.4821@example.com", sentTo: "bob@example.com", intent: "reply", mailbox: "" }));
    expect(result.current.composeFrom).toBe("quiet.otter.4821@example.com");
    expect(result.current.composeFromRequired).toBe(false);
  });
});

describe("reply identity through draft recovery", () => {
  it("keeps a required From choice empty and blocking after autosave and restore", async () => {
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes }));
    act(() => result.current.openDraftInCompose({ from: null, sentTo: "bob@example.com", subject: "Re: hi", body: "<p>reply</p>", intent: "reply", mailbox: "" }));
    await waitFor(async () => expect(await loadDraftSnapshot("u1")).toMatchObject({ subject: "Re: hi", from: "" }), { timeout: 3000 });
    await act(() => result.current.closeComposeWindow());
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("Re: hi"));
    expect(result.current.composeFrom).toBe("");
    expect(result.current.composeFromRequired).toBe(true);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).not.toHaveBeenCalled();
    expect(result.current.composeError).toMatch(/Choose the address to send from/);
  });

  it("asks again when the saved From is no longer one of the mailbox's addresses", async () => {
    await saveDraftSnapshot("u1", { to: "bob@example.com", cc: "", bcc: "", subject: "Re: shop", body: "<p>x</p>", attachments: [], mailbox: "", from: "paused.fox.1234@example.com" });
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes }));
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("Re: shop"));
    expect(result.current.composeFrom).toBe("");
    expect(result.current.composeFromRequired).toBe(true);
  });

  it("restores a From that is still the mailbox's", async () => {
    await saveDraftSnapshot("u1", { to: "bob@example.com", cc: "", bcc: "", subject: "Re: kept", body: "<p>x</p>", attachments: [], mailbox: "", from: "quiet.otter.4821@example.com" });
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes }));
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("Re: kept"));
    expect(result.current.composeFrom).toBe("quiet.otter.4821@example.com");
    expect(result.current.composeFromRequired).toBe(false);
  });
});

describe("the From a saved draft or forward came with", () => {
  const quiet = "quiet.otter.4821@example.com";
  afterEach(() => { session.clientProtected = false; });
  type Props = { boxes: typeof mailboxes; known: boolean };
  const renderCompose = (initialProps: Props) =>
    renderHook(({ boxes, known }: Props) => useCompose({ userId: "u1", mailboxes: boxes, mailboxesKnown: known }), { initialProps });
  const draft = { sentTo: "bob@example.com", subject: "hi", body: "<p>x</p>", mailbox: "" };

  it("is kept, whatever its case", () => {
    const { result } = renderCompose({ boxes: mailboxes, known: true });
    act(() => result.current.openDraftInCompose({ ...draft, from: "Quiet.Otter.4821+Shop@Example.com" }));
    expect(result.current.composeFrom).toBe("quiet.otter.4821+shop@example.com");
    expect(result.current.composeFromRequired).toBe(false);
  });

  it("is asked for when the mailbox has it no more, for sending and for saving", async () => {
    session.clientProtected = true;
    const { result } = renderCompose({ boxes: mailboxes, known: true });
    act(() => result.current.openDraftInCompose({ ...draft, from: "paused.fox.1234@example.com" }));
    expect(result.current.composeFrom).toBe("");
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toMatch(/Choose the address to send from/);
    await act(async () => { expect(await result.current.saveComposeDraft()).toBe(false); });
    expect(buildEncryptedDraft).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
  });

  it.each([
    ["one of the mailbox's", quiet, quiet, false],
    ["one it has no more", "paused.fox.1234@example.com", "", true],
    ["the account's", "alice@example.com", "alice@example.com", false]
  ])("waits for the mailbox list: %s", async (_name, from, settled, required) => {
    const { result, rerender } = renderCompose({ boxes: [], known: false });
    act(() => result.current.openDraftInCompose({ ...draft, from }));
    if (from !== "alice@example.com") {
      await act(() => result.current.sendComposeEmail());
      expect(result.current.composeError).toMatch(/addresses are not loaded yet/);
      expect(postJSON).not.toHaveBeenCalled();
    }
    rerender({ boxes: mailboxes, known: true });
    expect(result.current.composeFrom).toBe(settled);
    expect(result.current.composeFromRequired).toBe(required);
  });

  it("leaves an account without mailboxes on its default", async () => {
    const { result, rerender } = renderCompose({ boxes: [], known: false });
    act(() => result.current.openDraftInCompose({ ...draft, from: null }));
    expect(result.current.composeFromRequired).toBe(true);
    rerender({ boxes: [], known: true });
    expect(result.current.composeFromRequired).toBe(false);
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: "" }));
  });

  it.each([
    ["a verified alias", "Shop@Example.org", "verified", "shop@example.org"],
    ["the account's own address", "Alice@Example.com", "verified", ""],
    ["an alias not verified", "shop@example.org", "pending", null],
    ["another address", "alice", "verified", null]
  ])("on an account without mailboxes: %s", async (_name, from, status, kept) => {
    listSendAsAliases.mockResolvedValueOnce([{ email: "shop@example.org", status }, { email: "other@example.org", status: "verified" }]);
    const { result } = renderCompose({ boxes: [], known: true });
    act(() => result.current.openDraftInCompose({ ...draft, from }));
    await waitFor(() => expect(result.current.sendAsOptions).not.toHaveLength(0));
    expect(result.current.composeFrom).toBe(kept ?? "");
    postJSON.mockClear();
    await act(() => result.current.sendComposeEmail());
    if (kept === null) {
      expect(result.current.composeError).toMatch(/Choose the address to send from/);
      await act(async () => { expect(await result.current.saveComposeDraft()).toBe(false); });
      expect(postJSON).not.toHaveBeenCalled();
      act(() => result.current.setComposeFrom("")); // the default, chosen
      await act(() => result.current.sendComposeEmail());
    }
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: kept ?? "" }));
    act(() => result.current.openComposeWindow());
    expect(result.current.composeFrom).toBe("");
  });

  it.each([
    ["on an account without mailboxes", true],
    ["while the list is not known", false]
  ])("is still asked for after autosave and restore: %s", async (_name, known) => {
    listSendAsAliases.mockResolvedValue([{ email: "shop@example.org", status: "pending" }]);
    const { result, rerender } = renderCompose({ boxes: [], known });
    act(() => result.current.openDraftInCompose({ ...draft, subject: "Re: shop", from: "shop@example.org" }));
    await waitFor(async () => expect(await loadDraftSnapshot("u1")).toMatchObject({ subject: "Re: shop" }), { timeout: 3000 });
    await act(() => result.current.closeComposeWindow());
    rerender({ boxes: [], known: true });
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("Re: shop"));
    expect(result.current.composeFromRequired).toBe(true);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toMatch(/Choose the address to send from/);
    expect(postJSON).not.toHaveBeenCalled();
    act(() => result.current.setComposeFrom("")); // the default, chosen
    await act(() => result.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: "" }));
    listSendAsAliases.mockResolvedValue([]);
  });

  it.each([[mailboxes, quiet, { from: quiet }], [[], "", {}]])("is saved with an ordinary draft", async (boxes, from, sent) => {
    const { result } = renderCompose({ boxes, known: true });
    act(() => result.current.openDraftInCompose({ ...draft, from }));
    await act(async () => { expect(await result.current.saveComposeDraft()).toBe(true); });
    const [url, body] = postJSON.mock.calls[0];
    expect(url).toBe("/api/mail/draft");
    expect((body as { from?: string }).from).toBe((sent as { from?: string }).from);
  });

  it("is kept for a restored message when the list arrives later", async () => {
    await saveDraftSnapshot("u1", { to: "bob@example.com", cc: "", bcc: "", subject: "Re: kept", body: "<p>x</p>", attachments: [], mailbox: "", from: quiet });
    const { result, rerender } = renderCompose({ boxes: [], known: false });
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(result.current.composeSubject).toBe("Re: kept"));
    rerender({ boxes: mailboxes, known: true });
    expect(result.current.composeFrom).toBe(quiet);
  });
});

describe("mail from a masked address", () => {
  const masked = "quiet.otter.4821@example.com";
  const boxes = [{ ...mailboxes[0], masked: [masked] }];
  afterEach(() => { session.clientProtected = false; });

  it.each([masked, "quiet.otter.4821+shop@example.com"])("is encrypted but never signed from %s, and another From signs again", async (from) => {
    session.clientProtected = true;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: boxes }));
    act(() => result.current.openDraftInCompose({ from, sentTo: "bob@example.com", subject: "Re: hi", body: "<p>x</p>", intent: "reply", mailbox: "" }));
    act(() => { result.current.setComposeSign(true); result.current.setComposeEncrypt(true); });
    expect(result.current.composeFromMasked).toBe(true);
    expect(result.current.composeSign).toBe(false);
    act(() => result.current.setComposeFrom("alice@example.com"));
    expect(result.current.composeSign).toBe(true);
    act(() => result.current.setComposeFrom(from));
    act(() => result.current.textChecked());
    await act(() => result.current.sendComposeEmail());
    expect(buildEncryptedDeliveries).toHaveBeenCalledWith(expect.objectContaining({ from }), false);
    expect(sendClientEncryptedMail).toHaveBeenCalledWith(expect.objectContaining({ from, signed: false }));
  });

  it("goes out as ordinary mail when only Sign was on", async () => {
    session.clientProtected = true;
    const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes: boxes }));
    act(() => result.current.openDraftInCompose({ from: masked, sentTo: "bob@example.com", subject: "Re: hi", body: "<p>x</p>", intent: "reply", mailbox: "" }));
    act(() => { result.current.setComposeSign(true); result.current.setComposeEncrypt(false); });
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: masked, sign: false }));
  });

  it("stays unsigned and waits while the mailbox list is lost, and goes on once it is back", async () => {
    session.clientProtected = true;
    const lost = { list: [] as typeof boxes, known: false };
    const { result, rerender } = renderHook(({ list, known }) => useCompose({ userId: "u1", mailboxes: list, mailboxesKnown: known }), { initialProps: { list: boxes, known: true } });
    act(() => result.current.openDraftInCompose({ from: masked, sentTo: "bob@example.com", subject: "Re: hi", body: "<p>x</p>", intent: "reply", mailbox: "" }));
    act(() => { result.current.setComposeSign(true); result.current.setComposeEncrypt(true); });
    rerender(lost);
    expect(result.current.composeFrom).toBe(masked);
    expect(result.current.composeFromMasked).toBe(true);
    expect(result.current.composeSign).toBe(false);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toMatch(/addresses are not loaded yet/);
    await act(async () => { expect(await result.current.saveComposeDraft()).toBe(false); });
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(buildEncryptedDraft).not.toHaveBeenCalled();
    rerender({ list: boxes, known: true });
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).toHaveBeenCalledWith(expect.objectContaining({ from: masked, signed: false }));
  });
});
