import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { HttpError } from "../api/client";

// On a hosted server every recipient with a key gets an encrypted copy, the others one
// readable signed copy in the same request, and compose says so before Send.

const postJSON = vi.fn(async (_url: string, _body: Record<string, unknown>) => ({}));
vi.mock("../api/client", () => ({
  isSessionChanged: () => false,
  HttpError: class HttpError extends Error {
    constructor(message: string, public status: number, public body: unknown) { super(message); }
  },
  postJSON: (url: string, body: Record<string, unknown>) => postJSON(url, body),
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({})
}));

type Key = { address: string; usable: boolean; brokenKey?: boolean; unreachable?: boolean; tier: string; publicKey?: string; selectedCapability?: string };
const keyless = new Set<string>();
const broken = new Set<string>();
const unreachable = new Set<string>();
const keysFor = async (addresses: string[]): Promise<{ results: Key[] }> => ({
  results: addresses.map((address) => (unreachable.has(address) ? { address, usable: false, tier: "none", unreachable: true } : broken.has(address) ? { address, usable: false, tier: "none", brokenKey: true } : keyless.has(address) ? { address, usable: false, tier: "none" } : { address, usable: true, tier: "verified", publicKey: `key of ${address}`, selectedCapability: "pq" }))
});
let ownDomains: string[] = [];
const resolveHostedRecipients = vi.fn(keysFor);
const resolveRecipientKeys = vi.fn(keysFor);
type Sent = { deliveries: { recipients: string[]; ciphertext: string }[] } & Record<string, unknown>;
const sendClientEncryptedMail = vi.fn(async (_req: Sent) => ({}));
const createSealedPickup = vi.fn(async () => ({ url: "https://mail.example.com/p/1" }));
vi.mock("../api/pgp", () => ({
  checkPGPRecipients: vi.fn(async () => ({ results: [] })),
  createSealedPickup: () => createSealedPickup(),
  getPGPDiscoverySettings: async () => null,
  resolveHostedRecipients: (addresses: string[], _sign: boolean, own: string[]) => (ownDomains = own, resolveHostedRecipients(addresses)),
  resolveRecipientKeys: (addresses: string[]) => resolveRecipientKeys(addresses),
  sendClientEncryptedMail: (req: Sent) => sendClientEncryptedMail(req)
}));
vi.mock("../brand", async (original) => ({ ...await original<object>(), HOSTED_MAIL_DOMAIN: "service.test" }));
vi.mock("../api/sendas", () => ({ listSendAsAliases: async () => [] }));
let senderName = "";
vi.mock("../api/senderName", () => ({
  getSenderName: async () => ({ name: senderName, identityName: "", effective: senderName, address: "alice@example.com" }),
  changedSenderName: () => undefined
}));
vi.mock("../api/signatures", () => ({ getSignatures: async () => { throw new Error("none"); } }));
vi.mock("../api/scheduled", () => ({ getSendDelay: async () => 0, cancelScheduled: vi.fn() }));
vi.mock("../lib/pickupCrypto", () => ({ sealPickup: async () => ({ sealed: "sealed", fragmentKey: "fragment" }) }));

const session = { clientProtected: true };
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "alice@example.com",
  isClientProtected: () => session.clientProtected,
  loadPGPSession: vi.fn(),
  needsUnlock: () => false,
  pgpCustody: () => "client",
  subscribePGPSession: () => () => {}
}));
vi.mock("../lib/keyVault", () => ({ isUnlocked: () => true, keySession: () => () => {} }));

type Envelope = { fromName?: string; to: string[]; cc?: string[]; subject: string };
type Group = { recipients: string[]; publicKeys: string[] };
const shown = (kind: string, e: Envelope, more = "") => `${kind}${e.fromName ? ` Name:${e.fromName}` : ""} To:${e.to} Cc:${e.cc ?? ""}${more}`;
const budget = vi.fn((_copies: number) => 1 << 20);
const buildEncryptedSentCopy = vi.fn(async (..._args: unknown[]) => "sent-ciphertext");
vi.mock("../lib/pgpClient", () => ({
  splitEncryptionGroups: async (groups: Group[]) => groups.map((g) => ({ ...g, quantumSafe: true })),
  buildEncryptedDeliveries: async (e: Envelope, _t: string, _b: string, groups: Group[], sign: boolean) =>
    groups.map((g) => ({ recipients: g.recipients, ciphertext: shown("sealed", e, ` keys:${g.publicKeys} signed:${sign}`) })),
  buildSignedDelivery: async (e: Envelope, _t: string, _b: string, recipients: string[]) => ({ recipients, ciphertext: shown("readable", e) }),
  buildEncryptedSentCopy: (...args: unknown[]) => buildEncryptedSentCopy(...args),
  buildEncryptedDraft: async (e: Envelope & { bcc?: string[] }) => `draft To:${e.to} Cc:${e.cc} Bcc:${e.bcc}`,
  unlockedMaterialGeneration: async () => 1,
  encryptedAttachmentBudget: (copies: number) => budget(copies),
  sealToSelf: async () => "sealed",
  openSealedToSelf: async () => "{}",
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

import { useCompose } from "./useCompose";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  sendClientEncryptedMail.mockReset().mockResolvedValue({});
  postJSON.mockReset().mockResolvedValue({});
  resolveHostedRecipients.mockReset().mockImplementation(keysFor);
  budget.mockReset().mockReturnValue(1 << 20);
  keyless.clear();
  broken.clear();
  unreachable.clear();
  session.clientProtected = true;
  senderName = "";
  window.sessionStorage.clear();
});

const field = (...emails: string[]) => ({ tokens: emails.map((email) => ({ email, isCustom: true })), draft: "" });
const masked = "quiet@example.com";
const mailboxes = [{ id: "", kind: "primary" as const, addresses: ["alice@example.com", masked], masked: [masked] }];

/** Compose with these recipients; waits until it has said who gets which copy. */
async function compose({ to = [] as string[], cc = [] as string[], bcc = [] as string[], sign = true, from = "alice@example.com", hosted = true, file = 0 } = {}) {
  const { result } = renderHook(() => useCompose({ userId: "u1", mailboxes, hosted }));
  act(() => result.current.openDraftInCompose({ from, sentTo: to.join(","), cc: cc.join(","), bcc: bcc.join(","), subject: "plans", body: "<p>x</p>", mailbox: "", attachments: file ? [{ name: "a", mimeType: "text/plain", dataBase64: "", size: file }] : [] }));
  act(() => result.current.setComposeSign(sign));
  if (hosted) await waitFor(() => expect(result.current.composeCopies).not.toBeNull(), { timeout: 5000 }); // the editor loads first
  return result;
}
const sent = () => sendClientEncryptedMail.mock.calls[0][0];

describe("hosted compose", () => {
  it("tells the lookup the service's domain and those of the person's own addresses", async () => {
    await compose({ to: ["bob@example.com"] });
    expect(ownDomains).toEqual(["service.test", "example.com"]);
  });

  it("encrypts without being asked, and has no switch for it", async () => {
    const result = await compose({ to: ["bob@example.com"] });
    expect(result.current.composeCopies).toEqual({ encrypted: ["bob@example.com"], readable: [] });
    act(() => result.current.setComposeEncrypt(false));
    act(() => result.current.turnOffComposeEncrypt());
    expect(result.current.composeEncrypt).toBe(true);
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries).toEqual([{ recipients: ["bob@example.com"], ciphertext: "sealed To:bob@example.com Cc: keys:key of bob@example.com signed:true" }]);
    expect(postJSON).not.toHaveBeenCalled();
  });

  it("gives every copy from the person's own address their name", async () => {
    senderName = "Alice Ames";
    keyless.add("out@far.test");
    const result = await compose({ to: ["bob@example.com", "out@far.test"] });
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.ciphertext)).toEqual([
      "sealed Name:Alice Ames To:bob@example.com,out@far.test Cc: keys:key of bob@example.com signed:true",
      "readable Name:Alice Ames To:bob@example.com,out@far.test Cc:"
    ]);
    expect(buildEncryptedSentCopy.mock.calls[0][0]).toMatchObject({ fromName: "Alice Ames" });
  });

  it("gives no copy from a masked address a name, not even inside", async () => {
    senderName = "Alice Ames";
    const result = await compose({ to: ["bob@example.com"], from: masked });
    act(() => result.current.textChecked());
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.ciphertext)).toEqual(["sealed To:bob@example.com Cc: keys:key of bob@example.com signed:false"]);
    expect((buildEncryptedSentCopy.mock.calls[0][0] as Envelope).fromName).toBeUndefined();
  });

  it("leaves a server for one organisation as it was", async () => {
    const result = await compose({ to: ["bob@example.com"], sign: false, hosted: false });
    await act(() => result.current.sendComposeEmail());
    expect(resolveHostedRecipients).not.toHaveBeenCalled();
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ encrypt: false }));
    expect(result.current.composeCopies).toBeNull();
  });

  it("sends encrypted and readable copies in one request; every copy shows To and Cc, none names a Bcc", async () => {
    for (const a of ["out@far.test", "cc-out@far.test", "b-out@far.test", "b-out2@far.test"]) keyless.add(a);
    const bcc = ["b1@example.com", "b2@example.com", "b-out@far.test", "b-out2@far.test"];
    const result = await compose({ to: ["bob@example.com", "out@far.test"], cc: ["cc@example.com", "cc-out@far.test"], bcc });
    expect(result.current.composeCopies?.readable).toEqual(["out@far.test", "cc-out@far.test", "b-out@far.test", "b-out2@far.test"]);
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toBe("");
    expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1);
    const { deliveries } = sent();
    expect(deliveries.map((d) => [d.ciphertext.split(" ")[0], d.recipients])).toEqual([
      ["sealed", ["bob@example.com", "cc@example.com"]], ["sealed", ["b1@example.com"]], ["sealed", ["b2@example.com"]],
      ["readable", ["out@far.test", "cc-out@far.test"]], ["readable", ["b-out@far.test"]], ["readable", ["b-out2@far.test"]]
    ]);
    for (const { ciphertext } of deliveries) {
      expect(ciphertext).toContain("To:bob@example.com,out@far.test Cc:cc@example.com,cc-out@far.test");
      // Its own Bcc recipient's key is the only trace a Bcc copy may have.
      for (const b of bcc) expect(ciphertext.replace(/ keys:.*/, "")).not.toContain(b);
    }
    expect(sent()).toMatchObject({ to: ["bob@example.com", "out@far.test"], cc: ["cc@example.com", "cc-out@far.test"], bcc, sentCopyEncrypted: true, signed: true });
    expect(buildEncryptedSentCopy.mock.calls[0][6]).toEqual({
      encrypted: ["bob@example.com", "cc@example.com", "b1@example.com", "b2@example.com"], readable: ["out@far.test", "cc-out@far.test", "b-out@far.test", "b-out2@far.test"]
    });
    expect(budget).toHaveBeenCalledWith(7);
  });

  it("stops once for a readable copy it had not announced", async () => {
    const result = await compose({ to: ["bob@example.com"] });
    keyless.add("bob@example.com");
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(result.current.composeError).toContain("readable copy");
    expect(result.current.composeCopies?.readable).toEqual(["bob@example.com"]);
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.ciphertext.split(" ")[0])).toEqual(["readable"]);
  });

  it("sends nothing while it can't tell who has a key, and says why before Send", async () => {
    resolveHostedRecipients.mockRejectedValue(new Error("try again"));
    const result = await compose({ to: ["bob@example.com"] });
    expect(result.current.composeCopies?.problem).toBe("try again");
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toContain("try again");
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
  });

  it("looks up complete addresses only, never one being typed", async () => {
    const result = await compose({ to: ["bob@example.com"] });
    await waitFor(() => expect(resolveHostedRecipients).toHaveBeenCalledTimes(1));
    vi.useFakeTimers();
    try {
      for (let n = 1; n <= "carol@example.com".length; n++) {
        act(() => result.current.setComposeCc({ tokens: [], draft: "carol@example.com".slice(0, n) }));
        await act(() => vi.advanceTimersByTimeAsync(1000));
      }
      expect(resolveHostedRecipients).toHaveBeenCalledTimes(1);
      expect(result.current.composeCopies).toEqual({ encrypted: ["bob@example.com"], readable: [] });
      act(() => result.current.setComposeCc(field("carol@example.com")));
      await act(() => vi.advanceTimersByTimeAsync(1000));
    } finally {
      vi.useRealTimers();
    }
    expect(resolveHostedRecipients.mock.calls.map(([asked]) => asked)).toEqual([["bob@example.com"], ["bob@example.com", "carol@example.com"]]);
  });

  it("asks about an address still being typed when Send is pressed", async () => {
    keyless.add("out@far.test");
    const result = await compose({ to: ["bob@example.com"] });
    act(() => result.current.setComposeCc({ tokens: [], draft: "out@far.test" }));
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toContain("out@far.test");
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.recipients)).toEqual([["bob@example.com"], ["out@far.test"]]);
  });

  it("sends nothing before the mail key is ready", async () => {
    const result = await compose({ to: ["bob@example.com"] });
    session.clientProtected = false;
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toContain("mail key isn't ready");
    expect(postJSON).not.toHaveBeenCalled();
  });

  const refused = () => new HttpError("409", 409, { code: "encryption_required", recipients: ["new@example.com"] });
  it("looks again and retries once when someone just got a key", async () => {
    keyless.add("new@example.com");
    const result = await compose({ to: ["new@example.com"] });
    sendClientEncryptedMail.mockImplementationOnce(async () => { keyless.clear(); throw refused(); });
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail.mock.calls.map(([r]) => r.deliveries[0].ciphertext.split(" ")[0])).toEqual(["readable", "sealed"]);
    expect(result.current.composeError).toBe("");
  });

  it.each([["", {}], [" with links ticked", { link: true }], [" unsigned", { sign: false }]])("never sends anything readable to an address here without a key%s", async (_name, { link = false, sign = true }: { link?: boolean; sign?: boolean }) => {
    unreachable.add("new@example.com");
    for (const to of [["new@example.com"], ["bob@example.com", "new@example.com"]]) {
      const result = await compose({ to, sign });
      if (link) act(() => result.current.setComposeSendLinkForKeyless(true));
      expect(result.current.composeCopies).toEqual({ encrypted: to.slice(0, -1), readable: [], unreachable: ["new@example.com"] });
      // Pressing Send again changes nothing.
      for (let i = 0; i < 2; i++) await act(() => result.current.sendComposeEmail());
      expect(result.current.composeError).toMatch(/new@example\.com can't get mail from here.*Nothing was sent/);
      expect(result.current.composeSubject).toBe("plans");
      cleanup();
    }
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(createSealedPickup).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
  });

  it("says so when only the server's refusal tells", async () => {
    keyless.add("new@example.com");
    const result = await compose({ to: ["new@example.com"] });
    sendClientEncryptedMail.mockImplementationOnce(async () => { unreachable.add("new@example.com"); throw new HttpError("409", 409, { code: "encryption_required", recipients: ["new@example.com"], noKey: ["new@example.com"] }); });
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1);
    expect(result.current.composeError).toContain("can't get mail from here");
  });

  it("keeps the message after the second refusal", async () => {
    const result = await compose({ to: ["new@example.com"] });
    sendClientEncryptedMail.mockRejectedValue(refused());
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).toHaveBeenCalledTimes(2);
    expect(result.current.composeError).toContain("The encryption key for new@example.com just changed. Nothing was sent.");
    expect(result.current.composeSubject).toBe("plans");
  });

  it.each([["without a signature", { sign: false }, "turn on Sign"], ["from a masked address", { from: masked }, "masked address"]])("%s never mixes readable and encrypted copies", async (_name, options, why) => {
    keyless.add("out@far.test");
    const mixed = await compose({ to: ["bob@example.com", "out@far.test"], ...options });
    act(() => mixed.current.textChecked());
    await act(() => mixed.current.sendComposeEmail());
    expect(mixed.current.composeError).toContain(why);
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
    cleanup();
    const outside = await compose({ to: ["out@far.test"], ...options });
    act(() => outside.current.textChecked());
    await act(() => outside.current.sendComposeEmail());
    expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ encrypt: false, sign: false, allowPickupFallback: false }));
  });

  it.each(["readable copy", "one-time link"])("asks before a %s goes to someone whose confirmed key can't be used", async (kind) => {
    broken.add("old@far.test");
    const result = await compose({ to: ["bob@example.com", "old@far.test"] });
    if (kind === "one-time link") act(() => result.current.setComposeSendLinkForKeyless(true));
    expect(result.current.composeCopies).toEqual({ encrypted: ["bob@example.com"], readable: [], broken: ["old@far.test"] });
    // Pressing Send again is no answer.
    for (let i = 0; i < 2; i++) await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toMatch(/key you confirmed for old@far\.test can't be used.*Nothing was sent/);
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
    expect(postJSON).not.toHaveBeenCalled();
    act(() => result.current.sendWithoutBrokenKeys());
    expect(result.current.composeCopies).toEqual({ encrypted: ["bob@example.com"], readable: ["old@far.test"] });
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.ciphertext.split(" ")[0])).toEqual(kind === "readable copy" ? ["sealed", "readable"] : ["sealed"]);
    expect(createSealedPickup).toHaveBeenCalledTimes(kind === "readable copy" ? 0 : 1);
  });

  it("asks again in the next message", async () => {
    broken.add("old@far.test");
    const result = await compose({ to: ["old@far.test"] });
    act(() => result.current.sendWithoutBrokenKeys());
    await act(() => result.current.sendComposeEmail());
    expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1);
    act(() => result.current.openDraftInCompose({ from: "alice@example.com", sentTo: "old@far.test", cc: "", bcc: "", subject: "next", body: "<p>x</p>", mailbox: "", attachments: [] }));
    await waitFor(() => expect(result.current.composeCopies?.broken).toEqual(["old@far.test"]));
  });

  it("splits an unsigned message: a draft for those without a key, the rest stays open", async () => {
    keyless.add("out@far.test").add("b-out@far.test");
    const result = await compose({ to: ["bob@example.com", "out@far.test"], cc: ["cc@example.com"], bcc: ["b-out@far.test"], sign: false });
    expect(result.current.composeCannotMix && result.current.composeCanSplit).toBe(true);
    await act(() => result.current.splitCompose());
    expect(postJSON.mock.calls.map(([url, body]) => [url, body.to, body.pgpDraft])).toEqual([["/api/mail/draft", "out@far.test", "draft To:out@far.test Cc: Bcc:b-out@far.test"]]);
    expect([result.current.composeTo, result.current.composeCc, result.current.composeBcc].map((f) => f.tokens.map((t) => t.email))).toEqual([["bob@example.com"], ["cc@example.com"], []]);
    expect(result.current.composeSuccess).toContain("The message for out@far.test, b-out@far.test is in Drafts");
    expect(result.current.composeSubject).toBe("plans");
    await waitFor(() => expect(result.current.composeCopies?.readable).toEqual([]));
    expect(result.current.composeCannotMix).toBe(false);
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
  });

  it("splits off only those without a key when someone is in To and in Cc", async () => {
    keyless.add("out@far.test");
    const result = await compose({ to: ["bob@example.com", "out@far.test"], cc: ["bob@example.com", "cc@example.com"], bcc: ["bob@example.com"], sign: false });
    await act(() => result.current.splitCompose());
    expect([result.current.composeTo, result.current.composeCc, result.current.composeBcc].map((f) => f.tokens.map((t) => t.email))).toEqual([["bob@example.com"], ["bob@example.com", "cc@example.com"], ["bob@example.com"]]);
  });

  /** Runs change while what save started waits for the server. */
  async function whileSaving(save: () => Promise<unknown>, change: () => void) {
    let answer = () => {};
    postJSON.mockImplementationOnce(() => new Promise((resolve) => { answer = () => resolve({}); }));
    const before = postJSON.mock.calls.length;
    let done: Promise<unknown> = Promise.resolve();
    act(() => { done = save(); });
    await waitFor(() => expect(postJSON.mock.calls.length).toBe(before + 1));
    act(change);
    await act(async () => { answer(); await done; });
  }

  // The fields are locked meanwhile; if one changes all the same, nothing hidden may show.
  it("leaves alone what changed while the split's draft was saved", async () => {
    keyless.add("out@far.test").add("out2@far.test");
    const emails = (r: Awaited<ReturnType<typeof compose>>) => [r.current.composeTo, r.current.composeCc, r.current.composeBcc].map((f) => [...f.tokens.map((t) => t.email), ...(f.draft ? [`draft ${f.draft}`] : [])]);
    const during = async (result: Awaited<ReturnType<typeof compose>>, change: () => void) => {
      await whileSaving(() => result.current.splitCompose(), change);
      expect(result.current.composeError).toBe("");
    };
    // A single Bcc moves into To only while nobody else is there.
    const hidden = await compose({ to: ["out@far.test"], bcc: ["bob@example.com"], sign: false });
    await during(hidden, () => hidden.current.setComposeTo(field("out@far.test", "new@example.com")));
    expect(emails(hidden)).toEqual([["new@example.com"], [], ["bob@example.com"]]);
    cleanup();
    const cc = await compose({ to: ["out@far.test"], cc: ["bob@example.com"], sign: false });
    await during(cc, () => { cc.current.setComposeCc(field("carol@example.com")); cc.current.setComposeBcc(field("dan@example.com")); });
    expect(emails(cc)).toEqual([["carol@example.com"], [], ["dan@example.com"]]);
    cleanup();
    // Text with two addresses that isn't a chip yet: only the one that left goes.
    const typed = await compose({ to: ["bob@example.com", "out@far.test"], sign: false });
    await during(typed, () => typed.current.setComposeTo({ tokens: field("bob@example.com").tokens, draft: "OUT@far.test; carol@example.com" }));
    expect(emails(typed)).toEqual([["bob@example.com", "carol@example.com"], [], []]);
  });

  it("adds nobody while the message is saved", async () => {
    const result = await compose({ to: ["bob@example.com"] });
    await whileSaving(() => result.current.saveComposeDraft(), () => result.current.addTokenToField("to", { email: "eve@far.test", isCustom: true }));
    expect(result.current.composeTo.tokens.map((t) => t.email)).toEqual(["bob@example.com"]);
  });

  it("uses one form of each address in the lookup, the message and the deliveries", async () => {
    const result = await compose({ to: ["Bob@Example.com (Bob)"], cc: ['"carol"@example.com'] });
    act(() => result.current.setComposeBcc({ tokens: [], draft: "Dan <dan@B\u00dcCHER.test>" }));
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeError).toBe("");
    expect(sent()).toMatchObject({ to: ["Bob@example.com"], cc: ["carol@example.com"], bcc: ["dan@xn--bcher-kva.test"] });
    expect(sent().deliveries.map((d) => d.recipients)).toEqual([["Bob@example.com", "carol@example.com"], ["dan@xn--bcher-kva.test"]]);
    expect(resolveHostedRecipients).toHaveBeenLastCalledWith(["Bob@example.com", "carol@example.com", "dan@xn--bcher-kva.test"]);
  });

  it("drops what Send said about typed text once that text changes", async () => {
    keyless.add("out@far.test");
    const result = await compose({ to: ["bob@example.com"] });
    act(() => result.current.setComposeCc({ tokens: [], draft: "out@far.test" }));
    await act(() => result.current.sendComposeEmail());
    expect(result.current.composeCopies?.readable).toEqual(["out@far.test"]);
    act(() => result.current.setComposeCc({ tokens: [], draft: "carol@example.com" }));
    expect(result.current.composeCopies).toMatchObject({ encrypted: ["bob@example.com"], readable: [] });
  });

  it("changes nothing when the draft can't be saved, and offers no split that would leave a To empty", async () => {
    keyless.add("out@far.test");
    const failing = await compose({ to: ["bob@example.com", "out@far.test"], sign: false });
    postJSON.mockRejectedValue(new Error("full"));
    await act(() => failing.current.splitCompose());
    expect(failing.current.composeTo.tokens.map((t) => t.email)).toEqual(["bob@example.com", "out@far.test"]);
    expect(failing.current.composeError).toContain("Draft not saved: full");
    cleanup();
    keyless.add("b1@far.test").add("b2@far.test");
    const hidden = await compose({ to: ["bob@example.com"], bcc: ["b1@far.test", "b2@far.test"], sign: false });
    expect([hidden.current.composeCannotMix, hidden.current.composeCanSplit]).toEqual([true, false]);
    cleanup();
    postJSON.mockReset().mockResolvedValue({});
    const moved = await compose({ to: ["out@far.test"], cc: ["bob@example.com"], sign: false });
    await act(() => moved.current.splitCompose());
    expect([moved.current.composeTo, moved.current.composeCc].map((f) => f.tokens.map((t) => t.email))).toEqual([["bob@example.com"], []]);
  });

  it("offers a one-time link instead of the readable copy, only to those without a key", async () => {
    keyless.add("out@far.test");
    const result = await compose({ to: ["bob@example.com", "out@far.test"] });
    act(() => result.current.setComposeSendLinkForKeyless(true));
    await act(() => result.current.sendComposeEmail());
    expect(sent().deliveries.map((d) => d.recipients)).toEqual([["bob@example.com"]]);
    expect(createSealedPickup).toHaveBeenCalledTimes(1);
    // The server carries that link and its key, so the Sent copy says so.
    expect(buildEncryptedSentCopy.mock.calls[0][6]).toEqual({ encrypted: ["bob@example.com"], readable: ["out@far.test"] });
    const notice = postJSON.mock.calls[0][1];
    expect(notice.to).toBe("out@far.test");
    expect(notice.body).not.toContain("cannot read it");
  });

  it("refuses files that don't fit in every copy, and points to Drive", async () => {
    budget.mockReturnValue(10);
    const result = await compose({ to: ["bob@example.com"], bcc: ["b1@example.com"], file: 11 });
    await act(() => result.current.sendComposeEmail());
    expect(budget).toHaveBeenLastCalledWith(3);
    expect(result.current.composeError).toMatch(/too large.*Share them with .* instead/);
    expect(sendClientEncryptedMail).not.toHaveBeenCalled();
  });
});
