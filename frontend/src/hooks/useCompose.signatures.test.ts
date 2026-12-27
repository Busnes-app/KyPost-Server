import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { ComposeWindow } from "../components/ComposeWindow";
import type { SignatureSettings } from "../api/signatures";

// Compose inserts the account's signature for the From address: on a new
// message, on replies and forwards when the account says so, never into a
// saved draft, and it follows a From change unless the user edited it.

vi.mock("../api/client", () => ({
  isSessionChanged: (e: { status?: number; body?: { sessionChanged?: boolean } }) => e?.status === 409 && e.body?.sessionChanged === true,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  HttpError: class HttpError extends Error {},
  postJSON: vi.fn(),
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectedMailboxId: () => "",
  mailboxHeaders: () => ({})
}));
vi.mock("../api/pgp", () => ({
  checkPGPRecipients: async () => ({ results: [] }),
  createSealedPickup: vi.fn(),
  getPGPDiscoverySettings: async () => null,
  resolveRecipientKeys: vi.fn(),
  sendClientEncryptedMail: vi.fn()
}));
vi.mock("../api/sendas", () => ({ listSendAsAliases: async () => [] }));
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "alice@example.com",
  isClientProtected: () => false,
  needsUnlock: () => false,
  pgpCustody: () => "none",
  pgpSessionState: () => ({ bootstrap: null }),
  subscribePGPSession: () => () => {}
}));
vi.mock("../lib/keyVault", () => ({ isUnlocked: () => false, keySession: () => () => {} }));
vi.mock("../lib/pgpClient", () => ({
  buildEncryptedDeliveries: vi.fn(),
  unlockedMaterialGeneration: async () => 1,
  buildEncryptedDraft: vi.fn(),
  buildEncryptedSentCopy: vi.fn(),
  buildSignedDelivery: vi.fn(),
  sealToSelf: vi.fn(),
  encryptedAttachmentBudget: () => 1 << 20,
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

const signatures: { current: SignatureSettings } = {
  current: {
    signatures: [
      { id: "main", name: "Main", text: "Alice <CEO>" },
      { id: "sales", name: "Sales", text: "Alice\nSales team" }
    ],
    defaultId: "main",
    byAddress: { "sales@example.com": "sales" },
    onReply: true,
    onForward: false
  }
};
const getSignatures = vi.fn(async () => signatures.current);
vi.mock("../api/signatures", () => ({ getSignatures: () => getSignatures() }));

import { useCompose, type Compose } from "./useCompose";
import { postJSON } from "../api/client";

const mailboxes = [{ id: "u1", kind: "primary" as const, addresses: ["alice@example.com", "sales@example.com"] }];
const MAIN = "<p><br></p><p>Alice &lt;CEO&gt;</p>";
const SALES = "<p><br></p><p>Alice</p><p>Sales team</p>";
const REPLY = "<p><br /></p><p>On Monday, Bob wrote:</p><blockquote>hi</blockquote>";
// The same body as the editor writes it back.
const REPLY_SHOWN = "<p><br></p><p>On Monday, Bob wrote:</p><blockquote>hi</blockquote>";

beforeEach(() => {
  signatures.current = { ...signatures.current, byAddress: { "sales@example.com": "sales" }, onReply: true, onForward: false };
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  window.sessionStorage.clear();
});

/** Gives the open window another answer to the mailbox list. */
let reload: (list: Parameters<typeof useCompose>[0]["mailboxes"], known: boolean) => void;

// The real window and editor, so the body read back is what Quill serialised.
function compose(boxes: Parameters<typeof useCompose>[0]["mailboxes"] = mailboxes) {
  const result: { current: Compose } = { current: undefined as unknown as Compose };
  function Harness({ list = boxes, known = true }: { list?: typeof boxes; known?: boolean }) {
    result.current = useCompose({ userId: "u1", mailboxes: list, mailboxesKnown: known });
    return createElement(ComposeWindow, { compose: result.current, mailboxes: list });
  }
  const { rerender } = render(createElement(Harness));
  reload = (list, known) => rerender(createElement(Harness, { list, known }));
  return result;
}

function body(): string {
  return document.querySelector(".ql-editor")?.innerHTML ?? "";
}

async function setBody(html: string) {
  const editor = document.querySelector(".ql-editor") as HTMLElement;
  await act(async () => {
    editor.innerHTML = html;
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe("compose signatures", () => {
  it("adds the default signature, escaped, below the first line of a new message", async () => {
    const result = compose();
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(body()).toBe(`<p><br></p>${MAIN}`), { timeout: 15000 });
    expect(result.current.composeFrom).toBe("alice@example.com");
  });

  it("switches to the From address's own signature, and leaves an edited one alone", async () => {
    const result = compose();
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(body()).toBe(`<p><br></p>${MAIN}`), { timeout: 15000 });
    act(() => result.current.setComposeFrom("sales@example.com"));
    await waitFor(() => expect(body()).toBe(`<p><br></p>${SALES}`));

    await setBody("<p>Hi</p><p><br></p><p>Alice, VP Sales</p>");
    act(() => result.current.setComposeFrom("alice@example.com"));
    act(() => result.current.setComposeFrom("sales@example.com"));
    await act(async () => {});
    expect(body()).toBe("<p>Hi</p><p><br></p><p>Alice, VP Sales</p>");
  });

  it("puts a reply's signature above the quote, and leaves forwards alone when switched off", async () => {
    const result = compose();
    act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY }));
    await waitFor(() =>
      expect(body()).toBe(`<p><br></p>${MAIN}<p><br></p><p>On Monday, Bob wrote:</p><blockquote>hi</blockquote>`)
    );

    await act(() => result.current.closeComposeWindow());
    act(() => result.current.openDraftInCompose({ intent: "forward", body: REPLY }));
    await waitFor(() => expect(getSignatures).toHaveBeenCalledTimes(2));
    await act(async () => {});
    expect(body()).toBe(REPLY_SHOWN);
  });

  describe("with a masked address", () => {
    const quiet = "quiet.otter.4821@example.com";
    const masked = [{ ...mailboxes[0], addresses: [...mailboxes[0].addresses, quiet], masked: [quiet] }];

    it.each([quiet, "quiet.otter.4821+shop@example.com", null])("adds no default signature to a reply from %s, and follows another From", async (from) => {
      const result = compose(masked);
      act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY, from }));
      await waitFor(() => expect(getSignatures).toHaveBeenCalledTimes(1));
      await act(async () => {});
      expect(body()).toBe(REPLY_SHOWN);
      act(() => result.current.setComposeFrom("alice@example.com"));
      await waitFor(() => expect(body()).toContain("Alice"));
      act(() => result.current.setComposeFrom(quiet));
      await waitFor(() => expect(body()).not.toContain("Alice"));
    });

    it.each([["failed to load", [], false], ["no longer has it", mailboxes, true]])("adds none after the list %s", async (_name, list, known) => {
      const result = compose(masked);
      act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY, from: quiet }));
      await waitFor(() => expect(getSignatures).toHaveBeenCalledTimes(1));
      await act(async () => {});
      await act(async () => reload(list, known));
      expect(result.current.composeFrom).toBe(quiet);
      expect(body()).toBe(REPLY_SHOWN);
    });

    it("adds the one set for it", async () => {
      signatures.current = { ...signatures.current, byAddress: { ...signatures.current.byAddress, [quiet]: "sales" } };
      const result = compose(masked);
      act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY, from: quiet }));
      await waitFor(() => expect(body()).toContain("Sales team"));
    });

    const question = () => document.querySelector("[role=alert] button") as HTMLButtonElement | null;

    it("has an edited signature checked before it sends or saves, also after a restore", async () => {
      const result = compose(masked);
      act(() => result.current.openComposeWindow());
      await waitFor(() => expect(body()).toContain("Alice"));
      await setBody("<p>Hi</p><p>Alice, VP Sales</p>");
      act(() => result.current.addTokenToField("to", { email: "bob@example.net", isCustom: true }));
      expect(question()).toBeNull();
      act(() => result.current.setComposeFrom(quiet));
      expect(question()).not.toBeNull();
      await act(() => result.current.sendComposeEmail());
      expect(result.current.composeError).toContain("Check your text");
      act(() => result.current.setComposeFrom(quiet));
      expect(question()).not.toBeNull();
      expect(await act(() => result.current.saveComposeDraft())).toBe(false);
      expect(postJSON).not.toHaveBeenCalled();
      expect(result.current.composeError).toContain("Check your text");

      await act(() => result.current.closeComposeWindow());
      act(() => result.current.openComposeWindow());
      await act(() => result.current.restoreComposeSnapshot());
      await waitFor(() => expect(body()).toContain("VP Sales"));
      expect(result.current.composeFrom).toBe(quiet);
      act(() => question()!.click());
      expect(question()).toBeNull();
      await act(() => result.current.saveComposeDraft());
      expect(postJSON).toHaveBeenCalled();
    });

    it("has the text of a saved draft checked, but not for another address of the account", async () => {
      const result = compose(masked);
      act(() => result.current.openDraftInCompose({ body: "<p>Hi</p><p>Alice</p>" }));
      act(() => result.current.setComposeFrom("sales@example.com"));
      expect(question()).toBeNull();
      act(() => result.current.setComposeFrom(quiet));
      expect(question()).not.toBeNull();
      act(() => result.current.setComposeFrom("sales@example.com"));
      expect(question()).toBeNull();
    });

    it("has other text checked too when the signature could be taken out", async () => {
      const result = compose(masked);
      act(() => result.current.openComposeWindow());
      await waitFor(() => expect(body()).toContain("Alice"));
      await setBody(`<p>Write to alice@example.com</p>${MAIN}`);
      act(() => result.current.addTokenToField("to", { email: "bob@example.net", isCustom: true }));
      act(() => result.current.setComposeFrom(quiet));
      await waitFor(() => expect(body()).not.toContain("CEO"));
      expect(question()).not.toBeNull();
      await act(() => result.current.sendComposeEmail());
      expect(postJSON).not.toHaveBeenCalled();
      act(() => question()!.click());
      act(() => result.current.setComposeFrom(quiet));
      expect(question()).toBeNull();
    });

    it("has the text of a draft from that address checked, also once the list arrives or after a restore", async () => {
      const result = compose(masked);
      act(() => result.current.openDraftInCompose({ body: "<p>Hi</p><p>Alice</p>", from: quiet }));
      expect(question()).not.toBeNull();
      act(() => question()!.click());
      expect(question()).toBeNull();

      await act(() => result.current.closeComposeWindow());
      await act(async () => reload([], false));
      act(() => result.current.openDraftInCompose({ sentTo: "bob@example.net", body: "<p>Hi</p><p>Alice</p>", from: quiet }));
      expect(question()).toBeNull();
      await setBody("<p>Hi you</p><p>Alice</p>");
      await act(() => result.current.closeComposeWindow());
      act(() => result.current.openComposeWindow());
      await act(() => result.current.restoreComposeSnapshot());
      await waitFor(() => expect(body()).toContain("Hi you"));
      await act(async () => reload(masked, true));
      expect(result.current.composeFrom).toBe(quiet);
      expect(question()).not.toBeNull();
    });

    it("asks nothing when only the signature was there, or in a reply or an empty draft from that address", async () => {
      const result = compose(masked);
      act(() => result.current.openComposeWindow());
      await waitFor(() => expect(body()).toContain("Alice"));
      act(() => result.current.setComposeFrom(quiet));
      await waitFor(() => expect(body()).not.toContain("Alice"));
      expect(question()).toBeNull();

      await act(() => result.current.closeComposeWindow());
      act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY, from: quiet }));
      expect(result.current.composeFrom).toBe(quiet);
      expect(question()).toBeNull();

      await act(() => result.current.closeComposeWindow());
      act(() => result.current.openDraftInCompose({ body: "<blockquote>Alice</blockquote>", from: quiet }));
      expect(result.current.composeFrom).toBe(quiet);
      expect(question()).toBeNull();
    });
  });

  it("leaves replies alone when switched off", async () => {
    signatures.current = { ...signatures.current, onReply: false };
    const result = compose();
    act(() => result.current.openDraftInCompose({ intent: "reply", body: REPLY }));
    await waitFor(() => expect(getSignatures).toHaveBeenCalledTimes(1));
    await act(async () => {});
    expect(body()).toBe(REPLY_SHOWN);
  });

  it("does not let a draft that finished loading late replace an open window", async () => {
    const result = compose();
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(body()).toContain("Alice"));
    act(() => result.current.openDraftInCompose({ body: "<p>late draft</p>" }));
    await act(async () => {});
    expect(body()).not.toContain("late draft");
  });

  it("never adds one to a saved draft", async () => {
    const result = compose();
    act(() => result.current.openDraftInCompose({ body: "<p>my draft</p>" }));
    await act(async () => {});
    expect(getSignatures).not.toHaveBeenCalled();
    expect(body()).toBe("<p>my draft</p>");
  });

  it("does not autosave a window holding nothing but its signature", async () => {
    const result = compose();
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(body()).toContain("Alice"));
    // Real time: the autosave debounce is 1 s.
    await act(() => new Promise((resolve) => setTimeout(resolve, 1200)));
    expect(window.sessionStorage.length).toBe(0);
  });

  it("composes without a signature when they cannot be loaded", async () => {
    getSignatures.mockRejectedValueOnce(new Error("offline"));
    const result = compose();
    act(() => result.current.openComposeWindow());
    await waitFor(() => expect(getSignatures).toHaveBeenCalledTimes(1));
    await act(async () => {});
    expect(body()).toBe("<p><br></p>");
  });
});
