import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// Sign without Encrypt on a client-custody account: one signed delivery to
// every recipient, no recipient keys resolved, the Sent copy still ciphertext.

const getJSON = vi.fn();
const postJSON = vi.fn(async (_url: string, _body: unknown) => ({}));
vi.mock("./api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  postJSON: (url: string, body: unknown) => postJSON(url, body),
  putJSON: async () => ({}),
  deleteJSON: async () => ({}),
  HttpError: class HttpError extends Error {
    constructor(message: string, public status = 0, public body: unknown = null) { super(message); }
  },
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectMailbox: () => {},
  bindSessionUser: () => true,
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  selectedMailboxId: () => "",
  sessionUserId: () => "",
  onMailboxGone: () => {},
  mailboxHeaders: () => ({})
}));

const resolveRecipientKeys = vi.fn();
const sendClientEncryptedMail = vi.fn(async (_req: unknown) => ({ ok: true }));
vi.mock("./api/pgp", () => ({
  getPGPBootstrap: async () => bootstrap,
  resolveRecipientKeys: (...args: unknown[]) => resolveRecipientKeys(...args),
  sendClientEncryptedMail: (req: unknown) => sendClientEncryptedMail(req),
  createSealedPickup: vi.fn(),
  getPGPDiscoverySettings: async () => null
}));


const buildSignedDelivery = vi.fn(async (_env: unknown, _ct: string, _body: string, recipients: string[]) => ({ recipients, ciphertext: "signed-bytes" }));
const buildEncryptedDeliveries = vi.fn();
vi.mock("./lib/pgpClient", () => ({
  buildSignedDelivery: (...args: [unknown, string, string, string[]]) => buildSignedDelivery(...args),
  buildEncryptedDeliveries: (...args: unknown[]) => buildEncryptedDeliveries(...args),
  buildEncryptedSentCopy: async () => "sent-ciphertext",
  unlockedMaterialGeneration: async () => 1,
  buildEncryptedDraft: async () => "draft",
  encryptedAttachmentBudget: () => 1 << 20,
  sealToSelf: async (t: string) => t,
  openSealedToSelf: async (t: string) => t,
  decryptMessage: vi.fn(),
  verifySignedMessage: vi.fn(),
  OUTER_PLACEHOLDER_SUBJECT: "[Encrypted] Email sent by Krotri Mail"
}));

vi.mock("./components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { App } from "./App";
import { acceptCommittedPGPKey, clearPGPSession, loadPGPSession } from "./lib/pgpSession";
import { lock } from "./lib/keyVault";
import type { PGPBootstrap } from "./api/pgp";

const bootstrap: PGPBootstrap = {
  hasIdentity: true, protection: "client", fingerprint: "", keyId: "", publicKey: "",
  keySource: "", createdAt: "", wrappedPrivateKey: "", unlockRequired: false,
  canDecryptServerSide: false, migrationAvailable: false, signerKeys: [],
  suggestedUserIDs: ["me@example.com"], displayName: ""
};

async function openComposer() {
  const user = userEvent.setup();
  render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
  await user.click(await screen.findByRole("button", { name: "New email" }, { timeout: 15000 }));
  return user;
}

function signChecked() {
  const input = screen.getByLabelText("Sign");
  if (!(input instanceof HTMLInputElement)) throw new Error("Sign must be a checkbox");
  return input.checked;
}

afterEach(() => {
  cleanup();
  clearPGPSession();
  window.sessionStorage.clear();
});

beforeEach(async () => {
  bootstrap.protection = "client";
  bootstrap.hasIdentity = true;
  clearPGPSession();
  acceptCommittedPGPKey("test private key — crypto builders are mocked in this UI test", bootstrap);
  await loadPGPSession();
  vi.clearAllMocks();
  getJSON.mockImplementation(async (url: string) => {
    if (url === "/api/auth/me") return { authenticated: true, userId: "u1", username: "gwen", role: "user" };
    if (url.startsWith("/api/inbox/folders")) return { folders: [] };
    if (url.startsWith("/api/contacts/search")) return { contacts: [] };
    if (url.startsWith("/api/sendas")) return { aliases: [] };
    if (url === "/api/mail/send-delay") return { seconds: 0 };
    return {};
  });
});

describe("sign without encrypt on a client-custody account", () => {
  it("sends one signed delivery to every recipient without resolving keys", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/read"]}>
        <App />
      </MemoryRouter>
    );
    await user.click(await screen.findByRole("button", { name: "New email" }, { timeout: 15000 }));
    await user.type(screen.getByLabelText("To recipients"), "a@b.test{Enter}");
    await user.type(screen.getByLabelText("Bcc recipients"), "hidden@b.test{Enter}");
    await user.type(screen.getByPlaceholderText("Subject"), "signed only");
    expect(signChecked()).toBe(true);
    await user.click(screen.getByRole("button", { name: "Send" }));

    await waitFor(() => expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1));
    expect(resolveRecipientKeys).not.toHaveBeenCalled();
    expect(buildEncryptedDeliveries).not.toHaveBeenCalled();
    const req = sendClientEncryptedMail.mock.calls[0][0] as {
      deliveries: { recipients: string[]; ciphertext: string }[];
      sentCopy: string;
      sentCopyEncrypted: boolean;
    };
    expect(req.deliveries).toEqual([{ recipients: ["a@b.test", "hidden@b.test"], ciphertext: "signed-bytes" }]);
    expect(req.sentCopyEncrypted).toBe(true);
    expect(req.sentCopy).toBe("sent-ciphertext");
    expect(postJSON.mock.calls.some(([url]) => url === "/api/mail/send")).toBe(false);
  });
});


describe("compose signing default", () => {
  it("keeps an explicit opt-out through unlock and resets it for the next message", async () => {
    const user = await openComposer();
    expect(signChecked()).toBe(true);
    await user.click(screen.getByLabelText("Sign"));
    expect(screen.getByText("Unsigned")).toBeTruthy();
    act(() => { lock(); acceptCommittedPGPKey("test key", bootstrap); });
    expect(signChecked()).toBe(false);
    await user.click(screen.getByRole("button", { name: /^Trash$/ }));
    await user.click(await screen.findByRole("button", { name: "New email" }, { timeout: 15000 }));
    expect(signChecked()).toBe(true);
  });

  it("turns signing on after unlock and does not silently turn it off on lock", async () => {
    lock();
    await openComposer();
    expect(signChecked()).toBe(false);
    expect(screen.getByText("Unsigned")).toBeTruthy();
    act(() => acceptCommittedPGPKey("test key", bootstrap));
    expect(signChecked()).toBe(true);
    act(() => lock());
    expect(signChecked()).toBe(true);
  });

  it("honors an explicit off selection made before unlock", async () => {
    lock();
    const user = await openComposer();
    await user.click(screen.getByLabelText("Sign"));
    await user.click(screen.getByLabelText("Sign"));
    act(() => acceptCommittedPGPKey("test key", bootstrap));
    expect(signChecked()).toBe(false);
  });

  it("leaves accounts without a client identity unsigned", async () => {
    bootstrap.protection = "";
    bootstrap.hasIdentity = false;
    await loadPGPSession();
    await openComposer();
    expect(signChecked()).toBe(false);
    expect(screen.getByText("Unsigned")).toBeTruthy();
  });
});

describe("sender name on browser-built mail", () => {
  const masked = "masked.word.1234@example.com";
  let senderName: { name: string | null; identityName: string; effective: string; address: string };

  beforeEach(() => {
    senderName = { name: null, identityName: "Gwen Ada", effective: "Gwen Ada", address: "me@example.com" };
    const base = getJSON.getMockImplementation()!;
    getJSON.mockImplementation(async (url: string) => {
      if (url === "/api/mail/sender-name") return senderName;
      if (url === "/api/mailboxes") return { mailboxes: [{ id: "u1", kind: "primary", addresses: [{ address: "me@example.com", kind: "primary" }, { address: masked, kind: "alias" }] }] };
      return base(url);
    });
  });

  async function sendSigned(user: ReturnType<typeof userEvent.setup>) {
    if (!screen.queryByLabelText("To recipients")) await user.click(await screen.findByRole("button", { name: "New email" }, { timeout: 15000 }));
    await user.type(screen.getByLabelText("To recipients"), "a@b.test{Enter}");
    await user.type(screen.getByPlaceholderText("Subject"), "named");
    await user.click(screen.getByRole("button", { name: "Send" }));
  }

  const lastEnvelope = () => buildSignedDelivery.mock.calls[buildSignedDelivery.mock.calls.length - 1][0] as { from: string; fromName?: string };

  it("names only the user's own address", async () => {
    const user = await openComposer();
    await waitFor(() => expect(getJSON).toHaveBeenCalledWith("/api/mail/sender-name"));
    await sendSigned(user);
    await waitFor(() => expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1));
    expect(lastEnvelope()).toMatchObject({ from: "me@example.com", fromName: "Gwen Ada" });
  });

  it("sends a masked address bare", async () => {
    const user = await openComposer();
    await user.selectOptions(await screen.findByLabelText("From"), masked);
    await waitFor(() => expect(getJSON).toHaveBeenCalledWith("/api/mail/sender-name"));
    await sendSigned(user);
    await waitFor(() => expect(sendClientEncryptedMail).toHaveBeenCalledTimes(1));
    expect(lastEnvelope().from).toBe(masked);
    expect(lastEnvelope().fromName).toBeUndefined();
  });

  it("keeps the message and uses the new name when it changed meanwhile", async () => {
    const { HttpError } = await import("./api/client");
    sendClientEncryptedMail.mockRejectedValueOnce(new HttpError("request failed: 409", 409, { senderNameChanged: true, senderName: "Gwen B.", address: "me@example.com" }));
    const user = await openComposer();
    await waitFor(() => expect(getJSON).toHaveBeenCalledWith("/api/mail/sender-name"));
    await sendSigned(user);
    expect(await screen.findByText(/Your name is now “Gwen B\.”/)).toBeTruthy();
    expect(screen.getByDisplayValue("named")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(sendClientEncryptedMail).toHaveBeenCalledTimes(2));
    expect(lastEnvelope().fromName).toBe("Gwen B.");
  });

  it("sends without a name when it now belongs to another address", async () => {
    const { HttpError } = await import("./api/client");
    sendClientEncryptedMail.mockRejectedValueOnce(new HttpError("request failed: 409", 409, { senderNameChanged: true, senderName: "Gwen Ada", address: "new@example.com" }));
    const user = await openComposer();
    await waitFor(() => expect(getJSON).toHaveBeenCalledWith("/api/mail/sender-name"));
    await sendSigned(user);
    await screen.findByText(/Your name is now/);
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(sendClientEncryptedMail).toHaveBeenCalledTimes(2));
    expect(lastEnvelope().fromName).toBeUndefined();
  });
});
