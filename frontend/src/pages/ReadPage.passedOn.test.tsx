import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// A shared mailbox that passed on from its owner keeps the mail encrypted to that owner
// alone. The new owner is told so; everywhere else the same failure stays an error.

const { box, getJSON, decryptMessage } = vi.hoisted(() => ({ box: { id: "" }, getJSON: vi.fn(), decryptMessage: vi.fn() }));

vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  selectedMailboxId: () => box.id,
  postJSON: () => Promise.resolve({ ok: true, results: [] }),
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)
}));
vi.mock("../api/pgp", () => ({
  getPGPMessagePayload: () => Promise.resolve({ messageId: "41", mailbox: "INBOX", encryptedPayload: "cipher", signerKeys: [] })
}));
vi.mock("../lib/pgpClient", () => ({ decryptMessage, decryptForList: () => Promise.reject(new Error("closed")), verifySignedMessage: vi.fn() }));
vi.mock("../lib/pgpSession", () => ({ isClientProtected: () => true, needsUnlock: () => false, subscribePGPSession: () => () => {} }));
vi.mock("../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { MailboxContext } from "../app/mailboxes";
import { NoMessageKeyError } from "../lib/pgpEngine";
import { NO_ACCESS } from "./read/encryption";
import { ReadPage } from "./ReadPage";

afterEach(cleanup);

const team = "mbx-11111111-1111-4111-8111-111111111111";

async function open(selected: string, error: Error) {
  box.id = selected;
  decryptMessage.mockRejectedValue(error);
  getJSON.mockImplementation((url: string) =>
    Promise.resolve(
      url.startsWith("/api/inbox")
        ? { tabs: ["Primary"], byTab: { Primary: [{ messageId: "41", sender: "a@example.com", subject: "Encrypted mail", status: "read", atUtc: "2026-07-27T10:00:00Z", pgpEncrypted: true }] } }
        : { ok: true, attachments: [] }
    )
  );
  render(
    <MemoryRouter>
      <MailboxContext.Provider value={{ selected, mailboxes: [{ id: "u1", kind: "primary", addresses: ["me@example.com"] }, { id: team, kind: "extra", addresses: ["team@example.com"] }] }}>
        <ReadPage />
      </MailboxContext.Provider>
    </MemoryRouter>
  );
  await userEvent.click(await screen.findByText("Encrypted mail"));
}

describe("mail for people who no longer have access", () => {
  beforeEach(() => vi.clearAllMocks());

  it("is explained in a mailbox that can have had another owner", async () => {
    await open(team, new NoMessageKeyError());
    expect((await screen.findByText(NO_ACCESS)).getAttribute("data-ky-status")).toBeNull();
    expect(screen.queryByText("PGP: could not decrypt")).toBeNull();
  });

  it("stays an error in the primary mailbox and for damaged mail", async () => {
    await open("", new NoMessageKeyError());
    await screen.findByText("PGP: could not decrypt");
    cleanup();
    await open(team, new Error("damaged"));
    await screen.findByText("PGP: could not decrypt");
    expect(screen.queryByText(NO_ACCESS)).toBeNull();
  });
});
