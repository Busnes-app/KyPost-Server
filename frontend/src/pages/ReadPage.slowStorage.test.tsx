import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";

// While storage is slow an opened message says so and is asked for again by itself, for about a
// minute and only while it is open. Every other failure stays as it was and is asked for once.

const getJSON = vi.fn();
vi.mock("../api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  selectedMailboxId: () => "",
  postJSON: () => Promise.resolve({ ok: true, results: [] }),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));

const getPGPMessagePayload = vi.fn();
vi.mock("../api/pgp", () => ({ getPGPMessagePayload: (_mailbox: string, id: string) => getPGPMessagePayload(id) }));

const decrypted = { body: "secret text", bodyMode: "plain", signed: false, verified: false, signerFingerprint: "", signerConflict: false, attachments: [], attachmentsOmitted: 0, protectedHeaders: {} };
const verifySignedMessage = vi.fn();
vi.mock("../lib/pgpClient", () => ({
  decryptMessage: () => Promise.resolve(decrypted),
  verifySignedMessage: () => verifySignedMessage()
}));

vi.mock("../lib/pgpSession", () => ({
  isClientProtected: () => true,
  pgpCustody: () => "client",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));

vi.mock("../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { ReadPage } from "./ReadPage";

// Encrypted rows are not preloaded, so every request below is the opened message's own.
const row = { sender: "a@example.com", status: "read", atUtc: "2026-07-27T10:00:00Z" };
const first = { ...row, messageId: "1", subject: "First", pgpEncrypted: true };
const second = { ...row, messageId: "2", subject: "Second", pgpEncrypted: true };
const signed = { ...row, messageId: "3", subject: "Signed", pgpSigned: true };

const slow = () => Promise.reject(Object.assign(new Error("slow"), { status: 502, storageSlow: true }));
let answerBody: (id: string) => Promise<unknown>;
let bodyAsked: string[];
const payloadAsked = () => getPGPMessagePayload.mock.calls.map((c) => String(c[0]));

const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
const reader = () => document.querySelector(".email-reader-backdrop")?.textContent ?? "";
const again = () => screen.queryByRole("button", { name: "Try again" });
async function open(subject: string) {
  fireEvent.click(screen.getByText(subject));
  await wait(0);
}

async function show(...rows: unknown[]) {
  getJSON.mockImplementation((url: string) => {
    if (url.startsWith("/api/inbox")) return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: rows } });
    if (!url.startsWith("/api/mail/body")) return Promise.resolve({});
    const id = new URL(url, "https://example.test").searchParams.get("messageId") ?? "";
    bodyAsked.push(id);
    return answerBody(id);
  });
  const view = render(<MemoryRouter><ReadPage /></MemoryRouter>);
  await wait(50);
  return view;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
  bodyAsked = [];
  answerBody = () => Promise.resolve({ body: "", pgpEncrypted: true });
  getPGPMessagePayload.mockResolvedValue({ encryptedPayload: "cipher", signerKeys: [] });
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

it("explains slow storage, asks again with longer pauses and then shows the message", async () => {
  answerBody = slow;
  getPGPMessagePayload.mockImplementation(slow);
  await show(first);
  await open("First");
  expect(reader()).toContain("The mail storage is slow to answer right now. Your message is safe. Trying again…");
  expect(again()).toBeNull();
  const counts = [];
  for (const ms of [1_900, 200, 2_000, 4_000, 8_000]) {
    await wait(ms);
    counts.push(bodyAsked.length);
  }
  expect(counts).toEqual([1, 2, 3, 4, 5]);
  expect(payloadAsked()).toHaveLength(5);

  answerBody = () => Promise.resolve({ body: "", pgpEncrypted: true });
  getPGPMessagePayload.mockResolvedValue({ encryptedPayload: "cipher", signerKeys: [] });
  await wait(15_000);
  expect(reader()).toContain("secret text");
  expect(reader()).not.toContain("slow to answer");
  const asked = getJSON.mock.calls.filter((c) => String(c[0]).startsWith("/api/mail/body")).length + payloadAsked().length;
  await wait(120_000);
  expect(getJSON.mock.calls.filter((c) => String(c[0]).startsWith("/api/mail/body")).length + payloadAsked().length).toBe(asked);
});

// The body answers and the ciphertext does not: the message must not look empty or damaged.
it("stops after about a minute and leaves a button", async () => {
  getPGPMessagePayload.mockImplementation(slow);
  await show(first);
  await open("First");
  expect(reader()).toContain("Trying again…");
  await wait(65_000);
  const asked = payloadAsked().length;
  expect(asked).toBeGreaterThan(4);
  expect(asked).toBeLessThan(10);
  expect(reader()).toContain("The mail storage is slow to answer right now. Your message is safe.");
  expect(reader()).not.toContain("Trying again…");
  expect(reader()).not.toContain("No message body available.");
  await wait(120_000);
  expect(payloadAsked()).toHaveLength(asked);

  getPGPMessagePayload.mockResolvedValue({ encryptedPayload: "cipher", signerKeys: [] });
  fireEvent.click(again() as HTMLElement);
  await wait(0);
  expect(reader()).toContain("secret text");
  expect(again()).toBeNull();
});

it("the button starts another minute", async () => {
  answerBody = slow;
  getPGPMessagePayload.mockImplementation(slow);
  await show(first);
  await open("First");
  await wait(65_000);
  const asked = bodyAsked.length;
  fireEvent.click(again() as HTMLElement);
  await wait(0);
  expect(reader()).toContain("Trying again…");
  expect(again()).toBeNull();
  await wait(5_000);
  expect(bodyAsked.length).toBe(asked + 3);
});

it("asks no more for a message once another one is open, the reader closes or the page goes", async () => {
  answerBody = (id) => id === "1" ? slow() : Promise.resolve({ body: "", pgpEncrypted: true });
  getPGPMessagePayload.mockImplementation((id: string) => id === "1" ? slow() : Promise.resolve({ encryptedPayload: "cipher" }));
  const view = await show(first, second);
  const mine = () => [...bodyAsked, ...payloadAsked()].filter((id) => id === "1").length;

  await open("First");
  await wait(2_100);
  expect(mine()).toBe(4);
  await open("Second");
  expect(reader()).toContain("secret text");
  expect(reader()).not.toContain("slow to answer");
  await wait(70_000);
  expect(mine()).toBe(4);

  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await wait(1_000);
  await open("First");
  expect(mine()).toBe(6);
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await wait(70_000);
  expect(mine()).toBe(6);

  await open("First");
  expect(mine()).toBe(8);
  view.unmount();
  await wait(70_000);
  expect(mine()).toBe(8);
});

it.each([403, 404, 410, 500, 502, 503])("asks once for any other failure (%i)", async (status) => {
  answerBody = () => Promise.reject(Object.assign(new Error("other"), { status, storageSlow: false }));
  getPGPMessagePayload.mockImplementation(() => answerBody("1"));
  await show(first);
  await open("First");
  await wait(120_000);
  expect([bodyAsked.length, payloadAsked().length]).toEqual([1, 1]);
  expect(reader()).not.toContain("slow to answer");
});

it("notes no verdict for a signature whose message storage did not give", async () => {
  answerBody = () => Promise.resolve({ body: "signed text", bodyMode: "plain", pgpSigned: true });
  getPGPMessagePayload.mockImplementation(slow);
  verifySignedMessage.mockResolvedValue({ body: "checked text", bodyMode: "plain", signed: true, verified: true, signerFingerprint: "AB", signerConflict: false });
  await show(signed);
  await open("Signed");
  await wait(65_000);
  expect(reader()).toContain("signed text");
  expect(reader()).not.toContain("slow to answer");

  getPGPMessagePayload.mockResolvedValue({ signedPartBase64: "a", signaturePayload: "b", signerKeys: [] });
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await wait(1_000);
  await open("Signed");
  expect(reader()).toContain("checked text");
});
