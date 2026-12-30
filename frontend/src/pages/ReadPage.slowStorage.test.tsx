import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Link, MemoryRouter } from "react-router";

// While storage is slow an opened message says so and is asked for again by itself, for about a
// minute and only while it is open. Every other failure stays as it was and is asked for once.

const getJSON = vi.fn();
vi.mock("../api/client", () => ({
  getJSON: (url: string, _headers: unknown, signal?: AbortSignal) => getJSON(url, signal),
  selectedMailboxId: () => "",
  postJSON: () => Promise.resolve({ ok: true, results: [] }),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));

const getPGPMessagePayload = vi.fn();
vi.mock("../api/pgp", () => ({ getPGPMessagePayload: (_mailbox: string, id: string, signal?: AbortSignal) => getPGPMessagePayload(id, signal) }));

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
const button = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;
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
  const view = render(<MemoryRouter><Link to="?mailbox=Archive">Archive folder</Link><ReadPage /></MemoryRouter>);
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

const checked = { body: "checked text", bodyMode: "plain", signed: true, verified: true, signerFingerprint: "AB", signerConflict: false };

// The signed message is there to read; only the check waits, and says so once it gives up.
it("notes no verdict for a signature storage did not give, and checks it when asked", async () => {
  answerBody = () => Promise.resolve({ body: "signed text", bodyMode: "plain", pgpSigned: true });
  getPGPMessagePayload.mockImplementation(slow);
  verifySignedMessage.mockResolvedValue(checked);
  await show(signed);
  await open("Signed");
  expect(again()).toBeNull();
  await wait(65_000);
  expect(reader()).toContain("signed text");
  expect(reader()).toContain("The signature couldn't be checked. The mail storage is slow to answer right now.");
  expect([button("Reply").disabled, button("Forward").disabled]).toEqual([false, false]);

  getPGPMessagePayload.mockResolvedValue({ signedPartBase64: "a", signaturePayload: "b", signerKeys: [] });
  fireEvent.click(button("Try again"));
  await wait(0);
  expect(reader()).toContain("checked text");
  expect(reader()).not.toContain("slow to answer");
  expect(again()).toBeNull();
});

it("answers nothing in reply while the text is held up, and everything afterwards", async () => {
  getPGPMessagePayload.mockImplementation(slow);
  await show(first);
  await open("First");
  await wait(65_000);
  const off = () => ["Reply", "Reply All", "Forward"].map((name) => button(name).disabled);
  expect(off()).toEqual([true, true, true]);
  getPGPMessagePayload.mockResolvedValue({ encryptedPayload: "cipher", signerKeys: [] });
  fireEvent.click(button("Try again"));
  await wait(0);
  expect(off()).toEqual([false, false, false]);
});

it("ends the requests of a message that is left, and only those", async () => {
  const signals: Record<string, AbortSignal[]> = { "1": [], "2": [] };
  const hang = (id: string, signal: AbortSignal) => {
    signals[id].push(signal);
    return new Promise((_, reject) => signal.addEventListener("abort", () => reject(new DOMException("left", "AbortError"))));
  };
  const view = await show(first, second);
  const list = getJSON.getMockImplementation() as (url: string) => Promise<unknown>;
  getJSON.mockImplementation((url: string, signal: AbortSignal) =>
    url.startsWith("/api/mail/body") ? hang(new URL(url, "https://example.test").searchParams.get("messageId") ?? "", signal) : list(url));
  getPGPMessagePayload.mockImplementation(hang);
  const ended = (id: string) => signals[id].map((signal) => signal.aborted);

  await open("First");
  await wait(20_000);
  expect(ended("1")).toEqual([false, false]);
  await open("Second");
  expect([ended("1"), ended("2")]).toEqual([[true, true], [false, false]]);
  fireEvent.click(button("Close"));
  await wait(1_000);
  expect(ended("2")).toEqual([true, true]);
  expect(reader()).toBe("");

  // Opened again, it is asked for anew.
  await open("First");
  expect(ended("1")).toEqual([true, true, false, false]);
  view.unmount();
  await wait(0);
  expect(ended("1")).toEqual([true, true, true, true]);
});

it("does not go on preloading from storage that is slow", async () => {
  answerBody = slow;
  await show(plain("4"), plain("5"), plain("6"));
  await wait(5_000);
  expect(bodyAsked).toEqual(["4"]);
  await open("Plain 5");
  expect(bodyAsked).toEqual(["4", "5"]);
});

const plain = (id: string, status = "read") => ({ ...row, status, messageId: id, subject: `Plain ${id}` });

// Every body request hangs until it is answered or ended; one entry for each.
function hangingBodies() {
  const asked: { id: string; signal?: AbortSignal; answer: () => void }[] = [];
  const list = getJSON.getMockImplementation() as (url: string) => Promise<unknown>;
  getJSON.mockImplementation((url: string, signal?: AbortSignal) => !url.startsWith("/api/mail/body") ? list(url)
    : new Promise((resolve, reject) => {
      const id = new URL(url, "https://example.test").searchParams.get("messageId") ?? "";
      asked.push({ id, signal, answer: () => resolve({ body: `text ${id}`, bodyMode: "plain" }) });
      signal?.addEventListener("abort", () => reject(new DOMException("left", "AbortError")));
    }));
  return asked;
}
async function showHanging(...rows: unknown[]) {
  await show();
  const asked = hangingBodies();
  const list = getJSON.getMockImplementation() as (url: string, signal?: AbortSignal) => Promise<unknown>;
  getJSON.mockImplementation((url: string, signal?: AbortSignal) => !url.startsWith("/api/inbox") ? list(url, signal)
    : Promise.resolve({ tabs: ["Primary"], byTab: { Primary: url.includes("mailbox=Archive") ? [] : rows } }));
  await wait(30_000);
  return asked;
}

it("does not ask again for a message the reader closed while the preload waited for it too", async () => {
  const asked = await showHanging(plain("4"), plain("5"), plain("6"));
  await open("Plain 5");
  asked[0].answer();
  await wait(0);
  expect(asked.map((a) => a.id)).toEqual(["4", "5"]);
  fireEvent.click(button("Close"));
  await wait(1_000);
  expect(asked[1].signal?.aborted).toBe(true);
  expect(asked.map((a) => a.id)).toEqual(["4", "5", "6"]);
});

it("ends the preload's request with the folder or the page, not when a row changes", async () => {
  const asked = await showHanging(plain("4", "unread"), plain("5"));
  await open("Plain 4"); // which marks it read
  expect(asked.map((a) => a.id)).toEqual(["4"]);
  expect(asked[0].signal?.aborted).toBe(false);
  asked[0].answer();
  await wait(0);
  expect(reader()).toContain("text 4");
  expect(asked.map((a) => a.id)).toEqual(["4", "5"]);
  fireEvent.click(screen.getByText("Archive folder"));
  await wait(1_000);
  expect(asked[1].signal?.aborted).toBe(true);
  expect(asked).toHaveLength(2);
  cleanup();

  const more = await showHanging(plain("7"));
  cleanup();
  expect(more.map((a) => [a.id, a.signal?.aborted])).toEqual([["7", true]]);
});
