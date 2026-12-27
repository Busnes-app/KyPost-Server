import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { APP_NAME } from "../../brand";

const session = vi.hoisted(() => ({ loaded: true, unlocked: true, error: "", bootstrap: { keyring: { addressSecret: "A".repeat(64) as string | undefined } } }));
vi.mock("../../lib/pgpSession", async (original) => ({
  ...(await original<typeof import("../../lib/pgpSession")>()),
  pgpSessionState: () => session,
  subscribePGPSession: () => () => {},
}));
const keys = vi.hoisted(() => ({ state: { changed: [], newer: [] as string[], waiting: [] as string[] }, check: vi.fn(async () => {}), publish: vi.fn(async () => {}) }));
vi.mock("../../lib/addressKeyPublisher", () => ({ addressKeyState: () => keys.state, subscribeAddressKeys: () => () => {}, checkAddressKeys: keys.check, publishAddressKey: keys.publish }));

import { Addresses } from "./Addresses";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); keys.check.mockClear(); keys.publish.mockClear(); });

const masked = { address: "quiet.otter.4821@example.test", note: "used for: shop", state: "active", createdAt: 1 };
const base = { plusAddressing: true, maskedDomains: ["example.test"], masked: [masked, { address: "old.fox.1234@example.test", note: "", state: "deleted", createdAt: 1 }], maskedLimit: 100, maskedPerDay: 20 };

it("switches plus addressing and lists masked addresses", async () => {
  const fetchMock = vi.fn<typeof fetch>(async (_url, init) => json(init?.method === "PUT" ? { ...base, plusAddressing: false } : base));
  vi.stubGlobal("fetch", fetchMock);
  render(<Addresses />);
  const box = await screen.findByRole("checkbox", { name: /Accept mail sent to plus addresses/ });
  expect((box as HTMLInputElement).checked).toBe(true);
  expect(screen.getByText("quiet.otter.4821@example.test")).toBeTruthy();
  expect(screen.getByText("Deleted addresses (1)")).toBeTruthy();
  expect(screen.getByText("1 of 100 in use; up to 20 new ones a day.")).toBeTruthy();
  fireEvent.click(box);
  await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => url === "/api/addresses/plus" && init?.method === "PUT" && init.body === JSON.stringify({ enabled: false }))).toBe(true));
});

it("creates, pauses and deletes a masked address", async () => {
  const fetchMock = vi.fn<typeof fetch>(async (url, init) => {
    if (init?.method === "POST") return json({ ...masked, address: "brave.lynx.2000@example.test", expiresAt: 99 });
    if (init?.method === "PUT" || init?.method === "DELETE") return json(masked);
    return json(base);
  });
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(window, "confirm").mockReturnValue(true);
  render(<Addresses />);
  fireEvent.change(await screen.findByPlaceholderText("used for: example-shop"), { target: { value: " newsletter " } });
  fireEvent.change(screen.getByRole("combobox"), { target: { value: "7d" } });
  fireEvent.click(screen.getByRole("button", { name: "Create address" }));
  expect((await screen.findByRole("status")).textContent).toBe("Created brave.lynx.2000@example.test.");
  const post = fetchMock.mock.calls.find(([, init]) => init?.method === "POST");
  expect(post?.[0]).toBe("/api/addresses/masked");
  expect(JSON.parse(String(post?.[1]?.body))).toEqual({ domain: "example.test", note: "newsletter", expires: "7d" });

  fireEvent.click(screen.getByRole("button", { name: `Pause ${masked.address}` }));
  await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => url === `/api/addresses/masked/${encodeURIComponent(masked.address)}` && init?.method === "PUT" && init.body === JSON.stringify({ state: "paused" }))).toBe(true));
  fireEvent.click(await screen.findByRole("button", { name: `Delete ${masked.address}` }));
  await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(true));
  expect(window.confirm).toHaveBeenCalledWith(expect.stringMatching(/never given to anyone again/));
});

it("says who can't write to a masked address, on every hosted server", async () => {
  for (const [answer, shown] of [[{ ...base, membersCantMail: true }, true], [base, false], [{ ...base, membersCantMail: true, maskedDomains: [], masked: [] }, false]] as const) {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => json(answer)));
    render(<Addresses />);
    await screen.findByText("Masked addresses");
    expect(screen.queryByRole("note")?.textContent).toBe(shown ? `People who use ${APP_NAME} can't write to a masked address yet. Everyone else can.` : undefined);
    cleanup();
  }
});

it("explains when no masked domain is set and when the mailbox is not hosted", async () => {
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => json({ ...base, maskedDomains: [], masked: [] })));
  render(<Addresses />);
  expect(await screen.findByText(/administrator has not set up masked addresses/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Create address" })).toBeNull();
  cleanup();
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response("plus addressing and masked addresses need a hosted mailbox", { status: 404 })));
  render(<Addresses />);
  expect(await screen.findByText(/available for mailboxes hosted on this server/)).toBeTruthy();
});

it("shows the organisation's daily cap and its refusal", async () => {
  const refusal = "your organisation has made as many of these addresses today as its plan allows (3 per 24 hours); try again later";
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async (_url, init) =>
    init?.method === "POST" ? new Response(refusal + "\n", { status: 429 }) : json({ ...base, maskedOrgPerDay: 3 })));
  render(<Addresses />);
  expect(await screen.findByText("1 of 100 in use; up to 20 new ones a day. Your organisation can make 3 a day in total.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Create address" }));
  expect((await screen.findByRole("alert")).textContent).toBe(`request failed: 429 - ${refusal}`);
});

it("has a key published for each new or resumed address, and says which ones wait for it", async () => {
  const paused = { ...masked, address: "slow.crab.1111@example.test", state: "paused" };
  const answer = { ...base, addressKeys: true, masked: [masked, { ...masked, address: "new.wolf.2222@example.test" }, paused] };
  keys.state = { changed: [], newer: ["new.wolf.2222@example.test"], waiting: [masked.address, paused.address] };
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async (_url, init) => json(init?.method === "POST" ? { ...masked, address: "brave.lynx.2000@example.test" } : answer)));
  render(<Addresses />);
  await waitFor(() => expect(keys.check).toHaveBeenCalledWith(true));
  // A paused one receives nothing, so nothing is said about its key.
  expect(screen.getAllByText(`· people who use ${APP_NAME} can't write to it yet`)).toHaveLength(1);
  expect(screen.getAllByText(/made by a newer version/)).toHaveLength(1);
  expect(screen.queryByRole("note")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Create address" }));
  await waitFor(() => expect(keys.publish).toHaveBeenLastCalledWith("brave.lynx.2000@example.test"));
  await waitFor(() => expect((screen.getByRole("button", { name: `Resume ${paused.address}` }) as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: `Resume ${paused.address}` }));
  await waitFor(() => expect(keys.publish).toHaveBeenLastCalledWith(paused.address));
  await waitFor(() => expect((screen.getByRole("button", { name: `Pause ${masked.address}` }) as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: `Pause ${masked.address}` }));
  await screen.findByText(/is paused/);
  expect(keys.publish).toHaveBeenCalledTimes(2);
  keys.state = { changed: [], newer: [], waiting: [] };
});

it("publishes nothing where addresses get no keys or the account isn't prepared", async () => {
  const { keyring } = session.bootstrap;
  for (const [addressKeys, secret, noted] of [[false, "A".repeat(64), false], [true, undefined, true]] as const) {
    keyring.addressSecret = secret;
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(async (_url, init) => json(init?.method === "POST" ? masked : { ...base, addressKeys })));
    render(<Addresses />);
    fireEvent.click(await screen.findByRole("button", { name: "Create address" }));
    await screen.findByText(`Created ${masked.address}.`);
    expect(!!screen.queryByText(/can't write to a masked address yet/)).toBe(noted);
    cleanup();
  }
  expect(keys.check).not.toHaveBeenCalled();
  expect(keys.publish).not.toHaveBeenCalled();
  keyring.addressSecret = "A".repeat(64);
});
