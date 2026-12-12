import { webcrypto } from "node:crypto";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../../ky-ui/brand.json", async () => ({ default: (await import("../../ky-ui/brand-krotri.json")).default }));
import { AuthContext, type AuthState } from "../../auth";
import { MailPanel } from "../../pages/settings/MailPanel";

const endpoint = "/api/mail/blocks";
const alice = { authenticated: true, userId: "alice", username: "Alice" };
const bob = { authenticated: true, userId: "bob", username: "Bob" };
const signed = { ...alice, ssoSession: true, hasPassword: false };
const address = "News+offers@example.test";
const block = { id: "a".repeat(32), kind: "address", value: address.toLowerCase() };
const days = Array.from({ length: 30 }, (_, i) => ({ date: new Date(Date.UTC(2026, 10, i + 1)).toISOString().slice(0, 10), count: i === 9 ? 3 : 0 }));
const list = (blocks: unknown[] = []) => Response.json({ blocks, days });
const challenge = "test-step-up";
const oidc = "/api/auth/oidc/step-up";
const fetchMock = vi.fn<(url: string, init: RequestInit) => Promise<Response>>();

function view(auth: AuthState) {
  return <MemoryRouter initialEntries={["/settings/mail?tab=blocked-senders"]}>
    <AuthContext.Provider value={auth}><MailPanel /></AuthContext.Provider>
  </MemoryRouter>;
}

function requestMethod(init: RequestInit) { return init.method ?? "GET"; }
const mutations = () => fetchMock.mock.calls.filter(([url, init]) => url.startsWith(endpoint) && requestMethod(init) !== "GET");

async function openAdd(value = address) {
  const field = await screen.findByRole("textbox", { name: "Sender address" });
  fireEvent.change(field, { target: { value } });
  await userEvent.click(screen.getByRole("button", { name: "Add block…" }));
  return within(screen.getByRole("dialog", { name: "Block address" }));
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => url === "/api/mail/junk-senders" ? Promise.resolve(Response.json({ senders: [] })) : fetchMock(url, init));
  vi.stubGlobal("crypto", webcrypto);
  document.cookie = "csrf_token=testing";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.cookie = "csrf_token=; Max-Age=0";
});

describe("Settings → Mail → Blocked senders", () => {
  it("keeps the org list hidden until portal approval and stages the exact confirmed write", async () => {
    const base = "/api/org/mail/blocks/requests";
    const read = "b".repeat(64);
    const write = "c".repeat(64);
    const approval = (request: string) => Response.json({ request, portalUrl: `https://portal.example.test/approve#request=${request}` }, { status: 202 });
    let approved = false;
    vi.spyOn(window, "open").mockImplementation(() => Object.assign(Object.create(null), { opener: window, location: { href: "" }, close: vi.fn() }));
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint) return list();
      if (url === base && init.body === JSON.stringify({ action: "list" })) return approval(read);
      if (url === `${base}/${read}/finish`) return approved ? Response.json({ blocks: [] }) : Response.json({}, { status: 403 });
      if (url === oidc) return Response.json({ authorizeUrl: "https://identity.example.test/authorize" });
      if (url === `${oidc}/${challenge}`) return Response.json({ verified: true });
      if (url === base && new Headers(init.headers).has("X-KyPost-Step-Up")) return approval(write);
      if (url === base) return Response.json({ error: "sso_step_up_required", challenge }, { status: 403 });
      if (url === `${base}/${write}/finish`) return Response.json({ block });
      throw new Error(`Unexpected ${requestMethod(init)} ${url}`);
    });
    const { rerender } = render(view(signed));
    expect(screen.queryByRole("region", { name: "Organization blocked senders" })).toBeNull();
    rerender(view({ ...signed, orgSenderBlocks: true }));
    const org = within(screen.getByRole("region", { name: "Organization blocked senders" }));
    await userEvent.click(org.getByRole("button", { name: "Load organization list" }));
    const link = await org.findByRole("link", { name: "Open customer portal (new tab)" });
    expect(link.getAttribute("href")).toBe(`https://portal.example.test/approve#request=${read}`);
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    await userEvent.click(org.getByRole("button", { name: "Finish approved request" }));
    expect((await org.findByRole("alert")).textContent).toContain("Approval is not available");
    expect(org.queryByRole("button", { name: "Add organization block…" })).toBeNull();
    approved = true;
    await userEvent.click(org.getByRole("button", { name: "Finish approved request" }));
    await org.findByText("No organization blocks.");

    fireEvent.change(org.getByRole("textbox", { name: "Organization sender address" }), { target: { value: address } });
    await userEvent.click(org.getByRole("button", { name: "Add organization block…" }));
    const dialog = within(org.getByRole("dialog", { name: "Add organization block" }));
    expect(dialog.getByText(address)).toBeDefined();
    await userEvent.click(dialog.getByRole("button", { name: "Confirm with Krotri Account" }));
    await userEvent.click(await screen.findByRole("button", { name: "Continue to Krotri Account" }));
    await userEvent.click(await org.findByRole("button", { name: "Finish approved request" }));
    await org.findByText(block.value);
    const writes = fetchMock.mock.calls.filter(([url, req]) => url === base && req.body !== JSON.stringify({ action: "list" }));
    expect(writes.map(([, req]) => req.body)).toEqual(Array.from({ length: 2 }, () => JSON.stringify({ action: "add", kind: "address", value: address })));
    expect(writes.map(([, req]) => new Headers(req.headers).get("X-KyPost-Step-Up"))).toEqual([null, challenge]);
    for (const [url, req] of fetchMock.mock.calls.filter(([url]) => url.startsWith(base))) {
      expect(url).not.toContain("@");
      const headers = new Headers(req.headers);
      expect(headers.get("X-KyPost-User")).toBe("alice");
      expect(headers.get("X-CSRF-Token")).toBe("testing");
      expect(headers.has("Authorization")).toBe(false);
    }
  });

  it("confirms local add and remove with a derived credential and MFA; retains all 30 UTC buckets including zero", async () => {
    let blocks: unknown[] = [];
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && requestMethod(init) === "GET") return list(blocks);
      if (url === "/api/mfa/status") return Response.json({ totpEnabled: true });
      if (url === "/api/auth/login-params") return Response.json({ salt: "u7snyru7JcrDq3HjvOFtAQ==", iterations: 100_000 });
      if (url === endpoint && init.method === "POST") { blocks = [block]; return Response.json({ block }, { status: 201 }); }
      if (url === `${endpoint}/${block.id}` && init.method === "DELETE") { blocks = []; return Response.json({ removed: true }); }
      throw new Error(`Unexpected ${requestMethod(init)} ${url}`);
    });
    render(view(alice));
    expect(screen.getByRole("tab", { name: "Blocked senders", selected: true })).toBeDefined();
    await screen.findByText("No blocked senders.");
    expect(screen.getByText(/one-message Cloudflare pilot and external IMAP are not affected/)).toBeDefined();
    await userEvent.click(screen.getByText("Discarded mail by day · Last 30 days (UTC)"));
    const table = within(screen.getByRole("table"));
    expect(table.getAllByRole("row")).toHaveLength(31);
    expect(table.getByRole("row", { name: "2026-11-30 0" })).toBeDefined();
    expect(table.getByRole("row", { name: "2026-11-10 3" })).toBeDefined();

    const add = await openAdd();
    expect(add.getByText(address)).toBeDefined();
    expect(add.getByText(/silently discarded.*Existing messages are not changed/)).toBeDefined();
    const code = await add.findByLabelText("Two-factor or recovery code");
    expect(code.getAttribute("spellcheck")).toBe("false");
    fireEvent.change(add.getByLabelText("Account password"), { target: { value: "test password" } });
    expect(add.getByRole<HTMLButtonElement>("button", { name: "Block address" }).disabled).toBe(true);
    fireEvent.change(code, { target: { value: " recovery-one " } });
    await userEvent.click(add.getByRole("button", { name: "Block address" }));
    await screen.findByText("Sender block added.");
    const removeButton = await screen.findByRole("button", { name: `Remove block for ${block.value}` });
    await userEvent.click(removeButton);
    const remove = within(screen.getByRole("dialog", { name: "Remove block" }));
    expect(remove.getByText(/Other blocks or spam controls can still apply/)).toBeDefined();
    fireEvent.change(remove.getByLabelText("Account password"), { target: { value: "test password" } });
    fireEvent.change(await remove.findByLabelText("Two-factor or recovery code"), { target: { value: "012345" } });
    await userEvent.click(remove.getByRole("button", { name: "Remove block" }));
    await screen.findByText("Sender block removed.");
    await screen.findByText("No blocked senders.");
    expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Blocked senders" }));

    const [[addURL, addInit], [removeURL, removeInit]] = mutations();
    expect([addURL, removeURL]).toEqual([endpoint, `${endpoint}/${block.id}`]);
    const added = JSON.parse(String(addInit.body));
    expect(added).toEqual({ kind: "address", value: address, authSecret: expect.stringMatching(/^[a-f0-9]{64}$/), code: "recovery-one" });
    expect(JSON.parse(String(removeInit.body))).toEqual({ authSecret: added.authSecret, code: "012345" });
    for (const [url, init] of fetchMock.mock.calls) {
      expect(url).not.toContain("@");
      expect(init.credentials).toBe("include");
      const headers = new Headers(init.headers);
      expect(headers.get("X-KyPost-User")).toBe("alice");
      if (requestMethod(init) !== "GET") expect(headers.get("X-CSRF-Token")).toBe("testing");
    }
  });

  it("replays the exact KySignOn write with one grant and never asks for a local password", async () => {
    // A detached popup stand-in; assigning href must not navigate the test window.
    const popup = { opener: window, location: { href: "" }, close: vi.fn() };
    vi.spyOn(window, "open").mockImplementation(() => Object.assign(Object.create(null), popup));
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && requestMethod(init) === "GET") return list();
      if (url === oidc) return Response.json({ authorizeUrl: "https://identity.example.test/authorize" });
      if (url === `${oidc}/${challenge}`) return Response.json({ verified: true });
      if (new Headers(init.headers).has("X-KyPost-Step-Up")) return Response.json({ block }, { status: 201 });
      return Response.json({ error: "sso_step_up_required", challenge }, { status: 403 });
    });
    render(view(signed));
    const add = await openAdd();
    expect(add.queryByLabelText("Account password")).toBeNull();
    await userEvent.click(add.getByRole("button", { name: "Confirm with Krotri Account" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Confirm it is you" }));
    expect(confirm.getByText((text) => text.startsWith(`Block address: ${address}.`))).toBeDefined();
    expect(confirm.getByText(/one-message Cloudflare pilot and external IMAP are not affected/)).toBeDefined();
    await userEvent.click(confirm.getByRole("button", { name: "Continue to Krotri Account" }));
    await screen.findByText("Sender block added.");

    const writes = mutations();
    expect(writes.map(([url, req]) => [url, req.method, req.body])).toEqual(Array.from({ length: 2 }, () =>
      [endpoint, "POST", JSON.stringify({ kind: "address", value: address })]));
    expect(writes.map(([, req]) => new Headers(req.headers).get("X-KyPost-Step-Up"))).toEqual([null, challenge]);
    for (const [, req] of fetchMock.mock.calls) expect(new Headers(req.headers).get("X-KyPost-User")).toBe("alice");
  });

  it("drops a pending KySignOn verification and never replays for a new sign-in", async () => {
    let verified: (response: Response) => void = () => { throw new Error("Verification was never requested"); };
    const verify = new Promise<Response>((resolve) => { verified = resolve; });
    const close = vi.fn();
    vi.spyOn(window, "open").mockImplementation(() => Object.assign(Object.create(null), { opener: window, location: { href: "" }, close }));
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && requestMethod(init) === "GET") return new Headers(init.headers).get("X-KyPost-User") === "alice" ? list([block]) : list();
      if (url === oidc) return Response.json({ authorizeUrl: "https://identity.example.test/authorize" });
      if (url === `${oidc}/${challenge}`) return verify;
      return Response.json({ error: "sso_step_up_required", challenge }, { status: 403 });
    });
    const { rerender } = render(view(signed));
    const add = await openAdd();
    await userEvent.click(add.getByRole("button", { name: "Confirm with Krotri Account" }));
    await userEvent.click(await screen.findByRole("button", { name: "Continue to Krotri Account" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url === `${oidc}/${challenge}`)).toBe(true));

    rerender(view(bob));
    await screen.findByText("No blocked senders.");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(close).toHaveBeenCalled();
    await act(async () => { verified(Response.json({ verified: true })); });
    expect(mutations()).toHaveLength(1);
    expect(screen.queryByText(block.value)).toBeNull();
    expect(screen.queryByText("Sender block added.")).toBeNull();
  });

  it("distinguishes unavailable from malformed counts or ids and can reload", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(Response.json({ blocks: [], days: days.slice(1) }))
      .mockResolvedValueOnce(list([{ ...block, id: "../not-an-id" }]))
      .mockImplementation(async () => list());
    const { rerender } = render(view(alice));
    await screen.findByText(/Sender blocks are unavailable/);
    expect(screen.queryByRole("button", { name: "Add block…" })).toBeNull();
    rerender(view(bob));
    await screen.findByRole("alert");
    expect(screen.queryByText("No blocked senders.")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Reload list" }));
    await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: /^Remove block/ })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Reload list" }));
    await screen.findByText("No blocked senders.");
  });

  it("does not report an unverified response as saved or blindly retry it", async () => {
    fetchMock.mockImplementation(async (_url, init) => requestMethod(init) === "GET" ? list() : Response.json({ block: { ...block, value: "wrong@example.test" } }, { status: 201 }));
    render(view(signed));
    const add = await openAdd();
    await userEvent.click(add.getByRole("button", { name: "Confirm with Krotri Account" }));
    expect((await add.findByRole("alert")).textContent).toContain("Could not verify whether the change was saved");
    expect(add.queryByRole("button", { name: "Confirm with Krotri Account" })).toBeNull();
    await userEvent.click(add.getByRole("button", { name: "Close" }));
    await screen.findByText("No blocked senders.");
    expect(mutations()).toHaveLength(1);
    expect(screen.queryByText("Sender block added.")).toBeNull();
  });
});
