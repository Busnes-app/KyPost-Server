import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { AuthContext, type AuthState } from "../../auth";
import { domainChange, readDomainAddresses } from "../../api/nativeMail";
import { MailPanel } from "../../pages/settings/MailPanel";
import { OwnDomainAddresses } from "./OwnDomainAddresses";

const info = { address: "info@acme.example", mailbox: "alice-id", kind: "alias", state: "active", generation: 1 };
const old = { address: "old@acme.example", mailbox: "alice-id", kind: "alias", state: "reserved", generation: 2 };
const list = { domains: ["acme.example", "acme.test"], mailboxes: [
  { mailbox: "alice-id", kind: "primary", name: "alice", address: "alice@mail.example", addresses: [info, old] },
  { mailbox: "bob-id", kind: "primary", name: "bob", address: "bob@mail.example", addresses: [] },
] };
let listed: () => Response;
let changed: () => Response;
const fetchMock = vi.fn<typeof fetch>();
const confirmMock = vi.fn<(text?: string) => boolean>();
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const writes = () => fetchMock.mock.calls.filter(([, init]) => init?.method && init.method !== "GET");
const lists = () => fetchMock.mock.calls.filter(([url, init]) => url === "/api/domain-addresses" && (init?.method ?? "GET") === "GET");
const button = (name: string) => screen.getByRole<HTMLButtonElement>("button", { name });
const holder: AuthState = { authenticated: true, userId: "alice-id", username: "alice", role: "user", nativeOnly: true, ssoSession: true };

async function open(auth = holder) {
  render(<AuthContext.Provider value={auth}><OwnDomainAddresses /></AuthContext.Provider>);
  await screen.findByText("info@acme.example");
}

beforeEach(() => {
  domainChange.unsettled = false; // as after a reload
  listed = () => json(list);
  changed = () => json({ ...info, address: "sales@acme.test", mailbox: "bob-id" });
  fetchMock.mockImplementation(async (url, init) => {
    if (url !== "/api/domain-addresses" && !init?.method) return json({ salt: "c2FsdHNhbHRzYWx0c2FsdA==", iterations: 600_000 });
    return (init?.method ?? "GET") === "GET" ? listed() : changed();
  });
  vi.stubGlobal("fetch", fetchMock);
  confirmMock.mockReturnValue(true);
  vi.stubGlobal("confirm", confirmMock);
  document.cookie = "csrf_token=test-csrf";
});
afterEach(() => { cleanup(); vi.resetAllMocks(); vi.unstubAllGlobals(); document.cookie = "csrf_token=; Max-Age=0"; });

it("reads only a consistent list", () => {
  expect(readDomainAddresses(list).mailboxes[0]).toEqual({ mailbox: "alice-id", name: "alice", address: "alice@mail.example", addresses: [info, old] });
  const box = list.mailboxes[0]!;
  const having = (a: object) => ({ ...list, mailboxes: [{ ...box, addresses: [a] }] });
  for (const bad of [null, {}, { ...list, domains: "acme.example" }, { ...list, mailboxes: {} },
    { ...list, mailboxes: [{ ...box, mailbox: "" }] }, { ...list, mailboxes: [{ ...box, name: 7 }] }, { ...list, mailboxes: [{ ...box, addresses: {} }] },
    having({ ...info, mailbox: "bob-id" }), having({ ...info, kind: "primary" }), having({ ...info, address: "info@other.example" }),
    { ...list, mailboxes: [{ ...box, addresses: [info, info] }] }]) {
    expect(() => readDomainAddresses(bad)).toThrow();
  }
});

it("states the first week's limit and promises no review", async () => {
  await open();
  expect(screen.getByRole("note").textContent).toMatch(/first 7 days after a domain can send, all its members together reach at most 200 recipients outside \S+ a day/);
  expect(document.body.textContent).not.toMatch(/review|approv/i);
});

it("adds an address after a confirmation that names it", async () => {
  await open();
  const add = button("Add address");
  expect(add.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("Name before the @"), { target: { value: "sales@other.example" } });
  expect(add.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("Name before the @"), { target: { value: " Sales " } });
  fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "acme.test" } });
  fireEvent.change(screen.getByLabelText("Mailbox"), { target: { value: "bob-id" } });
  confirmMock.mockReturnValueOnce(false);
  fireEvent.click(add);
  expect(writes()).toHaveLength(0);
  fireEvent.click(add);
  await screen.findByText("sales@acme.test belongs to bob (bob@mail.example) now.");
  expect(confirmMock.mock.lastCall?.[0]).toContain("Give sales@acme.test to bob (bob@mail.example)?");
  expect(writes()).toHaveLength(1);
  expect(writes()[0]?.[0]).toBe("/api/domain-addresses");
  expect(writes()[0]?.[1]?.body).toBe(JSON.stringify({ mailbox: "bob-id", address: "sales@acme.test" }));
  expect(lists()).toHaveLength(2);
  expect(screen.getByLabelText<HTMLInputElement>("Name before the @").value).toBe("");
});

it("releases an address, and uses a released one again for the chosen mailbox", async () => {
  await open();
  changed = () => json({ ...info, state: "reserved", generation: 2 });
  fireEvent.click(button("Release info@acme.example"));
  await screen.findByText("info@acme.example is released. Mail to it is refused.");
  expect(writes()[0]?.[0]).toBe("/api/domain-addresses/info%40acme.example/release");
  expect(writes()[0]?.[1]?.method).toBe("POST");
  expect(writes()[0]?.[1]?.body).toBe(JSON.stringify({ mailbox: "alice-id", generation: 1 }));

  changed = () => json({ ...old, mailbox: "bob-id", state: "active", generation: 3, warning: "routes pending" });
  fireEvent.change(screen.getByLabelText("Mailbox for old@acme.example"), { target: { value: "bob-id" } });
  fireEvent.click(button("Use old@acme.example again"));
  await screen.findByText("Saved with a warning: routes pending");
  expect(writes()[1]?.[0]).toBe("/api/domain-addresses/old%40acme.example/reassign");
  expect(writes()[1]?.[1]?.body).toBe(JSON.stringify({ mailbox: "bob-id" }));
});

it("asks for the password where the session has one, and forgets it", async () => {
  await open({ ...holder, ssoSession: false });
  expect(button("Release info@acme.example").disabled).toBe(true);
  const field = () => screen.getByLabelText<HTMLInputElement>("Account password (confirms each change)");
  fireEvent.change(field(), { target: { value: "account-secret" } });
  changed = () => json({ ...info, state: "reserved" });
  fireEvent.click(button("Release info@acme.example"));
  await screen.findByText(/is released/);
  expect(writes()[0]?.[1]?.body).toMatch(/^\{"mailbox":"alice-id","generation":1,"authSecret":"[^"]{20,}"\}$/);
  expect(field().value).toBe("");

  fireEvent.change(field(), { target: { value: "account-secret" } });
  confirmMock.mockReturnValueOnce(false);
  fireEvent.click(button("Release info@acme.example"));
  expect(field().value).toBe("");
  expect(writes()).toHaveLength(1);
});

it("keeps the buttons away when a change may have happened, and says why one was refused", async () => {
  await open();
  changed = () => new Response("this address is not available", { status: 409 });
  fireEvent.click(button("Release info@acme.example"));
  expect((await screen.findByRole("alert")).textContent).toContain("this address is not available");
  await screen.findByText("info@acme.example"); // a refusal brings the list back

  changed = () => json({ error: "sso_step_up_required", challenge: "c1" }, 403);
  fireEvent.click(button("Release info@acme.example"));
  fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
  await screen.findByText("confirmation cancelled");
  expect(button("Release info@acme.example").disabled).toBe(false); // nothing was changed

  changed = () => { throw new TypeError("network connection lost"); };
  fireEvent.click(button("Release info@acme.example"));
  await screen.findByText("Reload this page before you make changes.");
  expect(screen.queryByRole("button")).toBeNull();
  cleanup();

  // Leaving the tab and coming back is not a reload.
  const read = lists().length;
  render(<AuthContext.Provider value={holder}><OwnDomainAddresses /></AuthContext.Provider>);
  await screen.findByText("Reload this page before you make changes.");
  expect(lists()).toHaveLength(read);
  cleanup();

  for (const status of [408, 500, 502, 503, 504]) {
    domainChange.unsettled = false;
    await open();
    changed = () => new Response("no answer", { status });
    fireEvent.click(button("Release info@acme.example"));
    await screen.findByText("Reload this page before you make changes.");
    expect(screen.queryByRole("button")).toBeNull();
    cleanup();
  }

  domainChange.unsettled = false;
  await open();
  changed = () => json({ ...info, mailbox: "alice-id", state: "active" }); // released, says the page; not so, says the answer
  fireEvent.click(button("Release info@acme.example"));
  expect((await screen.findByRole("alert")).textContent).toContain("does not match");
  expect(screen.queryByRole("button")).toBeNull();
  cleanup();

  domainChange.unsettled = false;
  await open();
  changed = () => json({ ...old, state: "active", generation: 3 }); // alice's still, where bob was asked for
  fireEvent.change(screen.getByLabelText("Mailbox for old@acme.example"), { target: { value: "bob-id" } });
  fireEvent.click(button("Use old@acme.example again"));
  expect((await screen.findByRole("alert")).textContent).toContain("does not match");
  cleanup();

  for (const answer of [{ ...info, state: "reserved", mailbox: "bob-id" }, { ...info, state: "reserved", kind: "primary" }]) {
    domainChange.unsettled = false;
    await open();
    changed = () => json(answer);
    fireEvent.click(button("Release info@acme.example"));
    expect((await screen.findByRole("alert")).textContent).toContain("does not match");
    cleanup();
  }
  domainChange.unsettled = false;
  await open();
  changed = () => json(old); // used again, says the page; still released, says the answer
  fireEvent.click(button("Use old@acme.example again"));
  expect((await screen.findByRole("alert")).textContent).toContain("does not match");
  cleanup();

  domainChange.unsettled = false;
  await open();
  changed = () => json({ ...info, state: "reserved" });
  listed = () => new Response("down", { status: 503 });
  fireEvent.click(button("Release info@acme.example"));
  expect((await screen.findByRole("alert")).textContent).toContain("Saved. Reload");
  expect(screen.queryByRole("button")).toBeNull();
});

it("keeps a page that was left while a change was under way locked, until its result is known", async () => {
  await open();
  let settle = (_: Response) => {};
  const usual = fetchMock.getMockImplementation()!;
  fetchMock.mockImplementation((url, init) => init?.method === "POST" ? new Promise<Response>((resolve) => { settle = resolve; }) : usual(url, init));
  fireEvent.click(button("Release info@acme.example"));
  await waitFor(() => expect(writes()).toHaveLength(1));
  cleanup();
  const reopen = () => render(<AuthContext.Provider value={holder}><OwnDomainAddresses /></AuthContext.Provider>);
  reopen();
  await screen.findByText("Reload this page before you make changes.");
  cleanup();
  settle(json({ ...info, state: "reserved" }));
  await waitFor(() => expect(domainChange.unsettled).toBe(false));
  await open();
});

it("keeps the list after a refusal when it can't be read again, unless that is refused", async () => {
  await open();
  changed = () => { listed = () => new Response("down", { status: 503 }); return new Response("this address is not available", { status: 409 }); };
  fireEvent.click(button("Release info@acme.example"));
  await screen.findByRole("alert");
  await waitFor(() => expect(button("Release info@acme.example").disabled).toBe(false));
  changed = () => { listed = () => json({ error: "account_holder_only" }, 403); return json({ error: "account_holder_only" }, 403); };
  fireEvent.click(button("Release info@acme.example"));
  await waitFor(() => expect(screen.queryByRole("button")).toBeNull());
  expect(screen.getByRole("alert").textContent).toContain("Only your organisation's account holder");
});

it("shows hidden characters of a mailbox name in the confirmation", async () => {
  listed = () => json({ ...list, mailboxes: [{ ...list.mailboxes[0], name: "ali\u202Ece\n" }] });
  await open();
  confirmMock.mockReturnValueOnce(false);
  fireEvent.click(button("Release info@acme.example"));
  expect(confirmMock.mock.lastCall?.[0]).toContain("the mailbox of ali[U+202E]ce[U+000A] (alice@mail.example).");
});

it("explains an organisation without a domain, and a holder who is no longer one", async () => {
  listed = () => json({ domains: [], mailboxes: [] });
  render(<AuthContext.Provider value={holder}><OwnDomainAddresses /></AuthContext.Provider>);
  await screen.findByText(/has no mail domain of its own/);
  expect(screen.queryByRole("button")).toBeNull();
  cleanup();
  listed = () => json({ error: "account_holder_only" }, 403);
  render(<AuthContext.Provider value={holder}><OwnDomainAddresses /></AuthContext.Provider>);
  expect((await screen.findByRole("alert")).textContent).toContain("Only your organisation's account holder");
});

it("is a tab of the account holder's only, and nobody self-hosted is asked for it", async () => {
  const panel = (auth: AuthState) => render(<AuthContext.Provider value={auth}><MemoryRouter initialEntries={["/settings/mail?tab=own-domains"]}><MailPanel /></MemoryRouter></AuthContext.Provider>);
  panel(holder);
  await screen.findByRole("tab", { name: "Own domain addresses", selected: true });
  await screen.findByText("info@acme.example");
  cleanup();

  fetchMock.mockClear();
  listed = () => json({ error: "account_holder_only" }, 403);
  panel(holder);
  await waitFor(() => expect(lists()).toHaveLength(1));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(screen.queryByRole("tab", { name: "Own domain addresses" })).toBeNull();
  cleanup();

  fetchMock.mockClear();
  listed = () => json(list);
  panel({ ...holder, nativeOnly: undefined });
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(lists()).toHaveLength(0);
  expect(screen.queryByRole("tab", { name: "Own domain addresses" })).toBeNull();
});
