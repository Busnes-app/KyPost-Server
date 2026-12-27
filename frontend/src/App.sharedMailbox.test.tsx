// A member of a shared mailbox reads it and writes from their own. The stub answers as
// the server's routes do: four reads carry the shared mailbox, anything else asked with it
// is refused, mostly as "mailbox not found", which sends the app back to the primary.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { App } from "./App";

vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession: () => {},
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  accountAddress: () => "me@example.com"
}));

const TEAM = "mbx-11111111-2222-4333-8444-555555555555";
const primary = { id: "u1", kind: "primary", addresses: [{ address: "me@example.com", kind: "primary" }] };
const team = { id: TEAM, kind: "shared", shared: true, canReport: false, addresses: [{ address: "team@example.com", kind: "primary" }] };
const memberReads = /^\/api\/(inbox(\/folders)?|mail\/(body|pgp-payload))(\?|$)/;

type Call = { url: string; method: string; mailbox: string | null; body: string };
let calls: Call[] = [];
let mailboxList: Promise<unknown>;

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const refused = () => calls.filter((c) => c.mailbox && !(c.method === "GET" && memberReads.test(c.url)));

beforeEach(() => {
  calls = [];
  mailboxList = Promise.resolve({ mailboxes: [primary, team] });
  window.sessionStorage.setItem("kypost-mailbox:u1", TEAM);
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const mailbox = ((init.headers ?? {}) as Record<string, string>)["X-KyPost-Mailbox"] ?? null;
    const call = { url, method: init.method ?? "GET", mailbox, body: typeof init.body === "string" ? init.body : "" };
    calls.push(call);
    if (mailbox && !(call.method === "GET" && memberReads.test(url))) {
      return url === "/api/inbox/actions" ? json(403, { error: "report_denied" }) : json(404, { error: "mailbox not found" });
    }
    if (url === "/api/auth/me") return json(200, { authenticated: true, userId: "u1", username: "gwen", role: "user" });
    if (url === "/api/mailboxes") return json(200, await mailboxList);
    if (url === "/api/settings/mail") return json(200, { conversations: true });
    if (url.startsWith("/api/inbox/folders")) return json(200, { folders: [{ path: mailbox ? "TeamOnly" : "MineOnly" }] });
    if (url.startsWith("/api/inbox?")) {
      const subject = mailbox ? "Team inbox" : "Primary inbox";
      return json(200, { tabs: ["Primary"], byTab: { Primary: [{ messageId: subject, sender: "Ann <ann@b.test>", sentTo: mailbox ? "team@example.com" : "me@example.com", subject, status: "unread", atUtc: "2026-10-01T10:00:00Z", pgpEncrypted: mailbox !== null }] } });
    }
    if (url.startsWith("/api/mail/body?")) return json(200, { body: "", bodyMode: "plain", pgpEncrypted: true });
    if (url.startsWith("/api/scheduled")) return json(200, { scheduled: [] });
    if (url === "/api/mail/send-delay") return json(200, { seconds: 0 });
    if (url.startsWith("/api/contacts/search?")) return json(200, { contacts: [] });
    return json(200, {});
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.sessionStorage.clear(); });

const renderApp = (at = "/read") => render(<MemoryRouter initialEntries={[at]}><App /></MemoryRouter>);
const switcher = () => screen.findByRole<HTMLSelectElement>("combobox", { name: "Your mailboxes" }, { timeout: 5000 });

/** The shared mailbox is still open and nothing was asked that only its owner may ask. */
async function stillThere() {
  await new Promise((resolve) => setTimeout(resolve, 50));
  expect((await switcher()).value).toBe(TEAM);
  expect(screen.queryByText(/no longer available/)).toBeNull();
  expect(refused()).toEqual([]);
}

describe("a member in a shared mailbox", () => {
  it("lists and opens mail, and is offered none of the owner's actions", async () => {
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByText("Team inbox", {}, { timeout: 5000 }));
    const reader = within(await screen.findByRole("dialog", { name: "Team inbox" }));
    await waitFor(() => expect(calls.some((c) => c.url.startsWith("/api/mail/body?") && c.mailbox === TEAM)).toBe(true));
    await stillThere();
    for (const name of ["Delete", "Archive", "Snooze", "Flag…", "Mark as Read", "Mark as Spam"]) {
      expect(reader.queryByRole("button", { name, hidden: true }), name).toBeNull();
    }
    for (const name of ["Reply", "Print"]) expect(reader.getByRole("button", { name, hidden: true }), name).toBeTruthy();
    expect(reader.queryByPlaceholderText("Add keyword")).toBeNull();
    expect(screen.queryByRole("searchbox", { name: "Search mail" })).toBeNull();
    expect(screen.queryByRole("button", { name: "New folder under Inbox" })).toBeNull();

    await user.click(screen.getByRole("checkbox", { name: "Select email Team inbox" }));
    const bar = within(screen.getByRole("toolbar", { name: "Selected messages" }));
    expect(bar.getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["Print", "Clear selection"]);
    expect(screen.getByText("Ann", { selector: "bdi" }).closest("tr")?.getAttribute("draggable")).toBe("false");
    await stillThere();
  });

  it("asks nothing of the owner's while the mailbox list is still loading", async () => {
    let arrive: (list: unknown) => void = () => {};
    mailboxList = new Promise((resolve) => { arrive = resolve; });
    renderApp();
    await screen.findByText("Team inbox", {}, { timeout: 5000 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(refused()).toEqual([]);
    arrive({ mailboxes: [primary, team] });
    await stillThere();
  });

  it("answers and writes from their own mailbox", async () => {
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByText("Team inbox", {}, { timeout: 5000 }));
    const reader = within(await screen.findByRole("dialog", { name: "Team inbox" }));
    await user.click(reader.getByRole("button", { name: "Reply" }));
    expect((await screen.findByRole<HTMLSelectElement>("combobox", { name: "From" })).value).toBe("me@example.com");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/mail/send")).toHaveLength(1));
    const send = calls.find((c) => c.url === "/api/mail/send");
    expect(send?.mailbox).toBeNull();
    expect(JSON.parse(send?.body ?? "{}")).toMatchObject({ from: "me@example.com", subject: "Re: Team inbox" });
    await stillThere();
  });

  it.each(["Snoozed", "Drafts"])("only reads in a folder named %s", async (folder) => {
    const user = userEvent.setup();
    vi.stubGlobal("matchMedia", (query: string) => ({ matches: query.includes("coarse"), addEventListener() {}, removeEventListener() {} }));
    renderApp(`/read?mailbox=${folder}&box=${TEAM}`);
    await user.click(await screen.findByText("Team inbox", {}, { timeout: 5000 }));
    expect(await screen.findByRole("dialog", { name: "Team inbox" })).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: "New message" })).toBeNull();
    // Shown wherever a swipe deletes or archives.
    expect(screen.queryByText("Haptics")).toBeNull();
    await stillThere();
  });

  it("writes from their own mailbox too when compose opened before the list arrived", async () => {
    let arrive: (list: unknown) => void = () => {};
    mailboxList = new Promise((resolve) => { arrive = resolve; });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: "New email" }, { timeout: 5000 }));
    arrive({ mailboxes: [primary, team] });
    await waitFor(() => expect(screen.getByRole<HTMLSelectElement>("combobox", { name: "From" }).value).toBe("me@example.com"));
    await user.type(screen.getByLabelText("To recipients"), "x@y.test{Enter}");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/mail/send")).toHaveLength(1));
    expect(calls.find((c) => c.url === "/api/mail/send")?.mailbox).toBeNull();
    await stillThere();
  });

  it("chooses one of their own addresses for a reply begun before the list arrived", async () => {
    let arrive: (list: unknown) => void = () => {};
    mailboxList = new Promise((resolve) => { arrive = resolve; });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByText("Team inbox", {}, { timeout: 5000 }));
    await user.click(within(await screen.findByRole("dialog", { name: "Team inbox" })).getByRole("button", { name: "Reply" }));
    await screen.findByLabelText("To recipients");
    arrive({ mailboxes: [primary, team] });
    const from = await screen.findByRole<HTMLSelectElement>("combobox", { name: "From" });
    await waitFor(() => expect(within(from).getByRole("option", { name: "me@example.com" })).toBeTruthy());
    expect(from.value).toBe("");
    expect(within(from).queryByRole("option", { name: "team@example.com" })).toBeNull();
    await user.selectOptions(from, "me@example.com");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/mail/send")).toHaveLength(1));
    const send = calls.find((c) => c.url === "/api/mail/send");
    expect(send?.mailbox).toBeNull();
    expect(JSON.parse(send?.body ?? "{}")).toMatchObject({ from: "me@example.com" });
    await stillThere();
  });

  it("sees their own scheduled mail, and no rule run", async () => {
    renderApp("/scheduled");
    expect(await screen.findByText("Nothing is scheduled.", {}, { timeout: 5000 })).toBeTruthy();
    await stillThere();
    cleanup();
    renderApp("/settings/mail?tab=rules");
    expect(await screen.findByText(/only its owner can run rules there/, {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run rules now" })).toBeNull();
    await stillThere();
  });

  it("offers the owner's actions in a mailbox of one's own", async () => {
    mailboxList = Promise.resolve({ mailboxes: [primary, { ...team, kind: "extra" }] });
    window.sessionStorage.clear();
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByText("Primary inbox", {}, { timeout: 5000 }));
    const reader = within(await screen.findByRole("dialog", { name: "Primary inbox" }));
    for (const name of ["Delete", "Archive", "Snooze", "Flag…"]) expect(reader.getByRole("button", { name, hidden: true }), name).toBeTruthy();
    for (const asked of ["/api/mail/flags", "/api/inbox/conversations", "/api/inbox/actions"]) {
      await waitFor(() => expect(calls.some((c) => c.url.startsWith(asked)), asked).toBe(true));
    }
    expect(screen.getByRole("searchbox", { name: "Search mail" })).toBeTruthy();
  });
});
