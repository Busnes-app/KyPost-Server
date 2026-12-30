// Out-of-order responses: each test holds a request open, lets a newer one
// finish, then releases the old one and checks it changed nothing.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useNavigate } from "react-router";

const getJSON = vi.fn();
const postJSON = vi.fn();

vi.mock("../api/client", () => ({
  apiURL: (path: string) => path,
  getJSON: (url: string, headers?: unknown, signal?: AbortSignal) => signal ? getJSON(url, headers, signal) : getJSON(url),
  selectedMailboxId: () => "",
  postJSON: (url: string, body: unknown) => postJSON(url, body),
  downloadFile: vi.fn(),
  toErrorMessage: (e: unknown, fallback: string) => e instanceof Error ? e.message : fallback
}));

vi.mock("../api/pgp", () => ({ getPGPMessagePayload: vi.fn() }));
vi.mock("../lib/pgpClient", () => ({ decryptMessage: vi.fn(), verifySignedMessage: vi.fn() }));
vi.mock("../lib/pgpSession", () => ({
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));
vi.mock("../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: () => null }));

import { ReadPage } from "./ReadPage";
import { PRINT_MAIL_RULES } from "./read/EmailBodyFrame";

afterEach(cleanup);

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

const base = { sender: "s@example.com", body: "body", status: "read", atUtc: "2026-08-11T10:00:00Z" };
const msgA = { ...base, messageId: "1", subject: "Message A", hasAttachments: true };
const msgB = { ...base, messageId: "2", subject: "Message B", hasAttachments: true, keywords: ["alpha", "beta"] };

let routes: Record<string, (url: string) => Promise<unknown>>;

beforeEach(() => {
  vi.clearAllMocks();
  routes = {};
  getJSON.mockImplementation((url: string) => {
    const hit = Object.keys(routes).find((prefix) => url.startsWith(prefix));
    if (hit) return routes[hit](url);
    if (url.startsWith("/api/inbox")) return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [msgA, msgB] } });
    if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
    return Promise.resolve({});
  });
  postJSON.mockResolvedValue({ ok: true, failed: [] });
});

function GoToArchive() {
  const navigate = useNavigate();
  return <button onClick={() => navigate("/read?mailbox=Archive")}>Go to Archive</button>;
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/read"]}>
      <GoToArchive />
      <ReadPage />
    </MemoryRouter>
  );
}

describe("ReadPage request ordering", () => {
  it("drops a late attachment list for a message that is no longer open", async () => {
    const slowA = deferred<unknown>();
    routes["/api/mail/attachments"] = (url) =>
      url.includes("messageId=1")
        ? slowA.promise
        : Promise.resolve({ ok: true, attachments: [{ index: 0, name: "b.pdf", size: 1 }] });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByText("Message A"));
    await user.click(screen.getByRole("button", { name: "Close" }));
    await user.click(screen.getByText("Message B"));
    await screen.findByText(/b\.pdf/);

    await act(async () => slowA.resolve({ ok: true, attachments: [{ index: 3, name: "a-secret.pdf", size: 1 }] }));
    expect(screen.queryByText(/a-secret\.pdf/)).toBeNull();
    expect(screen.getByText(/b\.pdf/)).toBeTruthy();
  });

  it("ignores an older search response and one that lands after Clear", async () => {
    const pending: Record<string, ReturnType<typeof deferred<unknown>>> = {};
    routes["/api/mail/search"] = (url) => {
      const q = new URL(url, "http://x").searchParams.get("q") ?? "";
      pending[q] = deferred<unknown>();
      return pending[q].promise;
    };
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Message A");
    const input = screen.getByRole("searchbox", { name: "Search mail" });

    await user.type(input, "old{Enter}");
    await user.clear(input);
    await user.type(input, "new{Enter}");
    await act(async () => pending.new.resolve({ results: [msgB] }));
    await act(async () => pending.old.resolve({ results: [msgA, msgB] }));
    expect(screen.getByText("Found 1 result")).toBeTruthy();

    await user.clear(input);
    await user.type(input, "late{Enter}");
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    await act(async () => pending.late.resolve({ results: [msgA] }));
    expect(screen.queryByText(/^Found/)).toBeNull();
  });

  it("drops a search response for the folder the user left", async () => {
    const inboxSearch = deferred<unknown>();
    routes["/api/mail/search"] = () => inboxSearch.promise;
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Message A");

    await user.type(screen.getByRole("searchbox", { name: "Search mail" }), "q{Enter}");
    await user.click(screen.getByRole("button", { name: "Go to Archive" }));
    await waitFor(() => expect(getJSON).toHaveBeenCalledWith(expect.stringMatching(/^\/api\/inbox.*Archive/)));
    await act(async () => inboxSearch.resolve({ results: [msgA] }));

    expect(screen.queryByText(/^Found/)).toBeNull();
  });

  it("leaves a search, its results and its point with the folder", async () => {
    routes["/api/mail/search"] = async () => ({ results: [{ ...msgA, subject: "Inbox result" }], continue: "point" });
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Message A");
    const input = screen.getByRole<HTMLInputElement>("searchbox", { name: "Search mail" });

    await user.type(input, "q{Enter}");
    await screen.findByText("Inbox result");
    await user.click(screen.getByRole("button", { name: "Go to Archive" }));
    await waitFor(() => expect(screen.queryByText("Inbox result")).toBeNull());
    expect(screen.queryByText(/^Found/)).toBeNull();
    expect(input.value).toBe("");

    await user.type(input, "q{Enter}");
    await screen.findByText("Inbox result");
    const last = getJSON.mock.calls.map(([url]) => String(url)).filter((url) => url.startsWith("/api/mail/search")).pop();
    expect(last).toContain("mailbox=Archive");
    expect(last).not.toContain("continue=");
  });

  it("does not restore old rows or reload the old folder after navigation", async () => {
    const deleting = deferred<unknown>();
    postJSON.mockReturnValue(deleting.promise);
    routes["/api/inbox?"] = async (url) => ({
      tabs: ["Primary"],
      byTab: { Primary: [url.includes("mailbox=Archive") ? msgB : msgA] }
    });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("checkbox", { name: "Select email Message A" }));
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.queryByText("Message A")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Go to Archive" }));
    await screen.findByText("Message B");
    const requests = getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/inbox?")).length;

    await act(async () => deleting.resolve({ ok: false, failed: [{ messageId: "1", error: "refused" }] }));
    expect(screen.queryByText("Message A")).toBeNull();
    expect(screen.getByText("Message B")).toBeTruthy();
    expect(screen.queryByRole("toolbar", { name: "Selected messages" })).toBeNull();
    expect(getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/inbox?"))).toHaveLength(requests);
  });

  it("does not hide a matching UID in the next folder after a swipe", async () => {
    const deleting = deferred<unknown>();
    postJSON.mockReturnValue(deleting.promise);
    routes["/api/inbox?"] = async (url) => ({
      tabs: ["Primary"],
      byTab: { Primary: [url.includes("mailbox=Archive") ? { ...msgA, subject: "Different message, same UID" } : msgA] }
    });
    const matchMedia = window.matchMedia.bind(window);
    const media = vi.spyOn(window, "matchMedia").mockImplementation((query) => ({ ...matchMedia(query), matches: query === "(pointer: coarse)" }));
    try {
      renderPage();
      const row = (await screen.findByRole("checkbox", { name: "Select email Message A" })).closest("tr");
      if (!row) throw new Error("Missing inbox row");
      vi.useFakeTimers();
      fireEvent.touchStart(row, { touches: [{ clientX: 0, clientY: 0 }] });
      fireEvent.touchMove(row, { touches: [{ clientX: 300, clientY: 0 }] });
      fireEvent.touchEnd(row);
      expect(postJSON).toHaveBeenCalledWith("/api/inbox/actions", expect.objectContaining({ action: "delete", messageIds: ["1"] }));

      await act(async () => fireEvent.click(screen.getByRole("button", { name: "Go to Archive" })));
      await act(async () => vi.advanceTimersByTimeAsync(180));
      expect(screen.getByText("Different message, same UID")).toBeTruthy();
      await act(async () => deleting.resolve({ ok: true, failed: [] }));
    } finally {
      vi.useRealTimers();
      media.mockRestore();
    }
  });

  describe("Enter while the search-as-you-type timer runs", () => {
    const answers: Record<string, unknown> = {
      old: { results: [{ ...msgA, subject: "Old result" }] },
      older: { results: [{ ...msgB, subject: "Older result" }] }
    };
    const query = (url: string) => new URL(url, "http://x").searchParams.get("q") ?? "";
    const searches = () => getJSON.mock.calls.map(([url]) => String(url)).filter((url) => url.startsWith("/api/mail/search")).map(query);
    const field = () => screen.getByRole("searchbox", { name: "Search mail" });
    const type = (value: string) => act(async () => { fireEvent.change(field(), { target: { value } }); });
    const enter = () => act(async () => { fireEvent.keyDown(field(), { key: "Enter" }); });
    const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

    beforeEach(async () => {
      routes["/api/mail/search"] = async (url) => answers[query(url)];
      renderPage();
      await screen.findByText("Message A");
      vi.useFakeTimers();
    });
    afterEach(() => { vi.useRealTimers(); });

    it("searches once for one Enter", async () => {
      await type("old");
      await enter();
      await wait(1000);
      expect(searches()).toEqual(["old"]);
      expect(screen.getByText("Old result")).toBeTruthy();
    });

    it("does not bring back a result deleted right after Enter", async () => {
      postJSON.mockReturnValue(deferred<unknown>().promise);
      await type("old");
      await enter();
      await act(async () => { fireEvent.click(screen.getByText("Old result")); });
      await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Delete" })); });
      expect(postJSON).toHaveBeenCalledWith("/api/inbox/actions", expect.objectContaining({ action: "delete", messageIds: ["1"] }));
      await wait(1000);
      expect(screen.queryByText("Old result")).toBeNull();
    });

    it("still searches for what is typed on after Enter", async () => {
      await type("old");
      await enter();
      await type("older");
      await wait(299);
      expect(searches()).toEqual(["old"]);
      await wait(1);
      expect(searches()).toEqual(["old", "older"]);
      expect(screen.getByText("Older result")).toBeTruthy();
      expect(screen.queryByText("Old result")).toBeNull();
    });

    it("ends the request of a search that a newer one or an empty field replaces", async () => {
      routes["/api/mail/search"] = () => deferred<unknown>().promise;
      const signals = () => getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/mail/search")).map((call) => (call[2] as AbortSignal).aborted);
      await type("old");
      await enter();
      expect(signals()).toEqual([false]);
      await type("older");
      await wait(300);
      expect(signals()).toEqual([true, false]);
      await type("");
      await wait(300);
      expect(signals()).toEqual([true, true]);
    });

    it("says that a search has no answer yet, not that nothing was found", async () => {
      const busy = "too many searches are running; try again shortly";
      const nothingFound = () => screen.queryByText(/^Found|^No emails match/);
      routes["/api/mail/search"] = async (url) => {
        if (query(url) === "older") throw new Error(busy);
        return answers[query(url)] ?? { results: [] };
      };
      await type("old");
      await enter();
      await type("older");
      await enter();
      expect(screen.getByRole("alert").textContent).toContain(busy);
      expect(nothingFound()).toBeNull();
      expect(screen.queryByText("Old result")).toBeNull();

      const again = deferred<unknown>();
      routes["/api/mail/search"] = () => again.promise;
      await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Search again" })); });
      expect(nothingFound()).toBeNull();
      await act(async () => again.resolve(answers.older));
      expect(searches()).toEqual(["old", "older", "older"]);
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.getByText("Older result")).toBeTruthy();
    });

    it("goes on where the last search stopped, and adds what it finds", async () => {
      const urls = () => getJSON.mock.calls.map(([url]) => String(url)).filter((url) => url.startsWith("/api/mail/search"));
      const again = () => act(async () => { fireEvent.click(screen.getByRole("button", { name: "Search again" })); });
      const point = (url: string) => new URL(url, "http://x").searchParams.get("continue");
      const mail = (id: string, subject: string, day: string) => ({ ...msgA, messageId: id, subject, atUtc: `2026-01-${day}T00:00:00Z` });
      const subjects = () => screen.getAllByText(/^Hit /).map((node) => node.textContent);
      const runs: Record<string, unknown> = {
        "": { results: [mail("1", "Hit one", "09"), mail("2", "Hit two", "08")], incomplete: true, lost: ["8"], continue: "p 1" },
        "p 1": { results: [mail("3", "Hit three", "07"), mail("4", "Hit new", "10"), mail("2", "Hit two, changed", "08")], continued: true, gone: ["1"], lost: ["8", "9"], tooLarge: ["10"], continue: "p2" },
        p2: { results: [mail("5", "Hit five", "01")], continued: true, gone: ["9"] }
      };
      let failing = false;
      routes["/api/mail/search"] = async (url) => {
        if (failing) throw new Error("busy");
        return runs[point(url) ?? ""];
      };
      await type("old");
      await enter();
      expect(subjects()).toEqual(["Hit one", "Hit two"]);
      await again();
      expect(subjects()).toEqual(["Hit new", "Hit two, changed", "Hit three"]);
      expect(screen.getByText(/The text of 2 messages was lost/)).toBeTruthy();
      expect(screen.getByText(/The text of 1 message is too large to be searched/)).toBeTruthy();

      // A run that fails takes nothing away, and is repeated from the same place.
      failing = true;
      await again();
      expect(screen.getByRole("alert").textContent).toContain("busy");
      expect(subjects()).toHaveLength(3);
      failing = false;
      await again();
      expect(screen.queryByRole("alert")).toBeNull();
      expect(subjects()).toEqual(["Hit new", "Hit two, changed", "Hit three", "Hit five"]);
      expect(screen.getByText(/The text of 1 message was lost/)).toBeTruthy();
      expect(screen.queryByRole("button", { name: "Search again" })).toBeNull();
      expect(urls().map(point)).toEqual([null, "p 1", "p2", "p2"]);

      // Enter begins anew.
      await enter();
      expect(subjects()).toEqual(["Hit one", "Hit two"]);
      expect(point(urls()[4])).toBeNull();
    });

    it("searches again for a second Enter, and keeps the results", async () => {
      await type("old");
      await enter();
      await enter();
      await wait(1000);
      expect(searches()).toEqual(["old", "old"]);
      expect(screen.getByText("Old result")).toBeTruthy();
    });

    it("shows the folder again when the field is emptied right after Enter", async () => {
      const slow = deferred<unknown>();
      routes["/api/mail/search"] = () => slow.promise;
      await type("old");
      await enter();
      await type("");
      await wait(300);
      await act(async () => slow.resolve(answers.old));
      expect(searches()).toEqual(["old"]);
      expect(screen.queryByText("Old result")).toBeNull();
      expect(screen.queryByText(/^Found/)).toBeNull();
      expect(screen.getByText("Message A")).toBeTruthy();
    });
  });

  it("does not restore a failed delete into a newer search's results", async () => {
    const deleting = deferred<unknown>();
    postJSON.mockReturnValue(deleting.promise);
    const oldHit = { ...msgA, subject: "Old result" };
    const newHit = { ...msgB, subject: "New result" };
    routes["/api/mail/search"] = async (url) => ({ results: [url.includes("q=old") ? oldHit : newHit] });
    const user = userEvent.setup();
    renderPage();

    const input = screen.getByRole("searchbox", { name: "Search mail" });
    await user.type(input, "old{Enter}");
    await user.click(await screen.findByText("Old result"));
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.queryByText("Old result")).toBeNull();
    await user.clear(input);
    await user.type(input, "new{Enter}");
    await screen.findByText("New result");

    await act(async () => deleting.resolve({ ok: false, failed: [{ messageId: "1", error: "refused" }] }));
    expect(screen.getByText("New result")).toBeTruthy();
    expect(screen.queryByText("Old result")).toBeNull();
  });

  it.each([true, false])("restores a result after a failed delete unless a search that went on took it away (%s)", async (left) => {
    const deleting = deferred<unknown>();
    postJSON.mockReturnValue(deleting.promise);
    routes["/api/mail/search"] = async (url) => url.includes("continue=")
      ? { results: [], continued: true, gone: [left ? msgA.messageId : "77"] }
      : { results: [{ ...msgA, subject: "Hit" }], continue: "point" };
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByRole("searchbox", { name: "Search mail" }), "old{Enter}");
    await user.click(await screen.findByText("Hit"));
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.queryByText("Hit")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Search again" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Search again" })).toBeNull());

    await act(async () => deleting.resolve({ ok: false, failed: [{ messageId: msgA.messageId, error: "refused" }] }));
    expect(screen.queryByText("Hit") === null).toBe(left);
  });

  it.each(["before", "after"])("keeps a moved message out of a search that replies %s the move", async (order) => {
    const deleting = deferred<unknown>();
    const newerSearch = deferred<unknown>();
    postJSON.mockReturnValue(deleting.promise);
    const hit = { ...msgA, subject: "Search hit to delete" };
    const other = { ...msgB, subject: "Search hit to keep" };
    routes["/api/mail/search"] = (url) => url.includes("q=old") ? Promise.resolve({ results: [hit] }) : newerSearch.promise;
    const user = userEvent.setup();
    renderPage();

    const input = screen.getByRole("searchbox", { name: "Search mail" });
    await user.type(input, "old{Enter}");
    await user.click(await screen.findByText(hit.subject));
    await user.click(screen.getByRole("button", { name: "Delete" }));
    await user.clear(input);
    await user.type(input, "new{Enter}");
    expect(getJSON).toHaveBeenCalledWith(expect.stringMatching(/\/api\/mail\/search\?q=new/), undefined, expect.any(AbortSignal));

    const reply = () => act(async () => newerSearch.resolve({ results: [hit, other] }));
    if (order === "before") await reply();
    await act(async () => deleting.resolve({ ok: true, failed: [] }));
    if (order === "after") await reply();
    expect(screen.queryByText(hit.subject)).toBeNull();
    expect(screen.getByText(other.subject)).toBeTruthy();
  });

  it("keeps both of two quick keyword removals", async () => {
    const calls: Array<ReturnType<typeof deferred<unknown>>> = [];
    postJSON.mockImplementation(() => {
      const d = deferred<unknown>();
      calls.push(d);
      return d.promise;
    });
    routes["/api/mail/attachments"] = () => Promise.resolve({ ok: true, attachments: [] });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByText("Message B"));
    await user.click(screen.getByRole("button", { name: "Remove keyword alpha" }));
    await user.click(screen.getByRole("button", { name: "Remove keyword beta" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    await act(async () => calls[0].resolve({ ok: true, failed: [] }));
    await act(async () => calls[1].resolve({ ok: true, failed: [] }));

    expect(screen.queryByRole("button", { name: /Remove keyword/ })).toBeNull();
  });

  it("prints through a sandboxed frame, never a scriptable popup", async () => {
    const open = vi.spyOn(window, "open");
    routes["/api/mail/attachments"] = () => Promise.resolve({ ok: true, attachments: [] });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByText("Message A"));
    // The reader's own Print, after the toolbar's.
    const prints = screen.getAllByRole("button", { name: "Print", hidden: true });
    await user.click(prints[prints.length - 1]);

    expect(open).not.toHaveBeenCalled();
    const frame = document.querySelector<HTMLIFrameElement>("iframe.print-frame");
    expect(frame).not.toBeNull();
    const sandbox = frame!.getAttribute("sandbox") ?? "";
    expect(sandbox).not.toContain("allow-scripts");
    expect(sandbox).toContain("allow-modals");
    expect(frame!.getAttribute("srcdoc")).toContain("Message A");
    // The same second wall as the read view, before anything that could load.
    expect(frame!.getAttribute("srcdoc")).toMatch(/<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;/);
    expect(frame!.getAttribute("srcdoc")).toContain(PRINT_MAIL_RULES);
  });

  it("prints a message with its sender's layout and without its remote pictures", async () => {
    const html = `<table style="width:440px;position:fixed" bgcolor="#eeeeee"><tr><td style="text-align:right">Total</td></tr></table><img src="https://t.example/logo.png" width="90" height="30" alt="Shop"><img src="https://t.example/open.gif" width="1" height="1">`;
    routes["/api/inbox"] = () => Promise.resolve({ tabs: ["Personal"], byTab: { Personal: [{ ...msgA, body: html, bodyMode: "html" }] } });
    routes["/api/mail/attachments"] = () => Promise.resolve({ ok: true, attachments: [] });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByText("Message A"));
    const prints = screen.getAllByRole("button", { name: "Print", hidden: true });
    await user.click(prints[prints.length - 1]);

    const printed = document.querySelector("iframe.print-frame")?.getAttribute("srcdoc") ?? "";
    expect(printed).toContain('style="width:440px;"');
    expect(printed).toContain('bgcolor="#eeeeee"');
    expect(printed).toContain("text-align:right");
    expect(printed).not.toContain("t.example");
    expect(printed.match(/<img/g)).toHaveLength(1);
  });
});
