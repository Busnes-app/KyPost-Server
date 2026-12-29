import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";

// The inbox row of a client-protected message: decrypted here, cached in
// memory only, placeholder while waiting or after a failure.

const getJSON = vi.fn();
const { HttpError } = vi.hoisted(() => ({
  HttpError: class extends Error {
    constructor(readonly status: number) { super(`status ${status}`); }
  }
}));
vi.mock("../../api/client", () => ({
  HttpError,
  getJSON: (url: string, headers?: Record<string, string>, signal?: AbortSignal) => getJSON(url, headers, signal),
  mailboxHeaders: (id: string) => ({ "X-KyPost-Mailbox": id })
}));

const decryptForList = vi.fn();
vi.mock("../../lib/pgpClient", () => ({ decryptForList: (payload: string) => decryptForList(payload) }));

const session = vi.hoisted(() => ({ client: true, locked: false, vaultOpen: true, account: "me@example.com" }));
vi.mock("../../lib/pgpSession", () => ({
  isClientProtected: () => session.client,
  needsUnlock: () => session.client && session.locked
}));

const vault = vi.hoisted(() => ({ listener: (_unlocked: boolean) => {} }));
vi.mock("../../lib/keyVault", () => ({
  isUnlocked: () => session.vaultOpen,
  onVaultChange: (l: (unlocked: boolean) => void) => {
    vault.listener = l;
    return () => {};
  }
}));

import { LIST_DECRYPT_MAX, listGeneration, listHeaders, listKey, listSenderName, listSnippet, rememberDecrypted, resetListHeaders, useListHeaders } from "./listHeaders";
import type { InboxEmail } from "./types";

const row = (id: string, extra: Partial<InboxEmail> = {}): InboxEmail => ({
  messageId: id,
  sender: `sender${id}@example.com`,
  subject: "[Encrypted] Email sent by Krotri Mail",
  status: "unread",
  atUtc: "2026-12-20T10:00:00Z",
  pgpEncrypted: true,
  ...extra
});

const keyOf = (item: InboxEmail) => listKey("", "INBOX", item);

beforeEach(() => {
  resetListHeaders();
  vi.clearAllMocks();
  session.client = true;
  session.locked = false;
  session.vaultOpen = true;
  session.account = "me@example.com";
  getJSON.mockImplementation((url: string) => Promise.resolve({ encryptedPayload: `cipher:${new URL(url, "http://x").searchParams.get("messageId")}` }));
  decryptForList.mockImplementation((payload: string) =>
    Promise.resolve({ protectedHeaders: { subject: `Real ${payload.slice(7)}` }, body: `<p>Hello <b>${payload.slice(7)}</b></p><style>p{}</style>`, bodyMode: "html" })
  );
});

afterEach(() => {
  // Unmount every hook: a mounted one re-renders on the next test's updates.
  cleanup();
  vi.useRealTimers();
});

describe("listSnippet", () => {
  it("flattens html to one line of text without style or script", () => {
    expect(listSnippet("<html><head><title>T</title><style>.a{}</style></head><body><p>Hi\n\nthere</p><script>x()</script><p>you</p></body></html>", "html")).toBe("Hi there you");
  });
  it("keeps a plain body's angle brackets and caps at 200 characters", () => {
    expect(listSnippet("mail <me@example.com>\tnow", "plain")).toBe("mail <me@example.com> now");
    expect(listSnippet("é".repeat(500), "plain")).toHaveLength(200);
  });
  it("never turns the sender's markup into elements that could load a remote image", () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");
    const html = [
      '<p>Hi <img src="https://tracker.example/open.gif" alt="pixel"> there</p>',
      '<picture><source srcset="https://tracker.example/a.png 1x"></picture>',
      '<div style="background:url(https://tracker.example/b.png)">Tom &amp; Jerry &lt;3</div>',
      '<link rel="stylesheet" href="https://tracker.example/c.css"><!-- <img src="https://tracker.example/d.gif"> -->',
      '<table background="https://tracker.example/e.png"><tr><td>cell</td></tr></table>bye <img src=https://tracker.example/f.gif'
    ].join("");
    expect(listSnippet(html, "html")).toBe("Hi there Tom & Jerry <3 cell bye");
    // Whatever reaches the parser has no markup left to build an element from.
    for (const [input] of parse.mock.calls) expect(input).not.toContain("<");
    parse.mockRestore();
  });
  it("leaves nested and fragmented tags as plain text, never markup", () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");
    const snippet = listSnippet('<p>a<scr<script>ipt>alert(1)</script> b <<img src=x>img src="https://tracker.example/g.gif"> c &lt;3</p>', "html");
    expect(parse).toHaveBeenCalled();
    for (const [input] of parse.mock.calls) {
      expect(input).not.toContain("<");
      expect(input).not.toContain(">");
    }
    // Plain text: what was left of the fragments shows as characters, never as markup.
    expect(snippet).toBe('aipt>alert(1) b <img src="https://tracker.example/g.gif"> c <3');
    parse.mockRestore();
  });
  it("tells an undeclared body's type by pattern, never handing its markup to the parser", () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");
    expect(listSnippet('<html><body><p>Hello</p><img src="https://tracker.example/u.gif"><div style="background:url(https://tracker.example/v.png)">there</div></body></html>')).toBe("Hello there");
    expect(listSnippet("Hi <br/>you")).toBe("Hi you");
    for (const [input] of parse.mock.calls) expect(input).not.toContain("<");
    parse.mockRestore();
  });
  it("keeps an undeclared plain body that only has angle brackets as text", () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");
    expect(listSnippet("Write to <user@example.com> or <a@example.com> today")).toBe("Write to <user@example.com> or <a@example.com> today");
    expect(listSnippet("if a < b and c > d")).toBe("if a < b and c > d");
    expect(parse).not.toHaveBeenCalled();
    parse.mockRestore();
  });
  it("keeps bare angle brackets in text and skips unclosed markup to the end, in one pass", () => {
    expect(listSnippet("<p>a > b < c, 1<2</p><div>x</div>", "html")).toBe("a > b < c, 1<2 x");
    // Sender-written input with nothing closed: everything after the first
    // opener is markup. Large on purpose; each search starts past the last.
    const many = (s: string) => s.repeat(20_000);
    expect(listSnippet(`<p>head</p>${many("x <script")}`, "html")).toBe("head x");
    expect(listSnippet(`<p>head</p>${many("y <!--")}`, "html")).toBe("head y");
    expect(listSnippet(`<p>head</p><script>${many("</script")}`, "html")).toBe("head");
    expect(listSnippet(`<p>head</p>${many("<a")}`, "html")).toBe("head");
    expect(listSnippet(`<p>head</p>${many("<style>s</style>z ")}`, "html")).toBe(`head${" z".repeat(98)}`);
  });
});

describe("listSenderName", () => {
  const none = () => undefined;
  it("takes a protected From name only when its address is the outer sender's", () => {
    expect(listSenderName("alex@example.com", "Alex Doe <ALEX@example.com>", none)).toBe("Alex Doe");
    expect(listSenderName("alex@example.com", "Your Bank <alerts@bank.example>", none)).toBe("alex@example.com");
  });
  it("falls back to the outer name, then the user's contact name, then the address", () => {
    expect(listSenderName("Outer Name <alex@example.com>", undefined, () => "Contact")).toBe("Outer Name");
    expect(listSenderName("alex@example.com", undefined, (a) => (a === "alex@example.com" ? "Alex from contacts" : undefined))).toBe("Alex from contacts");
    expect(listSenderName("<alex@example.com>", undefined, none)).toBe("alex@example.com");
  });
});

describe("useListHeaders", () => {
  it("decrypts the rows on screen and shows their real subject and snippet", async () => {
    const items = [row("1"), row("2"), row("3", { pgpEncrypted: false }), row("4", { pgpDecryptError: "bad" })];
    renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    await waitFor(() => expect(listHeaders(keyOf(items[1]))?.subject).toBe("Real 2"));
    expect(listHeaders(keyOf(items[0]))).toEqual({ subject: "Real 1", from: undefined, snippet: "Hello 1" });
    // Plain and server-failed rows are never fetched.
    expect(getJSON).toHaveBeenCalledTimes(2);
    expect(getJSON.mock.calls[0][0]).toBe("/api/mail/pgp-payload?mailbox=INBOX&messageId=1");
    expect(getJSON.mock.calls[0][1]).toEqual({ "X-KyPost-Mailbox": "" });
  });

  it("fetches four payloads at a time and decrypts one at a time", async () => {
    const releases: Array<() => void> = [];
    getJSON.mockImplementation(() => new Promise((resolve) => releases.push(() => resolve({ encryptedPayload: "cipher:x" }))));
    let active = 0;
    let most = 0;
    decryptForList.mockImplementation(async () => {
      most = Math.max(most, ++active);
      await new Promise((r) => setTimeout(r, 1));
      active--;
      return { protectedHeaders: { subject: "s" }, body: "b", bodyMode: "plain" };
    });
    const items = Array.from({ length: 10 }, (_, i) => row(String(i)));
    renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    expect(getJSON).toHaveBeenCalledTimes(4);
    for (let i = 0; i < 10; i++) {
      await waitFor(() => expect(releases.length).toBeGreaterThan(i));
      act(() => releases[i]());
    }
    await waitFor(() => expect(items.every((item) => listHeaders(keyOf(item))?.subject === "s")).toBe(true));
    expect(getJSON).toHaveBeenCalledTimes(10);
    expect(most).toBe(1);
  });

  it("aborts the requests of rows that left the screen, so four stuck requests never block the next page", async () => {
    // Page one's requests never answer on their own, as on a stalled connection.
    const signals: AbortSignal[] = [];
    getJSON.mockImplementation((url: string, _headers: unknown, signal: AbortSignal) => {
      if (url.includes("messageId=b")) return Promise.resolve({ encryptedPayload: `cipher:${new URL(url, "http://x").searchParams.get("messageId")}` });
      signals.push(signal);
      return new Promise(() => {});
    });
    const first = Array.from({ length: 6 }, (_, i) => row(`a${i}`));
    const next = [row("b0"), row("b1")];
    const { rerender } = renderHook(({ items }) => useListHeaders(session.account, "", "INBOX", items, true), { initialProps: { items: first } });
    expect(getJSON).toHaveBeenCalledTimes(4);
    rerender({ items: [first[0], ...next] });
    // a0 is still on screen and keeps its request; a1-a3 are cancelled, a4 and a5 never start.
    expect(signals.map((signal) => signal.aborted)).toEqual([false, true, true, true]);
    await waitFor(() => expect(next.every((item) => listHeaders(keyOf(item))?.subject === `Real ${item.messageId}`)).toBe(true));
    expect(getJSON.mock.calls.map((call) => new URL(call[0], "http://x").searchParams.get("messageId"))).toEqual(["a0", "a1", "a2", "a3", "b0", "b1"]);
  });

  it("aborts the running requests when the last list unmounts, so the next list starts fresh ones", async () => {
    const signals: AbortSignal[] = [];
    getJSON.mockImplementation((_url: string, _headers: unknown, signal: AbortSignal) => {
      signals.push(signal);
      return new Promise(() => {});
    });
    const items = Array.from({ length: 4 }, (_, i) => row(String(i)));
    const first = renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    const second = renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    expect(getJSON).toHaveBeenCalledTimes(4);
    first.unmount();
    // Another list is still on screen: its rows keep their requests.
    expect(signals.some((signal) => signal.aborted)).toBe(false);
    second.unmount();
    expect(signals.every((signal) => signal.aborted)).toBe(true);
    renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    expect(getJSON).toHaveBeenCalledTimes(8);
    expect(signals.slice(4).some((signal) => signal.aborted)).toBe(false);
  });

  it("decrypts nothing for a row whose request was aborted after its payload arrived", async () => {
    let answer: () => void = () => {};
    getJSON.mockImplementation(() => new Promise((resolve) => { answer = () => resolve({ encryptedPayload: "cipher:a" }); }));
    const { rerender } = renderHook(({ items }) => useListHeaders(session.account, "", "INBOX", items, true), { initialProps: { items: [row("a")] } });
    rerender({ items: [] });
    await act(async () => {
      answer();
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(decryptForList).not.toHaveBeenCalled();
    expect(listHeaders(keyOf(row("a")))).toBeUndefined();
  });

  it("keeps the placeholder for a failed or oversized row and never retries it", async () => {
    getJSON.mockImplementation((url: string) =>
      url.includes("messageId=big")
        ? Promise.resolve({ encryptedPayload: "x".repeat(LIST_DECRYPT_MAX + 1) })
        : Promise.resolve({ encryptedPayload: "cipher:bad" })
    );
    decryptForList.mockRejectedValue(new Error("no key opens this"));
    const items = [row("bad"), row("big")];
    const { rerender } = renderHook(({ n }) => useListHeaders(session.account, "", "INBOX", items.slice(0, n), true), { initialProps: { n: 2 } });
    await waitFor(() => expect(getJSON).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(decryptForList).toHaveBeenCalledTimes(1));
    expect(listHeaders(keyOf(items[0]))).toBeUndefined();
    expect(listHeaders(keyOf(items[1]))).toBeUndefined();
    rerender({ n: 1 });
    rerender({ n: 2 });
    expect(getJSON).toHaveBeenCalledTimes(2);
    // Opening the big one in the reader fills its row.
    rememberDecrypted(keyOf(items[1]), listGeneration(), { subject: "Big report" }, "see attached", "plain");
    expect(listHeaders(keyOf(items[1]))).toEqual({ subject: "Big report", from: undefined, snippet: "see attached" });
  });

  it("asks again for a row the server was too busy for, only while it is on screen and not for ever", async () => {
    vi.useFakeTimers();
    let busy = true;
    getJSON.mockImplementation((url: string) => {
      const id = new URL(url, "http://x").searchParams.get("messageId");
      return busy && id !== "3" ? Promise.reject(new HttpError(503)) : Promise.resolve({ encryptedPayload: `cipher:${id}` });
    });
    const asked = (id: string) => getJSON.mock.calls.filter((call) => call[0].includes(`messageId=${id}`)).length;
    const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
    const items = [row("1"), row("2"), row("3")];
    const { rerender } = renderHook(({ rows }) => useListHeaders(session.account, "", "INBOX", rows, true), { initialProps: { rows: items } });
    await pass(100);
    expect(listHeaders(keyOf(items[2]))?.subject).toBe("Real 3");
    // The second row leaves; the change of the list doesn't ask for the first one sooner.
    rerender({ rows: [items[0], items[2]] });
    await pass(4000);
    expect([asked("1"), asked("2")]).toEqual([1, 1]);
    await pass(1000);
    expect([asked("1"), asked("2")]).toEqual([2, 1]);
    busy = false;
    await pass(5100);
    expect(listHeaders(keyOf(items[0]))?.subject).toBe("Real 1");
    expect(asked("2")).toBe(1);

    // A server that stays busy hears of a row seven times; the next list asks for it again.
    busy = true;
    rerender({ rows: [items[1]] });
    await pass(120_000);
    expect(asked("2")).toBe(8);
    rerender({ rows: items });
    busy = false;
    await pass(5100);
    expect(listHeaders(keyOf(items[1]))?.subject).toBe("Real 2");

    // Nothing of a locked vault is asked for again.
    busy = true;
    act(() => vault.listener(false));
    rerender({ rows: [row("9")] });
    await pass(100);
    act(() => vault.listener(false));
    await pass(10_000);
    expect(asked("9")).toBe(1);
  });

  it("does nothing while the vault is locked or for a server-protected account", () => {
    session.locked = true;
    renderHook(() => useListHeaders(session.account, "", "INBOX", [row("1")], true));
    session.locked = false;
    session.client = false;
    renderHook(() => useListHeaders(session.account, "", "INBOX", [row("1")], true));
    session.client = true;
    renderHook(() => useListHeaders(session.account, "", "INBOX", [row("1")], false));
    expect(getJSON).not.toHaveBeenCalled();
  });

  it("forgets every decrypted row when the vault locks", async () => {
    const items = [row("1")];
    renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    await waitFor(() => expect(listHeaders(keyOf(items[0]))?.subject).toBe("Real 1"));
    act(() => vault.listener(false));
    expect(listHeaders(keyOf(items[0]))).toBeUndefined();
  });

  it("forgets one mailbox's rows on a switch to another mailbox or account, and a late job writes nothing", async () => {
    const [a, late] = [row("1"), row("2")];
    let finishLate: (v: unknown) => void = () => {};
    getJSON.mockImplementation((url: string) => {
      const id = new URL(url, "http://x").searchParams.get("messageId");
      return id === "2" ? new Promise((resolve) => { finishLate = resolve; }) : Promise.resolve({ encryptedPayload: `cipher:${id}` });
    });
    const { rerender } = renderHook(({ box, folder }) => useListHeaders(session.account, box, folder, [a, late], true), { initialProps: { box: "mbx-a", folder: "INBOX" } });
    await waitFor(() => expect(listHeaders(listKey("mbx-a", "INBOX", a))?.subject).toBe("Real 1"));

    // Another folder of the same mailbox keeps what was decrypted.
    rerender({ box: "mbx-a", folder: "Archive" });
    expect(listHeaders(listKey("mbx-a", "INBOX", a))?.subject).toBe("Real 1");

    rerender({ box: "mbx-b", folder: "INBOX" });
    expect(listHeaders(listKey("mbx-a", "INBOX", a))).toBeUndefined();
    await act(async () => {
      finishLate({ encryptedPayload: "cipher:2" });
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(listHeaders(listKey("mbx-a", "INBOX", late))).toBeUndefined();

    // Same mailbox id, another signed-in account: forgotten too.
    await waitFor(() => expect(listHeaders(listKey("mbx-b", "INBOX", a))?.subject).toBe("Real 1"));
    session.account = "other@example.com";
    rerender({ box: "mbx-b", folder: "INBOX" });
    expect(listHeaders(listKey("mbx-b", "INBOX", a))).toBeUndefined();
  });

  describe("a row whose fetch was outdated while in flight", () => {
    // Every payload request waits until the test answers it.
    let calls: { id: string; answer: () => void }[] = [];
    let inFlight = 0;
    let most = 0;
    beforeEach(() => {
      calls = [];
      inFlight = most = 0;
      getJSON.mockImplementation((url: string, _headers: unknown, signal: AbortSignal) => {
        const id = new URL(url, "http://x").searchParams.get("messageId")!;
        most = Math.max(most, ++inFlight);
        // Like fetch: an abort ends the request at once and rejects it.
        return new Promise((resolve, reject) => {
          const call = { id, answer: () => { inFlight--; resolve({ encryptedPayload: `cipher:${id}` }); } };
          calls.push(call);
          signal.addEventListener("abort", () => {
            calls.splice(calls.indexOf(call), 1);
            inFlight--;
            reject(new DOMException("aborted", "AbortError"));
          });
        });
      });
    });
    const answerAll = async () => {
      while (calls.length > 0) {
        await act(async () => {
          calls.shift()!.answer();
          await new Promise((resolve) => setTimeout(resolve, 5));
        });
      }
    };

    it("fills from the new job after a lock and unlock", async () => {
      const items = [row("1")];
      const { rerender } = renderHook(({ unlocked }) => useListHeaders(session.account, "", "INBOX", items, unlocked), { initialProps: { unlocked: true } });
      await waitFor(() => expect(calls).toHaveLength(1));
      act(() => vault.listener(false));
      rerender({ unlocked: false });
      act(() => vault.listener(true));
      rerender({ unlocked: true });
      await waitFor(() => expect(getJSON).toHaveBeenCalledTimes(2));
      await answerAll();
      await waitFor(() => expect(listHeaders(keyOf(items[0]))?.subject).toBe("Real 1"));
    });

    it("fills from the new job after leaving the mailbox and coming back", async () => {
      const items = [row("1")];
      const { rerender } = renderHook(({ box }) => useListHeaders(session.account, box, "INBOX", items, true), { initialProps: { box: "mbx-a" } });
      await waitFor(() => expect(calls).toHaveLength(1));
      rerender({ box: "mbx-b" });
      rerender({ box: "mbx-a" });
      await waitFor(() => expect(getJSON.mock.calls.filter((call) => call[0].includes("messageId=1")).length).toBeGreaterThanOrEqual(2));
      await answerAll();
      await waitFor(() => expect(listHeaders(listKey("mbx-a", "INBOX", items[0]))?.subject).toBe("Real 1"));
    });

    it("never has more than four payload requests in flight, old ones included", async () => {
      const items = Array.from({ length: 10 }, (_, i) => row(String(i)));
      const { rerender } = renderHook(({ unlocked }) => useListHeaders(session.account, "", "INBOX", items, unlocked), { initialProps: { unlocked: true } });
      await waitFor(() => expect(calls).toHaveLength(4));
      act(() => vault.listener(false));
      rerender({ unlocked: false });
      act(() => vault.listener(true));
      rerender({ unlocked: true });
      await answerAll();
      await waitFor(() => expect(items.every((item) => listHeaders(keyOf(item))?.subject === `Real ${item.messageId}`)).toBe(true));
      expect(most).toBe(4);
    });
  });

  it("drops a reader's result that finishes after the vault locked, even once it is open again", () => {
    const key = keyOf(row("1"));
    const gen = listGeneration();
    session.vaultOpen = false;
    vault.listener(false);
    rememberDecrypted(key, gen, { subject: "Late" }, "late", "plain");
    expect(listHeaders(key)).toBeUndefined();
    session.vaultOpen = true;
    vault.listener(true);
    rememberDecrypted(key, gen, { subject: "Late" }, "late", "plain");
    expect(listHeaders(key)).toBeUndefined();
    rememberDecrypted(key, listGeneration(), { subject: "Fresh" }, "fresh", "plain");
    expect(listHeaders(key)?.subject).toBe("Fresh");
  });

  it("keys a row by mailbox, folder, UID, time and sender so a reused UID is not mislabelled", async () => {
    const items = [row("7")];
    renderHook(() => useListHeaders(session.account, "", "INBOX", items, true));
    await waitFor(() => expect(listHeaders(keyOf(items[0]))?.subject).toBe("Real 7"));
    expect(listHeaders(listKey("mbx-1", "INBOX", items[0]))).toBeUndefined();
    expect(listHeaders(listKey("", "Archive", items[0]))).toBeUndefined();
    expect(listHeaders(keyOf(row("7", { atUtc: "2026-12-21T00:00:00Z" })))).toBeUndefined();
  });
});
