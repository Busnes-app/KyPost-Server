import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpError, SessionExpiredError, bindSessionUser, deleteJSON, getJSON, getJSONWithin, mailboxHeaders, onMailboxGone, postFormData, postJSON, postSignOut, putJSON, selectMailbox, uploadWithProgress } from "./client";

function fakeJSONResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    json: async () => body,
    text: async () => JSON.stringify(body)
  } as unknown as Response;
}

describe("requestJSON error handling", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("throws an HttpError carrying the parsed body and status on a non-OK response", async () => {
    const body = { error: "some recipients have no usable key", keylessRecipients: ["carol@example.com"] };
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(409, body)));

    let caught: unknown;
    try {
      await postJSON("/api/mail/send", {});
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(HttpError);
    const err = caught as HttpError;
    expect(err.status).toBe(409);
    expect(err.body).toEqual(body);
    // Same message shape as before this change, so toErrorMessage() callers
    // that only ever read .message are unaffected.
    expect(err.message).toBe("request failed: 409 - some recipients have no usable key");
  });

  it("still produces a plain HttpError (Error subclass) with no body for non-JSON error responses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 500,
        headers: { get: () => "text/plain" },
        json: async () => {
          throw new Error("not json");
        },
        text: async () => "boom"
      } as unknown as Response)
    );

    let caught: unknown;
    try {
      await postJSON("/api/whatever", {});
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(500);
    expect((caught as HttpError).body).toBeUndefined();
    expect((caught as Error).message).toBe("request failed: 500 - boom");
    expect((caught as HttpError).storageSlow).toBe(false);
  });

  it("says in plain words that storage is slow", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      new Response("failed to fetch message\n", { status: 502, headers: { "X-KyPost-Storage": "slow" } })
    ));
    const caught = await postJSON("/api/whatever", {}).catch((e: unknown) => e);
    expect(caught).toMatchObject({ status: 502, storageSlow: true });
    expect((caught as Error).message).toContain("Your message is safe.");
  });
});

// The two upload paths (contact import, contact photo) used a bare fetch()
// before, which meant no 401 recovery and no structured error body on exactly
// the routes that carry a file and a session. These assert that going through
// the client did not cost them the one thing the bare fetch got right — the
// browser, not us, setting the multipart Content-Type and its boundary.
describe("postFormData", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    document.cookie = "csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
  });

  it("sends the CSRF header and leaves Content-Type to the browser", async () => {
    document.cookie = "csrf_token=tok-123";
    const fetchMock = vi.fn().mockResolvedValue(fakeJSONResponse(200, { imported: 2 }));
    vi.stubGlobal("fetch", fetchMock);

    const formData = new FormData();
    formData.append("file", new Blob(["BEGIN:VCARD"]), "contacts.vcf");
    await expect(postFormData("/api/contacts/import", formData)).resolves.toEqual({ imported: 2 });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/contacts/import");
    expect(init.method).toBe("POST");
    expect(init.body).toBe(formData);
    expect(init.credentials).toBe("include");
    expect(init.headers).toEqual({ "X-CSRF-Token": "tok-123" });
  });

  it("throws an HttpError carrying the backend's error body, not response.statusText", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(413, { error: "file too large" })));

    let caught: unknown;
    try {
      await postFormData("/api/contacts/import", new FormData());
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(413);
    expect((caught as Error).message).toBe("request failed: 413 - file too large");
  });

  it("hands an expired session to the central 401 recovery and still settles for the caller", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(401, { error: "unauthorized" })));
    const reload = vi.fn();
    vi.stubGlobal("location", { ...window.location, reload });

    // The reload is the recovery, but it is not allowed to be the only thing
    // that unwinds the caller: a promise that never settles leaves every
    // caller's `finally` — loading flags, cleanup — permanently pending if the
    // reload is blocked or deferred. Here reload is stubbed, which is exactly
    // that case.
    let settled = false;
    let caught: unknown;
    try {
      await postFormData("/api/contacts/import", new FormData());
    } catch (e) {
      caught = e;
    } finally {
      settled = true;
    }

    expect(reload).toHaveBeenCalled();
    expect(settled).toBe(true);
    expect(caught).toBeInstanceOf(SessionExpiredError);
  });
});

describe("the account a write names", () => {
  afterEach(() => {
    bindSessionUser("");
    vi.unstubAllGlobals();
  });

  async function userFor(call: () => Promise<unknown>): Promise<string | null> {
    const fetchMock = vi.fn().mockResolvedValue(fakeJSONResponse(200, {}));
    vi.stubGlobal("fetch", fetchMock);
    await call();
    return (fetchMock.mock.calls[0][1].headers as Record<string, string>)["X-KyPost-User"] ?? null;
  }

  it("names this tab's account on every write, so the server refuses it after another tab signs in as someone else", async () => {
    bindSessionUser("u1");
    for (const call of [
      () => postJSON("/api/mail/draft", {}),
      () => postJSON("/api/inbox/actions", {}),
      () => putJSON("/api/mail/signatures", {}),
      () => deleteJSON("/api/contacts/c1", {})
    ]) {
      expect(await userFor(call)).toBe("u1");
    }
  });

  it("names it on reads too, so a poll cannot show another account's mail", async () => {
    bindSessionUser("u1");
    expect(await userFor(() => getJSON("/api/inbox?limit=1"))).toBe("u1");
  });

  it("names it on sign-out and the other session routes, so an old tab cannot sign the new account out", async () => {
    bindSessionUser("u1");
    expect(await userFor(() => postJSON("/api/auth/logout", {}))).toBe("u1");
    expect(await userFor(() => postJSON("/api/auth/step-up", {}))).toBe("u1");
    expect(await userFor(() => getJSON("/api/auth/password"))).toBe("u1");
  });

  it("leaves /api/auth/me, signed-out tabs and a caller's own value alone", async () => {
    bindSessionUser("u1");
    expect(await userFor(() => getJSON("/api/auth/me"))).toBeNull();
    expect(await userFor(() => postJSON("/api/mail/send", {}, { "X-KyPost-User": "pressed-send-as" }))).toBe("pressed-send-as");
    bindSessionUser("");
    expect(await userFor(() => postJSON("/api/mail/draft", {}))).toBeNull();
  });

  it("names it on a progress upload too", async () => {
    const set = vi.fn();
    class FakeXHR {
      upload = {};
      status = 200;
      responseText = "{}";
      onload: () => void = () => {};
      open() {}
      setRequestHeader(name: string, value: string) { set(name, value); }
      send() { this.onload(); }
    }
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    bindSessionUser("u1");
    await uploadWithProgress("/api/kydrive/upload", new Blob(["x"]), () => {});
    expect(set).toHaveBeenCalledWith("X-KyPost-User", "u1");
  });
});

describe("mailbox selection", () => {
  const TEAM = "mbx-11111111-2222-4333-8444-555555555555";
  afterEach(() => {
    selectMailbox("");
    onMailboxGone(() => {});
    vi.unstubAllGlobals();
  });

  async function headerFor(call: () => Promise<unknown>): Promise<string | null> {
    const fetchMock = vi.fn().mockResolvedValue(fakeJSONResponse(200, {}));
    vi.stubGlobal("fetch", fetchMock);
    await call();
    return (fetchMock.mock.calls[0][1].headers as Record<string, string>)["X-KyPost-Mailbox"] ?? null;
  }

  it("follows an extra mailbox on every withMailbox webmail route and omits it for the primary", async () => {
    const scoped = [
      () => getJSON("/api/inbox?limit=500"),
      () => getJSON("/api/inbox/folders"),
      () => getJSON("/api/inbox/conversations?limit=500"),
      () => postJSON("/api/inbox/actions", {}),
      () => getJSON("/api/snoozes"),
      () => getJSON("/api/mail/flags"),
      () => getJSON("/api/mail/search?q=x"),
      () => getJSON("/api/mail/body?messageId=1"),
      () => getJSON("/api/mail/attachments?messageId=1"),
      () => getJSON("/api/mail/pgp-payload?messageId=1"),
      () => getJSON("/api/mail/outbox/abc"),
      () => postJSON("/api/mail/send", {}),
      () => postJSON("/api/mail/send-pgp", {}),
      () => postJSON("/api/mail/draft", {}),
      () => postJSON("/api/rules/run", {})
    ];
    for (const call of scoped) {
      selectMailbox("");
      expect(await headerFor(call)).toBeNull();
      selectMailbox(TEAM);
      expect(await headerFor(call)).toBe(TEAM);
    }
  });

  it("never sends it to per-user routes or Settings screens that choose their own", async () => {
    selectMailbox(TEAM);
    for (const path of ["/api/labels", "/api/mail/send-as", "/api/mailboxes", "/api/decisions?limit=10", "/api/export/folders", "/api/inboxes", "/api/mail/sender", "/api/mail/flags/r1"]) {
      expect(await headerFor(() => getJSON(path))).toBeNull();
    }
  });

  it("lets a pinned request override the selection, including back to the primary", async () => {
    selectMailbox(TEAM);
    expect(await headerFor(() => postJSON("/api/mail/send", {}, mailboxHeaders("")))).toBeNull();
    selectMailbox("");
    expect(await headerFor(() => postJSON("/api/mail/send", {}, mailboxHeaders(TEAM)))).toBe(TEAM);
  });

  it("reports a refused mailbox, and only for mailbox not found", async () => {
    const gone = vi.fn();
    onMailboxGone(gone);
    selectMailbox(TEAM);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(404, { error: "message not found" })));
    await expect(getJSON("/api/mail/body?messageId=1")).rejects.toBeInstanceOf(HttpError);
    expect(gone).not.toHaveBeenCalled();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(404, { error: "mailbox not found" })));
    await expect(getJSON("/api/mail/body?messageId=1")).rejects.toBeInstanceOf(HttpError);
    expect(gone).toHaveBeenCalledWith(TEAM);
    selectMailbox("");
    gone.mockClear();
    await expect(getJSON("/api/mail/body?messageId=1")).rejects.toBeInstanceOf(HttpError);
    expect(gone).not.toHaveBeenCalled();
  });
});

describe("a tab whose sign-in another account took", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  // The binding is module state: each case is a fresh tab.
  async function freshTab() {
    vi.resetModules();
    return import("./client");
  }

  it("is marked by the server's refusal, then requests nothing but who is signed in", async () => {
    const tab = await freshTab();
    const fetchMock = vi.fn().mockResolvedValueOnce(fakeJSONResponse(409, { error: "changed", sessionChanged: true })).mockResolvedValue(fakeJSONResponse(200, {}));
    vi.stubGlobal("fetch", fetchMock);
    const moved = vi.fn();
    tab.subscribeSessionMoved(moved);
    tab.bindSessionUser("a");
    expect(tab.isSessionChanged(await tab.postJSON("/api/mail/draft", {}).catch((e: unknown) => e))).toBe(true);
    expect(moved).toHaveBeenCalledTimes(1);
    for (const call of [() => tab.getJSON("/api/inbox"), () => tab.postJSON("/api/inbox/actions", {}), () => tab.uploadWithProgress("/api/kydrive/upload", new Blob(["x"]), () => {})]) {
      expect(tab.isSessionChanged(await call().catch((e: unknown) => e))).toBe(true);
    }
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await tab.getJSON("/api/auth/me");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("never rebinds to another account, but binds again after signing out", async () => {
    const tab = await freshTab();
    expect(tab.bindSessionUser("a")).toBe(true);
    expect(tab.bindSessionUser("a")).toBe(true);
    expect(tab.sessionMovedNow()).toBe(false);
    expect(tab.bindSessionUser("")).toBe(true);
    expect(tab.bindSessionUser("b")).toBe(true);
    expect(tab.sessionMovedNow()).toBe(false);
    expect(tab.bindSessionUser("c")).toBe(false);
    expect(tab.sessionMovedNow()).toBe(true);
  });
});

describe("postSignOut", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    document.cookie = "csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
  });

  it("names the session it ends, and survives a lost CSRF cookie by asking the session for its token", async () => {
    const fetchMock = vi.fn(async (url: string) => fakeJSONResponse(200, url === "/api/auth/csrf" ? { csrfToken: "from-session" } : { ok: true }));
    vi.stubGlobal("fetch", fetchMock);
    await postSignOut("ab12");
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(["/api/auth/csrf", "/api/auth/logout"]);
    const headers = (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("from-session");
    expect(headers["X-KyPost-Session"]).toBe("ab12");

    document.cookie = "csrf_token=tok-123";
    fetchMock.mockClear();
    await postSignOut("ab12");
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(["/api/auth/logout"]);
    expect(((fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].headers as Record<string, string>)["X-CSRF-Token"]).toBe("tok-123");
  });
});

describe("getJSONWithin", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const bytes = new TextEncoder().encode(JSON.stringify({ name: "Zoë" }));
  /** One byte at a time, so the two bytes of the ë arrive apart. */
  const answer = () => new Response(new ReadableStream({
    start(controller) {
      bytes.forEach((byte) => controller.enqueue(Uint8Array.of(byte)));
      controller.close();
    }
  }));

  it("answers what fits exactly", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(answer()));
    expect(await getJSONWithin("/api/list", bytes.length)).toEqual({ name: "Zoë" });
  });

  it("stops reading an answer that never ends", async () => {
    let sent = 0;
    const cancel = vi.fn();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(new ReadableStream({
      pull(controller) { sent++; controller.enqueue(new Uint8Array(10)); },
      cancel
    }))));
    await expect(getJSONWithin("/api/list", 95)).rejects.toThrow(/too long/);
    expect(cancel).toHaveBeenCalledOnce();
    expect(sent).toBeLessThan(15);
  });

  it("refuses one byte too many", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(answer()));
    await expect(getJSONWithin("/api/list", bytes.length - 1)).rejects.toThrow(/too long/);
  });

  it("throws an HttpError for a refusal, as getJSON does", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(fakeJSONResponse(404, { error: "no" })));
    await expect(getJSONWithin("/api/list", 100)).rejects.toBeInstanceOf(HttpError);
  });
});
