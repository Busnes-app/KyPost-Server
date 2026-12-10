import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";

vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession: () => {},
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  accountAddress: () => "",
}));

function json(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

let role = "user";
let username = "gwen";

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url === "/api/auth/me") return json(200, { authenticated: true, userId: "u1", username, role });
    if (url === "/api/mailboxes") return json(200, { mailboxes: [] });
    if (url.startsWith("/api/inbox/folders")) return json(200, { folders: [] });
    if (url.startsWith("/api/inbox?")) {
      return json(200, {
        tabs: ["Primary"],
        byTab: { Primary: [{ messageId: "m1", sender: "a@b.test", subject: "Primary inbox", status: "read", atUtc: "2026-10-01T10:00:00Z" }] },
        cursor: 1,
      });
    }
    return json(200, {});
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
  role = "user";
  username = "gwen";
});

describe("sidebar account role line", () => {
  it("shows Everyday account on the Ky profile", async () => {
    const { App } = await import("./App");
    render(<MemoryRouter initialEntries={["/read"]}><App /></MemoryRouter>);
    await screen.findByText("Primary inbox", {}, { timeout: 5000 });
    expect(document.querySelector(".ky-user-name")?.textContent).toBe("gwen");
    expect(document.querySelector(".ky-user-role")?.textContent).toBe("Everyday account");
  });

  it("omits Everyday account on Krotri while keeping Administrator", async () => {
    vi.resetModules();
    vi.doMock("./brand", async (original: () => Promise<object>) => ({ ...(await original()), profile: "krotri" }));
    try {
      const { App: KrotriApp } = await import("./App");
      render(<MemoryRouter initialEntries={["/read"]}><KrotriApp /></MemoryRouter>);
      await screen.findByText("Primary inbox", {}, { timeout: 5000 });
      expect(document.querySelector(".ky-user-name")?.textContent).toBe("gwen");
      expect(document.querySelector(".ky-user-role")).toBeNull();
      expect(document.body.textContent).not.toContain("Everyday account");

      cleanup();
      role = "admin";
      username = "root";
      render(<MemoryRouter initialEntries={["/read"]}><KrotriApp /></MemoryRouter>);
      await screen.findByText("Primary inbox", {}, { timeout: 5000 });
      expect(document.querySelector(".ky-user-name")?.textContent).toBe("root");
      expect(document.querySelector(".ky-user-role")?.textContent).toBe("Administrator");
    } finally {
      vi.doUnmock("./brand");
      vi.resetModules();
    }
  });
});
