// The routes and the compose editor are loaded on demand (React.lazy and a
// dynamic import of Quill), which the type checker and the bundler both accept
// without ever proving a page actually arrives. These two cases render the
// real App and wait for it.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { App } from "./App";

const getJSON = vi.fn();
const bindSessionUser = vi.fn();

vi.mock("./api/client", () => ({
  getJSON: (url: string) => getJSON(url),
  postJSON: async () => ({}),
  putJSON: async () => ({}),
  deleteJSON: async () => ({}),
  HttpError: class HttpError extends Error {
    status = 0;
    body: unknown = null;
  },
  toErrorMessage: (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback),
  selectMailbox: () => {},
  bindSessionUser: (id: string) => { bindSessionUser(id); return true; },
  sessionMovedNow: () => false,
  subscribeSessionMoved: () => () => {},
  selectedMailboxId: () => "",
  onMailboxGone: () => {},
  mailboxHeaders: () => ({})
}));

// The key session is irrelevant here and its real form pulls in openpgp.
vi.mock("./lib/pgpSession", () => ({
  subscribePGPSession: () => () => {},
  loadPGPSession: async () => ({ bootstrap: null, unlocked: false }),
  clearPGPSession: () => {},
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false
}));

afterEach(cleanup);

beforeEach(() => {
  vi.clearAllMocks();
  getJSON.mockImplementation(async (url: string) => {
    if (url === "/api/auth/me") {
      return { authenticated: true, userId: "u1", username: "gwen", role: "user" };
    }
    if (url.startsWith("/api/inbox/folders")) return { folders: [] };
    if (url.startsWith("/api/sendas")) return { aliases: [] };
    return {};
  });
});

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>
  );
}

describe("lazy loading", () => {
  it("resolves a route chunk into a rendered page", async () => {
    renderAt("/settings/appearance");
    // The route chunk loads under whatever load the rest of the suite puts on
    // the worker; the default 1 s wait was flaky there.
    expect(await screen.findByRole("heading", { level: 2, name: "Appearance" }, { timeout: 5000 })).toBeTruthy();
    // Every write from this tab names the account it signed in as.
    expect(bindSessionUser).toHaveBeenLastCalledWith("u1");
  });

  it("builds the compose editor once the Quill chunk arrives", async () => {
    const user = userEvent.setup();
    const { container } = renderAt("/read");

    // Two chunks load here, the page's and Quill's: no limit but the test's own.
    const arrives = { timeout: 60_000 };
    await user.click(await screen.findByRole("button", { name: "New email" }, arrives));

    // .ql-editor is Quill's own doing: it exists only if the module loaded and
    // the constructor ran against the compose div.
    await vi.waitFor(() => {
      expect(container.querySelector(".ql-editor")).toBeTruthy();
    }, arrives);
  }, 120_000);
});
