import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../ky-ui/brand.json", async () => ({ default: (await import("../ky-ui/brand-krotri.json")).default }));
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// run-4 finding M7: the "Show Remote Content" opt-in was a bare boolean cleared
// by openEmailDetails, so it was only correct for messages opened through that
// one function. The search-results table called setSelected directly. A user
// who unblocked a newsletter's images and then opened an attacker's message
// from search rendered it through the permissive branch having never opted in
// for it — firing every tracking pixel in it, and (with M6) its CSS too.
//
// These are the first component tests in this project. They exist because the
// bug was not in either piece of logic — processEmailHtml is well covered, and
// openEmailDetails does the right thing — but in the wiring between them, which
// is only observable by driving the component.

const selectedBox = vi.fn(() => "");
const getJSON = vi.fn();
const postJSON = vi.fn();

vi.mock("../api/client", async (importOriginal) => ({
  ...await importOriginal<typeof import("../api/client")>(),
  getJSON: (url: string, headers?: Record<string, string>) => headers ? getJSON(url, headers) : getJSON(url),
  selectedMailboxId: () => selectedBox(),
  mailboxHeaders: () => ({}),
  postJSON: (url: string, body: unknown, headers?: Record<string, string>) => headers ? postJSON(url, body, headers) : postJSON(url, body),
  toErrorMessage: (_e: unknown, fallback: string) => fallback
}));

const getPGPMessagePayload = vi.fn();
const verifySignedMessage = vi.fn();

vi.mock("../api/pgp", () => ({
  getPGPMessagePayload: (mailbox: string, id: string) => getPGPMessagePayload(mailbox, id)
}));

// The crypto itself is pgpClient.test.ts's business; these tests are about the
// wiring — that a signed message triggers a check at all, and that what the
// check returns is what the reader renders.
vi.mock("../lib/pgpClient", () => ({
  decryptMessage: vi.fn(),
  verifySignedMessage: (part: string, sig: string, keys: unknown[], sender: string) =>
    verifySignedMessage(part, sig, keys, sender)
}));

vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "me@example.com",
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));

vi.mock("../components/PgpUnlockDialog", () => ({
  PgpUnlockDialog: () => null
}));

import { ReadPage } from "./ReadPage";
import { ReadingPane } from "../settings/sections/ReadingPane";
import { forgetChatPeople } from "../api/kymessage";
import { HttpError } from "../api/client";
import { MailboxContext } from "../app/mailboxes";
import { AuthContext } from "../auth";

// Testing Library only registers auto-cleanup when vitest runs with globals
// enabled, which this project does not. Without it each test inherits the
// previous one's mounted tree and every query matches twice.
afterEach(cleanup);

const TRACKER = "https://tracker.example/pixel.gif";

// The newsletter the user legitimately unblocks.
const newsletter = {
  messageId: "msg-newsletter",
  sender: "news@publisher.example",
  subject: "Weekly Digest",
  body: `<p>Hello</p><img src="${TRACKER}">`,
  status: "read",
  atUtc: "2026-07-27T10:00:00Z"
};

// The message the attacker wants rendered without an opt-in. Only reachable
// through search, which is the path that used to bypass the reset.
const hostile = {
  messageId: "msg-hostile",
  sender: "attacker@evil.example",
  subject: "Invoice attached",
  body: `<p>Pay now</p><img src="${TRACKER}">`,
  status: "unread",
  atUtc: "2026-07-27T11:00:00Z"
};

function mockEndpoints() {
  getJSON.mockImplementation((url: string) => {
    if (url.startsWith("/api/inbox")) {
      return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [newsletter] } });
    }
    if (url.startsWith("/api/labels")) {
      return Promise.resolve({ configured: [], imap: [] });
    }
    if (url.startsWith("/api/mail/search")) {
      return Promise.resolve({ results: [hostile] });
    }
    if (url.startsWith("/api/mail/attachments")) {
      return Promise.resolve({ ok: true, attachments: [] });
    }
    return Promise.resolve({});
  });
  postJSON.mockResolvedValue({ ok: true, results: [] });
}

function renderReadPage(props: { calendarOrigin?: string; chatOrigin?: string } = {}) {
  return render(
    <MemoryRouter>
      <ReadPage {...props} />
    </MemoryRouter>
  );
}

/**
 * The markup the open reader is showing for the message body.
 *
 * An HTML body renders inside a sandboxed iframe (read/EmailBodyFrame.tsx), so
 * the content lives in the frame's srcdoc rather than in the app's own DOM.
 * Asserting through it keeps these tests about what the user sees rather than
 * about which element holds it.
 */
function readerBodyHtml(): string {
  const block = document.querySelector(".email-reader-body-frame, .email-reader-body-block");
  if (!block) throw new Error("no message body is rendered");
  return block instanceof HTMLIFrameElement ? (block.getAttribute("srcdoc") ?? "") : block.innerHTML;
}

describe("remote-content opt-in is per message (run-4 M7)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("does not carry an opt-in from an inbox message to one opened from search", async () => {
    const user = userEvent.setup();
    renderReadPage();

    // 1. Open the newsletter from the inbox and unblock its images, exactly as
    //    a user reasonably would.
    await user.click(await screen.findByText("Weekly Digest"));
    await screen.findByRole("button", { name: "Show images", hidden: true });
    expect(readerBodyHtml()).not.toContain(TRACKER);

    await user.click(screen.getByRole("button", { name: "Show Remote Content", hidden: true }));
    await waitFor(() => expect(readerBodyHtml()).toContain(TRACKER));

    await user.click(screen.getByRole("button", { name: "Close" }));

    // 2. Find the hostile message by search and open it from the results.
    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await user.click(await screen.findByText("Invoice attached"));

    // 3. It must render blocked. The user never opted in for THIS message.
    await waitFor(() => expect(readerBodyHtml()).toContain("Pay now"));
    expect(readerBodyHtml()).not.toContain(TRACKER);
    expect(screen.getByText("Images are not shown, to prevent tracking.")).toBeDefined();
    expect(screen.getByRole("button", { name: "Show Remote Content", hidden: true })).toBeDefined();
  });

  it("re-blocks a message that was unblocked earlier in the session", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await user.click(screen.getByRole("button", { name: "Show Remote Content", hidden: true }));
    await waitFor(() => expect(readerBodyHtml()).toContain(TRACKER));
    await user.click(screen.getByRole("button", { name: "Close" }));

    // Reopening costs another deliberate click — the grant does not persist
    // across opens, even for the same message.
    await user.click(await screen.findByText("Weekly Digest"));
    await screen.findByRole("button", { name: "Show images", hidden: true });
    expect(readerBodyHtml()).not.toContain(TRACKER);
  });

  it("offers the images above the message, and only while some are left out", async () => {
    const user = userEvent.setup();
    renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));
    await user.click(await screen.findByRole("button", { name: "Show images", hidden: true }));

    await waitFor(() => expect(readerBodyHtml()).toContain(TRACKER));
    expect(readerBodyHtml()).toContain("img-src data: https: http:");
    expect(screen.queryByText("Images are not shown, to prevent tracking.")).toBeNull();
    // The button is gone; the focus must not be left on nothing.
    expect(document.activeElement?.textContent).toContain("Weekly Digest");
  });

  it("still lets the user unblock the message opened from search", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await user.click(await screen.findByText("Invoice attached"));

    await screen.findByRole("button", { name: "Show images", hidden: true });
    expect(readerBodyHtml()).not.toContain(TRACKER);
    await user.click(screen.getByRole("button", { name: "Show Remote Content", hidden: true }));
    await waitFor(() => expect(readerBodyHtml()).toContain(TRACKER));
  });
});

describe("opening from search goes through openEmailDetails (run-4 M7)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  // The other half of M7: setSelected left the previous message's attachment
  // list in place and never loaded the new message's, so the reader showed the
  // OLD message's filenames while every download link's href pointed at the
  // NEW message — a link labelled statement.pdf fetching attachment #0 of the
  // attacker's message. Both messages need attachments for this to be visible,
  // since the section only renders when hasAttachments is set.
  it("loads the opened message's attachments instead of keeping the previous message's", async () => {
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox")) {
        return Promise.resolve({
          tabs: ["Primary"],
          byTab: { Primary: [{ ...newsletter, hasAttachments: true }] }
        });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      if (url.startsWith("/api/mail/search")) {
        return Promise.resolve({ results: [{ ...hostile, hasAttachments: true }] });
      }
      if (url.startsWith("/api/mail/attachments")) {
        const name = url.includes("msg-hostile") ? "payload.exe" : "statement.pdf";
        return Promise.resolve({
          ok: true,
          attachments: [{ index: 0, name, mimeType: "application/octet-stream", size: 1024 }]
        });
      }
      return Promise.resolve({});
    });

    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(screen.getByText(/statement\.pdf/)).toBeDefined());
    await user.click(screen.getByRole("button", { name: "Close" }));

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await user.click(await screen.findByText("Invoice attached"));

    await waitFor(() => expect(screen.getByText(/payload\.exe/)).toBeDefined());
    expect(screen.queryByText(/statement\.pdf/)).toBeNull();
  });

  it("says when a search could not look at every message", async () => {
    getJSON.mockImplementation((url: string) => Promise.resolve(
      url.startsWith("/api/inbox") ? { tabs: ["Primary"], byTab: { Primary: [newsletter] } }
        : url.startsWith("/api/labels") ? { configured: [], imap: [] }
          : url.startsWith("/api/mail/search") ? { results: [hostile], incomplete: !url.includes("whole"), ...(url.includes("whole") ? { lost: ["8", "9"], tooLarge: ["10"] } : {}) }
            : {}
    ));
    const user = userEvent.setup();
    renderReadPage();

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await screen.findByText("Invoice attached");
    expect(screen.getByRole("button", { name: "Search again" })).toBeDefined();
    await user.type(screen.getByRole("searchbox", { name: "Search mail" }), " whole{Enter}");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Search again" })).toBeNull());
    // Lost text is said too, and searching again would not help.
    expect(screen.getByText(/The text of 2 messages was lost/)).toBeDefined();
  });

  // Opening from search is opening: it marks the message read, which
  // setSelected did not do.
  it("marks a message opened from search as read", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");
    await user.click(await screen.findByText("Invoice attached"));

    await waitFor(() =>
      expect(
        postJSON.mock.calls.some(
          ([url, body]) =>
            url === "/api/inbox/actions" &&
            (body as { action?: string; messageIds?: string[] }).action === "read" &&
            (body as { messageIds?: string[] }).messageIds?.includes("msg-hostile")
        )
      ).toBe(true)
    );
  });
});

// Guards the assumption the search half of M7 rests on: search is scoped to the
// current mailbox, so routing its clicks through openEmailDetails — which marks
// the message read via the current-mailbox action endpoint — acts on the right
// message. If search ever spans mailboxes, that read action becomes wrong and
// this test should fail loudly rather than the bug being found in production.
describe("search scope", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("scopes the search request to the listed mailbox", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.type(await screen.findByRole("searchbox", { name: "Search mail" }), "invoice{Enter}");

    // The list sends no mailbox (the account's configured folder), so search
    // must not either: a literal INBOX searched a different folder.
    await waitFor(() => {
      const searchCall = getJSON.mock.calls.map(([url]) => url).find((url: string) => url.startsWith("/api/mail/search"));
      expect(searchCall).toBeDefined();
      expect(searchCall).not.toContain("mailbox=");
    });
  });
});

describe("drag source folder", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("names the listed folder as listed, so the server resolves the account's default", async () => {
    renderReadPage();
    const row = (await screen.findByRole("checkbox", { name: "Select email Weekly Digest" })).closest("tr")!;
    const data: Record<string, string> = {};
    const dataTransfer = { setData: (type: string, value: string) => { data[type] = value; }, effectAllowed: "" };
    row.dispatchEvent(Object.assign(new Event("dragstart", { bubbles: true }), { dataTransfer }));
    // A literal "INBOX" moved INBOX's same UID when the default is another folder.
    expect(JSON.parse(data["application/x-kypost-mailbox"])).toEqual({ messageIds: ["msg-newsletter"], mailbox: "" });
  });
});

describe("drafts folder by role", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  for (const [path, special, opens] of [
    ["Brouillons", "drafts", true],
    ["Old drafts correspondence", undefined, false]
  ] as const) {
    it(`${opens ? "opens" : "does not open"} a message in "${path}" in the composer`, async () => {
      const onOpenDraft = vi.fn();
      render(
        <MemoryRouter initialEntries={[`/?mailbox=${encodeURIComponent(path)}`]}>
          <ReadPage onOpenDraft={onOpenDraft} folders={[{ path, special, deletable: true }]} />
        </MemoryRouter>
      );
      await userEvent.click(await screen.findByText("Weekly Digest"));
      await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(opens ? 1 : 0));
      if (!opens) expect(onOpenDraft).not.toHaveBeenCalled();
    });
  }

  for (const kept of [true, false]) {
    it(`opens the message a "not sent" notice is about, ${kept ? "from Drafts" : "or just Drafts when it is gone"}`, async () => {
      const notice = { ...newsletter, messageId: "n", subject: "A message wasn't sent", body: "text", returnedDraft: "d" };
      const draft = { ...newsletter, messageId: "d", subject: "Lunch", body: "text" };
      getJSON.mockImplementation((url: string) => {
        if (url.startsWith("/api/inbox")) {
          const drafts = url.includes("mailbox=Brouillons");
          return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: drafts ? [{ ...draft, messageId: kept ? "d" : "other" }] : [notice] } });
        }
        return Promise.resolve(url.startsWith("/api/mail/attachments") ? { ok: true, attachments: [] } : {});
      });
      const onOpenDraft = vi.fn();
      render(
        <MemoryRouter>
          <ReadPage onOpenDraft={onOpenDraft} folders={[{ path: "Brouillons", special: "drafts", deletable: true }]} />
        </MemoryRouter>
      );
      await userEvent.click(await screen.findByText("A message wasn't sent"));
      await userEvent.click(await screen.findByRole("button", { name: "Open the draft" }));
      await screen.findByText("Lunch");
      if (kept) await waitFor(() => expect(onOpenDraft).toHaveBeenCalledWith(expect.objectContaining({ subject: "Lunch" })));
      else expect(onOpenDraft).not.toHaveBeenCalled();
    });
  }
});

describe("message list toolbar", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  const searchCalls = () => getJSON.mock.calls.map(([url]) => url as string).filter((url) => url.startsWith("/api/mail/search"));

  it("searches once typing pauses, in the chosen field, and Enter reruns it once", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByRole("radio", { name: "Subject" }));
    await user.type(screen.getByRole("searchbox", { name: "Search mail" }), "invoice");
    expect(await screen.findByText("Found 1 result")).toBeDefined();
    expect(searchCalls()).toHaveLength(1);
    expect(searchCalls()[0]).toContain("q=invoice&field=subject");

    await user.keyboard("{Enter}");
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(searchCalls()).toHaveLength(2);

    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.queryByText(/^Found/)).toBeNull();
    expect(screen.getByRole("searchbox", { name: "Search mail" })).toBe(document.activeElement);
  });

  it("puts labelled bulk actions in the list header while rows are selected", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByRole("checkbox", { name: "Select email Weekly Digest" }));
    const bar = screen.getByRole("toolbar", { name: "Selected messages" });
    expect(bar.closest("thead")).not.toBeNull();
    expect(within(bar).getByText("1 selected")).toBeDefined();
    for (const label of ["Delete", "Archive", "Spam", "Snooze", "Mark read", "Print"]) {
      expect(within(bar).getByRole("button", { name: label }).textContent).toBe(label);
    }

    await user.click(within(bar).getByRole("button", { name: "Clear selection" }));
    expect(screen.queryByRole("toolbar", { name: "Selected messages" })).toBeNull();
    expect(screen.getByRole("button", { name: /^Sender/ })).toBeDefined();
  });
});

describe("reading pane off", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
    localStorage.setItem("kypost-reading-pane", "off");
    // A wide screen: the reader opens in the layout, not as a pop-up.
    vi.spyOn(window, "matchMedia").mockImplementation((query: string) => ({ matches: query === "(min-width: 1100px)" }) as MediaQueryList);
  });
  afterEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("opens the message over the list and goes back on Back or Escape", async () => {
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Weekly Digest"));
    expect(document.querySelector(".read-layout")?.getAttribute("data-pane")).toBe("off");
    expect(screen.queryByRole("separator")).toBeNull();
    const reader = document.querySelector<HTMLDialogElement>(".email-reader-backdrop");
    expect(reader?.open).toBe(true);

    await user.keyboard("{Escape}");
    await waitFor(() => expect(reader?.open).toBe(false));

    await user.click(await screen.findByText("Weekly Digest"));
    await waitFor(() => expect(reader?.open).toBe(true));
    await user.click(screen.getByRole("button", { name: "Back" }));
    await waitFor(() => expect(reader?.open).toBe(false));
  });
});

describe("reading pane setting applies to an open inbox", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
    localStorage.setItem("kypost-read-list-width", "60");
    localStorage.setItem("kypost-read-list-height", "30");
    vi.spyOn(window, "matchMedia").mockImplementation((query: string) => ({ matches: query === "(min-width: 1100px)" }) as MediaQueryList);
  });
  afterEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  const layout = () => document.querySelector(".read-layout");

  it("follows Settings in this tab without remounting the inbox", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ReadingPane />
        <ReadPage />
      </MemoryRouter>
    );
    await screen.findByText("Weekly Digest");
    const mounted = layout();
    expect(mounted?.getAttribute("data-pane")).toBe("right");
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("60");

    await user.click(screen.getByRole("radio", { name: "Below list" }));
    expect(layout()).toBe(mounted);
    expect(mounted?.getAttribute("data-pane")).toBe("below");
    expect(screen.getByRole("separator").getAttribute("aria-orientation")).toBe("horizontal");
    // The height's own saved share, not the width's carried over.
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("30");

    await user.click(screen.getByRole("radio", { name: "Off" }));
    expect(layout()).toBe(mounted);
    expect(mounted?.getAttribute("data-pane")).toBe("off");
    expect(screen.queryByRole("separator")).toBeNull();
  });

  it("follows a change saved in another tab", async () => {
    renderReadPage();
    await screen.findByText("Weekly Digest");
    const mounted = layout();
    expect(mounted?.getAttribute("data-pane")).toBe("right");

    // Another tab's save: this tab sees the new value and a storage event, never its own event.
    act(() => {
      localStorage.setItem("kypost-reading-pane", "off");
      window.dispatchEvent(new StorageEvent("storage", { key: "kypost-reading-pane", newValue: "off" }));
    });
    expect(layout()).toBe(mounted);
    expect(mounted?.getAttribute("data-pane")).toBe("off");
    expect(screen.queryByRole("separator")).toBeNull();
  });
});

// A signed message that is NOT encrypted. This population — mail that is
// authenticated without being secret — is what showed no indicator at all,
// because the whole badge block was nested inside `selected.pgpEncrypted ?`.
const signedMail = {
  messageId: "msg-signed",
  sender: "Sender <sender@example.com>",
  subject: "Signed Notice",
  body: "<p>server copy</p>",
  status: "unread",
  atUtc: "2026-08-11T10:00:00Z",
  pgpSigned: true,
  pgpEncrypted: false
};

describe("signature status on unencrypted signed mail", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getJSON.mockImplementation((url: string) => {
      if (url.startsWith("/api/inbox")) {
        return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [signedMail] } });
      }
      if (url.startsWith("/api/labels")) return Promise.resolve({ configured: [], imap: [] });
      if (url.startsWith("/api/mail/attachments")) return Promise.resolve({ ok: true, attachments: [] });
      return Promise.resolve({});
    });
    postJSON.mockResolvedValue({ ok: true, results: [] });
    getPGPMessagePayload.mockResolvedValue({
      messageId: 1,
      mailbox: "INBOX",
      encryptedPayload: "",
      signaturePayload: "-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----",
      signedPartBase64: "cGFydA==",
      body: "server copy",
      signerKeys: []
    });
  });

  it("lists attachments decoded from the verified part as downloads", async () => {
    URL.createObjectURL = vi.fn(() => "blob:kypost/att");
    URL.revokeObjectURL = vi.fn();
    verifySignedMessage.mockResolvedValue({
      body: "signed copy",
      bodyMode: "plain",
      signed: true,
      verified: true,
      signerFingerprint: "ABCDEF0123456789",
      signerConflict: false,
      attachments: [{ name: "invoice.pdf", mimeType: "application/pdf", bytes: Uint8Array.from([37, 80]) }],
      attachmentsOmitted: 1
    });
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Signed Notice"));

    const link = await screen.findByRole("link", { name: /invoice\.pdf/ });
    expect(link.getAttribute("download")).toBe("invoice.pdf");
    expect(link.getAttribute("href")).toBe("blob:kypost/att");
    expect(screen.getByText(/1 attachment not shown/)).toBeDefined();
    // The server's outer list is not consulted once a verified list exists.
    expect(getJSON.mock.calls.some((call) => String(call[0]).includes("/api/mail/attachment"))).toBe(false);
  });

  it("shows a signature badge, with no encryption badge", async () => {
    verifySignedMessage.mockResolvedValue({
      body: "signed copy",
      bodyMode: "plain",
      signed: true,
      verified: true,
      signerFingerprint: "ABCDEF0123456789",
      signerConflict: false
    });
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Signed Notice"));

    expect(await screen.findByText("signature verified")).toBeDefined();
    expect(screen.queryByText("PGP: encrypted")).toBeNull();
  });

  // The badge must describe the bytes on screen. Rendering the server's copy
  // under a verdict computed over a different copy is what makes a signature
  // indicator meaningless.
  it("renders the body parsed out of the verified part, not the server's", async () => {
    verifySignedMessage.mockResolvedValue({
      body: "signed copy",
      bodyMode: "plain",
      signed: true,
      verified: true,
      signerFingerprint: "ABCDEF0123456789",
      signerConflict: false
    });
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Signed Notice"));

    await waitFor(() => expect(readerBodyHtml()).toContain("signed copy"));
    expect(readerBodyHtml()).not.toContain("server copy");
  });

  // No key for this sender is the ordinary case for a first-time
  // correspondent, not evidence of forgery — so the copy admits a gap rather
  // than accusing anyone.
  it("distinguishes an unverifiable signature from a mismatched one", async () => {
    verifySignedMessage.mockResolvedValue({
      body: "signed copy",
      bodyMode: "plain",
      signed: true,
      verified: false,
      signerFingerprint: "",
      signerConflict: false
    });
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Signed Notice"));

    expect(
      await screen.findByText("signature could not be checked")
    ).toBeDefined();
    expect(screen.queryByText("signature does not match sender")).toBeNull();
  });

  it("keeps the message readable when the payload fetch fails", async () => {
    getPGPMessagePayload.mockRejectedValue(new Error("network"));
    const user = userEvent.setup();
    renderReadPage();

    await user.click(await screen.findByText("Signed Notice"));

    await waitFor(() => expect(readerBodyHtml()).toContain("server copy"));
    expect(
      await screen.findByText("signature could not be checked")
    ).toBeDefined();
  });
});

describe("reader layout", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("titles the reader with the subject and leads with Reply", async () => {
    const user = userEvent.setup();
    renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));

    const dialog = await screen.findByRole("dialog", { name: "Weekly Digest" });
    expect(within(dialog).getByRole("heading", { level: 2, name: "Weekly Digest" })).toBeDefined();
    // JSDOM lacks native popover operations; real-browser checks cover visibility/dismissal.
    const names = within(dialog).getAllByRole("button", { hidden: true }).map((b) => b.getAttribute("aria-label") ?? b.textContent);
    expect(names.slice(0, 6)).toEqual(["Close", "Reply", "Reply All", "Forward", "Delete", "More actions"]);
    expect(names).toEqual(
      expect.arrayContaining(["Archive", "Snooze", "Mark as unread", "Mark as Spam", "Print", "Show Remote Content"])
    );
  });

  it("offers Reply with meeting only when KyCalendar is in the suite, prefilled from the message", async () => {
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    const user = userEvent.setup();
    const { unmount } = renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));
    expect(within(await screen.findByRole("dialog", { name: "Weekly Digest" })).queryByRole("button", { name: "Reply with meeting" })).toBeNull();
    unmount();

    renderReadPage({ calendarOrigin: "https://cal.example" });
    await user.click(await screen.findByText("Weekly Digest"));
    await user.click(within(await screen.findByRole("dialog", { name: "Weekly Digest" })).getByRole("button", { name: "Reply with meeting" }));
    expect(open).toHaveBeenCalledTimes(1);
    const [url, target, features] = open.mock.calls[0] as [string, string, string];
    const q = new URL(url).searchParams;
    expect(url.startsWith("https://cal.example/new?")).toBe(true);
    expect([q.get("title"), q.get("attendees"), target, features]).toEqual(["Weekly Digest", "news@publisher.example", "_blank", "noopener,noreferrer"]);
    open.mockRestore();
  });

  it("offers Chat beside the sender only for an organisation person, and opens the checked link in a new tab", async () => {
    forgetChatPeople();
    const tab = { opener: {}, location: { replace: vi.fn() }, close: vi.fn() };
    const open = vi.spyOn(window, "open").mockReturnValue(tab as unknown as Window);
    postJSON.mockImplementation((url: string, body: { addresses?: string[] }) => {
      if (url === "/api/kymessage/people") return Promise.resolve({ inside: body.addresses });
      if (url === "/api/kymessage/chat") return Promise.resolve({ url: "https://chat.example/#/user/@news:publisher.example" });
      return Promise.resolve({ ok: true, results: [] });
    });
    const user = userEvent.setup();
    const { unmount } = renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));
    await screen.findByRole("dialog", { name: "Weekly Digest" });
    expect(screen.queryByRole("button", { name: "Chat" })).toBeNull();
    expect(postJSON).not.toHaveBeenCalledWith("/api/kymessage/people", expect.anything());
    unmount();

    renderReadPage({ chatOrigin: "https://chat.example" });
    await user.click(await screen.findByText("Weekly Digest"));
    await user.click(await within(await screen.findByRole("dialog", { name: "Weekly Digest" })).findByRole("button", { name: "Chat" }));
    expect(postJSON).toHaveBeenCalledWith("/api/kymessage/people", { addresses: ["news@publisher.example"] });
    expect(postJSON).toHaveBeenCalledWith("/api/kymessage/chat", { address: "news@publisher.example" });
    expect(open).toHaveBeenCalledWith("", "_blank");
    expect(tab.opener).toBeNull();
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith("https://chat.example/#/user/@news:publisher.example"));
    open.mockRestore();
  });

  it("shows Delete in the action row, not in More actions, and deletes and closes from there", async () => {
    postJSON.mockResolvedValue({ ok: true, failed: [], processed: 1 });
    const user = userEvent.setup();
    renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));

    const dialog = await screen.findByRole("dialog", { name: "Weekly Digest" });
    const menu = dialog.querySelector<HTMLElement>("[popover]");
    expect(menu).not.toBeNull();
    expect(within(menu!).queryByRole("button", { name: /delete/i, hidden: true })).toBeNull();
    const del = within(dialog).getByRole("button", { name: "Delete" });
    expect(menu!.contains(del)).toBe(false);
    expect(del.closest(".email-reader-actions")).not.toBeNull();
    expect(del.querySelector("svg")).not.toBeNull();

    await user.click(del);
    await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/inbox/actions", expect.objectContaining({ action: "delete", messageIds: [newsletter.messageId] })));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Weekly Digest" })).toBeNull());
  });

  it("updates read status in place in both directions without dropping the message", async () => {
    postJSON.mockResolvedValue({ ok: true, failed: [], processed: 1 });
    const user = userEvent.setup();
    renderReadPage();
    const row = (await screen.findByLabelText("Select email Weekly Digest")).closest("tr");
    expect(row?.classList.contains("inbox-row-unread")).toBe(false);
    await user.click(screen.getByText("Weekly Digest"));
    await user.click(screen.getByRole("button", { name: "Mark as unread", hidden: true }));
    await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/inbox/actions", expect.objectContaining({ action: "unread", messageIds: [newsletter.messageId] })));
    const read = await screen.findByRole("button", { name: "Mark as Read", hidden: true });
    expect(screen.getByRole("dialog", { name: "Weekly Digest" })).toBeDefined();
    expect(row?.classList.contains("inbox-row-unread")).toBe(true);
    await user.click(read);
    await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/inbox/actions", expect.objectContaining({ action: "read", messageIds: [newsletter.messageId] })));
    expect(await screen.findByRole("button", { name: "Mark as unread", hidden: true })).toBeDefined();
    expect(row?.classList.contains("inbox-row-unread")).toBe(false);
    expect(getJSON.mock.calls.filter(([url]) => String(url).startsWith("/api/inbox?"))).toHaveLength(1);
  });

  it("keeps the remote-content tool identity when its label flips", async () => {
    const user = userEvent.setup();
    renderReadPage();
    await user.click(await screen.findByText("Weekly Digest"));
    await screen.findByRole("button", { name: "Show images", hidden: true });
    expect(readerBodyHtml()).not.toContain(TRACKER);

    const toggle = screen.getByRole("button", { name: "Show Remote Content", hidden: true });
    // Native popover keyboard/focus is verified in the real-browser regression.
    await user.click(toggle);

    await waitFor(() => expect(readerBodyHtml()).toContain(TRACKER));
    expect(screen.getByRole("button", { name: "Hide Remote Content", hidden: true })).toBe(toggle);
    expect(toggle.getAttribute("title")).toBe("Hide Remote Content");
  });
});

describe("reader sender blocks", () => {
  const auth = { authenticated: true, userId: "member-a", ssoSession: true, hasPassword: false };
  const days = Array.from({ length: 30 }, (_, i) => ({ date: `2026-11-${String(i + 1).padStart(2, "0")}`, count: 0 }));
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("uses the parsed sender, names the exact target safely, and leaves the message open", async () => {
    const sender = '"<img src=x> ‮ fake@elsewhere.example" <news͏+tag@publisher.example>';
    const get = getJSON.getMockImplementation();
    getJSON.mockImplementation((url: string) => {
      if (url === "/api/mail/blocks") return Promise.resolve({ blocks: [], days });
      if (url.startsWith("/api/inbox?")) return Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [{ ...newsletter, sender }] } });
      return get?.(url);
    });
    postJSON.mockResolvedValue({ block: { id: "b".repeat(32), kind: "domain", value: "publisher.example" } });
    render(<MemoryRouter><AuthContext.Provider value={auth}><ReadPage /></AuthContext.Provider></MemoryRouter>);
    const user = userEvent.setup();
    await user.click(await screen.findByText("Weekly Digest"));
    expect(getJSON).toHaveBeenCalledWith("/api/mail/blocks", { "X-KyPost-User": "member-a" });
    const reader = await screen.findByRole("dialog", { name: "Weekly Digest" });
    await user.click(within(reader).getByRole("button", { name: "More actions" }));
    await user.click(within(reader).getByRole("button", { name: "Block address…", hidden: true }));
    const address = await screen.findByRole("dialog", { name: "Block address" });
    expect(within(address).getByText("news[U+034F]+tag@publisher.example")).toBeDefined();
    expect(address.textContent).not.toContain("fake@elsewhere.example");
    expect(address.querySelector("img")).toBeNull();
    fireNativeCancel(address);
    expect(screen.queryByRole("dialog", { name: "Block address" })).toBeNull();
    expect(postJSON).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(within(reader).getByRole("button", { name: "More actions" }));

    await user.click(within(reader).getByRole("button", { name: "Block domain…", hidden: true }));
    const domain = within(await screen.findByRole("dialog", { name: "Block domain" }));
    expect(domain.getByText("publisher.example")).toBeDefined();
    expect(domain.getByText(/Only this exact domain matches, not its subdomains/)).toBeDefined();
    await user.click(domain.getByRole("button", { name: "Confirm with Krotri Account" }));
    expect(await within(reader).findByText("Sender block added.")).toBeDefined();
    expect(within(reader).getByRole("heading", { name: "Weekly Digest" })).toBeDefined();
    expect(postJSON.mock.calls).toEqual([["/api/mail/blocks", { kind: "domain", value: "publisher.example" }, { "X-KyPost-User": "member-a" }]]);
  });

  it("does not offer blocking for an unavailable account", async () => {
    const get = getJSON.getMockImplementation();
    getJSON.mockImplementation((url: string) => url === "/api/mail/blocks"
      ? Promise.reject(new HttpError("not found", 404, undefined)) : get?.(url));
    render(<MemoryRouter><AuthContext.Provider value={auth}><ReadPage /></AuthContext.Provider></MemoryRouter>);
    await userEvent.click(await screen.findByText("Weekly Digest"));
    const reader = await screen.findByRole("dialog", { name: "Weekly Digest" });
    expect(within(reader).queryByRole("button", { name: /^Block (address|domain)/, hidden: true })).toBeNull();
  });
});

function fireNativeCancel(dialog: HTMLElement) {
  act(() => { dialog.dispatchEvent(new Event("cancel", { cancelable: true, bubbles: true })); });
}

describe("a sender's name with an address in it", () => {
  it("shows and answers the address the message came from", async () => {
    vi.clearAllMocks();
    mockEndpoints();
    const get = getJSON.getMockImplementation();
    const mail = { ...signedMail, sender: String.raw`"x, evil@planted.test, \" <real@x.test>`, pgpSigned: false };
    getJSON.mockImplementation((url: string) => url.startsWith("/api/inbox") ? Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [mail] } }) : get?.(url));
    const onOpenDraft = vi.fn();
    render(<MemoryRouter><ReadPage onOpenDraft={onOpenDraft} /></MemoryRouter>);
    await userEvent.click(await screen.findByText("Signed Notice"));
    const reader = await screen.findByRole("dialog", { name: "Signed Notice" });
    expect(reader.querySelector(".email-reader-sender")?.textContent).toMatch(/<real@x\.test>$/);
    await userEvent.click(within(reader).getByRole("button", { name: "Reply" }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0]).toMatchObject({ sentTo: "real@x.test" });
  });
});

describe("page head", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEndpoints();
  });

  it("leads the Inbox with one line and New email as its primary action", async () => {
    const user = userEvent.setup();
    const onCompose = vi.fn();
    render(
      <MemoryRouter>
        <ReadPage onCompose={onCompose} />
      </MemoryRouter>
    );

    const head = (await screen.findByRole("heading", { level: 1, name: "Inbox" })).closest("header.ky-page-head") as HTMLElement;
    expect(within(head).getByText("New mail lands here, newest first.")).toBeTruthy();
    await user.click(within(head).getByRole("button", { name: "New email" }));
    expect(onCompose).toHaveBeenCalledTimes(1);
  });

  it("gives other folders no Inbox lede", async () => {
    render(
      <MemoryRouter initialEntries={["/read?mailbox=Sent"]}>
        <ReadPage onCompose={() => {}} />
      </MemoryRouter>
    );

    await screen.findByRole("heading", { level: 1, name: "Sent" });
    expect(screen.queryByText("New mail lands here, newest first.")).toBeNull();
  });
});

describe("read-only shared mailbox reporting", () => {
  const box = "shared-box";
  const auth = { authenticated: true, userId: "member-a", ssoSession: true, hasPassword: false };
  // Empty display fields, timestamp and nonce in a structurally valid stamp.
  const receipt = "X-KyPost-Receipt: v=1; p=" + btoa("\0".repeat(91)).replaceAll("=", "") + "; s=" + "a".repeat(86);
  beforeEach(() => {
    vi.clearAllMocks();
    selectedBox.mockReturnValue(box);
    mockEndpoints();
    const get = getJSON.getMockImplementation();
    getJSON.mockImplementation((url: string) => url.startsWith("/api/inbox?")
      ? Promise.resolve({ tabs: ["Primary"], byTab: { Primary: [{ ...newsletter, receipt }] } }) : get?.(url));
  });
  afterEach(() => { selectedBox.mockReturnValue(""); });

  it.each(["inbox", "forbidden", "canceled", "pending", "active"])("limits actions to an existing withdrawal (%s)", async (status) => {
    const user = userEvent.setup();
    const inbox = status === "inbox";
    postJSON.mockImplementation(async (url: string) => {
      if (url.endsWith("/state") && status === "forbidden") throw new HttpError("forbidden", 403, null);
      return { intent_status: status === "pending" ? "canceled" : status, cancellation_pending: status === "pending", next_expected_generation: null };
    });
    render(<MemoryRouter initialEntries={[inbox ? "/" : "/?mailbox=Junk&box=" + box]}>
      <AuthContext.Provider value={auth}><MailboxContext.Provider value={{ selected: box, mailboxes: [
        { id: auth.userId, kind: "primary", addresses: [] }, { id: box, kind: "shared", shared: true, canReport: false, addresses: [] },
      ] }}><ReadPage /></MailboxContext.Provider></AuthContext.Provider>
    </MemoryRouter>);
    await user.click(await screen.findByText("Weekly Digest"));
    const reader = within(await screen.findByRole("dialog", { name: "Weekly Digest" }));
    expect(reader.queryByRole("button", { name: "Mark as Spam", hidden: true })).toBeNull();
    if (inbox) expect(postJSON).not.toHaveBeenCalled();
    else await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/mail/spam-reports/state",
      { messageRef: newsletter.messageId, nonce: "A".repeat(16) }, { "X-KyPost-User": auth.userId }));
    if (status !== "active" && status !== "pending") {
      expect(reader.queryByRole("button", { name: "Not Spam", hidden: true })).toBeNull();
      return;
    }
    await user.click(await reader.findByRole("button", { name: "Not Spam", hidden: true }));
    const dialog = within(await screen.findByRole("dialog", { name: "Not Spam" }));
    await user.click(dialog.getByRole("button", { name: "Not Spam" }));
    expect(postJSON).toHaveBeenLastCalledWith("/api/mail/spam-reports/cancel",
      { messageRef: newsletter.messageId, receipt }, { "X-KyPost-User": auth.userId });
  });
});
