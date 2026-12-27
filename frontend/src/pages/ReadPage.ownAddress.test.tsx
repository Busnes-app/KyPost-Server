import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

// A reply, a forward and an invitation answer come from the address the
// message was delivered to, which the body's receipt names.

const getJSON = vi.fn();
const getBytes = vi.fn();
const postJSON = vi.fn();
vi.mock("../api/client", async (importOriginal) => ({
  ...await importOriginal<typeof import("../api/client")>(),
  getJSON: (url: string) => getJSON(url),
  getBytes: (url: string) => getBytes(url),
  mailboxHeaders: () => ({}),
  selectedMailboxId: () => "",
  postJSON: (url: string, body: unknown) => postJSON(url, body)
}));
vi.mock("../lib/pgpSession", () => ({
  accountAddress: () => "bob@example.com",
  isClientProtected: () => false,
  pgpCustody: () => "other",
  needsUnlock: () => false,
  subscribePGPSession: () => () => {}
}));

import { HttpError } from "../api/client";
import { MailboxContext, type UserMailbox } from "../app/mailboxes";
import { ReadPage } from "./ReadPage";

afterEach(cleanup);

const quiet = "quiet.otter.4821@example.com";
const mailboxes = [{ id: "u1", kind: "primary" as const, addresses: ["bob@example.com", quiet], masked: [quiet] }];
const message = { messageId: "42", sender: "shop@example.net", sentTo: "list@example.net", subject: "Your order", status: "read", atUtc: "2026-09-14T10:00:00Z", hasAttachments: true };
const invite = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:u1\r\nSEQUENCE:0\r\nSUMMARY:Pick-up\r\nDTSTART:20261020T100000Z\r\n" +
  "DTEND:20261020T110000Z\r\nORGANIZER:mailto:shop@example.net\r\nATTENDEE:mailto:list@example.net\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
let deliveredTo: () => Promise<string[] | undefined>;

beforeEach(() => {
  vi.clearAllMocks();
  message.sentTo = "list@example.net";
  message.sender = "shop@example.net";
  window.localStorage.clear();
  deliveredTo = async () => [quiet];
  getJSON.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/inbox")) return { tabs: ["Primary"], byTab: { Primary: [message] } };
    if (url.startsWith("/api/labels")) return { configured: [], imap: [] };
    if (url.startsWith("/api/mail/body")) return { body: "hello", bodyMode: "plain", deliveredTo: await deliveredTo() };
    if (url.startsWith("/api/mail/attachments")) {
      return { attachments: [{ index: 1, name: "invite.ics", mimeType: "text/calendar", size: 300, calendarMethod: "REQUEST" }] };
    }
    return {};
  });
  getBytes.mockResolvedValue(new TextEncoder().encode(invite));
  postJSON.mockImplementation(async (url: string) => {
    if (url === "/api/calendar/rsvp") throw new HttpError("off", 409, { code: "kycalendar_off" });
    return { ok: true, calendarReply: true, results: [], failed: [] };
  });
});

async function open({ known, own = mailboxes, path = "/", ...props }: { calendarOrigin?: string; known?: boolean; own?: UserMailbox[]; path?: string } = {}) {
  const onOpenDraft = vi.fn();
  const user = userEvent.setup();
  const page = (listed: boolean) => (
    <MailboxContext.Provider value={{ mailboxes: listed ? own : [], selected: "", known: listed }}>
      <MemoryRouter initialEntries={[path]}><ReadPage onOpenDraft={onOpenDraft} {...props} /></MemoryRouter>
    </MailboxContext.Provider>
  );
  const { rerender } = render(page(known !== false));
  await user.click(await screen.findByText("Your order"));
  return { user, onOpenDraft, listArrives: () => rerender(page(true)) };
}

describe("the address a message was delivered to", () => {
  it.each([
    ["Reply", "the receipt's", async () => [quiet], quiet],
    ["Forward", "the receipt's", async () => [quiet], quiet],
    ["Forward", "nobody's of this user", async () => ["gone.fox.1234@example.com"], null],
    ["Reply", "unreadable", async () => { throw new Error("offline"); }, null]
  ] as const)("%s uses it: %s", async (action, _name, receipt, from) => {
    deliveredTo = receipt as typeof deliveredTo;
    const { user, onOpenDraft } = await open();
    await user.click(await screen.findByRole("button", { name: action, hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0]).toMatchObject({ from });
  });

  it("forwards without the user's own addresses in the quoted header", async () => {
    message.sentTo = "Bob <bob@example.com>, list@example.net";
    const { user, onOpenDraft } = await open();
    await user.click(await screen.findByRole("button", { name: "Forward", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const { body } = onOpenDraft.mock.calls[0][0];
    expect(body).not.toContain("bob@example.com");
    expect(body).toContain("<strong>To:</strong> list@example.net</p>");
  });

  it.each([
    ["shop@example.net", "/", "shop@example.net", "list@example.net"],
    ["bob@example.com", "/?mailbox=Sent", "list@example.net", ""],
    // An own address no longer listed: Sent shows it.
    ["gone.fox.1234@example.com", "/?mailbox=Sent", "list@example.net", ""]
  ])("replies to all without the user's own addresses: from %s in %s", async (sender, path, to, cc) => {
    message.sender = sender;
    message.sentTo = `Bob <bob@example.com>, ${quiet}, old.owl.5566@example.com, list@example.net`;
    deliveredTo = async () => ["old.owl.5566@example.com"];
    const { user, onOpenDraft } = await open({ path });
    await user.click(await screen.findByRole("button", { name: "Reply All", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0]).toMatchObject({ sentTo: to, cc });
  });

  it("forwards without names while masked addresses exist", async () => {
    message.sender = '"bob@example.com" <shop@example.net>';
    const { user, onOpenDraft } = await open();
    await user.click(await screen.findByRole("button", { name: "Forward", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0].body).toContain("<strong>From:</strong> shop@example.net</p>");
    expect(onOpenDraft.mock.calls[0][0].body).not.toContain("bob@example.com");
  });

  it.each([
    ["the masked one", async () => [quiet], false],
    ["a plus tag of the masked one", async () => ["quiet.otter.4821+x@example.com"], false],
    ["none of this user's", async () => ["gone.fox.1234@example.com"], false],
    ["the main one", async () => ["bob@example.com"], true]
  ] as const)("offers a meeting only for mail to an address that may show: %s", async (_name, receipt, offered) => {
    deliveredTo = receipt as unknown as typeof deliveredTo;
    await open({ calendarOrigin: "https://cal.example" });
    await screen.findByText("hello");
    expect(screen.queryByRole("button", { name: "Reply with meeting", hidden: true }) !== null).toBe(offered);
  });

  it("offers no meeting and no invitation answer until the mailbox list is known", async () => {
    deliveredTo = async () => ["bob@example.com"];
    const { listArrives } = await open({ calendarOrigin: "https://cal.example", known: false });
    await screen.findByText("hello");
    await screen.findAllByText(/invite\.ics/);
    expect(screen.queryByRole("button", { name: "Reply with meeting", hidden: true })).toBeNull();
    expect(screen.queryByRole("button", { name: "Accept", hidden: true })).toBeNull();
    listArrives();
    await screen.findByRole("button", { name: "Reply with meeting", hidden: true });
    await screen.findByRole("button", { name: "Accept", hidden: true });
  });

  // A masked address since deleted is in no list: only the receipt, or the Sent folder, says it was the user's.
  const gone = "gone.fox.1234@example.com";
  const onlyMain = [{ id: "u1", kind: "primary" as const, addresses: ["bob@example.com"] }];
  it.each([
    ["received", "shop@example.net", `${gone}, list@example.net`, async () => [gone], "/"],
    ["received at a plus tag", "shop@example.net", "gone.fox.1234+x@example.com, list@example.net", async () => ["gone.fox.1234+x@example.com"], "/"],
    ["sent", gone, "list@example.net", async (): Promise<undefined> => undefined, "/?mailbox=Sent"]
  ] as const)("keeps an address no longer listed to itself: %s", async (_name, sender, sentTo, receipt, path) => {
    deliveredTo = receipt as unknown as typeof deliveredTo;
    message.sender = sender;
    message.sentTo = sentTo;
    const { user, onOpenDraft } = await open({ own: onlyMain, path, calendarOrigin: "https://cal.example" });
    await screen.findByText("hello");
    expect(screen.queryByRole("button", { name: "Reply with meeting", hidden: true })).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Forward", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const { from, body } = onOpenDraft.mock.calls[0][0];
    expect(from).toBeNull();
    expect(body).not.toContain("gone.fox");
    expect(body).toContain("<strong>To:</strong> list@example.net</p>");
  });

  it.each([
    ["received", "shop@example.net", async () => ["bob@example.com"], "/", "bob@example.com"],
    ["received without a receipt", "shop@example.net", async (): Promise<undefined> => undefined, "/", "bob@example.com"],
    ["sent", "bob@example.com", async (): Promise<undefined> => undefined, "/?mailbox=Sent", "bob@example.com"]
  ] as const)("changes nothing for mail of a listed address without masked ones: %s", async (_name, sender, receipt, path, own) => {
    deliveredTo = receipt as unknown as typeof deliveredTo;
    message.sender = sender;
    message.sentTo = "bob@example.com, list@example.net";
    const { user, onOpenDraft } = await open({ own: onlyMain, path, calendarOrigin: "https://cal.example" });
    await screen.findByRole("button", { name: "Reply with meeting", hidden: true });
    await user.click(await screen.findByRole("button", { name: "Forward", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const { from, body } = onOpenDraft.mock.calls[0][0];
    expect(from).toBe(own);
    expect(body).toContain(`<strong>From:</strong> ${sender}</p>`);
    expect(body).toContain("<strong>To:</strong> bob@example.com, list@example.net</p>");
  });

  // The user's own mail to their masked address: the answer must not say who that is.
  it.each(["Reply", "Reply All", "Forward"])("never quotes another own address in an answer from it: %s", async (name) => {
    message.sender = "Bob <bob@example.com>";
    message.sentTo = "list@example.net";
    const { user, onOpenDraft } = await open();
    await user.click(await screen.findByRole("button", { name, hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const { from, body } = onOpenDraft.mock.calls[0][0];
    expect(from).toBe(quiet);
    expect(body).toContain("hello");
    expect(body.toLowerCase()).not.toContain("bob");
  });

  // Without a receipt only the Sent folder proves an own sender: anybody can write one.
  it.each([["/?mailbox=Sent", quiet], ["/", null]] as const)("takes an own sender only in Sent: %s", async (path, own) => {
    deliveredTo = async () => undefined;
    message.sender = quiet;
    const { user, onOpenDraft } = await open({ path });
    await user.click(await screen.findByRole("button", { name: "Reply", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    expect(onOpenDraft.mock.calls[0][0].from).toBe(own);
  });

  it("asks for the From and quotes no address header while the mailbox list is not known", async () => {
    deliveredTo = async () => undefined; // no receipt, as with external IMAP
    message.sentTo = "Bob <bob@example.com>, list@example.net";
    const { user, onOpenDraft } = await open({ known: false });
    await user.click(await screen.findByRole("button", { name: "Forward", hidden: true }));
    await waitFor(() => expect(onOpenDraft).toHaveBeenCalledTimes(1));
    const { from, body } = onOpenDraft.mock.calls[0][0];
    expect(from).toBeNull();
    expect(body).toContain("Forwarded message");
    expect(body).not.toMatch(/bob@example.com|From:|To:/);
  });

  it("answers an invitation from it", async () => {
    const { user } = await open();
    await user.click(await screen.findByRole("button", { name: "Accept", hidden: true }));
    await user.click(await screen.findByRole("button", { name: "Send answer", hidden: true }));
    expect(postJSON).not.toHaveBeenCalledWith("/api/calendar/rsvp", expect.anything());
    await waitFor(() => expect(postJSON).toHaveBeenCalledWith("/api/mail/send", expect.objectContaining({ from: quiet })));
  });
});
