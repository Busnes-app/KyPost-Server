import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../ky-ui/brand.json", async () => ({ default: (await import("../ky-ui/brand-krotri.json")).default }));
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as book from "../lib/contactBook";
import * as contacts from "../api/contacts";
import * as groups from "../api/groups";
import { ContactsPage } from "./ContactsPage";
import { forgetChatPeople } from "../api/kymessage";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockImplementation(async (url, init) => {
    if (url === "/api/contacts" && init?.method === "POST") {
      return new Response("invalid PGP key: this is a private key; paste the public key block instead\n", {
        status: 400,
        headers: { "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (String(url).startsWith("/api/contacts")) return json({ contacts: [] });
    if (String(url).startsWith("/api/groups")) return json({ groups: [] });
    return json({});
  });
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.resetAllMocks(); vi.unstubAllGlobals(); });

describe("ContactsPage", () => {
  it("offers explicit recovery for a missing photo and CSV import on an empty hosted book", async () => {
    vi.spyOn(book, "privateContacts").mockReturnValue(true);
    vi.spyOn(groups, "listGroups").mockResolvedValue([]);
    vi.spyOn(contacts, "listContacts").mockRejectedValueOnce(new book.MissingContactPhoto()).mockResolvedValue([]);
    const retry = vi.spyOn(book, "migrateWithoutMissingPhotos").mockResolvedValue(1);
    const { container } = render(<ContactsPage />);
    const button = await screen.findByRole("button", { name: "Encrypt contacts without missing photos" });
    expect(retry).not.toHaveBeenCalled();
    await userEvent.click(button);
    expect(await screen.findByText("Contacts encrypted. Skipped 1 missing photo.")).toBeTruthy();
    expect(container.querySelector('input[type="file"][accept=".vcf,.csv"]')).toBeTruthy();
  });

  it("offers both stored keys for confirmation on a hosted self card", async () => {
    vi.spyOn(book, "privateContacts").mockReturnValue(true);
    vi.spyOn(groups, "listGroups").mockResolvedValue([]);
    vi.spyOn(contacts, "listContacts").mockResolvedValue([{
      uid: "self", fn: "Dana", isSelf: true, rev: 1, createdAt: "", updatedAt: "",
      pgpKey: "stored primary", pgpKeyFingerprint: "aaaabbbb",
      pgpKeyV6: "stored secondary", pgpKeyV6Fingerprint: "ccccdddd"
    }]);
    render(<ContactsPage />);
    await userEvent.click(await screen.findByText("Your contact card"));
    expect(screen.getByText("stored primary")).toBeTruthy();
    expect(screen.getByText("AAAA BBBB")).toBeTruthy();
    expect(screen.getByText("CCCC DDDD")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Confirm key" })).toHaveLength(2);
  });

  it("shows a refused key inside the open form, where the user can see it", async () => {
    render(<ContactsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New contact" }));
    const form = screen.getByRole("heading", { name: "Add contact" }).closest("form")!;
    await userEvent.type(within(form).getByLabelText("Full Name"), "Bob");
    await userEvent.click(within(form).getByRole("button", { name: "Add contact" }));
    expect((await within(form).findByRole("alert")).textContent).toContain("private key");
  });

  it("keeps Close in the header and Cancel beside the primary in the footer", async () => {
    render(<ContactsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New contact" }));
    const form = screen.getByRole("form", { name: "Add contact" });
    const dialog = form.closest("dialog")!;
    const footerButtons = within(form.querySelector("footer")!).getAllByRole("button").map((b) => b.textContent);
    expect(footerButtons).toEqual(["Cancel", "Add contact"]);
    await userEvent.click(within(form.querySelector("header")!).getByRole("button", { name: "Close" }));
    expect(dialog.open).toBe(false);
  });

  it("opens an optional group when the saved contact has data in it", async () => {
    fetchMock.mockImplementation(async (url) => {
      if (String(url).startsWith("/api/contacts")) {
        return json({ contacts: [{ uid: "c1", rev: 1, createdAt: "", updatedAt: "", fn: "Dana Ops", nickname: "Dee" }] });
      }
      if (String(url).startsWith("/api/groups")) return json({ groups: [] });
      return json({});
    });
    render(<ContactsPage />);
    // Row actions live in the row's ⋯ menu (a native popover).
    expect(await screen.findByRole("button", { name: "Actions for Dana Ops" })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Edit", hidden: true }));
    const form = screen.getByRole("form", { name: "Edit contact" });
    const group = (summary: string) => within(form).getByText(summary).closest("details")!;
    expect(group("More name fields").open).toBe(true);
    expect(group("Addresses and links").open).toBe(false);
    // Every field stays in the form, open or not.
    expect((within(form).getByLabelText("Nickname") as HTMLInputElement).value).toBe("Dee");
  });

  it("opens a collapsed group whose field blocks submit", async () => {
    render(<ContactsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New contact" }));
    const form = screen.getByRole("form", { name: "Add contact" });
    const links = within(form).getByText("Addresses and links").closest("details")!;
    await userEvent.click(within(links).getByRole("button", { name: "+ Add website" }));
    await userEvent.type(within(links).getByPlaceholderText("https://..."), "not a url");
    expect(links.open).toBe(false);
    await userEvent.click(within(form).getByRole("button", { name: "Add contact" }));
    expect(links.open).toBe(true);
  });

  it("offers New meeting for a contact with an address only when KyCalendar is in the suite", async () => {
    fetchMock.mockImplementation(async (url) => {
      if (String(url).startsWith("/api/contacts")) {
        return json({ contacts: [
          { uid: "c1", rev: 1, createdAt: "", updatedAt: "", fn: "Dana Ops", emails: [{ value: "dana@example.com" }] },
          { uid: "c2", rev: 1, createdAt: "", updatedAt: "", fn: "No Mail" }
        ] });
      }
      if (String(url).startsWith("/api/groups")) return json({ groups: [] });
      return json({});
    });
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    const { unmount } = render(<ContactsPage />);
    await screen.findByRole("button", { name: "Actions for Dana Ops" });
    expect(screen.queryByRole("button", { name: "New meeting", hidden: true })).toBeNull();
    unmount();
    render(<ContactsPage calendarOrigin="https://cal.example" />);
    await screen.findByRole("button", { name: "Actions for Dana Ops" });
    const buttons = screen.getAllByRole("button", { name: "New meeting", hidden: true });
    expect(buttons).toHaveLength(1);
    await userEvent.click(buttons[0]);
    expect(open).toHaveBeenCalledWith("https://cal.example/new?attendees=dana%40example.com", "_blank", "noopener,noreferrer");
  });

  it("offers Chat for a contact only when Element is in the suite and the address is in the organisation", async () => {
    forgetChatPeople();
    fetchMock.mockImplementation(async (url, init) => {
      if (String(url).startsWith("/api/contacts")) {
        return json({ contacts: [
          { uid: "c1", rev: 1, createdAt: "", updatedAt: "", fn: "Dana Ops", emails: [{ value: "dana@example.com" }] },
          { uid: "c2", rev: 1, createdAt: "", updatedAt: "", fn: "Out Side", emails: [{ value: "out@other.org" }] }
        ] });
      }
      if (String(url).startsWith("/api/groups")) return json({ groups: [] });
      if (url === "/api/kymessage/people") return json({ inside: ["dana@example.com"] });
      if (url === "/api/kymessage/chat") {
        expect(JSON.parse(String(init?.body))).toEqual({ address: "dana@example.com" });
        return json({ error: "x", code: "no_target" }, 404);
      }
      return json({});
    });
    const { unmount } = render(<ContactsPage />);
    await screen.findByRole("button", { name: "Actions for Dana Ops" });
    expect(screen.queryByRole("button", { name: "Chat", hidden: true })).toBeNull();
    unmount();
    expect(fetchMock.mock.calls.some(([url]) => url === "/api/kymessage/people")).toBe(false);

    const tab = { opener: {}, location: { replace: vi.fn() }, close: vi.fn() };
    vi.spyOn(window, "open").mockReturnValue(tab as unknown as Window);
    render(<ContactsPage chatOrigin="https://chat.example" />);
    const buttons = await screen.findAllByRole("button", { name: "Chat", hidden: true });
    expect(buttons).toHaveLength(1);
    expect(fetchMock.mock.calls.filter(([url]) => url === "/api/kymessage/people")).toHaveLength(1);
    await userEvent.click(buttons[0]);
    expect(await screen.findByText("This person isn't on Krotri Chat yet.")).toBeDefined();
    expect(tab.close).toHaveBeenCalled();
  });
});
