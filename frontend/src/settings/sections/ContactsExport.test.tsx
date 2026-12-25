import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { HttpError, SessionExpiredError } from "../../api/client";
import { KeyringError } from "../../ky-ui/keyring.js";

const { hasPresentExportKey, dropExportKey, startHostedSignIn, readBookOnly, downloadBook } = vi.hoisted(() => ({
  hasPresentExportKey: vi.fn(() => false), dropExportKey: vi.fn(), startHostedSignIn: vi.fn(async () => {}), readBookOnly: vi.fn(), downloadBook: vi.fn(),
}));
vi.mock("../../lib/hostedKeyring", async (original) => ({ ...(await original<object>()), hasPresentExportKey, dropExportKey, startHostedSignIn }));
vi.mock("../../lib/contactBook", async (original) => ({ ...(await original<object>()), readBookOnly }));
vi.mock("../../lib/contactFiles", () => ({ downloadBook }));

import { ContactsExport } from "./ContactsExport";

const scope = { issuer: "https://id.example.test", orgId: "org", userId: "member", clientId: "mail" };
const press = async (name: string) => {
  const button = await screen.findByRole("button", { name });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(button);
};

beforeEach(() => vi.clearAllMocks());
afterEach(cleanup);

it("downloads after the key is there, and says that the file is readable and what is missing", async () => {
  const rows = [{ uid: "a" }, { uid: "b" }];
  readBookOnly.mockResolvedValue({ rows, groups: [], photo: async (row: { uid: string }) => (row.uid === "a" ? "data:x" : "") });
  downloadBook.mockImplementation(async (all: typeof rows, _f: string, _g: unknown, photo: (r: object) => Promise<string>) => { for (const row of all) await photo(row); });
  const { rerender } = render(<ContactsExport scope={scope} ready={false} />);
  expect(screen.getByText(/not encrypted/)).toBeTruthy();
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Download contacts (vCard)" });
  expect(button.disabled).toBe(true);
  rerender(<ContactsExport scope={scope} ready />);
  await press("Download contacts (vCard)");
  expect(await screen.findByText(/2 contacts saved.*1 photo could not be read and is not in the file/)).toBeTruthy();
  expect(downloadBook.mock.calls[0].slice(0, 2)).toEqual([rows, "vcard"]);
  expect(screen.queryByRole("button", { name: /^Unlock/ })).toBeNull();
});

it("offers to unlock when no key here opens the book, and only then", async () => {
  readBookOnly.mockRejectedValueOnce(new Error("Try again later.")).mockResolvedValueOnce(null).mockRejectedValueOnce(new KeyringError("decrypt_failed"));
  render(<ContactsExport scope={scope} ready />);
  await press("Download contacts (CSV)");
  expect((await screen.findByRole("alert")).textContent).toBe("Try again later.");
  expect(screen.queryByRole("button", { name: /^Unlock/ })).toBeNull();
  for (let i = 0; i < 2; i++) {
    await press("Download contacts (CSV)");
    const unlock = await screen.findByRole("button", { name: /^Unlock/ });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(unlock);
    await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledTimes(i + 1));
    expect(startHostedSignIn).toHaveBeenLastCalledWith("/settings/account?tab=export", scope.issuer);
  }
  expect(downloadBook).not.toHaveBeenCalled();
  // The account's present key is here already, so another sign-in would bring no other.
  hasPresentExportKey.mockReturnValue(true);
  readBookOnly.mockRejectedValueOnce(new KeyringError("decrypt_failed"));
  await press("Download contacts (CSV)");
  expect(await screen.findByText(/present key doesn't open your address book.*unlocking again won't help/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Unlock/ })).toBeNull();
});

it("says why unlocking could not start", async () => {
  hasPresentExportKey.mockReturnValue(false);
  readBookOnly.mockResolvedValue(null);
  startHostedSignIn.mockRejectedValueOnce(new TypeError("Failed to fetch"));
  render(<ContactsExport scope={scope} ready />);
  await press("Download contacts (CSV)");
  fireEvent.click(await screen.findByRole("button", { name: /^Unlock/ }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/Check your connection/);
});

it.each([new HttpError("no", 401, null), new HttpError("no", 403, null), new SessionExpiredError()])("says that access has ended when a photo is refused (%s)", async refused => {
  readBookOnly.mockResolvedValue({ rows: [{ uid: "a" }], groups: [], photo: async () => { throw refused; } });
  downloadBook.mockImplementation(async (all: object[], _f: string, _g: unknown, photo: (r: object) => Promise<string>) => { for (const row of all) await photo(row); });
  render(<ContactsExport scope={scope} ready />);
  await press("Download contacts (vCard)");
  expect((await screen.findByRole("alert")).textContent).toMatch(/^Your access has ended. No file was saved/);
  expect(screen.queryByText(/saved to your browser/)).toBeNull();
  expect(dropExportKey).toHaveBeenCalled();
});

it("says so when the book is empty", async () => {
  readBookOnly.mockResolvedValue({ rows: [], groups: [], photo: async () => "" });
  render(<ContactsExport scope={scope} ready />);
  await press("Download contacts (vCard)");
  expect(await screen.findByText("Your address book is empty.")).toBeTruthy();
  expect(downloadBook).not.toHaveBeenCalled();
});
