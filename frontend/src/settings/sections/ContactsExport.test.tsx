import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { HttpError } from "../../api/client";
import { KeyringError } from "../../ky-ui/keyring.js";

const { bringUpExportKey, startHostedSignIn, readBookOnly, downloadBook } = vi.hoisted(() => ({
  bringUpExportKey: vi.fn(async () => true), startHostedSignIn: vi.fn(async () => {}), readBookOnly: vi.fn(), downloadBook: vi.fn(),
}));
vi.mock("../../lib/hostedKeyring", async (original) => ({ ...(await original<object>()), bringUpExportKey, startHostedSignIn }));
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
  let ready = (_: boolean) => {};
  bringUpExportKey.mockImplementationOnce(() => new Promise<boolean>((r) => (ready = r)));
  const rows = [{ uid: "a" }, { uid: "b" }];
  readBookOnly.mockResolvedValue({ rows, groups: [], photo: async (row: { uid: string }) => (row.uid === "a" ? "data:x" : "") });
  downloadBook.mockImplementation(async (all: typeof rows, _f: string, _g: unknown, photo: (r: object) => Promise<string>) => { for (const row of all) await photo(row); });
  render(<ContactsExport scope={scope} />);
  expect(screen.getByText(/not encrypted/)).toBeTruthy();
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Download contacts (vCard)" });
  expect(button.disabled).toBe(true);
  ready(true);
  await press("Download contacts (vCard)");
  expect(await screen.findByText(/2 contacts saved.*1 photo could not be read and is not in the file/)).toBeTruthy();
  expect(downloadBook.mock.calls[0].slice(0, 2)).toEqual([rows, "vcard"]);
  expect(screen.queryByRole("button", { name: /^Unlock/ })).toBeNull();
});

it("offers to unlock when no key here opens the book, and only then", async () => {
  readBookOnly.mockRejectedValueOnce(new Error("Try again later.")).mockResolvedValueOnce(null).mockRejectedValueOnce(new KeyringError("decrypt_failed"));
  render(<ContactsExport scope={scope} />);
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
});

it.each([401, 403])("says that access has ended when a photo is refused with %i", async status => {
  readBookOnly.mockResolvedValue({ rows: [{ uid: "a" }], groups: [], photo: async () => { throw new HttpError("no", status, null); } });
  downloadBook.mockImplementation(async (all: object[], _f: string, _g: unknown, photo: (r: object) => Promise<string>) => { for (const row of all) await photo(row); });
  render(<ContactsExport scope={scope} />);
  await press("Download contacts (vCard)");
  expect((await screen.findByRole("alert")).textContent).toMatch(/^Your access has ended. No file was saved/);
  expect(screen.queryByText(/saved to your browser/)).toBeNull();
});

it("says so when the book is empty", async () => {
  readBookOnly.mockResolvedValue({ rows: [], groups: [], photo: async () => "" });
  render(<ContactsExport scope={scope} />);
  await press("Download contacts (vCard)");
  expect(await screen.findByText("Your address book is empty.")).toBeTruthy();
  expect(downloadBook).not.toHaveBeenCalled();
});
