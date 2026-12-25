import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { AuthContext, type AuthState } from "../../auth";
import { deriveCredential } from "../../api/auth";
import { withSSOStepUp } from "../../api/stepup";
import { bindSessionUser } from "../../api/client";
import { MailExport } from "./MailExport";
import { loadProgress, storeProgress } from "../../lib/exportProgress";
import { reloadPage } from "../../lib/reloadHold";
import { STOP_AND_SAVE, type RunOptions, type Stop } from "../../lib/readableExport";

vi.mock("../../api/auth", async (original) => ({
  ...await original<typeof import("../../api/auth")>(),
  deriveCredential: vi.fn(),
}));
vi.mock("../../api/stepup", () => ({ withSSOStepUp: vi.fn() }));
const { runReadableExport, opener, loadPGPSession, ringKeys, openExportRing, startHostedSignIn } = vi.hoisted(() => ({
  runReadableExport: vi.fn(), opener: vi.fn(), loadPGPSession: vi.fn(), ringKeys: vi.fn(), openExportRing: vi.fn(), startHostedSignIn: vi.fn(),
}));
vi.mock("../../lib/readableExport", async (original) => ({ ...await original<object>(), runReadableExport, opener, FILE_BYTES: () => 99 }));
vi.mock("../../lib/pgpSession", async (original) => ({ ...await original<object>(), loadPGPSession }));
vi.mock("../../lib/pgpClient", async (original) => ({ ...await original<object>(), ringKeys }));
vi.mock("../../lib/hostedKeyring", async (original) => ({ ...await original<object>(), openExportRing, startHostedSignIn }));
vi.mock("../../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: ({ onUnlocked }: { onUnlocked: () => void }) => <button onClick={onUnlocked}>Unlock key</button> }));

const token = "a".repeat(64);
const mailboxes = { mailboxes: [
  { id: "user-1", kind: "primary", addresses: [{ address: "me@example.test", kind: "primary" }] },
  { id: "mbx-1", kind: "extra", addresses: [{ address: "sales@example.test", kind: "primary" }] },
] };
let exportAnswer: () => Response;
const fetchMock = vi.fn<typeof fetch>();
const assign = vi.fn();
const user: AuthState = { authenticated: true, userId: "user-1", username: "me", role: "user" };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const posts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === "POST");

function view(auth = user, entry = "/settings/account?tab=export") {
  return render(<MemoryRouter initialEntries={[entry]}><AuthContext.Provider value={auth}><MailExport /></AuthContext.Provider></MemoryRouter>);
}
beforeEach(() => {
  exportAnswer = () => json({ url: `/api/export/${token}`, expiresInSeconds: 300, messages: 42 });
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("location", { ...window.location, assign });
  fetchMock.mockImplementation(async (url, init) => {
    if (init?.method === "POST") return exportAnswer();
    if (url === "/api/mailboxes") return json(mailboxes);
    const selected = (init?.headers as Record<string, string>)["X-KyPost-Mailbox"];
    return json({ folders: selected === "mbx-1" ? ["INBOX", "Leads"] : ["INBOX", "Work"] });
  });
  vi.mocked(deriveCredential).mockResolvedValue({ authSecret: "derived-test-secret" });
  vi.mocked(withSSOStepUp).mockImplementation(run => run({}));
  document.cookie = "csrf_token=test-csrf";
});
afterEach(() => { cleanup(); vi.resetAllMocks(); vi.unstubAllGlobals(); bindSessionUser(""); document.cookie = "csrf_token=; Max-Age=0"; });

it("exports the chosen mailbox, folder and format after step-up, then navigates to the download", async () => {
  view();
  await screen.findByRole("option", { name: "Work" });
  fireEvent.click(screen.getByLabelText(/zip of .eml files/));
  expect(screen.getByText(/holds your private mail/)).toBeTruthy();
  const button = screen.getByRole("button", { name: "Export mail" }) as HTMLButtonElement;
  expect(button.disabled).toBe(true);

  fireEvent.change(screen.getByLabelText("Mailbox"), { target: { value: "mbx-1" } });
  await screen.findByRole("option", { name: "Leads" });
  fireEvent.change(screen.getByLabelText("Folder"), { target: { value: "Leads" } });
  fireEvent.change(screen.getByLabelText("Account password"), { target: { value: "account-secret" } });
  fireEvent.click(button);

  await waitFor(() => expect(assign).toHaveBeenCalledWith(`/api/export/${token}`));
  expect(posts()).toHaveLength(1);
  const [url, init] = posts()[0]!;
  expect(url).toBe("/api/export");
  expect(JSON.parse(String(init!.body))).toEqual({ mailbox: "mbx-1", folder: "Leads", format: "eml-zip", authSecret: "derived-test-secret" });
  expect((init!.headers as Record<string, string>)["X-CSRF-Token"]).toBe("test-csrf");
  expect(vi.mocked(withSSOStepUp)).toHaveBeenCalledTimes(1);
  expect((screen.getByLabelText("Account password") as HTMLInputElement).value).toBe("");
  expect(await screen.findByText("Starting download of 42 messages…")).toBeTruthy();
});

it("confirms a KySignOn session through step-up without a password", async () => {
  view({ ...user, ssoSession: true });
  await screen.findByRole("option", { name: "Work" });
  expect(screen.queryByLabelText("Account password")).toBeNull();
  fireEvent.click(screen.getByLabelText(/one mbox file/));
  fireEvent.click(screen.getByRole("button", { name: "Export mail" }));
  await waitFor(() => expect(assign).toHaveBeenCalled());
  expect(JSON.parse(String(posts()[0]![1]!.body))).toEqual({ mailbox: "user-1", folder: "", format: "mbox" });
  expect(vi.mocked(deriveCredential)).not.toHaveBeenCalled();
});

it("refuses an unexpected download link and shows server refusals", async () => {
  exportAnswer = () => json({ url: "https://evil.example/x", messages: 1 });
  view({ ...user, ssoSession: true });
  await screen.findByRole("option", { name: "Work" });
  fireEvent.click(screen.getByLabelText(/one mbox file/));
  fireEvent.click(screen.getByRole("button", { name: "Export mail" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/unexpected download link/);
  exportAnswer = () => json({ url: `/api/export/${token}`, messages: "<img>" });
  fireEvent.click(screen.getByRole("button", { name: "Export mail" }));
  await waitFor(() => expect(screen.queryByText(/Starting download/)).toBeNull());
  await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/unexpected download link/));
  exportAnswer = () => json({ error: "too many attempts" }, 429);
  fireEvent.click(screen.getByRole("button", { name: "Export mail" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/too many attempts/));
  expect(assign).not.toHaveBeenCalled();
});

it("explains export is for KyPost-hosted mailboxes when there are none", async () => {
  fetchMock.mockImplementation(async () => json({ mailboxes: [] }));
  view();
  expect(await screen.findByText(/use that provider's export/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Export mail" })).toBeNull();
});

it("explains a refused download and retries a busy one with the kept link", async () => {
  view(user, `/settings/account?tab=export&export=busy&retry=${token}`);
  expect((await screen.findByRole("alert")).textContent).toMatch(/Another export is still running/);
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(assign).toHaveBeenCalledWith(`/api/export/${token}`);
  cleanup();
  view(user, "/settings/account?tab=export&export=busy&retry=../../admin");
  await screen.findByRole("alert");
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  cleanup();
  view(user, "/settings/account?tab=export&export=proxy");
  expect((await screen.findByRole("alert")).textContent).toMatch(/proxy_http_version 1.1.*EML zip/);
  cleanup();
  view(user, `/settings/account?tab=export&export=expired&retry=${token}`);
  expect((await screen.findByRole("alert")).textContent).toMatch(/expired or was already used/);
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
});

it("names the tab's account on the download, which the browser fetches without a header", async () => {
  bindSessionUser("user-1");
  view({ ...user, ssoSession: true });
  await screen.findByRole("option", { name: "Work" });
  fireEvent.click(screen.getByLabelText(/one mbox file/));
  fireEvent.click(screen.getByRole("button", { name: "Export mail" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith(`/api/export/${token}?kypostUser=user-1`));
  cleanup();
  assign.mockClear();
  view(user, `/settings/account?tab=export&export=busy&retry=${token}`);
  fireEvent.click(await screen.findByRole("button", { name: "Retry" }));
  expect(assign).toHaveBeenCalledWith(`/api/export/${token}?kypostUser=user-1`);
});

const sso = { ...user, ssoSession: true };
const readable = () => json({ url: `/api/export/${token}`, expiresInSeconds: 43200, messages: 5, folders: ["INBOX", "Work"], wrappedKey: "sealed" });
const press = async (name: string | RegExp) => { await screen.findByRole("option", { name: "Work" }); fireEvent.click(await screen.findByRole("button", { name })); };
const asked = () => runReadableExport.mock.lastCall![0] as RunOptions;
/** A run that ends when the test says so. */
function openRun() {
  let end = (_: Stop) => {};
  runReadableExport.mockImplementationOnce(() => new Promise<Stop>(r => (end = r)));
  return (s: Stop) => end(s);
}

it("makes a readable copy by default, with the keys of this browser, and shows how it goes", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: true, protection: "client" }, unlocked: true, error: "" });
  ringKeys.mockResolvedValue(["old", "new"]);
  const end = openRun();
  view(sso);
  expect(await screen.findByText(/A readable copy is not encrypted.*downloads/)).toBeTruthy();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalled());
  expect(JSON.parse(String(posts()[0]![1]!.body))).toEqual({ mailbox: "user-1", folder: "", format: "messages" });
  expect(opener).toHaveBeenCalledWith(["old", "new"]);
  expect(asked()).toMatchObject({ url: `/api/export/${token}`, folders: ["INBOX", "Work"], fileBytes: 99, from: { folder: "", after: 0, files: 0 } });
  const leaving = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(leaving);
  expect(leaving.defaultPrevented).toBe(true);
  act(() => asked().progress(2, "organization"));
  expect(await screen.findByText(/Another member of your plan is exporting/)).toBeTruthy();
  act(() => {
    asked().progress(5, "server");
    asked().kept({ folder: "Work", at: new Date(), sender: "a@b.test", why: "damaged" });
    asked().saved({ ...asked().from, folder: "Work", after: 7, files: 1, messages: 5, kept: { damaged: 1 } });
  });
  expect(loadProgress("user-1")).toMatchObject({ folder: "Work", after: 7 });
  end({ why: "done" });
  expect(await screen.findByText("Your copy is complete.")).toBeTruthy();
  expect(screen.getByText("5 messages, 1 file saved to your browser's downloads.")).toBeTruthy();
  expect(screen.getByText(/1 message could not be opened/)).toBeTruthy();
  expect(screen.getByText("1: damaged, or encrypted in a way this page can't read")).toBeTruthy();
  expect(screen.getByText(/a@b\.test/)).toBeTruthy();
  expect(assign).not.toHaveBeenCalled();
  // A page that was reloaded meanwhile still says so, and offers nothing to continue.
  cleanup();
  view(sso);
  expect(await screen.findByText(/Your last readable copy is complete: 5 messages in 1 file/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "OK" }));
  expect(loadProgress("user-1")).toBeNull();
});

it("keeps the page from reloading until the last file is taken, and not after the page was left", async () => {
  const reload = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign, reload });
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const end = openRun();
  view(sso);
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalled());
  reloadPage(); // the settings page's own timer, or a request that found the session ended
  vi.useFakeTimers();
  await act(async () => { end({ why: "confirm" }); await vi.advanceTimersByTimeAsync(29_000); });
  expect(reload).not.toHaveBeenCalled();
  await act(() => vi.advanceTimersByTimeAsync(2_000));
  expect(reload).toHaveBeenCalledTimes(1);
  vi.useRealTimers();
  openRun();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(2));
  reloadPage();
  cleanup();
  expect(reload).toHaveBeenCalledTimes(2);
  reloadPage();
  expect(reload).toHaveBeenCalledTimes(3);
});

it("asks to unlock the key first, takes mail as it is without one, and never starts without a needed key", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: true, protection: "client" }, unlocked: false, error: "" });
  runReadableExport.mockResolvedValue({ why: "done" });
  view(sso);
  await press("Export mail");
  const unlock = await screen.findByRole("button", { name: "Unlock key" });
  expect(posts()).toHaveLength(0);
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: true, protection: "client" }, unlocked: true, error: "" });
  ringKeys.mockResolvedValue(["k"]);
  fireEvent.click(unlock);
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(1));
  await screen.findByText("Your copy is complete.");
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false }, unlocked: false, error: "" });
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(2));
  expect(asked().open).toBeNull();
  await waitFor(() => expect((screen.getByRole("button", { name: "Export mail" }) as HTMLButtonElement).disabled).toBe(false));
  for (const [session, text] of [[{ bootstrap: { hasIdentity: true, protection: "server" } }, /isn't in this browser yet/], [{ bootstrap: null, error: "offline" }, /offline/]] as const) {
    loadPGPSession.mockResolvedValue(session);
    await press("Export mail");
    await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(text));
  }
  expect(runReadableExport).toHaveBeenCalledTimes(2);
});

it("opens mail in an export-only session with the sealed key the export hands over", async () => {
  const keyring = { issuer: "https://id.example.test", orgId: "o", userId: "s", clientId: "c" };
  const only = { ...sso, exportOnly: true, keyring };
  exportAnswer = readable;
  openExportRing.mockResolvedValueOnce(null).mockResolvedValue(["k"]);
  runReadableExport.mockResolvedValue({ why: "done" });
  view(only);
  await press("Export mail");
  fireEvent.click(await screen.findByRole("button", { name: /^Unlock with/ }));
  await waitFor(() => expect(startHostedSignIn).toHaveBeenCalledWith("/settings/account?tab=export", keyring.issuer));
  expect(runReadableExport).not.toHaveBeenCalled();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalled());
  expect(openExportRing).toHaveBeenLastCalledWith(keyring, "sealed");
  expect(loadPGPSession).not.toHaveBeenCalled(); // a route such a session doesn't reach
  await screen.findByText("Your copy is complete.");
  // A member who never set up encryption has nothing to open.
  exportAnswer = () => json({ url: `/api/export/${token}`, messages: 5, folders: ["INBOX"], wrappedKey: "" });
  opener.mockClear();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(2));
  expect(opener).not.toHaveBeenCalled();
});

it("goes on after the last saved file, in the mailbox and folder of the earlier copy", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const earlier = { mailbox: "mbx-1", only: "", folder: "INBOX", after: 40, files: 2, messages: 30, kept: {} };
  storeProgress("user-1", earlier);
  storeProgress("other", { ...earlier, after: 1 });
  view(sso);
  expect(await screen.findByText(/30 messages in 2 files so far/)).toBeTruthy();
  runReadableExport.mockResolvedValueOnce({ why: "confirm" });
  await press("Continue");
  expect(await screen.findByText(/Sign in again if you are asked to, come back here and choose Continue/)).toBeTruthy();
  expect(asked().from).toEqual(earlier);
  expect(JSON.parse(String(posts()[0]![1]!.body))).toMatchObject({ mailbox: "mbx-1", folder: "" });
  fireEvent.click(await screen.findByRole("button", { name: "Forget it" }));
  expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
  expect(loadProgress("user-1")).toBeNull();
  expect(loadProgress("other")).not.toBeNull();
  storeProgress("other", null);
});

it("stops and saves when asked, saves a file again, and ends silently with the page", async () => {
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const end = openRun();
  view(sso);
  await press("Export mail");
  fireEvent.click(await screen.findByRole("button", { name: "Stop and save" }));
  expect(asked().signal.reason).toBe(STOP_AND_SAVE);
  asked().save(new Blob(["z"]), "mail-001.zip");
  expect(click).toHaveBeenCalledTimes(1);
  end({ why: "cancelled" });
  expect(await screen.findByText("Stopped. What was read is saved.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Save the last file again" }));
  expect(click).toHaveBeenCalledTimes(2);
  openRun();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(2));
  cleanup();
  expect(asked().signal.aborted).toBe(true);
  expect(asked().signal.reason).not.toBe(STOP_AND_SAVE);
});
