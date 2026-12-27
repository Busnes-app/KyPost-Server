import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { AuthContext, type AuthState } from "../../auth";
import { deriveCredential } from "../../api/auth";
import { withSSOStepUp } from "../../api/stepup";
import { bindSessionUser } from "../../api/client";
import { MailExport } from "./MailExport";
import { loadProgress, storeProgress } from "../../lib/exportProgress";
import { wipeForSignOut } from "../../lib/hostedKeyring";
import { holdReload, reloadPage } from "../../lib/reloadHold";
import { STOP_AND_SAVE, type RunOptions, type Stop } from "../../lib/readableExport";

vi.mock("../../api/auth", async (original) => ({
  ...await original<typeof import("../../api/auth")>(),
  deriveCredential: vi.fn(),
}));
vi.mock("../../api/stepup", () => ({ withSSOStepUp: vi.fn() }));
const { runReadableExport, opener, loadPGPSession, openRing, openExportRing, startHostedSignIn, hasPresentExportKey, dropExportKey, lockPGPSession } = vi.hoisted(() => ({
  hasPresentExportKey: vi.fn(() => false), dropExportKey: vi.fn(), lockPGPSession: vi.fn(),
  runReadableExport: vi.fn(), opener: vi.fn(), loadPGPSession: vi.fn(), openRing: vi.fn(), openExportRing: vi.fn(), startHostedSignIn: vi.fn(),
}));
vi.mock("../../lib/readableExport", async (original) => ({ ...await original<object>(), runReadableExport, opener, FILE_BYTES: () => 99 }));
vi.mock("../../lib/pgpSession", async (original) => ({ ...await original<object>(), loadPGPSession, lockPGPSession }));
vi.mock("../../lib/pgpClient", async (original) => ({ ...await original<object>(), openRing }));
vi.mock("../../lib/hostedKeyring", async (original) => ({ ...await original<object>(), openExportRing, startHostedSignIn, hasPresentExportKey, dropExportKey }));
vi.mock("../../components/PgpUnlockDialog", () => ({ PgpUnlockDialog: ({ onUnlocked }: { onUnlocked: () => void }) => <button onClick={onUnlocked}>Unlock key</button> }));

const ringOf = (...keys: string[]) => ({ keys: keys.map(armored => ({ armored })) });
const token = "a".repeat(64);
const mailboxes = { mailboxes: [
  { id: "user-1", kind: "primary", addresses: [{ address: "me@example.test", kind: "primary" }] },
  { id: "mbx-1", kind: "extra", addresses: [{ address: "sales@example.test", kind: "primary" }] },
  { id: "mbx-2", kind: "shared", addresses: [{ address: "team@example.test", kind: "primary" }] },
] };
let exportAnswer: () => Response;
const fetchMock = vi.fn<typeof fetch>();
const assign = vi.fn();
const user: AuthState = { authenticated: true, userId: "user-1", username: "me", role: "user" };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const ended = () => fetchMock.mock.calls.filter(([url, init]) => init?.method === "DELETE" && url === `/api/export/${token}`).length;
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
const readable = () => json({ url: `/api/export/${token}`, expiresInSeconds: 3600, messages: 5, wrappedKey: "sealed" });
const press = async (name: string | RegExp) => { await screen.findByRole("option", { name: "Work" }); fireEvent.click(await screen.findByRole("button", { name })); };
const asked = () => runReadableExport.mock.lastCall![0] as RunOptions;
const files = (...names: string[]) => names.map((name, i) => ({ name, after: 20 * i, files: i, messages: 15 * i, kept: {} }));
const button = (name: string) => screen.getByRole<HTMLButtonElement>("button", { name });
const missing = (value: string) => fireEvent.change(screen.getByRole("combobox", { name: "First missing file" }), { target: { value } });
/** A run that ends when the test says so. */
function openRun() {
  let end = (_: Stop) => {};
  runReadableExport.mockImplementationOnce(() => new Promise<Stop>(r => (end = r)));
  return (s: Stop) => end(s);
}

it("makes a readable copy by default, with the keys of this browser, and shows how it goes", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: true, protection: "client" }, unlocked: true, error: "" });
  openRing.mockResolvedValue(ringOf("old", "new"));
  const end = openRun();
  view(sso);
  expect(await screen.findByText(/A readable copy is not encrypted.*downloads/)).toBeTruthy();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalled());
  expect(JSON.parse(String(posts()[0]![1]!.body))).toEqual({ mailbox: "user-1", folder: "", format: "messages" });
  expect(opener).toHaveBeenCalledWith(ringOf("old", "new"), expect.any(Function));
  expect(asked()).toMatchObject({ url: `/api/export/${token}`, fileBytes: 99, from: { after: 0, files: 0 } });
  await screen.findByRole("button", { name: "Stop and save" });
  const leaving = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(leaving);
  expect(leaving.defaultPrevented).toBe(true);
  act(() => asked().progress(2, "organization"));
  expect(await screen.findByText(/Another member of your plan is exporting/)).toBeTruthy();
  act(() => {
    asked().progress(5, "server");
    asked().kept({ folder: "Work", at: new Date(), sender: "a@b.test", why: "damaged" });
    asked().saved({ ...asked().from, after: 7, files: 1, messages: 5, kept: { damaged: 1 }, unconfirmed: files("mail-001.zip") });
  });
  expect(loadProgress("user-1", "user-1")).toMatchObject({ after: 7 });
  expect(ended()).toBe(0);
  end({ why: "done", inMailbox: 6 });
  // Nobody told this page whether the file arrived.
  expect(await screen.findByText(/^The whole mailbox or folder was read\. Check below that every file arrived/)).toBeTruthy();
  expect(screen.getAllByText(/deleted while the copy was made/)).toHaveLength(1);
  expect(screen.queryByText("Your copy is complete.")).toBeNull();
  expect(screen.getByText("5 messages, 1 file sent to your browser's downloads.")).toBeTruthy();
  for (const line of ["In the mailbox now: 6", "Written to the files: 5", "Not opened: 1"]) expect(screen.getByText(line)).toBeTruthy();
  expect(screen.getByText(/The numbers differ because messages were deleted or replaced/)).toBeTruthy();
  expect(ended()).toBe(1); // the confirmation ends with the run
  expect(screen.getByText(/1 message could not be opened/)).toBeTruthy();
  expect(screen.getByText("1: damaged, or encrypted in a way this page can't read")).toBeTruthy();
  expect(screen.getByText(/a@b\.test/)).toBeTruthy();
  expect(assign).not.toHaveBeenCalled();
  // A page that was reloaded meanwhile still asks, and the person's answer completes the copy.
  for (const reloaded of [true, false]) {
    if (reloaded) {
      cleanup();
      view(sso);
    } else {
      await press("Export mail");
      act(() => asked().saved({ ...asked().from, after: 7, files: 1, messages: 5, unconfirmed: files("mail-001.zip") }));
    }
    expect(await screen.findByText(/Your last readable copy was read to the end: 5 messages in 1 file\. The mailbox held 6 messages/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
    expect(button("OK").disabled).toBe(true);
    missing("none");
    fireEvent.click(button("OK"));
    expect(screen.getByText("Your copy is complete.")).toBeTruthy();
    expect(loadProgress("user-1", "user-1")).toBeNull();
    runReadableExport.mockImplementationOnce(async (o: RunOptions) => {
      o.saved({ ...o.from, after: 7, files: 1, messages: 5, unconfirmed: files("mail-001.zip") });
      return { why: "done", inMailbox: 6 };
    });
  }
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
  await act(async () => { end({ why: "ended" }); await vi.advanceTimersByTimeAsync(29_000); });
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
  runReadableExport.mockResolvedValue({ why: "done", inMailbox: 5 });
  view(sso);
  await press("Export mail");
  const unlock = await screen.findByRole("button", { name: "Unlock key" });
  expect(posts()).toHaveLength(0);
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: true, protection: "client" }, unlocked: true, error: "" });
  openRing.mockResolvedValue(ringOf("k"));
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
  openExportRing.mockResolvedValueOnce(null).mockResolvedValue(ringOf("k"));
  runReadableExport.mockResolvedValue({ why: "done", inMailbox: 5 });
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
  exportAnswer = () => json({ url: `/api/export/${token}`, messages: 5, wrappedKey: "" });
  opener.mockClear();
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalledTimes(2));
  expect(opener).not.toHaveBeenCalled();
});

it("says that the account's present key is another one, and drops the key once access has ended", async () => {
  const only = { ...sso, exportOnly: true, keyring: { issuer: "https://id.example.test", orgId: "o", userId: "s", clientId: "c" } };
  exportAnswer = readable;
  hasPresentExportKey.mockReturnValue(true);
  openExportRing.mockResolvedValueOnce(null).mockResolvedValue(ringOf("k"));
  view(only);
  await press("Export mail");
  expect(await screen.findByText(/present key doesn't open your mail.*unlocking again won't help/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Unlock with/ })).toBeNull();
  // The parts are read past the API client, so the page has to hear it from here.
  runReadableExport.mockImplementation(async (o: RunOptions) => {
    const { status } = await o.get(`/api/export/${token}/1`, o.signal);
    if (status !== 410) o.refused(status as 401 | 403);
    return { why: "ended" };
  });
  const asked = vi.fn(), release = holdReload(asked), real = fetch;
  dropExportKey.mockClear();
  // However a run ends, the keys go with it. On 401 and 403 at once.
  for (const [status, ended, dropped] of [[410, 0, 1], [401, 1, 3], [403, 1, 5]] as const) {
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => url.endsWith("/1") ? new Response("", { status }) : real(url, init)));
    await press("Export mail");
    await waitFor(() => expect(asked).toHaveBeenCalledTimes(ended));
    await waitFor(() => expect(dropExportKey).toHaveBeenCalledTimes(dropped));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Stop and save" })).toBeNull());
  }
  vi.stubGlobal("location", { ...window.location, reload: vi.fn() });
  release();
});

it("locks the mail key of an ordinary session when its access has ended, and not for less", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const reload = vi.fn(), release = holdReload(reload);
  view(sso);
  let locks = 0;
  const locked = async (more: number) => {
    await waitFor(() => expect(button("Export mail").disabled).toBe(false));
    expect([lockPGPSession.mock.calls.length, dropExportKey.mock.calls.length]).toEqual([locks += more, locks]);
  };
  runReadableExport.mockResolvedValue({ why: "ended" });
  await press("Export mail");
  await screen.findByText(/Your sign-in or its confirmation ran out/);
  await locked(0);
  for (const status of [401, 403] as const) {
    runReadableExport.mockImplementationOnce(async (o: RunOptions) => { o.refused(status); return { why: "ended" }; });
    await press("Export mail");
    await waitFor(() => expect(lockPGPSession).toHaveBeenCalledTimes(locks + 1));
    await locked(1);
  }
  // The same before a copy begins. A wrong password and an outage end nothing.
  for (const [status, body, more] of [[403, { error: "invalid credentials" }, 0], [503, { error: "down" }, 0], [403, { error: "off", code: "org_not_active" }, 1], [401, { error: "x" }, 1]] as const) {
    for (const format of [/Readable copy/, /one mbox file/]) {
      const asked = posts().length;
      exportAnswer = () => json(body, status);
      fireEvent.click(screen.getByLabelText(format));
      await press("Export mail");
      await waitFor(() => expect(posts()).toHaveLength(asked + 1));
      await screen.findByRole("alert");
      await locked(more);
    }
  }
  vi.stubGlobal("location", { ...window.location, reload: vi.fn() });
  release();
});

it("forgets an export-only page's key when a copy can't begin, and still says why another key didn't fit", async () => {
  const only = { ...sso, exportOnly: true, keyring: { issuer: "https://id.example.test", orgId: "o", userId: "s", clientId: "c" } };
  let key = true;
  hasPresentExportKey.mockImplementation(() => key);
  dropExportKey.mockImplementation(() => { key = false; });
  view(only);
  for (const answer of [() => json({ error: "down" }, 503), () => { throw new TypeError("offline"); }, () => json({ url: "x", messages: 1 })]) {
    key = true;
    exportAnswer = answer;
    await press("Export mail");
    await screen.findByRole("alert");
    await waitFor(() => expect(key).toBe(false));
    await waitFor(() => expect(button("Export mail").disabled).toBe(false));
  }
  key = true;
  exportAnswer = readable;
  openExportRing.mockResolvedValue(null);
  for (let press1 = 0; press1 < 2; press1++) {
    await press("Export mail");
    expect(await screen.findByText(/unlocking again won't help/)).toBeTruthy();
    expect(key).toBe(false);
    await waitFor(() => expect(button("Export mail").disabled).toBe(false));
  }
  expect(screen.queryByRole("button", { name: /^Unlock with/ })).toBeNull();
});

it("goes on after the last saved file, in the mailbox and folder of the earlier copy", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const earlier = { mailbox: "mbx-1", only: "", after: 40, files: 2, messages: 30, kept: {}, unconfirmed: files("a.zip", "b.zip") };
  storeProgress("user-1", "mbx-1", earlier);
  storeProgress("other", "user-1", { ...earlier, mailbox: "user-1", after: 1 });
  view(sso);
  expect(await screen.findByText(/30 messages in 2 files so far/)).toBeTruthy();
  runReadableExport.mockResolvedValueOnce({ why: "ended" });
  await screen.findByRole("option", { name: "Leads" }); // the mailbox with the unfinished copy is chosen
  fireEvent.change(screen.getByRole("combobox", { name: "Mailbox" }), { target: { value: "user-1" } });
  await screen.findByRole("option", { name: "Work" });
  expect(screen.queryByRole("button", { name: "Continue" })).toBeNull(); // the other mailbox has none
  fireEvent.change(screen.getByRole("combobox", { name: "Mailbox" }), { target: { value: "mbx-1" } });
  expect(button("Continue").disabled).toBe(true); // nobody has looked yet
  missing("none");
  fireEvent.click(button("Continue"));
  expect(await screen.findByText(/Your sign-in or its confirmation ran out.*to-be-continued.*come back here and choose Continue/)).toBeTruthy();
  expect(asked().from).toEqual({ ...earlier, unconfirmed: [] });
  expect(loadProgress("user-1", "mbx-1")).toEqual({ ...earlier, unconfirmed: [] }); // nor asks for them again
  expect(JSON.parse(String(posts()[0]![1]!.body))).toMatchObject({ mailbox: "mbx-1", folder: "" });
  fireEvent.click(await screen.findByRole("button", { name: "Forget it" }));
  expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
  expect(loadProgress("user-1", "mbx-1")).toBeNull();
  expect(loadProgress("other", "user-1")).not.toBeNull();
  // Every sign-out takes every mark, and a run in another tab stops without saving.
  storeProgress("user-1", "mbx-1", earlier);
  await wipeForSignOut();
  expect(Object.keys(localStorage).filter(k => k.startsWith("kypost-mail-export"))).toEqual([]);
});

it("makes a file that never arrived again, and all after it, also of a copy read to the end", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  storeProgress("user-1", "user-1", { mailbox: "user-1", only: "Work", after: 60, files: 3, messages: 45, kept: { damaged: 1 }, unconfirmed: files("a.zip", "b.zip", "c.zip"), done: { inMailbox: 45 } });
  view(sso);
  await screen.findByRole("option", { name: "Work" });
  expect(["a.zip", "b.zip", "c.zip"].map(f => screen.getAllByText(f).length)).toEqual([2, 2, 2]);
  missing("b.zip");
  expect(screen.queryByRole("button", { name: "OK" })).toBeNull();
  expect(screen.getByText(/^Continue makes this file and all after it again/)).toBeTruthy();
  // The answer counts as soon as the run begins: one that is cut short must not go on after c.zip.
  runReadableExport.mockResolvedValueOnce({ why: "failed", message: "x" });
  fireEvent.click(button("Continue"));
  await screen.findByText("The export stopped: x");
  const from = { mailbox: "user-1", only: "Work", after: 20, files: 1, messages: 15, kept: {}, unconfirmed: [] };
  expect(asked().from).toEqual(from);
  expect(loadProgress("user-1", "user-1")).toEqual(from);
});

it("says what a copy can miss even when the numbers fit: what was deleted, and in one folder what was moved", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  runReadableExport.mockResolvedValue({ why: "done", inMailbox: 0 });
  view(sso);
  await press("Export mail");
  await screen.findByText("Your copy is complete.");
  expect(screen.queryByText(/moved into or out of this folder/)).toBeNull();
  expect(screen.getByText(/deleted while the copy was made can be missing.*even if the numbers are the same/)).toBeTruthy();
  await waitFor(() => expect(button("Export mail").disabled).toBe(false));
  fireEvent.change(screen.getByLabelText("Folder"), { target: { value: "Work" } });
  await press("Export mail");
  expect(await screen.findByText(/moved into or out of this folder.*even if the numbers are the same.*A copy of all folders avoids that.*deleted while the copy was made/)).toBeTruthy();
  // Also when the page was opened again before the person looked, and only once.
  for (const only of ["", "Work"]) {
    cleanup();
    storeProgress("user-1", "user-1", { mailbox: "user-1", only, after: 7, files: 1, messages: 5, kept: {}, unconfirmed: files("a.zip"), done: { inMailbox: 5 } });
    view(sso);
    expect(await screen.findAllByText(/deleted while the copy was made/)).toHaveLength(1);
    expect(screen.queryAllByText(/moved into or out of this folder/)).toHaveLength(only ? 1 : 0);
  }
  storeProgress("user-1", "user-1", null);
});

it("offers no Continue once the right to export ended, and keeps how far the copy came", async () => {
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const so = { mailbox: "user-1", only: "", after: 40, files: 1, messages: 30, kept: {}, unconfirmed: files("a.zip") };
  runReadableExport.mockImplementationOnce(async (o: RunOptions) => { o.saved(so); return { why: "closed" }; });
  view(sso);
  await press("Export mail");
  expect(await screen.findByText(/Your access has ended, so this copy is not complete.*marked incomplete/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
  expect(loadProgress("user-1", "user-1")).toEqual(so);
});

it("stops without saving when another tab signs out, and says so", async () => {
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const end = openRun();
  view(sso);
  await press("Export mail");
  await waitFor(() => expect(runReadableExport).toHaveBeenCalled());
  asked().save(new Blob(["z"]), "mail-001.zip");
  expect(await screen.findByRole("button", { name: "Save the last file again" })).toBeTruthy();
  const heard = vi.spyOn(Storage.prototype, "setItem");
  await wipeForSignOut();
  const [key, newValue] = heard.mock.calls.find(([k]) => k.startsWith("kypost-mail-export"))!;
  heard.mockRestore();
  window.dispatchEvent(new StorageEvent("storage", { key: "kypost-theme", newValue: "x" }));
  expect(asked().signal.aborted).toBe(false);
  window.dispatchEvent(new StorageEvent("storage", { key, newValue })); // as the browser tells the other tabs
  expect(asked().signal.aborted).toBe(true);
  expect(asked().signal.reason).not.toBe(STOP_AND_SAVE);
  end({ why: "cancelled" });
  expect((await screen.findByRole("alert")).textContent).toMatch(/because you signed out in another tab/);
  expect(screen.queryByRole("button", { name: /Stop and save|Save the last file again/ })).toBeNull();
  const leave = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(leave);
  expect(leave.defaultPrevented).toBe(false);
});

it("offers the last file no more after a sign-out in another tab or, a little later, once access has ended", async () => {
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
  exportAnswer = readable;
  loadPGPSession.mockResolvedValue({ bootstrap: { hasIdentity: false } });
  const again = () => screen.queryByRole("button", { name: "Save the last file again" });
  const run = async (why: "done" | "closed") => {
    runReadableExport.mockImplementationOnce(async (o: RunOptions) => {
      if (why === "closed") o.refused(403);
      o.save(new Blob(["z"]), "mail-001.zip");
      return why === "done" ? { why, inMailbox: 0 } : { why };
    });
    await press("Export mail");
    await waitFor(() => { expect(button("Export mail").disabled).toBe(false); expect(again()).not.toBeNull(); });
  };
  view(sso);
  await run("done");
  act(() => { window.dispatchEvent(new StorageEvent("storage", { key: "kypost-mail-export:signed-out", newValue: "1" })); });
  expect(again()).toBeNull();
  const later = vi.spyOn(window, "setTimeout");
  await run("closed");
  const forget = later.mock.calls.filter(([, ms]) => ms === 30_000).map(([f]) => f as () => void);
  later.mockRestore();
  act(() => forget.forEach(f => f()));
  expect(again()).toBeNull();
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

it("offers only the mailboxes that are the user's own", async () => {
  view();
  const choices = await screen.findByLabelText<HTMLSelectElement>("Mailbox");
  expect(Array.from(choices.options).map((o) => o.textContent)).toEqual(["me@example.test", "sales@example.test"]);
});
