import { webcrypto } from "node:crypto";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../../ky-ui/brand.json", async () => ({ default: (await import("../../ky-ui/brand-krotri.json")).default }));
import type { MailForwarding } from "../../api/mailForwarding";
import { AuthContext, type AuthState } from "../../auth";
import { Filters } from "./Filters";
import { MailPanel } from "../../pages/settings/MailPanel";

const endpoint = "/api/mail/forwarding";
const alice = { authenticated: true, userId: "alice", username: "Alice" };
const signed = { ...alice, ssoSession: true, hasPassword: false };
const destination = { id: "destination-a", address: "copy＠label@example.test", verified: true };
const displayedAddress = "copy[U+FF20]label@example.test";
const initial = { available: true, enabled: false, keepCopy: true, revision: 5, destinationId: "", destinations: [] } satisfies MailForwarding;
const fetchMock = vi.fn<(url: string, init: RequestInit) => Promise<Response>>();
const writes = () => fetchMock.mock.calls.filter(([url, init]) => url.startsWith(endpoint) && init.method && init.method !== "GET");
const noContent = () => new Response(null, { status: 204 });

function view(auth: AuthState = alice) {
  return <MemoryRouter initialEntries={["/settings/mail?tab=forwarding"]}>
    <AuthContext.Provider value={auth}><MailPanel /></AuthContext.Provider>
  </MemoryRouter>;
}

function credentialEndpoint(url: string, totpEnabled = false): Response {
  if (url === "/api/mfa/status") return Response.json({ totpEnabled });
  if (url === "/api/auth/login-params") return Response.json({ salt: "u7snyru7JcrDq3HjvOFtAQ==", iterations: 100_000 });
  throw new Error(`Unexpected request ${url}`);
}

async function enterPassword(dialog: ReturnType<typeof within>) {
  fireEvent.change(await dialog.findByLabelText("Account password"), { target: { value: "test password" } });
  await waitFor(() => expect(dialog.queryByText("Checking two-factor settings…")).toBeNull());
}

async function openEnable() {
  const chooser = await screen.findByRole("radio", { name: displayedAddress });
  await userEvent.click(chooser);
  await userEvent.click(screen.getByRole("button", { name: "Enable forwarding…" }));
  return within(screen.getByRole("dialog", { name: "Enable forwarding" }));
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("crypto", webcrypto);
  document.cookie = "csrf_token=testing";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.cookie = "csrf_token=; Max-Age=0";
});

describe("Settings → Mail → Forwarding", () => {
  it("waits for an active session and shows the unsupported profile on 404", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 404 }));
    const { rerender } = render(view({ authenticated: false }));
    expect(fetchMock).not.toHaveBeenCalled();
    rerender(view());
    expect(screen.getByRole("tab", { name: "Forwarding", selected: true })).toBeDefined();
    await screen.findByText("Forwarding is unavailable for this mail profile.");
    expect(screen.queryByRole("button", { name: /enable forwarding|send verification/i })).toBeNull();
  });

  it("requests and resends verification separately from activation, with password and MFA", async () => {
    const pending = { ...destination, address: "copy@example.test", verified: false };
    let destinations: MailForwarding["destinations"] = [];
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && !init.method) return Response.json({ ...initial, destinations });
      if (url === `${endpoint}/destinations` && init.method === "POST") { destinations = [pending]; return noContent(); }
      if (url === `${endpoint}/destinations/${pending.id}/resend` && init.method === "POST") return noContent();
      return credentialEndpoint(url, true);
    });
    render(view());
    fireEvent.change(await screen.findByRole("textbox", { name: "Destination email address" }), { target: { value: pending.address } });
    await userEvent.click(screen.getByRole("button", { name: "Send verification email…" }));
    const add = within(screen.getByRole("dialog", { name: "Send verification email" }));
    expect(add.getByText(/Verification does not turn on forwarding/)).toBeDefined();
    await enterPassword(add);
    const submit = add.getByRole<HTMLButtonElement>("button", { name: "Send verification email" });
    expect(submit.disabled).toBe(true);
    fireEvent.change(await add.findByLabelText("Two-factor or recovery code"), { target: { value: " 012345 " } });
    await userEvent.click(submit);
    const resendButton = await screen.findByRole("button", { name: `Resend verification to ${pending.address}` });
    expect(screen.getByText("Awaiting verification", { exact: false })).toBeDefined();
    expect(screen.queryByRole("group", { name: "Forwarding destination" })).toBeNull();
    await userEvent.click(resendButton);
    const resend = within(screen.getByRole("dialog", { name: "Resend verification email" }));
    expect(resend.getByText(/previous confirmation link stops working/)).toBeDefined();
    await enterPassword(resend);
    fireEvent.change(await resend.findByLabelText("Two-factor or recovery code"), { target: { value: "654321" } });
    await userEvent.click(resend.getByRole("button", { name: "Resend verification email" }));
    await screen.findByText(/Verification email requested/);
    await screen.findByRole("button", { name: `Resend verification to ${pending.address}` });
    const [[addURL, addInit], [resendURL, resendInit]] = writes();
    expect(addURL).toBe(`${endpoint}/destinations`);
    expect(JSON.parse(String(addInit.body))).toEqual({ address: pending.address, authSecret: expect.stringMatching(/^[a-f0-9]{64}$/), code: "012345" });
    expect(resendURL).toBe(`${endpoint}/destinations/${pending.id}/resend`);
    expect(JSON.parse(String(resendInit.body))).toEqual({ authSecret: expect.stringMatching(/^[a-f0-9]{64}$/), code: "654321" });
    for (const [, init] of writes()) {
      expect(init.credentials).toBe("include");
      expect(new Headers(init.headers).get("X-KyPost-User")).toBe("alice");
      expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("testing");
    }
  });

  it("shows keep-copy defaults and exact visible warning, then requires new consent after a stale revision", async () => {
    let state: MailForwarding = { ...initial, keepCopy: false, destinations: [destination] };
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && !init.method) return Response.json(state);
      if (url === endpoint && init.method === "PUT") {
        if (state.revision === 5) {
          state = { ...state, revision: 6 };
          return Response.json({ error: "revision conflict" }, { status: 409 });
        }
        state = { ...state, destinationId: destination.id, enabled: true, keepCopy: true, revision: 7 };
        return noContent();
      }
      return credentialEndpoint(url);
    });
    render(view());
    expect(await screen.findByText("Off.")).toBeDefined();
    expect(screen.getByText(/Verified, not forwarding/)).toBeDefined();
    expect(screen.getByRole<HTMLInputElement>("checkbox", { name: "Keep a copy in Krotri Mail" }).checked).toBe(true);
    const dialog = await openEnable();
    expect(dialog.getByText(displayedAddress)).toBeDefined();
    const warning = dialog.getByText(/Krotri Mail will send matching incoming mail/).textContent;
    expect(warning).toContain(`including attachments, to ${displayedAddress} before encrypting your Krotri Mail copy`);
    expect(warning).toContain("The other mail service can read it. This does not forward old mail.");
    expect(warning).toContain("mail accepted by the relay might not be recoverable in Krotri Mail");
    expect(warning).toContain("A later delivery failure notice cannot restore a copy discarded after relay acceptance.");
    expect(warning).toContain("does not recall mail already sent or in flight");
    await enterPassword(dialog);
    const consent = dialog.getByRole<HTMLInputElement>("checkbox", { name: /not end-to-end encrypted/ });
    expect(consent.checked).toBe(false);
    const submit = dialog.getByRole<HTMLButtonElement>("button", { name: "Enable forwarding" });
    expect(submit.disabled).toBe(true);
    await userEvent.click(consent);
    await userEvent.click(submit);
    expect((await dialog.findByRole("alert")).textContent).toContain("Review the current forwarding settings");
    expect(dialog.queryByRole("button", { name: "Enable forwarding" })).toBeNull();
    await userEvent.click(dialog.getByRole("button", { name: "Close" }));
    const fresh = await openEnable();
    expect(writes()).toHaveLength(1);
    const freshConsent = fresh.getByRole<HTMLInputElement>("checkbox", { name: /not end-to-end encrypted/ });
    expect(freshConsent.checked).toBe(false);
    await enterPassword(fresh);
    await userEvent.click(freshConsent);
    await userEvent.click(fresh.getByRole("button", { name: "Enable forwarding" }));
    await screen.findByText(/Verified, forwarding/);
    expect(writes().map(([, init]) => JSON.parse(String(init.body)))).toEqual([5, 6].map((revision) => ({
      destinationId: destination.id, enabled: true, keepCopy: true, revision, consentVersion: 1, authSecret: expect.stringMatching(/^[a-f0-9]{64}$/),
    })));
  });

  it("reports forwarding off while unavailable but lets the user disable and remove saved settings", async () => {
    let state = { ...initial, available: false, reason: "The relay is not qualified.", enabled: true,
      destinationId: destination.id, destinations: [destination], outcomes: { relayed: 5, failed: 0, uncertain: 0, pending: 0, noScan: 2, suspect: 0, keptLocal: 0 } };
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && !init.method) return Response.json(state);
      if (url === endpoint && init.method === "PUT") { state = { ...state, enabled: false, revision: 6 }; return noContent(); }
      if (url === `${endpoint}/destinations/${destination.id}` && init.method === "DELETE") {
        state = { ...state, destinationId: "", destinations: [] };
        return noContent();
      }
      return credentialEndpoint(url);
    });
    render(view());
    expect(await screen.findByText("Off.")).toBeDefined();
    expect(screen.getByText(/The relay is not qualified/)).toBeDefined();
    expect(screen.getByText(/Verified, not forwarding/)).toBeDefined();
    expect(screen.queryByRole("button", { name: /enable forwarding|verify|resend/i })).toBeNull();
    await userEvent.click(screen.getByText("Forwarding outcomes (last 30 days)"));
    expect(screen.getByRole("row", { name: "Accepted by the relay 5" })).toBeDefined();
    expect(screen.getByRole("row", { name: "Kept locally: no trusted scan verdict 2" })).toBeDefined();
    await userEvent.click(screen.getByRole("button", { name: "Disable forwarding…" }));
    const disable = within(screen.getByRole("dialog", { name: "Disable forwarding" }));
    expect(disable.getByText(/does not recall mail already sent or in flight/)).toBeDefined();
    expect(disable.queryByRole("checkbox")).toBeNull();
    await enterPassword(disable);
    await userEvent.click(disable.getByRole("button", { name: "Disable forwarding" }));
    await screen.findByText("Forwarding settings saved.");
    expect(screen.queryByRole("button", { name: "Disable forwarding…" })).toBeNull();
    await userEvent.click(await screen.findByRole("button", { name: `Remove destination ${displayedAddress}` }));
    const remove = within(screen.getByRole("dialog", { name: "Remove destination" }));
    await enterPassword(remove);
    await userEvent.click(remove.getByRole("button", { name: "Remove destination" }));
    await screen.findByText("No forwarding destinations.");
    const [[, disableInit], [removeURL, removeInit]] = writes();
    expect(JSON.parse(String(disableInit.body))).toEqual({ destinationId: destination.id, enabled: false, keepCopy: true,
      revision: 5, consentVersion: 1, authSecret: expect.stringMatching(/^[a-f0-9]{64}$/) });
    expect([removeURL, removeInit.method]).toEqual([`${endpoint}/destinations/${destination.id}`, "DELETE"]);
  });

  it.each([false, true])("replays the exact KySignOn write only for the same session (cookie rotated: %s)", async (rotated) => {
    const challenge = "forward-step-up";
    const oidc = "/api/auth/oidc/step-up";
    let state: MailForwarding = { ...initial, destinations: [destination] };
    let verified: (response: Response) => void = () => { throw new Error("Verification was never requested"); };
    const verification = new Promise<Response>((resolve) => { verified = resolve; });
    vi.spyOn(window, "open").mockImplementation(() => Object.assign(Object.create(null), { opener: window, location: { href: "" }, close: vi.fn() }));
    fetchMock.mockImplementation(async (url, init) => {
      if (url === endpoint && !init.method) return Response.json(state);
      if (url === oidc) return Response.json({ authorizeUrl: "https://identity.example.test/authorize" });
      if (url === `${oidc}/${challenge}`) return verification;
      if (new Headers(init.headers).get("X-KyPost-Step-Up") === challenge) {
        state = { ...state, enabled: true, destinationId: destination.id, revision: 6 };
        return noContent();
      }
      return Response.json({ error: "sso_step_up_required", challenge }, { status: 403 });
    });
    render(view(signed));
    const enable = await openEnable();
    expect(enable.queryByLabelText("Account password")).toBeNull();
    await userEvent.click(enable.getByRole("checkbox", { name: /not end-to-end encrypted/ }));
    await userEvent.click(enable.getByRole("button", { name: "Confirm with Krotri Account" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Confirm it is you" }));
    expect(confirm.getByText(/Krotri Mail will send matching incoming mail/).textContent).toContain(displayedAddress);
    await userEvent.click(confirm.getByRole("button", { name: "Continue to Krotri Account" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url === `${oidc}/${challenge}`)).toBe(true));
    if (rotated) document.cookie = "csrf_token=new-session-for-alice";
    await act(async () => { verified(Response.json({ verified: true })); });
    if (rotated) {
      expect((await enable.findByRole("alert")).textContent).toContain("Your sign-in changed");
      expect(writes()).toHaveLength(1);
      await userEvent.click(enable.getByRole("button", { name: "Close" }));
      expect(screen.queryByRole("button", { name: "Enable forwarding…" })).toBeNull();
    } else {
      await screen.findByText(/Verified, forwarding/);
      const body = JSON.stringify({ destinationId: destination.id, enabled: true, keepCopy: true, revision: 5, consentVersion: 1 });
      expect(writes().map(([url, init]) => [url, init.method, init.body, new Headers(init.headers).get("X-KyPost-Step-Up")]))
        .toEqual([[endpoint, "PUT", body, null], [endpoint, "PUT", body, challenge]]);
    }
  });
});


it("shows the copy-only filter warning and sends the selected ID with fresh ruleset consent", async () => {
  const rule = { id: "rule-a", name: "Invoices", enabled: true, order: 0, scope: {}, rev: 1, createdAt: "", updatedAt: "",
    guiEditable: true, match: { op: "allof", conditions: [{ field: "subject", comparator: "contains", value: "Invoice" }] },
    actions: [{ type: "archive" }] };
  fetchMock.mockImplementation(async (url, init) => {
    if (url === "/api/rules") return Response.json({ rules: [rule], revision: 8 });
    if (url === endpoint) return Response.json({ ...initial, destinations: [destination, { ...destination, id: "pending", verified: false }] });
    if (url === "/api/labels") return Response.json({ configured: [] });
    if (url === "/api/rules/rule-a" && init.method === "PUT") return Response.json(rule);
    return credentialEndpoint(url);
  });
  render(<AuthContext.Provider value={alice}><Filters /></AuthContext.Provider>);
  await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
  const type = screen.getByDisplayValue("archive");
  await screen.findByRole("option", { name: "Redirect and keep a copy" });
  await userEvent.selectOptions(type, "redirect");
  const chooser = screen.getByLabelText("Verified forwarding destination");
  expect(within(chooser).getAllByRole("option")).toHaveLength(2);
  await userEvent.selectOptions(chooser, destination.id);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  const dialog = within(screen.getByRole("dialog", { name: "Confirm filter change" }));
  expect(dialog.getByText(/always keep a copy in Krotri Mail/)).toBeDefined();
  expect(dialog.getByText(displayedAddress)).toBeDefined();
  await enterPassword(dialog);
  const confirm = dialog.getByRole("button", { name: "Confirm filter change" });
  expect(confirm.hasAttribute("disabled")).toBe(true);
  await userEvent.click(dialog.getByRole("checkbox", { name: /not end-to-end encrypted/ }));
  await userEvent.click(confirm);
  await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url === "/api/rules/rule-a")).toBe(true));
  const edit = fetchMock.mock.calls.find(([url]) => url === "/api/rules/rule-a");
  expect(JSON.parse(String(edit?.[1].body))).toMatchObject({
    actions: [{ type: "redirect", value: destination.id }],
    forwardConsent: { revision: 8, version: 1, authSecret: expect.stringMatching(/^[a-f0-9]{64}$/) },
  });
});
