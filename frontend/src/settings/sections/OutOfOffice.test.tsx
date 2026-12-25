import { afterEach, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../../ky-ui/brand.json", async () => ({ default: (await import("../../ky-ui/brand-krotri.json")).default }));
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
vi.mock("../../api/auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../api/auth")>()),
  deriveCredential: async (_user: string, password: string) => ({ authSecret: `derived:${password}` })
}));
import { OutOfOffice } from "./OutOfOffice";
import { OutOfOfficeBar } from "../../components/OutOfOfficeBar";
import { AuthContext } from "../../auth";

const typePassword = () => fireEvent.change(screen.getByLabelText("Account password"), { target: { value: "pw" } });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const view = (patch = {}) => ({
  enabled: false, start: "", end: "", timeZone: "", localMessage: "", remote: "off", remoteMessage: "",
  calendarAway: false, calendarTentative: false,
  active: false, remoteAllowed: false, calendarAvailable: false, ...patch
});

function stub(get: object, put?: (body: Record<string, unknown>) => Response) {
  const fetchMock = vi.fn<typeof fetch>(async (_url, init) =>
    init?.method === "PUT" ? (put ?? ((b) => json(view(b))))(JSON.parse(String(init.body))) : json(get));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

it("saves the reply with its period as instants", async () => {
  const fetchMock = stub(view());
  render(<OutOfOffice />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "Send automatic replies" }));
  fireEvent.change(screen.getByLabelText("Start (optional)"), { target: { value: "2026-12-01T09:00" } });
  fireEvent.change(screen.getByLabelText("Message for people in your organisation"), { target: { value: "Away until Monday." } });
  expect((screen.getByRole("button", { name: "Save automatic reply" }) as HTMLButtonElement).disabled).toBe(true);
  typePassword();
  fireEvent.click(screen.getByRole("button", { name: "Save automatic reply" }));
  expect(await screen.findByText("Automatic reply saved.")).toBeTruthy();
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT");
  expect(put?.[0]).toBe("/api/mail/out-of-office");
  const body = JSON.parse(String(put?.[1]?.body));
  expect(body).toMatchObject({ enabled: true, end: "", localMessage: "Away until Monday.", remote: "off" });
  expect(body.start).toBe(new Date("2026-12-01T09:00").toISOString());
  expect(body.authSecret).toBe("derived:pw");
  expect(Object.keys(body).sort()).toEqual(["authSecret", "calendarAway", "calendarTentative", "enabled", "end", "localMessage", "remote", "remoteMessage", "start", "timeZone"]);
});

it("hides the outside reply unless the administrator allows it", async () => {
  stub(view({ remote: "on", remoteMessage: "x" }));
  render(<OutOfOffice />);
  expect(await screen.findByText(/has not allowed automatic replies to people outside/)).toBeTruthy();
  expect(screen.queryByLabelText("People outside your organisation")).toBeNull();
  cleanup();
  stub(view({ remoteAllowed: true }));
  render(<OutOfOffice />);
  fireEvent.change(await screen.findByLabelText("People outside your organisation"), { target: { value: "contacts" } });
  expect(screen.getByLabelText("Message for people outside your organisation")).toBeTruthy();
  cleanup();
  stub(view({ remoteAllowed: true, contactsAllowed: false }));
  render(<OutOfOffice />);
  await screen.findByLabelText("People outside your organisation");
  expect(screen.queryByRole("option", { name: "Only my contacts" })).toBeNull();
});

it("shows the server's refusal", async () => {
  stub(view(), () => json({ error: "write the message before turning the reply on" }, 400));
  render(<OutOfOffice />);
  await screen.findByRole("button", { name: "Save automatic reply" });
  typePassword();
  fireEvent.click(screen.getByRole("button", { name: "Save automatic reply" }));
  expect(await screen.findByText(/Could not save your automatic reply/)).toBeTruthy();
});

it("the inbox bar turns the reply off in one click", async () => {
  const fetchMock = stub(view({ enabled: true, active: true, localMessage: "Away" }));
  render(<OutOfOfficeBar />);
  expect(await screen.findByText(/Out of office is on/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
  await waitFor(() => expect(screen.queryByText(/Out of office is on/)).toBeNull());
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT");
  const body = JSON.parse(String(put?.[1]?.body));
  expect(body).toMatchObject({ enabled: false, localMessage: "Away" });
  expect(body.authSecret).toBeUndefined();
});

it("the inbox bar stays hidden while the reply is off", async () => {
  const fetchMock = stub(view());
  render(<OutOfOfficeBar />);
  await waitFor(() => expect(fetchMock).toHaveBeenCalled());
  expect(screen.queryByRole("status")).toBeNull();
});

it("offers KyCalendar only when it takes the period, and says when it did not", async () => {
  stub(view({ localMessage: "Away" }));
  render(<OutOfOffice />);
  await screen.findByRole("button", { name: "Save automatic reply" });
  expect(screen.queryByRole("checkbox", { name: /Show me as away in Krotri Calendar/ })).toBeNull();
  cleanup();
  const fetchMock = stub(view({ localMessage: "Away", calendarAvailable: true }), (b) => json(view({ ...b, calendarAvailable: true, calendarSync: "failed" })));
  render(<OutOfOffice />);
  const tentative = await screen.findByRole("checkbox", { name: /Answer new invitations Tentative/ });
  expect((tentative as HTMLInputElement).disabled).toBe(true);
  fireEvent.click(screen.getByRole("checkbox", { name: /Show me as away in Krotri Calendar/ }));
  fireEvent.click(tentative);
  typePassword();
  fireEvent.click(screen.getByRole("button", { name: "Save automatic reply" }));
  expect(await screen.findByText(/Krotri Calendar did not take it/)).toBeTruthy();
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT");
  expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({ calendarAway: true, calendarTentative: true });
});

it("a KySignOn session confirms with the provider, not a password", async () => {
  const fetchMock = stub(view({ localMessage: "Away" }));
  render(<AuthContext.Provider value={{ authenticated: true, ssoSession: true }}><OutOfOffice /></AuthContext.Provider>);
  fireEvent.click(await screen.findByRole("button", { name: "Save automatic reply" }));
  expect(await screen.findByText("Automatic reply saved.")).toBeTruthy();
  expect(screen.queryByLabelText("Account password")).toBeNull();
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT");
  expect(JSON.parse(String(put?.[1]?.body)).authSecret).toBeUndefined();
});
