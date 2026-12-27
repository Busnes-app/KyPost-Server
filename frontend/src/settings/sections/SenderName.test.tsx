import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AuthContext } from "../../auth";
import { SenderName } from "./SenderName";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const view = { name: null, identityName: "Gwen Ada", effective: "Gwen Ada", address: "gwen@example.com" };

function renderWith(fetchMock: typeof fetch) {
  vi.stubGlobal("fetch", fetchMock);
  render(<AuthContext.Provider value={{ authenticated: true, ssoSession: true }}><SenderName /></AuthContext.Provider>);
}

it("follows the sign-in name, and saves a name of your own, none, or the sign-in one again", async () => {
  const puts: unknown[] = [];
  renderWith(vi.fn<typeof fetch>(async (_url, init) => {
    if (init?.method !== "PUT") return json(view);
    const body = JSON.parse(String(init.body)) as { name: string | null };
    puts.push(body);
    return json({ ...view, name: body.name, effective: body.name ?? view.identityName });
  }));
  const identity = await screen.findByRole("radio", { name: /Gwen Ada/ });
  expect((identity as HTMLInputElement).checked).toBe(true);
  expect(screen.getByText("gwen@example.com")).toBeTruthy();

  fireEvent.click(screen.getByRole("radio", { name: "A name of your own" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Gwen A." } });
  fireEvent.click(screen.getByRole("button", { name: "Save sender name" }));
  await screen.findByText("Sender name saved.");
  fireEvent.click(screen.getByRole("radio", { name: "No name, the address only" }));
  fireEvent.click(screen.getByRole("button", { name: "Save sender name" }));
  await waitFor(() => expect(puts).toHaveLength(2));
  fireEvent.click(screen.getByRole("radio", { name: /Gwen Ada/ }));
  fireEvent.click(screen.getByRole("button", { name: "Save sender name" }));
  await waitFor(() => expect(puts).toEqual([{ name: "Gwen A." }, { name: "" }, { name: null }]));
});

it("says when a chosen name is no longer used", async () => {
  renderWith(vi.fn<typeof fetch>(async () => json({ ...view, name: "Support", effective: "", nameRefused: true })));
  expect(await screen.findByText(/“Support” can't be used as a sender name/)).toBeTruthy();
});

it("says why a name was refused and keeps the choice", async () => {
  renderWith(vi.fn<typeof fetch>(async (_url, init) =>
    init?.method === "PUT" ? json({ error: "a sender name cannot contain an address" }, 400) : json(view)));
  fireEvent.click(await screen.findByRole("radio", { name: "A name of your own" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "me <x@y.test>" } });
  fireEvent.click(screen.getByRole("button", { name: "Save sender name" }));
  expect(await screen.findByText(/cannot contain an address/)).toBeTruthy();
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("me <x@y.test>");
});
