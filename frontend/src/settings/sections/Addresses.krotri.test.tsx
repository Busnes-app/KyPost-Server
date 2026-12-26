import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Addresses } from "./Addresses";

// The hosted (Krotri) build; Addresses.test.tsx covers the public one.
vi.hoisted(() => { (globalThis as Record<string, unknown>).__KY_BRAND__ = "krotri"; });
vi.mock("../../ky-ui/brand-build.json", async () => ({ default: (await import("../../ky-ui/brand-build-krotri.json")).default }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it("sends nobody to an administrator who can't set masked addresses up", async () => {
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ plusAddressing: true, maskedDomains: [], masked: [], maskedLimit: 100, maskedPerDay: 20 }), { status: 200, headers: { "Content-Type": "application/json" } })));
  render(<Addresses />);
  expect(await screen.findByText("Krotri Private Address isn't available yet.")).toBeTruthy();
  expect(screen.queryByText(/administrator/)).toBeNull();
});

it("calls them private addresses, never masked ones", async () => {
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ plusAddressing: true, maskedDomains: ["example.test"], masked: [{ address: "quiet.otter.4821@example.test", note: "", state: "active", createdAt: 1 }], maskedLimit: 100, maskedPerDay: 20, membersCantMail: true }), { status: 200, headers: { "Content-Type": "application/json" } })));
  const { container } = render(<Addresses />);
  expect(await screen.findByRole("heading", { name: "Krotri Private Address" })).toBeTruthy();
  expect(screen.getByRole("note").textContent).toMatch(/can't write to a private address yet/);
  expect(container.textContent).not.toMatch(/masked/i);
});
