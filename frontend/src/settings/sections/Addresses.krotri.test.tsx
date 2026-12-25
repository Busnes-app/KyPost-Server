import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Addresses } from "./Addresses";

// The hosted (Krotri) build; Addresses.test.tsx covers the public one.
vi.hoisted(() => { (globalThis as Record<string, unknown>).__KY_BRAND__ = "krotri"; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it("sends nobody to an administrator who can't set masked addresses up", async () => {
  vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ plusAddressing: true, maskedDomains: [], masked: [], maskedLimit: 100, maskedPerDay: 20 }), { status: 200, headers: { "Content-Type": "application/json" } })));
  render(<Addresses />);
  expect(await screen.findByText("Masked addresses aren't available yet.")).toBeTruthy();
  expect(screen.queryByText(/administrator/)).toBeNull();
});
