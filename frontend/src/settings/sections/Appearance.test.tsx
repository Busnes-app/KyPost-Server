import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pairsForBrand } from "../../ky-ui/themes";
import { applyStoredTheme, THEME_STORAGE_KEY } from "../../theme";
import { Appearance } from "./Appearance";

const root = document.documentElement;
const mode = (pair: string, label: string) =>
  within(screen.getByRole("group", { name: pair })).getByRole("radio", { name: label }) as HTMLInputElement;

describe("Appearance", () => {
  beforeEach(() => { localStorage.clear(); root.removeAttribute("style"); delete root.dataset.theme; });
  afterEach(cleanup);

  it("offers Match system, Light and Dark per pair as one radio group without inline styles", () => {
    render(<Appearance />);
    expect(screen.getAllByRole("radio")).toHaveLength(pairsForBrand("ky").length * 3);
    expect(new Set(screen.getAllByRole("radio").map((r) => (r as HTMLInputElement).name)).size).toBe(1);
    expect(mode("Busnes", "Match system").checked).toBe(true);
    expect(document.querySelector(".ky-appearance [style]")).toBeNull();
  });

  it("marks only the selected segment with a check", () => {
    render(<Appearance />);
    fireEvent.click(mode("Keystone", "Dark"));
    expect(document.querySelectorAll(".appearance-mode svg")).toHaveLength(1);
    expect(mode("Keystone", "Dark").closest("label")?.querySelector("svg")).not.toBeNull();
  });

  it("shows an earlier saved name as its half and leaves the saved value alone", () => {
    localStorage.setItem(THEME_STORAGE_KEY, "Current");
    applyStoredTheme();
    render(<Appearance />);
    expect(mode("Matter", "Dark").checked).toBe(true);
    expect(root.style.getPropertyValue("--bg")).toBe("#1d1b19");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("Current");
  });

  it("falls back to Busnes following the OS for a removed palette", () => {
    localStorage.setItem(THEME_STORAGE_KEY, "Cyber Punk");
    applyStoredTheme();
    render(<Appearance />);
    expect(mode("Busnes", "Match system").checked).toBe(true);
    expect(root.dataset.theme).toMatch(/^busnes-(light|dark)$/);
  });

  it("saves half names and pair IDs, applies base palettes exactly and returns to Busnes and the OS", () => {
    render(<Appearance />);
    fireEvent.click(mode("Nord", "Dark"));
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("Nord Dark");
    expect(root.style.getPropertyValue("--line-strong")).toBe("#5e81ac");
    expect(root.dataset.theme).toBeUndefined();
    fireEvent.click(mode("Damson", "Match system"));
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("damson-pair");
    expect(root.style.getPropertyValue("--ink-strong")).toMatch(/^#(1f1b24|f2f0f7)$/);
    fireEvent.click(mode("Busnes", "Light"));
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("Busnes Light");
    expect(root.dataset.theme).toBe("busnes-light");
    expect(root.style.getPropertyValue("--line-strong")).toBe("");
    fireEvent.click(mode("Busnes", "Match system"));
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("system");
    expect(root.dataset.theme).toMatch(/^busnes-(light|dark)$/);
  });
  it("a Ky build never offers Heather", () => {
    render(<Appearance />);
    expect(screen.queryByRole("group", { name: "Heather" })).toBeNull();
    expect([...document.querySelectorAll(".appearance-pair-name")].map((h) => h.textContent))
      .toEqual(["Busnes", "Matter", "Keystone", "Forest", "Damson", "Nord"]);
  });

  it("moves a saved Ocean or Ky choice to its replacement once and saves it", () => {
    for (const [saved, kept, pair, label] of [
      ["white-cliffs", "Keystone Light", "Keystone", "Light"], ["White Cliffs", "Keystone Light", "Keystone", "Light"],
      ["Cliffs", "Keystone Light", "Keystone", "Light"], ["Ocean Light", "Keystone Light", "Keystone", "Light"],
      ["ocean", "Keystone Dark", "Keystone", "Dark"], ["Ocean", "Keystone Dark", "Keystone", "Dark"],
      ["Ocean Dark", "Keystone Dark", "Keystone", "Dark"], ["ocean-pair", "keystone-pair", "Keystone", "Match system"],
      ["polished-ky", "Damson Light", "Damson", "Light"], ["Polished Ky", "Damson Light", "Damson", "Light"],
      ["Ky Light", "Damson Light", "Damson", "Light"], ["patina-ky", "Damson Dark", "Damson", "Dark"],
      ["Patina Ky", "Damson Dark", "Damson", "Dark"], ["patina", "Damson Dark", "Damson", "Dark"],
      ["Patina Ky (base)", "Damson Dark", "Damson", "Dark"], ["Ky Dark", "Damson Dark", "Damson", "Dark"],
      ["ky-pair", "damson-pair", "Damson", "Match system"],
    ] as const) {
      localStorage.setItem(THEME_STORAGE_KEY, saved);
      applyStoredTheme();
      expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe(kept);
      render(<Appearance />);
      expect(mode(pair, label).checked).toBe(true);
      cleanup();
    }
  });

  it("treats a saved Heather choice as no choice in a Ky build", () => {
    for (const saved of ["heather-pair", "Heather Dark", "heather-light"]) {
      localStorage.setItem(THEME_STORAGE_KEY, saved);
      applyStoredTheme();
      render(<Appearance />);
      expect(mode("Busnes", "Match system").checked).toBe(true);
      expect(root.dataset.theme).toMatch(/^busnes-(light|dark)$/);
      expect(root.style.getPropertyValue("--bg")).toMatch(/^#(f8f6f0|182326)$/);
      cleanup();
    }
  });

  it("in a Krotri build offers Heather instead of Busnes and starts on it without saving", async () => {
    vi.resetModules();
    vi.doMock("../../brand", async (original: () => Promise<object>) => ({ ...(await original()), profile: "krotri" }));
    vi.doMock("../../ky-ui/brand-build.json", async () => ({ default: (await import("../../ky-ui/brand-build-krotri.json")).default }));
    try {
      const theme = await import("../../theme");
      const { Appearance: KrotriAppearance } = await import("./Appearance");
      for (const saved of [null, "system", "Busnes Light"]) {
        if (saved) localStorage.setItem(THEME_STORAGE_KEY, saved);
        theme.applyStoredTheme();
        render(<KrotriAppearance />);
        expect([...document.querySelectorAll(".appearance-pair-name")].map((h) => h.textContent))
          .toEqual(["Heather", "Matter", "Keystone", "Forest", "Damson", "Nord"]);
        expect(screen.getAllByRole("radio").filter((r) => (r as HTMLInputElement).checked)).toEqual([mode("Heather", "Match system")]);
        expect(root.style.getPropertyValue("--bg")).toMatch(/^#(f3f4f7|1e212b)$/);
        expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe(saved);
        cleanup();
      }
      expect(theme.THEME_OPTIONS.filter((name) => name.startsWith("Busnes"))).toEqual([]);
    } finally {
      vi.doUnmock("../../brand");
      vi.doUnmock("../../ky-ui/brand-build.json");
      vi.resetModules();
    }
  });
});
