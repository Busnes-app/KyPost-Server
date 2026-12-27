import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { LegalFooter } from "./components/LegalFooter";
// The hosted (Krotri) profile, as KY_BRAND=krotri selects it at build; brand.test.ts covers Ky.
// Vitest exposes vite.config.ts's define as globals, so the build profile is set here as well.
vi.hoisted(() => { (globalThis as Record<string, unknown>).__KY_BRAND__ = "krotri"; });
vi.mock("./ky-ui/brand.json", async () => ({ default: (await import("./ky-ui/brand-krotri.json")).default }));
vi.mock("./ky-ui/brand-build.json", async () => ({ default: (await import("./ky-ui/brand-build-krotri.json")).default }));
import { APP_NAME, ENCRYPTED_SUBJECT, HOSTED_MAIL_DOMAIN, LEGAL_LINKS, OPERATOR_LINE, TRUST_TEXT } from "./brand";
import { LEGACY_OUTER_PLACEHOLDER_SUBJECT, OUTER_PLACEHOLDER_SUBJECT, isOuterPlaceholderSubject } from "./lib/pgpClient";

describe("brand (Krotri)", () => {
  it("writes the new encrypted subject and still recognises the old one", () => {
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe(ENCRYPTED_SUBJECT);
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe("[Encrypted] Email sent by Krotri Mail");
    expect(LEGACY_OUTER_PLACEHOLDER_SUBJECT).toBe("[Encrypted] Email Sent by KyPost");
    expect(isOuterPlaceholderSubject(OUTER_PLACEHOLDER_SUBJECT)).toBe(true);
    expect(isOuterPlaceholderSubject(LEGACY_OUTER_PLACEHOLDER_SUBJECT)).toBe(true);
    expect(isOuterPlaceholderSubject("[Encrypted] Email sent by someone")).toBe(false);
  });

  it("knows the hosted mail domain, which the website's isn't", () => {
    expect(HOSTED_MAIL_DOMAIN).toBe("krotrimail.com");
  });

  it("keeps the build's legal links and nonbreaking operator phrases", () => {
    expect(OPERATOR_LINE).toBe("Krotri, built on Ky Technologies.");
    expect(LEGAL_LINKS).toEqual({ eula: "https://krotri.com/eula.html", privacy: "https://krotri.com/privacy.html" });
  });

  it("renders safe new-tab legal links above the exact operator text", () => {
    const node = document.createElement("div");
    node.innerHTML = renderToStaticMarkup(createElement(LegalFooter));
    const links = [...node.querySelectorAll("a")];
    expect(links.map((link) => [link.textContent, link.getAttribute("href"), link.target, link.rel])).toEqual([
      ["EULA", LEGAL_LINKS?.eula, "_blank", "noopener noreferrer"],
      ["Privacy Policy", LEGAL_LINKS?.privacy, "_blank", "noopener noreferrer"],
    ]);
    expect([...node.querySelectorAll(".ky-legal-line")].map((p) => [p.textContent, p.getAttribute("role")])).toEqual([[OPERATOR_LINE, null]]);
    expect(node.querySelector("footer")?.lastElementChild?.className).toBe("ky-legal-line");
  });

  it("says in settings whose server a browser trusts, and how the phone apps sign in", () => {
    expect(TRUST_TEXT).toContain("you trust Krotri's server to send you the right code");
    expect(TRUST_TEXT).toContain("The phone apps are signed");
    expect(TRUST_TEXT).toContain("opens a Krotri Account page");
  });

  it("names the Krotri product", () => {
    expect(APP_NAME).toBe("Krotri Mail");
  });
});
