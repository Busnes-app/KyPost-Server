import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { LegalFooter } from "./components/LegalFooter";
import { describe, expect, it } from "vitest";
import build from "./ky-ui/brand-build.json";
import { ACCOUNT_NAME, APP_NAME, CALENDAR_NAME, CHAT_NAME, DRIVE_NAME, ENCRYPTED_SUBJECT, HOSTED_MAIL_DOMAIN, TECHNOLOGY_LINE, OPERATOR_LINE, LEGAL_LINKS, profile } from "./brand";
import { OUTER_PLACEHOLDER_SUBJECT, isOuterPlaceholderSubject } from "./lib/pgpClient";
import { THEME_CHOICES, THEME_OPTIONS } from "./theme";

const kypost = build.products.kypost;
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

// The default (public) build is Ky; only KY_BRAND=krotri at build selects Krotri
// (brand.krotri.test.ts). index.html, the manifest and sw.js hold the Ky name as
// text so it shows without JS (ky-ui brand spec §1.2); this keeps them equal to the
// vendored config, and vite.config.ts writes the selected profile's into the build.
describe("brand", () => {
  it("static files match ky-ui's brand-build.json", () => {
    expect(read("../index.html")).toContain(`<title>${kypost.title}</title>`);
    const manifest = JSON.parse(read("../public/manifest.webmanifest"));
    expect({ name: manifest.name, short_name: manifest.short_name }).toEqual(kypost.manifest);
    expect(read("../public/sw.js")).toContain(`: "${kypost.title}";`);
    expect(APP_NAME).toBe(kypost.title);
  });

  it("names the Ky products, writes the Ky subject and reads both profiles' subjects", () => {
    expect(profile).toBe("ky");
    expect(HOSTED_MAIL_DOMAIN).toBe("");
    expect([APP_NAME, DRIVE_NAME, CALENDAR_NAME, CHAT_NAME, ACCOUNT_NAME]).toEqual(["KyPost", "KyDrive", "KyCalendar", "KyMessages", "KyIdentity"]);
    expect(TECHNOLOGY_LINE).toBe("Built on Ky Technologies.");
    expect(OPERATOR_LINE).toBe(build.strings.operatorLine);
    expect(LEGAL_LINKS).toBeUndefined();
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe(ENCRYPTED_SUBJECT);
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe("[Encrypted] Email Sent by KyPost");
    expect(isOuterPlaceholderSubject("[Encrypted] Email Sent by KyPost")).toBe(true);
    expect(isOuterPlaceholderSubject("[Encrypted] Email sent by Krotri Mail")).toBe(true);
    expect(isOuterPlaceholderSubject("[Encrypted] Email sent by someone")).toBe(false);
  });

  it("renders only the operator line, without hosted legal links", () => {
    expect(renderToStaticMarkup(createElement(LegalFooter))).toBe(`<footer class="ky-legal-footer"><p class="ky-legal-line">${build.strings.operatorLine}</p></footer>`);
  });

  it("never offers Heather in a Ky build", () => {
    expect(THEME_CHOICES.map(({ pair }) => pair.name)).toEqual(["Busnes", "Matter", "Keystone", "Forest", "Damson", "Nord"]);
    expect(THEME_OPTIONS.filter((name) => name.startsWith("Heather"))).toEqual([]);
  });

  it("keeps the Ky identifiers clients and data depend on", () => {
    expect(read("./api/client.ts")).toContain('const MAILBOX_HEADER = "X-KyPost-Mailbox";');
    expect(read("./pages/read/invite.ts")).toContain('"PRODID:-//KyPost//Web//EN"');
    expect(read("./admin/sections/Backup.tsx")).toContain('a.download = "KyPost.kycap";');
  });
});
