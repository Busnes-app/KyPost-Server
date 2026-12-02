import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import build from "./ky-ui/brand-build.json";
import { APP_NAME, ENCRYPTED_SUBJECT } from "./brand";
import { LEGACY_OUTER_PLACEHOLDER_SUBJECT, OUTER_PLACEHOLDER_SUBJECT, isOuterPlaceholderSubject } from "./lib/pgpClient";

const kypost = build.products.kypost;
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

// index.html, the manifest and sw.js hold the name as text so it shows without
// JS (ky-ui brand spec §1.2); this keeps them equal to the vendored config.
describe("brand", () => {
  it("static files match ky-ui's brand-build.json", () => {
    expect(read("../index.html")).toContain(`<title>${kypost.title}</title>`);
    const manifest = JSON.parse(read("../public/manifest.webmanifest"));
    expect({ name: manifest.name, short_name: manifest.short_name }).toEqual(kypost.manifest);
    expect(read("../public/sw.js")).toContain(`: "${kypost.title}";`);
    expect(APP_NAME).toBe(kypost.title);
  });

  it("writes the new encrypted subject and still recognises the old one", () => {
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe(ENCRYPTED_SUBJECT);
    expect(OUTER_PLACEHOLDER_SUBJECT).toBe("[Encrypted] Email sent by Krotri Mail");
    expect(LEGACY_OUTER_PLACEHOLDER_SUBJECT).toBe("[Encrypted] Email Sent by KyPost");
    expect(isOuterPlaceholderSubject(OUTER_PLACEHOLDER_SUBJECT)).toBe(true);
    expect(isOuterPlaceholderSubject(LEGACY_OUTER_PLACEHOLDER_SUBJECT)).toBe(true);
    expect(isOuterPlaceholderSubject("[Encrypted] Email sent by someone")).toBe(false);
  });

  it("keeps the Ky identifiers clients and data depend on", () => {
    expect(read("./api/client.ts")).toContain('const MAILBOX_HEADER = "X-KyPost-Mailbox";');
    expect(read("./pages/read/invite.ts")).toContain('"PRODID:-//KyPost//Web//EN"');
    expect(read("./admin/sections/Backup.tsx")).toContain('a.download = "KyPost.kycap";');
  });
});
