import { describe, expect, it, vi } from "vitest";
// The hosted (Krotri) profile, as KY_BRAND=krotri selects it at build; brand.test.ts covers Ky.
vi.mock("./ky-ui/brand.json", async () => ({ default: (await import("./ky-ui/brand-krotri.json")).default }));
import { APP_NAME, ENCRYPTED_SUBJECT } from "./brand";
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

  it("names the Krotri product", () => {
    expect(APP_NAME).toBe("Krotri Mail");
  });
});
