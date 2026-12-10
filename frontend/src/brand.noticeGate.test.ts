import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
// Krotri's brand files (legal links included) in a non-hosted build profile: the code notice
// follows the build profile, never the presence of legal links.
vi.mock("./ky-ui/brand.json", async () => ({ default: (await import("./ky-ui/brand-krotri.json")).default }));
vi.mock("./ky-ui/brand-build.json", async () => ({ default: (await import("./ky-ui/brand-build-krotri.json")).default }));
import { LegalFooter } from "./components/LegalFooter";
import { CODE_NOTICE, LEGAL_LINKS, profile } from "./brand";

describe("code notice gate", () => {
  it("is off outside the hosted build profile, even with legal links", () => {
    expect(profile).toBe("ky");
    expect(LEGAL_LINKS).toBeDefined();
    expect(CODE_NOTICE).toBeUndefined();
    expect(renderToStaticMarkup(createElement(LegalFooter))).not.toContain("Code not verified");
  });
});
