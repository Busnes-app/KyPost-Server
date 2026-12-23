import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { wrapAsPGPMime } from "./pgpClient";

const at = (name: string) => resolve(import.meta.dirname, "../../../testdata", name);

afterEach(() => vi.restoreAllMocks());

// The server's outbound scan reads this same file (backend/internal/outboundscan). A
// change here that the scan does not know would stop encrypted mail from being sent.
// KYPOST_WRITE_PGP_MIME_FIXTURE=1 rewrites it.
it("wraps an encrypted message as the server's outbound scan expects it", () => {
  vi.spyOn(crypto, "getRandomValues").mockImplementation((array) => (array as Uint8Array).fill(7) as never);
  const built = wrapAsPGPMime(
    { from: "me@local.test", to: ["you@outside.test"], subject: "never on the outside", date: new Date(Date.UTC(2026, 11, 22)) },
    readFileSync(at("openpgp-v6/v4.msg.asc"), "utf8")
  );
  if (process.env.KYPOST_WRITE_PGP_MIME_FIXTURE === "1") {
    writeFileSync(at("pgp-mime-web.eml"), built);
  }
  expect(built).toBe(readFileSync(at("pgp-mime-web.eml"), "utf8"));
});
