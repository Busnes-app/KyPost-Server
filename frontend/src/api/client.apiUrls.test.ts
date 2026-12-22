// A link, image, download or navigation the browser makes by itself can carry
// no X-KyPost-User header, so it names the tab's account in the kypostUser
// query parameter (apiURL), and the server refuses one that names another
// account (409 sessionChanged). This file pins the helper and fails when a new
// same-origin API URL of that kind skips it.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

afterEach(() => { vi.resetModules(); });

it("names the bound account on a URL the browser fetches by itself", async () => {
  const { apiURL, bindSessionUser } = await import("./client");
  expect(apiURL("/api/x")).toBe("/api/x");
  bindSessionUser("user a");
  expect(apiURL("/api/x")).toBe("/api/x?kypostUser=user%20a");
  expect(apiURL("/api/x?a=1")).toBe("/api/x?a=1&kypostUser=user%20a");
  const { exportContactsUrl, contactPhotoUrl } = await import("./contacts");
  for (const url of [exportContactsUrl("vcard"), exportContactsUrl("csv"), contactPhotoUrl("c1")]) {
    expect(new URL(url, "http://x").searchParams.get("kypostUser")).toBe("user a");
  }
});

const src = join(__dirname, "..");
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.(ts|tsx|css)$/.test(name) && !/(\.test\.tsx?|\.d\.ts)$/.test(name) ? [path] : [];
  });
}

// Where the browser fetches a URL itself: link and image attributes, form
// actions, CSS url(), new windows, navigations, raw fetch (no client headers).
const fetchesItself = /\b(href|src|action)=\{|\burl\(|window\.open\(|location\.(assign|replace)\(|location\.href\s*=|\.src\s*=|(^|[^.\w])fetch\(/;
// Sign-in starts are navigated to before any account is bound.
const signInRoutes = ["/api/auth/oidc/login"];

it("sends every same-origin API URL the browser fetches by itself through apiURL", () => {
  const files = sources(src).filter((file) => !file.endsWith(join("api", "client.ts")));
  const text = new Map(files.map((file) => [file, readFileSync(file, "utf8")]));
  // Functions named ...Url/...URL that build an /api/ path must wrap it.
  const urlHelpers = new Map<string, string>();
  for (const [file, body] of text) {
    for (const m of body.matchAll(/export function (\w+(?:Url|URL))\([^)]*\)[^{]*\{([\s\S]*?)\n\}/g)) {
      urlHelpers.set(m[1], `${relative(src, file)}: ${m[2].includes("/api/") && !m[2].includes("apiURL(") ? "unwrapped" : "ok"}`);
    }
  }
  const offenders: string[] = [];
  for (const [file, body] of text) {
    body.split("\n").forEach((line, i) => {
      if (!fetchesItself.test(line)) return;
      const where = `${relative(src, file)}:${i + 1}`;
      if (line.includes("/api/") && !line.includes("apiURL(") && !signInRoutes.some((route) => line.includes(route))) offenders.push(where);
      for (const m of line.matchAll(/\b(\w+(?:Url|URL))\(/g)) {
        if (urlHelpers.get(m[1])?.endsWith("unwrapped")) offenders.push(`${where} (${m[1]})`);
      }
    });
  }
  expect(offenders).toEqual([]);
  // The scan sees the places this rule was written for.
  expect([...urlHelpers.keys()]).toEqual(expect.arrayContaining(["exportContactsUrl", "contactPhotoUrl"]));
});
