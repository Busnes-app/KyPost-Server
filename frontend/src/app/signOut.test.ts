// The sign-out flag: a list of session marks, each sign-out adding and
// dropping only its own, under the __Host- name on HTTPS.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { clearSignOutFlag, setSignOutFlag, signOutFlags } from "./signOut";

// A cookie jar that keeps what was written, attributes included.
let jar: Map<string, string>;
let written: string[];
beforeEach(() => {
  jar = new Map();
  written = [];
  vi.spyOn(document, "cookie", "get").mockImplementation(() => [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
  vi.spyOn(document, "cookie", "set").mockImplementation((line: string) => {
    written.push(line);
    const [pair] = line.split("; ");
    const name = pair.slice(0, pair.indexOf("="));
    if (/Max-Age=0(;|$)/.test(line)) jar.delete(name);
    else jar.set(name, pair.slice(name.length + 1));
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const a = "a".repeat(32);
const b = "b".repeat(32);

it("uses __Host-kypost_signout, Secure, on https, and ignores a plain-named cookie a neighbouring subdomain set", () => {
  vi.stubGlobal("location", { ...window.location, protocol: "https:" });
  jar.set("kypost_signout", b); // planted for the parent domain
  expect(signOutFlags()).toEqual([]);
  setSignOutFlag(a);
  expect(written[written.length - 1]).toMatch(/^__Host-kypost_signout=a{32}; Path=\/; Max-Age=\d+; SameSite=Strict; Secure$/);
  expect(signOutFlags()).toEqual([a]);
  clearSignOutFlag(a);
  expect(jar.has("__Host-kypost_signout")).toBe(false);
});

it("uses the plain name on http", () => {
  vi.stubGlobal("location", { ...window.location, protocol: "http:" });
  setSignOutFlag(a);
  expect(written[written.length - 1]).toMatch(/^kypost_signout=a{32}; Path=\/; Max-Age=\d+; SameSite=Strict$/);
  expect(signOutFlags()).toEqual([a]);
});

it("drops only the mark it is given", () => {
  vi.stubGlobal("location", { ...window.location, protocol: "http:" });
  setSignOutFlag(a);
  setSignOutFlag(b);
  expect(signOutFlags()).toEqual([a, b]);
  clearSignOutFlag(a);
  expect(signOutFlags()).toEqual([b]);
  clearSignOutFlag(a); // already gone: nothing written
  expect(written).toHaveLength(3);
  expect(signOutFlags()).toEqual([b]);
});
