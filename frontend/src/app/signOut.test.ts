// The sign-out flag: one cookie per session mark, each sign-out setting and
// clearing only its own, under the __Host- name on HTTPS.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { clearSignOutFlag, setSignOutFlag, signOutFlags } from "./signOut";

// A cookie jar that keeps what was written, attributes included. A tab that
// read the cookies earlier sees `stale` instead of the jar.
let jar: Map<string, string>;
let written: string[];
let stale: string | null;
const cookieLine = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
beforeEach(() => {
  jar = new Map();
  written = [];
  stale = null;
  vi.spyOn(document, "cookie", "get").mockImplementation(() => stale ?? cookieLine());
  vi.spyOn(document, "cookie", "set").mockImplementation((line: string) => {
    written.push(line);
    const [pair] = line.split("; ");
    const name = pair.slice(0, pair.indexOf("="));
    if (/Max-Age=0(;|$)/.test(line)) jar.delete(name);
    else jar.set(name, pair.slice(name.length + 1));
  });
  vi.stubGlobal("location", { ...window.location, protocol: "http:" });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const a = "a".repeat(32);
const b = "b".repeat(32);

it("uses __Host-kypost_signout_<mark>, Secure, on https, and ignores a plain-named cookie a neighbouring subdomain set", () => {
  vi.stubGlobal("location", { ...window.location, protocol: "https:" });
  jar.set(`kypost_signout_${b}`, "1"); // planted for the parent domain
  expect(signOutFlags()).toEqual([]);
  setSignOutFlag(a);
  expect(written[written.length - 1]).toMatch(/^__Host-kypost_signout_a{32}=1; Path=\/; Max-Age=\d+; SameSite=Strict; Secure$/);
  expect(signOutFlags()).toEqual([a]);
  clearSignOutFlag(a);
  expect(jar.has(`__Host-kypost_signout_${a}`)).toBe(false);
});

it("uses the plain name on http, and reads only marks", () => {
  jar.set("kypost_signout_not-a-mark", "1");
  setSignOutFlag(a);
  expect(written[written.length - 1]).toMatch(/^kypost_signout_a{32}=1; Path=\/; Max-Age=\d+; SameSite=Strict$/);
  expect(signOutFlags()).toEqual([a]);
});

it("drops only the mark it is given", () => {
  setSignOutFlag(a);
  setSignOutFlag(b);
  expect(signOutFlags()).toEqual([a, b]);
  clearSignOutFlag(a);
  expect(signOutFlags()).toEqual([b]);
});

// Two tabs signing out at once: each acts on what it read before the other wrote.
it("never loses another tab's mark when two tabs write at once", () => {
  const before = cookieLine(); // what tab 2 read, before tab 1 wrote
  setSignOutFlag(a); // tab 1
  stale = before;
  setSignOutFlag(b); // tab 2, from its earlier read
  stale = null;
  expect(signOutFlags()).toEqual([a, b]);
  stale = before;
  clearSignOutFlag(b); // tab 2's sign-out ends
  stale = null;
  expect(signOutFlags()).toEqual([a]);
});

it("keeps at most a few marks: past them, a new sign-out drops the others", () => {
  const marks = Array.from({ length: 8 }, (_, i) => String(i).repeat(32));
  marks.forEach(setSignOutFlag);
  expect(signOutFlags()).toEqual(marks);
  setSignOutFlag(a);
  expect(signOutFlags()).toEqual([a]);
});
