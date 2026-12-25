// @vitest-environment node
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";
import type { Progress } from "./exportProgress";
import { fileName, runReadableExport, STOP_AND_SAVE, type RunOptions } from "./readableExport";
import { KeptError } from "./readableMail";

type Stored = { id: number; raw: string };
const fresh: Progress = { mailbox: "m", only: "", folder: "", after: 0, files: 0, messages: 0, kept: {} };
const plain = (n: number) => `From: a@b.test\r\nSubject: ${n}\r\n\r\nbody ${n}\r\n`;
const locked = "From: a@b.test\r\nContent-Type: multipart/encrypted\r\n\r\n-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----";
const stream = (parts: Uint8Array[]) => new Response(new ReadableStream({ start(c) { for (const p of parts) c.enqueue(p); c.close(); } }));

/** A server's parts, sent in small pieces so no line or message arrives whole. */
function part(messages: Stored[], more: boolean, cut = 0): Response {
  const text = messages.map(m => `${JSON.stringify({ id: m.id, sender: "s@b.test", at: "2026-09-01T10:00:00Z", size: m.raw.length })}\n${m.raw}`).join("") + `{"end":true,"more":${more}}\n`;
  const all = new TextEncoder().encode(text).slice(0, cut ? -cut : undefined);
  const pieces: Uint8Array[] = [];
  for (let i = 0; i < all.length; i += 37) pieces.push(all.slice(i, i + 37));
  return stream(pieces);
}
function run(get: (folder: string, after: number, limit: number) => Response | Promise<Response>, over: Partial<RunOptions> = {}) {
  const files: { name: string; blob: Blob }[] = [], saved: Progress[] = [], waits: string[] = [], kept: string[] = [];
  const control = new AbortController();
  const result = runReadableExport({
    url: "/api/export/t", folders: ["Work", "INBOX"], from: fresh, open: null, fileBytes: 1 << 20, signal: control.signal,
    get: async path => {
      const q = new URL(path, "https://x.test");
      expect(q.pathname).toBe("/api/export/t/messages");
      return get(q.searchParams.get("folder")!, Number(q.searchParams.get("after")), Number(q.searchParams.get("limit")));
    },
    save: (blob, name) => files.push({ blob, name }), saved: p => saved.push(p), progress: (_, w) => { if (w) waits.push(w); }, kept: m => kept.push(`${m.folder} ${m.why}`), ...over,
  });
  return { result, files, saved, waits, kept, control };
}
async function unzip(blob: Blob): Promise<Record<string, string>> {
  const dir = mkdtempSync(join(tmpdir(), "zip-"));
  try {
    writeFileSync(join(dir, "a.zip"), new Uint8Array(await blob.arrayBuffer()));
    execFileSync("unzip", ["-q", "a.zip", "-d", "out"], { cwd: dir }); // also checks every CRC
    const names = execFileSync("unzip", ["-Z1", "a.zip"], { cwd: dir }).toString().trim().split("\n");
    return Object.fromEntries(names.map(n => [n, readFileSync(join(dir, "out", n), "latin1")]));
  } finally {
    rmSync(dir, { recursive: true });
  }
}
const ids = (mbox: string) => [...mbox.matchAll(/^Subject: (\d+)/gm)].map(m => Number(m[1]));
afterEach(() => vi.useRealTimers());

it("saves one mbox per folder and names what stayed encrypted", async () => {
  const r = run(folder => part(folder === "INBOX" ? [{ id: 1, raw: plain(1) }, { id: 4, raw: locked }] : [{ id: 2, raw: plain(2) }], false));
  expect(await r.result).toEqual({ why: "done" });
  expect(r.files).toHaveLength(1);
  expect(r.files[0]!.name).toMatch(/^mail-\d{4}-\d\d-\d\d-001\.zip$/);
  const files = await unzip(r.files[0]!.blob);
  expect(Object.keys(files)).toEqual(["INBOX.mbox", "Work.mbox", "messages-still-encrypted.txt"]);
  expect(files["INBOX.mbox"]).toContain(plain(1));
  expect(files["INBOX.mbox"]).toContain(locked);
  expect(files["messages-still-encrypted.txt"]).toMatch(/INBOX\t2026-09-01 10:00\ts@b\.test\tencrypted for a key/);
  expect(r.saved).toEqual([{ ...fresh, folder: "Work", after: 2, files: 1, messages: 3, kept: { "no-key": 1 } }]);
  expect(r.kept).toEqual(["INBOX no-key"]);
});

it("starts a new file at its size, and a later run goes on after the last saved one", async () => {
  const mail: Record<string, Stored[]> = { INBOX: [1, 2, 3, 5].map(id => ({ id, raw: plain(id) })), Work: [4, 6].map(id => ({ id, raw: plain(id) })) };
  const serve = (folder: string, after: number) => part(mail[folder]!.filter(m => m.id > after), false);
  const size = plain(1).length;
  const all = run(serve, { fileBytes: 2 * size });
  await all.result;
  const got: number[] = [];
  for (const f of all.files) for (const [name, text] of Object.entries(await unzip(f.blob))) got.push(...ids(text)), expect(name).toMatch(/^(INBOX|Work)(-\d)?\.mbox$/);
  expect(got).toEqual([1, 2, 3, 5, 4, 6]);
  expect(all.files.map(f => f.name.slice(-7))).toEqual(["001.zip", "002.zip", "003.zip"]);
  // From every point where it can have ended, nothing is missing and nothing comes twice.
  for (const [i, from] of all.saved.entries()) {
    const rest = run(serve, { fileBytes: 2 * size, from });
    await rest.result;
    const again: number[] = [];
    for (const f of rest.files) for (const text of Object.values(await unzip(f.blob))) again.push(...ids(text));
    expect(again).toEqual(got.slice(2 * (i + 1)));
  }
});

it("asks for the next part of a folder, and again after one that was cut off", async () => {
  vi.useFakeTimers();
  const asked: number[] = [];
  const r = run((folder, after) => {
    if (folder === "Work") return new Response(null, { status: 404 }); // gone meanwhile
    asked.push(after);
    if (after === 0) return part([{ id: 1, raw: plain(1) }], true);
    if (after === 1) return part([{ id: 2, raw: plain(2) }, { id: 3, raw: plain(3) }], false, 40);
    return part([{ id: 3, raw: plain(3) }], false);
  });
  await vi.runAllTimersAsync();
  expect(await r.result).toEqual({ why: "done" });
  expect(asked).toEqual([0, 1, 2]);
  vi.useRealTimers();
  expect(ids((await unzip(r.files[0]!.blob))["INBOX.mbox"]!)).toEqual([1, 2, 3]);
});

it("waits its turn while somebody else exports", async () => {
  vi.useFakeTimers();
  let tries = 0;
  const r = run(folder => folder === "INBOX" && tries++ < 2 ? Response.json({ error: "x", busy: tries === 1 ? "organization" : "server" }, { status: 409 }) : part([{ id: 1, raw: plain(1) }], false));
  await vi.runAllTimersAsync();
  expect(await r.result).toEqual({ why: "done" });
  expect(r.waits).toEqual(["organization", "server"]);
});

it("saves what it has when the session or the confirmation ends, when it is stopped and when the server fails", async () => {
  vi.useFakeTimers();
  const first = (folder: string, then: () => Response) => folder === "INBOX" ? part([{ id: 1, raw: plain(1) }], false) : then();
  for (const status of [401, 410]) {
    const r = run(folder => first(folder, () => new Response(null, { status })));
    expect(await r.result).toEqual({ why: "confirm" });
    expect([r.files.length, r.saved[0]!.folder, r.saved[0]!.after, r.saved[0]!.messages]).toEqual([1, "Work", 0, 1]);
  }
  const failing = run(folder => first(folder, () => new Response(null, { status: 503 })));
  await vi.runAllTimersAsync();
  expect(await failing.result).toMatchObject({ why: "failed" });
  expect(failing.files).toHaveLength(1);
  const refused = run(folder => first(folder, () => Response.json({ error: "no" }, { status: 403 })));
  expect(await refused.result).toMatchObject({ why: "failed" });
  for (const [reason, files] of [[STOP_AND_SAVE, 1], [undefined, 0]] as const) {
    const r = run(folder => first(folder, () => { r.control.abort(reason); throw new Error("aborted"); }));
    expect(await r.result).toEqual({ why: "cancelled" });
    expect(r.files).toHaveLength(files); // leaving the page or signing out saves nothing more
  }
});

it("saves nothing once another account holds this browser's sign-in", async () => {
  const r = run(folder => {
    if (folder === "INBOX") return part([{ id: 1, raw: plain(1) }], false);
    throw new HttpError("moved", 409, { sessionChanged: true });
  });
  expect(await r.result).toEqual({ why: "failed", message: "moved" });
  expect(r.files).toHaveLength(0);
});

it("ends rather than counting messages when opening fails for the page, not the message", async () => {
  const crash = run(() => part([{ id: 1, raw: plain(1) }, { id: 2, raw: locked }], false), { open: async () => { throw new Error("engine gone"); } });
  expect(await crash.result).toEqual({ why: "failed", message: "engine gone" });
  expect(crash.saved[0]).toMatchObject({ after: 1, messages: 1, kept: {} });
  const verdict = run(() => part([{ id: 2, raw: locked }], false), { open: async () => { throw new KeptError("damaged"); } });
  await verdict.result;
  expect(verdict.saved[0]!.kept).toEqual({ damaged: 2 });
});

it("makes safe file names", () => {
  expect(["INBOX", "Work/Client A", "../../etc", "a:b?", "CON", "", "Über/日本"].map(f => fileName(f, 1))).toEqual(["INBOX.mbox", "Work/Client A.mbox", "_/_/etc.mbox", "a_b_.mbox", "_CON.mbox", "_.mbox", "Über/日本.mbox"]);
  expect(fileName("INBOX", 3)).toBe("INBOX-3.mbox");
});
