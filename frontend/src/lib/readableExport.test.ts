// @vitest-environment node
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { HttpError } from "../api/client";
import { goOn, type Progress } from "./exportProgress";
import { fileName, runReadableExport, STOP_AND_SAVE, type RunOptions } from "./readableExport";
import { KeptError, NOTES } from "./readableMail";

type Stored = { id: number; raw: string; folder?: string };
const fresh: Progress = { mailbox: "m", only: "", after: 0, files: 0, messages: 0, kept: {}, unconfirmed: [] };
const line = (note: keyof typeof NOTES) => `X-KyPost-Signature: ${NOTES[note]}\r\n`;
const plain = (n: number) => `From: a@b.test\r\nSubject: ${n}\r\n\r\nbody ${n}\r\n`;
const locked = "From: a@b.test\r\nContent-Type: multipart/encrypted\r\n\r\n-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----";
const stream = (parts: Uint8Array[]) => new Response(new ReadableStream({ start(c) { for (const p of parts) c.enqueue(p); c.close(); } }));

/** A server's parts, sent in small pieces so no line or message arrives whole. */
function part(messages: Stored[], more: boolean, cut = 0, left: Record<string, number> = {}): Response {
  const text = `${JSON.stringify({ left })}\n` + messages.map(m => `${JSON.stringify({ id: m.id, folder: m.folder ?? "INBOX", sender: "s@b.test", at: "2026-09-01T10:00:00Z", size: m.raw.length, digest: "" })}\n${m.raw}`).join("") + JSON.stringify(more ? { end: true, more } : { end: true, more, messages: 42 }) + "\n";
  const all = new TextEncoder().encode(text).slice(0, cut ? -cut : undefined);
  const pieces: Uint8Array[] = [];
  for (let i = 0; i < all.length; i += 37) pieces.push(all.slice(i, i + 37));
  return stream(pieces);
}
function run(get: (after: number, limit: number) => Response | Promise<Response>, over: Partial<RunOptions> = {}) {
  const files: { name: string; blob: Blob }[] = [], saved: Progress[] = [], waits: string[] = [], kept: string[] = [], refused: number[] = [];
  const control = new AbortController();
  const result = runReadableExport({
    url: "/api/export/t", from: fresh, open: null, fileBytes: 1 << 20, signal: control.signal,
    get: async path => {
      const q = new URL(path, "https://x.test");
      expect(q.pathname).toBe("/api/export/t/messages");
      return get(Number(q.searchParams.get("after")), Number(q.searchParams.get("limit")));
    },
    save: (blob, name) => files.push({ blob, name }), saved: p => saved.push(p), progress: (_, w) => { if (w) waits.push(w); }, kept: m => kept.push(`${m.folder} ${m.why}`), refused: s => refused.push(s), ...over,
  });
  return { result, files, saved, waits, kept, refused, control };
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

const done = { why: "done", inMailbox: 42 };

it("saves one mbox per folder and names what stayed encrypted", async () => {
  const r = run(() => part([{ id: 1, raw: plain(1) }, { id: 2, raw: plain(2), folder: "Work" }, { id: 4, raw: locked }], false));
  expect(await r.result).toEqual(done);
  expect(r.files).toHaveLength(1);
  expect(r.files[0]!.name).toMatch(/^mail-\d{4}-\d\d-\d\d-001\.zip$/);
  const files = await unzip(r.files[0]!.blob);
  expect(Object.keys(files)).toEqual(["INBOX.mbox", "Work.mbox", "messages-still-encrypted.txt"]);
  expect(files["INBOX.mbox"]).toContain(`\n${line("clear")}${plain(1)}`);
  expect(files["INBOX.mbox"]).toContain(`\n${line("closed")}${locked}`);
  expect(files["messages-still-encrypted.txt"]).toMatch(/INBOX\t2026-09-01 10:00\ts@b\.test\tencrypted for a key/);
  expect(r.saved).toEqual([{ ...fresh, after: 4, files: 1, messages: 3, kept: { "no-key": 1 }, unconfirmed: [{ name: r.files[0]!.name, after: 0, files: 0, messages: 0, kept: {} }] }]);
  expect(r.kept).toEqual(["INBOX no-key"]);
});

it("starts a new file at its size, and a later run goes on after the last saved one, whatever was moved", async () => {
  const mail: Stored[] = [1, 2, 3, 4, 5, 6].map(id => ({ id, raw: plain(id), folder: id % 2 ? "INBOX" : "Work" }));
  const serve = (after: number) => part(mail.filter(m => m.id > after), false);
  const size = line("clear").length + plain(1).length;
  const all = run(serve, { fileBytes: 2 * size });
  await all.result;
  const read = async (files: { blob: Blob }[]) => {
    const got: number[] = [];
    for (const f of files) for (const [name, text] of Object.entries(await unzip(f.blob))) got.push(...ids(text)), expect(name).toMatch(/^(INBOX|Work)( \(\d\))?\.mbox$/);
    return got;
  };
  expect(await read(all.files)).toEqual([1, 2, 3, 4, 5, 6]);
  expect(all.files.map(f => f.name.slice(-7))).toEqual(["001.zip", "002.zip", "003.zip"]);
  // From every point where it can have ended, nothing is missing and nothing comes twice.
  mail[0]!.folder = "Work";
  mail[3]!.folder = "INBOX";
  for (const [i, from] of all.saved.entries()) {
    const rest = run(serve, { fileBytes: 2 * size, from });
    await rest.result;
    expect((await read(rest.files)).sort()).toEqual([1, 2, 3, 4, 5, 6].slice(2 * (i + 1)));
  }
  // Nor from the first file that never arrived, with the numbers of that point.
  const names = all.files.map(f => f.name);
  expect(all.saved[2]!.unconfirmed.map(u => u.name)).toEqual(names);
  for (const [i, name] of names.entries()) {
    const from = goOn({ ...all.saved[2]!, done: { inMailbox: 6 } }, name);
    expect(from).toEqual({ ...fresh, after: 2 * i, files: i, messages: 2 * i });
    const rest = run(serve, { fileBytes: 2 * size, from });
    await rest.result;
    expect((await read(rest.files)).sort()).toEqual([1, 2, 3, 4, 5, 6].slice(2 * i));
    expect(rest.files.map(f => f.name)).toEqual(names.slice(i));
  }
  expect(goOn(all.saved[2]!)).toEqual({ ...all.saved[2]!, unconfirmed: [] });
});

it("ends at a file the browser refuses, and goes on after the one before it", async () => {
  const serve = (after: number) => part([1, 2, 3].map(id => ({ id, raw: plain(id) })).filter(m => m.id > after), false);
  let tries = 0;
  const r = run(serve, { fileBytes: 1, save: () => { if (++tries === 2) throw new Error("quota"); } });
  expect(await r.result).toEqual({ why: "failed", message: expect.stringMatching(/could not save mail-.*-002\.zip.*free space/) });
  expect([tries, r.saved.map(p => [p.after, p.files])]).toEqual([2, [[1, 1]]]);
  const rest = run(serve, { from: goOn(r.saved[0]!) });
  await rest.result;
  expect(ids(Object.values(await unzip(rest.files[0]!.blob)).join(""))).toEqual([2, 3]);
  // The same for the file made at the end of a run.
  const last = run(serve, { save: () => { throw new Error("quota"); } });
  expect([(await last.result).why, last.saved]).toEqual(["failed", []]);
});

it("keeps folders apart whose names are the same file name", async () => {
  const folders = ["a:b", "a?b", "Work", "work", "x.mbox/y", "x"];
  const r = run(() => part(folders.map((folder, i) => ({ id: i + 1, raw: plain(i + 1), folder })), false));
  await r.result;
  const files = await unzip(r.files[0]!.blob);
  expect(Object.keys(files)).toHaveLength(folders.length);
  expect(new Set(Object.keys(files).map(n => n.normalize("NFC").toLowerCase())).size).toBe(folders.length);
  expect(Object.values(files).map(ids).flat().sort()).toEqual(folders.map((_, i) => i + 1));
  expect(Object.values(files).every(f => ids(f).length === 1)).toBe(true);
  // Two names changed to the same one, with the same number.
  const same = ["a?:>*?<>", "a<*|:<<<", "a_______"];
  expect(fileName(same[0]!, 1)).toBe(fileName(same[1]!, 1));
  const twins = run(() => part([...same, same[1]!].map((folder, i) => ({ id: i + 1, raw: plain(i + 1), folder })), false));
  await twins.result;
  const apart = await unzip(twins.files[0]!.blob);
  expect(Object.keys(apart)).toHaveLength(3);
  expect(Object.values(apart).map(ids).sort()).toEqual([[1], [2, 4], [3]]);
  // One letter, written in two ways. Not every unzip writes such names, so they are read from the zip.
  const letters = run(() => part(["\uac00", "\u1100\u1161"].map((folder, i) => ({ id: i + 1, raw: plain(i + 1), folder })), false));
  await letters.result;
  const names = [...(await letters.files[0]!.blob.text()).matchAll(/[\p{L}~\w]+\.mbox/gu)].map(m => m[0].normalize("NFC"));
  expect(new Set(names).size).toBe(2);
});

it("asks for the next part, and again after one that was cut off", async () => {
  vi.useFakeTimers();
  const asked: number[] = [];
  const r = run(after => {
    asked.push(after);
    if (after === 0) return part([{ id: 1, raw: plain(1) }], true);
    if (after === 1) return part([{ id: 2, raw: plain(2) }, { id: 3, raw: plain(3) }], false, 60);
    return part([{ id: 3, raw: plain(3) }], false);
  });
  await vi.runAllTimersAsync();
  expect(await r.result).toEqual(done);
  expect(asked).toEqual([0, 1, 2]);
  vi.useRealTimers();
  expect(ids((await unzip(r.files[0]!.blob))["INBOX.mbox"]!)).toEqual([1, 2, 3]);
});

it("waits its turn while somebody else exports", async () => {
  vi.useFakeTimers();
  let tries = 0;
  const r = run(() => tries++ < 2 ? Response.json({ error: "x", busy: tries === 1 ? "organization" : "server" }, { status: 409 }) : part([{ id: 1, raw: plain(1) }], false));
  await vi.runAllTimersAsync();
  expect(await r.result).toEqual(done);
  expect(r.waits).toEqual(["organization", "server"]);
});

it("saves what it has when the session or the confirmation ends, when it is stopped and when the server fails", async () => {
  vi.useFakeTimers();
  const first = (after: number, then: () => Response) => after === 0 ? part([{ id: 1, raw: plain(1) }], true) : then();
  for (const [status, why, name, next] of [
    [401, "ended", "to-be-continued", "choose Continue"], [410, "ended", "to-be-continued", "choose Continue"], [403, "closed", "incomplete", "no other file follows"],
  ] as const) {
    const r = run(after => after === 0 ? part([{ id: 1, raw: plain(1) }], true, 0, { Work: 3, INBOX: 2, Done: 0 }) : new Response(null, { status }));
    expect(await r.result).toEqual({ why });
    expect(r.refused).toEqual(status === 410 ? [] : [status]); // a confirmation that ran out ends no session
    expect(r.files[0]!.name.slice(16)).toBe(`001-${name}.zip`);
    expect([r.files.length, r.saved[0]!.after, r.saved[0]!.messages]).toEqual([1, 1, 1]);
    const text = (await unzip(r.files[0]!.blob))["messages-missing.txt"]!;
    expect(text).toContain("Folder\tMessages\r\nINBOX\t1\r\nWork\t3\r\n\r\n");
    expect(text).toContain("in INBOX, dated 2026-09-01 10:00 UTC, from s@b.test");
    expect(text).toContain(next);
  }
  const failing = run(after => first(after, () => new Response(null, { status: 503 })));
  await vi.runAllTimersAsync();
  expect(await failing.result).toMatchObject({ why: "failed" });
  expect(failing.files.map(f => f.name.slice(16))).toEqual(["001-to-be-continued.zip"]);
  for (const [status, message] of [[400, /400/], [404, /no longer there/]] as const) {
    const refused = run(after => first(after, () => Response.json({ error: "no" }, { status })));
    expect(await refused.result).toEqual({ why: "failed", message: expect.stringMatching(message) });
    expect(refused.files[0]!.name).toMatch(/-001-incomplete\.zip$/);
  }
  for (const [reason, files] of [[STOP_AND_SAVE, 1], [undefined, 0]] as const) {
    const r = run(after => first(after, () => { r.control.abort(reason); throw new Error("aborted"); }));
    expect(await r.result).toEqual({ why: "cancelled" });
    expect(r.files).toHaveLength(files); // leaving the page or signing out saves nothing more
  }
});

it("marks the end of a copy that stopped right after a full file, and adds nothing when nothing was read", async () => {
  const r = run(after => after === 0 ? part([{ id: 1, raw: plain(1) }], true, 0, { INBOX: 3 }) : new Response(null, { status: 403 }), { fileBytes: 1 });
  expect(await r.result).toEqual({ why: "closed" });
  expect(r.files.map(f => f.name.slice(16))).toEqual(["001.zip", "002-incomplete.zip"]);
  const files = await unzip(r.files[1]!.blob);
  expect(Object.keys(files)).toEqual(["messages-missing.txt"]);
  expect(files["messages-missing.txt"]).toContain("INBOX\t2\r\n");
  const refused = run(() => new Response(null, { status: 401 }), { from: { ...fresh, after: 1, files: 1, messages: 1 } });
  expect(await refused.result).toEqual({ why: "ended" });
  expect(refused.files).toEqual([]);
});

it("saves nothing once another account holds this browser's sign-in", async () => {
  const r = run(after => {
    if (after === 0) return part([{ id: 1, raw: plain(1) }], true);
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
  expect(verdict.saved[0]!.kept).toEqual({ damaged: 1 });
});

it("makes safe file names", () => {
  expect(["INBOX", "Work/Client A", "Über/日本"].map(f => fileName(f, 1))).toEqual(["INBOX.mbox", "Work/Client A.mbox", "Über/日本.mbox"]);
  const changed = ["../../etc", "a:b?", "CON", "", "a.mbox/b", "Work~1", "Work (2)"].map(f => fileName(f, 1));
  expect(changed.map(f => f.replace(/~[0-9a-f]{8}\.mbox$/, "~"))).toEqual(["_/_/etc~", "a_b_~", "_CON~", "_~", "a_mbox/b~", "Work_1~", "Work _2_~"]);
  // The number is the folder's own, in every file.
  expect(fileName("a:b", 1)).not.toBe(fileName("a?b", 1));
  expect(fileName("a:b", 3)).toBe(fileName("a:b", 1).replace(".mbox", " (3).mbox"));
  expect(fileName("INBOX", 3)).toBe("INBOX (3).mbox");
  expect(fileName("Work", 1, 1)).toMatch(/^Work~[0-9a-f]{8}\.mbox$/);
  expect(fileName("Work", 3, 2)).toBe(fileName("Work", 1, 1).replace(".mbox", "-2 (3).mbox"));
});
