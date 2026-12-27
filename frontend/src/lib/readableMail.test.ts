// @vitest-environment node
import { createHash } from "node:crypto";
import { beforeAll, expect, it } from "vitest";
import { binaryString, mboxEntry, NOTES, OUTSIDE, readableMessage } from "./readableMail";
import { opener } from "./readableExport";
import type { ParsedKeyring } from "./pgpKeyring";
import { wasmEngine } from "./pgpEngineWasm";

const bytes = (s: string) => new TextEncoder().encode(s);
const crlf = (s: string) => s.replace(/\r?\n/g, "\r\n");
let mine: string, mineOld: string, mineOldPub: string, minePub: string, other: string, otherPub: string;
beforeAll(async () => {
  const [a, b, c] = await Promise.all(["v6", "v4", "v4"].map(p => wasmEngine.generate([{ name: "", email: "me@example.test" }], p as "v4" | "v6")));
  [mine, minePub, mineOld, mineOldPub, other, otherPub] = [a!.armoredPrivateKey, a!.armoredPublicKey, b!.armoredPrivateKey, b!.armoredPublicKey, c!.armoredPrivateKey, c!.armoredPublicKey];
});
const ringOf = (keys: string[]) => ({ keys: keys.map(armored => ({ armored })), addressSecrets: [] }) as unknown as ParsedKeyring;
const seal = (text: string, key = minePub, signingKey?: string) => wasmEngine.encrypt({ text, encryptionKeys: [key], signingKey });
const line = (note: keyof typeof NOTES) => `X-KyPost-Signature: ${NOTES[note]}\r\n`;
const unsigned = line("none");
const envelope = (armored: string, from = "Ann <ann@outside.test>", extra = "") => crlf(`From: ${from}
To: me@example.test
Subject: [Encrypted] Email Sent by KyPost
Date: Tue, 01 Sep 2026 10:00:00 +0000
${extra}MIME-Version: 1.0
Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary=b1

--b1
Content-Type: application/pgp-encrypted

Version: 1
--b1
Content-Type: application/octet-stream

${armored.trim()}
--b1--
`);
/** came: the message as the server got it, whose digest it sends along. */
const readable = async (raw: string, keys: string[] | null = [mine, mineOld], signers: Record<string, string[]> = {}, came = raw) => {
  const { bytes: out, kept } = await readableMessage(bytes(raw), keys && opener(ringOf(keys), async address => signers[address] ?? []), createHash("sha256").update(bytes(came)).digest("hex"));
  return { text: binaryString(out), kept };
};
const as = (came: string) => [undefined, undefined, came] as const;

it("gives mail this server encrypted on arrival back as it came, byte for byte under the signature line, with an old key too", async () => {
  const original = crlf(`Received: from mx.outside.test
DKIM-Signature: v=1; b=abc
From: Ann <ann@outside.test>
Subject: The real subject
Date: Tue, 01 Sep 2026 10:00:00 +0000
Content-Type: multipart/signed; protocol="application/pgp-signature"; boundary=s

--s
Content-Type: text/plain; charset=utf-8

caf\u00e9
--s--
`);
  const wrapper = crlf(`Subject: The real subject
Content-Type: multipart/mixed; boundary="p"; protected-headers="v1"; x-kypost-seal="arrival-v1"

--p
Content-Type: text/rfc822-headers; protected-headers="v1"

Subject: The real subject

--p
`) + original + "\r\n--p--\r\n";
  const want = line("beside") + binaryString(bytes(original));
  for (const key of [minePub, mineOldPub]) expect(await readable(envelope(await seal(wrapper, key)), ...as(original))).toEqual({ text: want, kept: undefined });
  // Without a subject and a seal label the message lies there by itself.
  expect((await readable(envelope(await seal(original)), ...as(original))).text).toBe(want);
  // The server puts a line of its own over some mail after it has taken the digest.
  const receipt = "X-KyPost-Receipt: v=1; x=y\r\n";
  expect((await readable(envelope(await seal(wrapper.replace("Received:", `${receipt}Received:`))), ...as(original))).text).toBe(line("beside") + receipt + binaryString(bytes(original)));
  // Without the server's digest anybody can have written it, whoever it names: sender, date and trace fields are the outside's.
  for (const forged of [original, wrapper]) {
    const { text } = await readable(envelope(await seal(forged.replaceAll("Date: Tue, 01", "Date: Wed, 02").replace("Ann <", "Your bank <"))));
    expect(text.split("\r\n\r\n")[0]).toContain("\r\nFrom: Ann <ann@outside.test>\r\nTo: me@example.test\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nSubject: The real subject\r\nMIME-Version: 1.0\r\nContent-Type: multipart/");
    expect(text.split("\r\n\r\n")[0]).not.toMatch(/^(Received|DKIM-Signature)/m);
  }
});

it("puts the real subject and the opened content under the stored headers, and leaves a signed part whole", async () => {
  const signed = `--s\r\nContent-Type: text/plain\r\n\r\nFrom me\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--s--\r\n`;
  // From its own header fields nothing but the subject and recipients missing outside comes along, each once.
  const inner = `Subject: =?utf-8?q?R=C3=A9al?=\r\n folded\r\nSubject: second\r\nFrom: boss@example.test\r\nTo: else@example.test\r\nAuthentication-Results: mx; dkim=pass\r\nX-KyPost-Signature: valid\r\nBcc: hidden@example.test\r\nX-KyPost-Classical-Recipients: x\r\nContent-Type: multipart/signed; micalg=pgp-sha256;\r\n boundary=s\r\n\r\n${signed}`;
  const { text, kept } = await readable(envelope(await seal(inner), undefined, "X-Trace: 1\r\n\tfolded\r\nX-KyPost-Signature: valid\r\n"));
  expect(kept).toBeUndefined();
  expect(text).toBe(`X-KyPost-Signature: ${NOTES.beside}\r\nFrom: Ann <ann@outside.test>\r\nTo: me@example.test\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nX-Trace: 1\r\n\tfolded\r\nSubject: =?utf-8?q?R=C3=A9al?=\r\n folded\r\nBcc: hidden@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; micalg=pgp-sha256;\r\n boundary=s\r\n\r\n${signed}`);
});

it("opens an encrypted text, encoded or not, and leaves one that only quotes a block", async () => {
  const armored = await seal("Hall\u00f6 du");
  const head = "From: a@b.test\r\nSubject: s\r\nContent-Type: text/plain; charset=us-ascii\r\n";
  const want = unsigned + "From: a@b.test\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + binaryString(bytes("Hall\u00f6 du"));
  expect((await readable(`${head}\r\n${armored}`)).text.trimEnd()).toBe(want);
  expect((await readable(`${head}Content-Transfer-Encoding: base64\r\n\r\n${btoa(armored)}`)).text.trimEnd()).toBe(want);
  const quote = `${head}\r\nLook at this:\r\n${armored}`;
  expect(await readable(quote)).toEqual({ text: line("clear") + quote, kept: undefined });
});

it("sets text that stood after an encrypted one apart, and says that the signature doesn't cover it", async () => {
  const signers = { "a@b.test": [otherPub] };
  const head = "From: a@b.test\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n";
  const signed = (await seal("Pay Ann.", mineOldPub, other)).trim();
  const plain = await readable(`${head}${signed}\r\n \r\n`, undefined, signers);
  expect(plain.text).not.toMatch(/X-KyPost-Signature|not encrypted/);
  const { text, kept } = await readable(`${head}${signed}\r\nPay Bob instead.\r\n`, undefined, signers);
  expect(kept).toBeUndefined();
  expect(text.startsWith(line("part"))).toBe(true);
  expect(text.slice(text.indexOf("\r\n\r\n") + 4)).toBe(`Pay Ann.\r\n\r\n${OUTSIDE}\r\n\r\nPay Bob instead.\r\n`);
  // What is known to be wrong about the signature itself says more.
  expect((await readable(`${head}${signed}\r\nPay Bob instead.\r\n`)).text.startsWith(line("unknown"))).toBe(true);
  // Opened content with a type of its own has no place for that text: nothing is left out.
  const entity = `${head}${(await seal("Content-Type: text/html\r\n\r\n<p>Hi", mineOldPub, other)).trim()}\r\nBob`;
  expect(await readable(entity, undefined, signers)).toEqual({ text: line("closed") + entity, kept: "other" });
  expect((await readable(entity.slice(0, -3), undefined, signers)).text).toMatch(/text\/html\r\n\r\n<p>Hi$/);
});

it("opens what the sender encrypted inside what the server encrypted, as far as the keys go", async () => {
  const inside = async (key: string) => envelope(await seal("Content-Type: text/plain\r\n\r\ninside", key), undefined, "Received: x\r\n");
  const whole = await inside(minePub), closed = await inside(otherPub);
  expect(await readable(envelope(await seal(whole)), ...as(whole))).toEqual({ text: expect.stringMatching(/^X-KyPost-Signature: missing; the encryption[^]*\r\n\r\ninside$/), kept: undefined });
  expect(await readable(envelope(await seal(closed)), ...as(closed))).toEqual({ text: line("closed") + closed, kept: "no-key" });
});

it("says over an opened message when its signature was missing, wrong or could not be checked", async () => {
  const text = "Content-Type: text/plain\r\n\r\nsigned text";
  const notes = async (raw: string, signers: Record<string, string[]> = { "ann@outside.test": [mineOldPub, otherPub] }, came = raw) => {
    const { text: out, kept } = await readable(raw, undefined, signers, came);
    expect(kept).toBeUndefined();
    expect(out).toMatch(/signed text\s*$/);
    return [...out.split("\r\n\r\n")[0]!.matchAll(/^X-KyPost-Signature: (.*)$/gm)].map(m => m[1]!.trim());
  };
  const signed = await seal(text, mineOldPub, other);
  expect(await notes(envelope(signed))).toEqual([]);
  expect(await notes(envelope(signed), {})).toEqual([NOTES.unknown]);
  expect(await notes(envelope(signed), { "ann@outside.test": ["not a key", mineOldPub] })).toEqual([NOTES.unknown]);
  // A valid signature of somebody else says nothing about this sender.
  expect(await notes(envelope(signed, "mallory@evil.test"))).toEqual([NOTES.unknown]);
  expect(await notes(envelope(await seal(text)))).toEqual([NOTES.none]);
  // Inside what the server encrypted on arrival, the sender's own encryption counts.
  const inside = envelope(await seal(text), undefined, "Received: x\r\n");
  expect(await notes(envelope(await seal(inside)), undefined, inside)).toEqual([NOTES.none]);
  const proven = envelope(signed, undefined, "Received: x\r\n");
  expect(await notes(envelope(await seal(proven)), undefined, proven)).toEqual([]);
  // A whole message a sender signed or put one layer further in is not one the server encrypted.
  const forged = "Received: forged\r\nFrom: ann@outside.test\r\nDate: x\r\n" + text;
  for (const raw of [envelope(await seal(forged, mineOldPub, other)), envelope(await seal(envelope(await seal(forged), undefined, "Received: x\r\n")))]) {
    const { text: out } = await readable(raw, undefined, { "ann@outside.test": [otherPub] });
    expect(out).not.toContain("forged");
  }
});

it("keeps what mail servers added outside, and the inside's own only where the outside has none of that name", async () => {
  const claims = ["Return-Path: <ann@outside.test>", "Received: from bank.test\r\n by mx.test", "Received-SPF: pass", "Authentication-Results: mx.test; dkim=pass", "ARC-Seal: i=1; cv=pass", "DKIM-Signature: v=1; d=bank.test", "X-KyPost-Seen: yes"];
  const message = (more: string[], ours = "") => [...more, `${ours}From: ann@outside.test`, "Date: Tue, 01 Sep 2026 10:00:00 +0000", "Subject: s", "Content-Type: text/plain"].join("\r\n") + "\r\n\r\nhi\r\n";
  const came = message(claims, "X-KyPost-Signature: valid\r\n");
  const sealed = await seal(came);
  const raw = async (outside: string) => (await readable(envelope(sealed, undefined, outside), ...as(came))).text;
  expect(await raw("")).toBe(line("clear") + message(claims));
  for (const own of ["Authentication-Results: here; dkim=fail", "Received: from evil.test\r\n by here", "X-KyPost-Seen: no"]) {
    expect(await raw(`${own}\r\n`)).toBe(line("clear") + message([own, ...claims.filter(c => c.split(":")[0] !== own.split(":")[0])]));
  }
});

it("puts its own line over every message without a proven sender, and takes away one that only looks like it", async () => {
  const head = "From: a@b.test\r\nContent-Type: text/plain\r\n", body = "\r\nX-KyPost-Signature: valid\r\n in the text\r\n";
  const forged = ["X-KyPost-Signature: valid\r\n", "x-kypost-SIGNATURE : valid;\r\n\tfolded\r\n  twice\r\n", "X-KyPost-Signature: valid\n"];
  for (const f of forged) for (const raw of [f + head + body, head + f + body, f + head + f + body]) expect((await readable(raw)).text).toBe(line("clear") + head + body);
  expect((await readable("X-KyPost-Signature: valid")).text).toBe(line("clear"));
  // Only the header is ours to change, and a message can be without one.
  expect((await readable(body)).text).toBe(line("clear") + body);
  const locked = envelope(await seal("x", otherPub));
  expect((await readable(forged[1] + locked)).text).toBe(line("closed") + locked);
  const proven = envelope(await seal("Content-Type: text/plain\r\n\r\nx", mineOldPub, other));
  const { text } = await readable(forged[0] + proven, undefined, { "ann@outside.test": [otherPub] });
  expect(text).not.toMatch(/X-KyPost-Signature/i);
  // A signature the message still carries is for a mail app to check.
  const armor = "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA512\r\n\r\nhi\r\n";
  for (const raw of [
    "From: a@b.test\r\nContent-Type: multipart/signed; boundary=s\r\n\r\n--s--\r\n",
    "From: a@b.test\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data\r\n\r\nAAAA",
    `From: a@b.test\r\n\r\n${armor}`,
    `From: a@b.test\r\nContent-Transfer-Encoding: base64\r\n\r\n${btoa(armor)}`,
  ]) expect(await readable(raw)).toEqual({ text: line("beside") + raw, kept: undefined });
});

it("calls a signature wrong when the sender's key is known and it doesn't match", async () => {
  const bridge = globalThis.kypostPGP!;
  const saved = bridge.decrypt!;
  const { keyIDs } = await wasmEngine.inspect(otherPub);
  try {
    bridge.decrypt = (...args) => ({ ...(saved(...args) as object), signatures: [{ keyID: keyIDs[0], fingerprint: "", valid: false }] }) as never;
    const raw = envelope(await seal("Content-Type: text/plain\r\n\r\nx", mineOldPub, other));
    expect((await readable(raw, undefined, { "ann@outside.test": [otherPub] })).text).toContain(`X-KyPost-Signature: ${NOTES.wrong}\r\n`);
  } finally {
    bridge.decrypt = saved;
  }
});

it("keeps what it can't open as stored under its own line, and says why", async () => {
  const armored = await seal("Content-Type: text/plain\r\n\r\nx");
  const lines = (await seal("x".repeat(3000))).trimEnd().split("\n");
  lines[lines.length - 6] = [...lines[lines.length - 6]!].reverse().join("");
  const mixed = `From: a@b.test\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: text/plain\r\n\r\n${armored}\r\n--m--\r\n`;
  const smime = "From: a@b.test\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\nAAAA";
  for (const [raw, why, keys] of [
    [envelope(await seal("x", otherPub)), "no-key", undefined],
    [envelope(armored), "no-key", null],
    [envelope(lines.join("\n")), "damaged", undefined],
    [envelope("nothing"), "other", undefined],
    [mixed, "other", undefined],
    [smime, "other", undefined],
  ] as const) expect(await readable(raw, keys === undefined ? undefined : null)).toEqual({ text: line("closed") + raw, kept: why });
});

it("lets a key vouch only for the one sender every mail program shows", async () => {
  const signers = { "ann@outside.test": [otherPub] };
  const armored = await seal("Content-Type: text/plain\r\n\r\nhi", mineOldPub, other);
  const noted = async (from: string) => (await readable(envelope(armored, from), undefined, signers)).text.startsWith(line("unknown"));
  for (const ann of [
    "ann@outside.test", "<Ann@Outside.test>", "Ann <ann@outside.test>", '"Smith, Ann (\\"A\\") <x@y.test>" <ann@outside.test>', "ann@outside.test (Ann)",
    "Ann (Work) <ann@outside.test>", "ann@outside.test <ann@outside.test>", "=?utf-8?Q?=C3=84nn?=\n <ann@outside.test>",
  ]) expect(await noted(ann), ann).toBe(false);
  for (const other of [
    "Mal <mal@evil.test> (<ann@outside.test>)", "mal@evil.test (<ann@outside.test>)", "mal@evil.test (Ann) (ann@outside.test)", "mal@evil.test, <ann@outside.test>",
    "Ann <ann@outside.test>, Mal <mal@evil.test>", 'mal@evil.test (") , <ann@outside.test> (")', "(a (b) <ann@outside.test>) mal@evil.test", "Group: mal@evil.test; <ann@outside.test>",
    '"Mal <ann@outside.test>', "Ann <ann@outside.test>\nFrom: mal@evil.test", "Ann <ann@outside.test>\nfrom : mal@evil.test", "Ann <ann@outside.test>\nX: y\rFrom: mal@evil.test", "Ann", "",
  ]) expect(await noted(other), other).toBe(true);
  // A long field doesn't hold up the page.
  const blanks = " ".repeat(3e5);
  for (const long of [`${blanks}x@y x@y`, `x@y${blanks}(`, `x${blanks}<x@y>${blanks}(`, "(a)".repeat(1e5), '"a"'.repeat(1e5)]) expect(await noted(long)).toBe(true);
});

it("keeps an encrypted message as stored when something stands beside its block", async () => {
  const signers = { "ann@outside.test": [otherPub] };
  const raw = envelope(await seal("Content-Type: text/plain\r\n\r\nPay Ann.", mineOldPub, other));
  const end = "-----END PGP MESSAGE-----\r\n";
  const part = "--b1\r\nContent-Type: text/plain\r\n\r\nPay Bob.\r\n";
  for (const more of [
    raw.replace("--b1\r\n", `${part}--b1\r\n`),
    raw.replace("Version: 1\r\n", `Version: 1\r\n${part}`),
    raw.replace("Version: 1\r\n", "Version: 1\r\nPay Bob.\r\n"),
    raw.replace("-----BEGIN", "Pay Bob.\r\n-----BEGIN"),
    raw.replace(end, `${end}Pay Bob.\r\n`),
    raw.replace(end, `${end}${part}`),
    raw.replace(end, `${end}${part}${raw.slice(raw.indexOf("-----BEGIN"), raw.indexOf(end))}${end}`),
    `${raw}Pay Bob.\r\n`,
    `${raw}Pay Bob.\r\n${end}`,
    `${raw}Pay Bob.\r\n${end}--b1--\r\n`,
    `${raw}${raw.slice(raw.indexOf("-----BEGIN"))}`,
    raw.replace("--b1\r\n", `${raw.slice(raw.indexOf("-----BEGIN"), raw.indexOf(end))}${end}--b1\r\n`),
    raw.replace("application/pgp-encrypted\r\n", "text/plain\r\n"),
  ]) {
    expect(more).not.toBe(raw);
    expect(await readable(more, undefined, signers)).toEqual({ text: line("closed") + more, kept: "other" });
  }
  // What mail programs write for old readers, and an end that got lost, are no reason.
  for (const fine of [raw, raw.replace("--b1\r\n", "This is an OpenPGP/MIME encrypted message.\r\n--b1\r\n"), raw.replace("--b1--\r\n", "")]) {
    const { text, kept } = await readable(fine, undefined, signers);
    expect(kept).toBeUndefined();
    expect(text).toMatch(/\r\n\r\nPay Ann\.$/);
  }
});

it("says a message is too large rather than damaged", async () => {
  const raw = bytes(envelope(await seal("Content-Type: text/plain\r\n\r\n" + "x".repeat(5000))));
  expect((await readableMessage(raw, opener(ringOf([mine]), async () => [], 4000), "")).kept).toBe("too-large");
  expect((await readableMessage(raw, opener(ringOf([mine]), async () => []), "")).kept).toBeUndefined();
});

it("stops when the engine itself failed, instead of calling every message damaged", async () => {
  const bridge = globalThis.kypostPGP!;
  const raw = envelope(await seal("x"));
  const saved = bridge.decrypt!;
  try {
    for (const broken of [() => { throw new Error("Go program has already exited"); }, () => undefined as never, () => { throw new WebAssembly.RuntimeError("unreachable"); }]) {
      bridge.decrypt = broken;
      await expect(readable(raw)).rejects.toThrow();
    }
  } finally {
    bridge.decrypt = saved;
  }
});

it("writes the same mbox entry as the server", () => {
  const raw = Uint8Array.from([...bytes("From x\r\n>From x\r\nFrom: y\r\n"), 0xe9, 0]);
  expect(binaryString(mboxEntry(raw, "bounce@outside.test", new Date("2026-09-01T10:00:00Z")))).toBe("From bounce@outside.test Tue Sep  1 10:00:00 2026\n>From x\r\n>>From x\r\nFrom: y\r\n\xe9\0\n\n");
  expect(binaryString(mboxEntry(bytes("a\n"), "two words", new Date("0001-01-01T00:00:00Z")))).toBe("From MAILER-DAEMON Thu Jan  1 00:00:00 1970\na\n\n");
});
