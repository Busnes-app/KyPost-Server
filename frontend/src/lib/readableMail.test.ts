// @vitest-environment node
import { beforeAll, expect, it } from "vitest";
import { binaryString, mboxEntry, readableMessage } from "./readableMail";
import { opener } from "./readableExport";
import { wasmEngine } from "./pgpEngineWasm";

const bytes = (s: string) => new TextEncoder().encode(s);
const crlf = (s: string) => s.replace(/\r?\n/g, "\r\n");
let mine: string, mineOld: string, mineOldPub: string, minePub: string, otherPub: string;
beforeAll(async () => {
  const [a, b, c] = await Promise.all(["v6", "v4", "v4"].map(p => wasmEngine.generate([{ name: "", email: "me@example.test" }], p as "v4" | "v6")));
  [mine, minePub, mineOld, mineOldPub, otherPub] = [a!.armoredPrivateKey, a!.armoredPublicKey, b!.armoredPrivateKey, b!.armoredPublicKey, c!.armoredPublicKey];
});
const seal = (text: string, key = minePub) => wasmEngine.encrypt({ text, encryptionKeys: [key] });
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
const readable = async (raw: string, keys: string[] | null = [mine, mineOld]) => {
  const { bytes: out, kept } = await readableMessage(bytes(raw), keys && opener(keys));
  return { text: binaryString(out), kept };
};

it("gives mail this server encrypted on arrival back as it came, byte for byte, with an old key too", async () => {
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
  for (const key of [minePub, mineOldPub]) expect(await readable(envelope(await seal(wrapper, key)))).toEqual({ text: binaryString(bytes(original)), kept: undefined });
  // Without a subject and a seal label the message lies there by itself.
  expect((await readable(envelope(await seal(original)))).text).toBe(binaryString(bytes(original)));
  // Someone who names another sender inside doesn't get a message from them.
  const { text } = await readable(envelope(await seal(wrapper), "mallory@evil.test"));
  expect(text.split("\r\n\r\n")[0]).toMatch(/^From: mallory@evil\.test$/m);
  expect(text.split("\r\n\r\n")[0]).not.toContain("ann@");
});

it("puts the real subject and the opened content under the stored headers, and leaves a signed part whole", async () => {
  const signed = `--s\r\nContent-Type: text/plain\r\n\r\nFrom me\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--s--\r\n`;
  const inner = `Subject: =?utf-8?q?R=C3=A9al?=\r\n folded\r\nBcc: hidden@example.test\r\nX-KyPost-Classical-Recipients: x\r\nContent-Type: multipart/signed; micalg=pgp-sha256;\r\n boundary=s\r\n\r\n${signed}`;
  const { text, kept } = await readable(envelope(await seal(inner), undefined, "X-Trace: 1\r\n\tfolded\r\n"));
  expect(kept).toBeUndefined();
  expect(text).toBe(`From: Ann <ann@outside.test>\r\nTo: me@example.test\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\nX-Trace: 1\r\n\tfolded\r\nSubject: =?utf-8?q?R=C3=A9al?=\r\n folded\r\nBcc: hidden@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; micalg=pgp-sha256;\r\n boundary=s\r\n\r\n${signed}`);
});

it("opens an encrypted text, encoded or not, and leaves one that only quotes a block", async () => {
  const armored = await seal("Hall\u00f6 du");
  const head = "From: a@b.test\r\nSubject: s\r\nContent-Type: text/plain; charset=us-ascii\r\n";
  const want = "From: a@b.test\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + binaryString(bytes("Hall\u00f6 du"));
  expect((await readable(`${head}\r\n${armored}`)).text.trimEnd()).toBe(want);
  expect((await readable(`${head}Content-Transfer-Encoding: base64\r\n\r\n${btoa(armored)}`)).text.trimEnd()).toBe(want);
  const quote = `${head}\r\nLook at this:\r\n${armored}`;
  expect(await readable(quote)).toEqual({ text: quote, kept: undefined });
});

it("opens what the sender encrypted inside what the server encrypted, as far as the keys go", async () => {
  const seals = async (key: string) => envelope(await seal(envelope(await seal("Content-Type: text/plain\r\n\r\ninside", key), undefined, "Received: x\r\n")));
  expect(await readable(await seals(minePub))).toMatchObject({ text: expect.stringMatching(/\r\n\r\ninside$/), kept: undefined });
  const half = await readable(await seals(otherPub));
  expect(half.kept).toBe("no-key");
  expect(half.text).toContain("Received: x");
});

it("keeps what it can't open exactly as stored, and says why", async () => {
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
  ] as const) expect(await readable(raw, keys === undefined ? undefined : null)).toEqual({ text: raw, kept: why });
  const signedOnly = "From: a@b.test\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data\r\n\r\nAAAA";
  expect((await readable(signedOnly)).kept).toBeUndefined();
});

it("says a message is too large rather than damaged", async () => {
  const armored = await seal("Content-Type: text/plain\r\n\r\n" + "x".repeat(65 << 20));
  expect((await readable(envelope(armored))).kept).toBe("too-large");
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
