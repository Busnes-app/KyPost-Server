// @vitest-environment node
import { describe, it, expect, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../ky-ui/brand.json", async () => ({ default: (await import("../ky-ui/brand-krotri.json")).default }));
import * as openpgp from "openpgp";

import { buildEncryptedDeliveries, buildEncryptedDraft, buildEncryptedSentCopy, buildSignedDelivery, decryptForList, decryptMessage, encryptedAttachmentBudget, namedAddress, openSealedToSelf, sealToSelf, verifySignedMessage } from "./pgpClient";
import { unlockWithArmoredKey, lock, VaultLockedError } from "./keyVault";
import { decodeRFC2047 } from "./mimeContent";
import { signatureState } from "../pages/read/signature";
import { displayName } from "../pages/read/format";

// run-4 finding H7: decryptMessage offered every contact public key as a
// verification key and set verified=true on the first signature that validated
// against *any* of them. That establishes only that someone in the reader's
// address book signed the message — not that the sender did. signerFingerprint
// was computed and never rendered, so nothing in the UI exposed the mismatch,
// and the green "signature verified" badge sat directly above the sender
// address. An attacker whose key the reader had auto-pinned (Autocrypt harvest
// and WKD auto-trust both do that without asking) could sign a message,
// address it From: someone-else, and have the client vouch for it.

type TestKey = { publicKey: string; privateKey: string };

async function generateTestKey(name: string, email: string): Promise<TestKey> {
  const { publicKey, privateKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name, email }],
    format: "armored"
  });
  return { publicKey, privateKey };
}

/**
 * A key as the server hands it over: labelled with the addresses the ADDRESS
 * BOOK binds it to, which is the contact's own email list — not anything the
 * key says about itself. `bound(mallory, "mallory@evil.example")` is what the
 * Autocrypt harvest produces for a key pinned under Mallory's contact,
 * whatever User IDs that key happens to carry.
 */
function bound(key: TestKey, ...addresses: string[]) {
  return { addresses, publicKey: key.publicKey };
}

/** Encrypts to recipientPublicKey, signed by signerPrivateKey. */
async function encryptSignedFor(
  recipientPublicKey: string,
  signerPrivateKey: string,
  text: string
): Promise<string> {
  const encryptionKeys = await openpgp.readKey({ armoredKey: recipientPublicKey });
  const signingKeys = await openpgp.readPrivateKey({ armoredKey: signerPrivateKey });
  return (await openpgp.encrypt({
    message: await openpgp.createMessage({ text }),
    encryptionKeys,
    signingKeys,
    format: "armored"
  })) as string;
}

describe("signature verification is bound to the sender", () => {
  it("does not report verified when a different contact's key made the signature", async () => {
    const mallory = await generateTestKey("Mallory", "mallory@evil.example");
    const bob = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");

    // Signed by Mallory, encrypted to the victim, claiming to be from Bob.
    const ciphertext = await encryptSignedFor(victim.publicKey, mallory.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      const result = await decryptMessage(
        ciphertext,
        [bound(mallory, "mallory@evil.example"), bound(bob, "bob@example.com")],
        "bob@example.com"
      );

      expect(result.signed).toBe(true);
      expect(result.verified).toBe(false);
      // The signer is still identified, so the UI can say who actually signed.
      expect(result.signerFingerprint).not.toBe("");
    } finally {
      lock();
    }
  }, 30000);

  it("reports verified when the sender's own key made the signature", async () => {
    const bob = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");

    const ciphertext = await encryptSignedFor(victim.publicKey, bob.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      const result = await decryptMessage(
        ciphertext,
        [bound(bob, "bob@example.com")],
        "bob@example.com"
      );

      expect(result.signed).toBe(true);
      expect(result.verified).toBe(true);
    } finally {
      lock();
    }
  }, 30000);
});

// run-4 M5: the client-custody send path posted the composer's raw HTML to the
// server as the Sent copy, alongside deliveries the server could not read. On
// an account whose stated property is "Server can decrypt mail: No", that
// handed over the cleartext of every message and its real subject.
//
// The copy is now encrypted here, to the sender's own key, so the server relays
// bytes it cannot open — the same as it already does for the deliveries.
describe("the Sent copy is encrypted to the sender's own key (run-4 M5)", () => {
  it("produces a PGP/MIME message the sender can decrypt", async () => {
    const alice = await generateTestKey("Alice", "alice@example.com");
    unlockWithArmoredKey(alice.privateKey);
    try {
      const sentCopy = await buildEncryptedSentCopy(
        { from: "alice@example.com", to: ["bob@example.com"], subject: "Quarterly numbers" },
        "text/html; charset=UTF-8",
        "<p>the actual message</p>",
        false
      );

      // Neither the body nor the real subject may appear anywhere in it.
      expect(sentCopy).not.toContain("the actual message");
      expect(sentCopy).not.toContain("Quarterly numbers");
      expect(sentCopy).toContain("multipart/encrypted");
      expect(sentCopy).toContain("[Encrypted] Email sent by Krotri Mail");

      // And the sender must still be able to read their own outbox.
      const armored = sentCopy.slice(
        sentCopy.indexOf("-----BEGIN PGP MESSAGE-----"),
        sentCopy.indexOf("-----END PGP MESSAGE-----") + "-----END PGP MESSAGE-----".length
      );
      const decrypted = await decryptMessage(armored, [], "alice@example.com");
      expect(decrypted.body).toContain("the actual message");
    } finally {
      lock();
    }
  }, 30000);

  it("cannot be read by anyone but the sender", async () => {
    const alice = await generateTestKey("Alice", "alice@example.com");
    const mallory = await generateTestKey("Mallory", "mallory@evil.example");

    unlockWithArmoredKey(alice.privateKey);
    let sentCopy: string;
    try {
      sentCopy = await buildEncryptedSentCopy(
        { from: "alice@example.com", to: ["bob@example.com"], subject: "s" },
        "text/plain",
        "secret",
        false
      );
    } finally {
      lock();
    }

    const armored = sentCopy.slice(
      sentCopy.indexOf("-----BEGIN PGP MESSAGE-----"),
      sentCopy.indexOf("-----END PGP MESSAGE-----") + "-----END PGP MESSAGE-----".length
    );
    unlockWithArmoredKey(mallory.privateKey);
    try {
      await expect(decryptMessage(armored, [], "alice@example.com")).rejects.toThrow();
    } finally {
      lock();
    }
  }, 30000);
});

// run-7 F1, then run-8 F1: the H7 fix above was reimplemented twice against the
// key's own User IDs — first as a raw-substring test, then as a parsed-email
// comparison — and both are forgeable, because a User ID is self-asserted and
// one key may carry as many as its owner likes.
//
// The run-8 payload needs no crafted string at all: ONE key with the two
// ordinary User IDs `Mallory <mallory@evil.example>` and `Bob <bob@example.com>`.
// The Autocrypt harvest validates it against Mallory's From, matches on the
// first, and pins it under HER contact with no prompt. The second then satisfied
// any "does this key certify the sender" test and the badge went green under a
// spoofed From — with the real signer's fingerprint suppressed, since ReadPage
// shows it only when !verified.
//
// The anchor is now the address book: a key verifies for the addresses the
// CONTACT it is filed under carries, and nothing the key asserts can add to
// that. Removing the browser's own User-ID parse also ends the openpgp.js /
// go-crypto disagreement, which was independently forgery-capable in the
// direction the server rejected and the browser accepted.
describe("signature binding is anchored in the address book, not the key's User IDs", () => {
  it("refuses a key carrying the sender as a second, self-asserted User ID", async () => {
    // One key, two ordinary User IDs. Pinned under Mallory's contact, because
    // that is the From the Autocrypt header arrived with.
    const { publicKey, privateKey } = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [
        { name: "Mallory", email: "mallory@evil.example" },
        { name: "Bob", email: "bob@example.com" }
      ],
      format: "armored"
    });
    const attacker: TestKey = { publicKey, privateKey };
    const bob = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");

    const ciphertext = await encryptSignedFor(victim.publicKey, attacker.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      // Bob's genuine key is in the book too, exactly as it would be for a
      // reader who had verified him: the attacker's signature must still lose.
      const result = await decryptMessage(
        ciphertext,
        [bound(attacker, "mallory@evil.example"), bound(bob, "bob@example.com")],
        "bob@example.com"
      );

      expect(result.signed).toBe(true);
      expect(result.verified).toBe(false);
    } finally {
      lock();
    }
  }, 30000);

  it("still reports verified for an ordinary well-formed key", async () => {
    const bob = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");
    const ciphertext = await encryptSignedFor(victim.publicKey, bob.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      const result = await decryptMessage(
        ciphertext,
        [bound(bob, "bob@example.com")],
        "bob@example.com"
      );
      expect(result.verified).toBe(true);
    } finally {
      lock();
    }
  }, 30000);

  it("verifies a contact's second address without the key carrying it", async () => {
    // The address book says this contact is both addresses. The key carries
    // only one as a User ID — which under the old anchor silently cost the
    // reader their signature indicator.
    const bob = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");
    const ciphertext = await encryptSignedFor(victim.publicKey, bob.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      const result = await decryptMessage(
        ciphertext,
        [bound(bob, "bob@example.com", "bob@work.example")],
        "bob@work.example"
      );
      expect(result.verified).toBe(true);
    } finally {
      lock();
    }
  }, 30000);
});

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Builds an RFC 3156 signed part plus its detached signature, as a sender would. */
async function signedPartWith(signerPrivateKey: string, partText: string) {
  const privateKey = await openpgp.readPrivateKey({ armoredKey: signerPrivateKey });
  const binary = new TextEncoder().encode(partText);
  const signature = await openpgp.sign({
    message: await openpgp.createMessage({ binary }),
    signingKeys: privateKey,
    detached: true,
    format: "armored"
  });
  return { signedPartBase64: toBase64(binary), armoredSignature: signature as string };
}

const SIGNED_PART =
  "Content-Type: text/plain; charset=UTF-8\r\n" +
  "Content-Transfer-Encoding: 7bit\r\n" +
  "\r\n" +
  "trust me\r\n";

describe("verifySignedMessage", () => {
  it("verifies a signature from a key the address book binds to the sender", async () => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const { signedPartBase64, armoredSignature } = await signedPartWith(sender.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(
      signedPartBase64,
      armoredSignature,
      [bound(sender, "sender@example.com")],
      "sender@example.com"
    );

    expect(result.signed).toBe(true);
    expect(result.verified).toBe(true);
    // The part's own trailing CRLF survives: this body is the verified bytes
    // decoded, not a re-serialization that tidied them.
    expect(result.body).toBe("trust me\r\n");
    expect(result.bodyMode).toBe("plain");
  }, 30000);

  // The H7 attack, on the signed-only path: an attacker whose key the reader
  // auto-pinned (Autocrypt harvest, WKD auto-trust) signs a message and puts
  // someone else in the From header. The signature is cryptographically
  // perfect. It is not the sender's.
  it("refuses a valid signature from a key not bound to the sender", async () => {
    const mallory = await generateTestKey("Mallory", "mallory@evil.example");
    const { signedPartBase64, armoredSignature } = await signedPartWith(mallory.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(
      signedPartBase64,
      armoredSignature,
      [bound(mallory, "mallory@evil.example")],
      "bob@example.com"
    );

    expect(result.signed).toBe(true);
    expect(result.verified).toBe(false);
    expect(result.signerFingerprint).not.toBe("");
  }, 30000);

  it("reports signed-but-uncheckable when no key is bound to the sender", async () => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const { signedPartBase64, armoredSignature } = await signedPartWith(sender.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(signedPartBase64, armoredSignature, [], "sender@example.com");

    expect(result.signed).toBe(true);
    expect(result.verified).toBe(false);
    expect(result.signerFingerprint).toBe("");
  }, 30000);

  // One flipped byte in the part must not verify. This is the assertion that
  // would have caught the server-side bug: it compared a signature against a
  // decoded body, which is a much bigger difference than one byte.
  it("refuses a tampered signed part", async () => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const { armoredSignature } = await signedPartWith(sender.privateKey, SIGNED_PART);
    const tampered = SIGNED_PART.replace("trust me", "trust me!");

    const result = await verifySignedMessage(
      toBase64(new TextEncoder().encode(tampered)),
      armoredSignature,
      [bound(sender, "sender@example.com")],
      "sender@example.com"
    );

    expect(result.verified).toBe(false);
  }, 30000);

  it("still renders the body when the part cannot be verified", async () => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const { signedPartBase64 } = await signedPartWith(sender.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(signedPartBase64, "not a signature", [], "sender@example.com");

    expect(result.verified).toBe(false);
    expect(result.body).toBe("trust me\r\n");
  }, 30000);
});

describe("attachments travel inside the ciphertext", () => {
  const bytes = Uint8Array.from({ length: 300 }, (_, i) => (i * 7) & 0xff);
  const dataBase64 = btoa(String.fromCharCode(...bytes));

  it("round-trips names, types and exact bytes through the Sent copy", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const ciphertext = await buildEncryptedSentCopy(
        { from: "me@example.com", to: ["you@example.com"], subject: "Files" },
        "text/html; charset=UTF-8",
        "<p>see attached</p>",
        false,
        [
          { name: "data.bin", mimeType: "application/octet-stream", dataBase64 },
          { name: "empty.txt", mimeType: "text/plain", dataBase64: "" },
          { name: "résumé \"final\".pdf", mimeType: "application/pdf", dataBase64: btoa("%PDF") },
          { name: "odd.type", mimeType: "not a type\r\nX-Injected: 1", dataBase64: btoa("x") }
        ]
      );
      const result = await decryptMessage(ciphertext, [], "me@example.com");
      expect(result.body.trim()).toBe("<p>see attached</p>");
      expect(result.bodyMode).toBe("html");
      expect(result.attachments.map((a) => a.name)).toEqual(["data.bin", "empty.txt", "résumé \"final\".pdf", "odd.type"]);
      expect(Array.from(result.attachments[0].bytes)).toEqual(Array.from(bytes));
      expect(result.attachments[1].bytes.length).toBe(0);
      expect(new TextDecoder().decode(result.attachments[2].bytes)).toBe("%PDF");
      // An unparseable media type falls back rather than reaching a header.
      expect(result.attachments[3].mimeType).toBe("application/octet-stream");
      expect(ciphertext).not.toContain("X-Injected");
      expect(result.attachmentsOmitted).toBe(0);
    } finally {
      lock();
    }
  });

  it("refuses a compressed message that inflates past the plaintext cap", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    const bomb = "0".repeat(26 * 1024 * 1024);
    const ciphertext = (await openpgp.encrypt({
      message: await openpgp.createMessage({ text: bomb }),
      encryptionKeys: await openpgp.readKey({ armoredKey: me.publicKey }),
      format: "armored",
      config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib }
    })) as string;
    // Compressed well under the cap; only decompression reveals the size.
    expect(ciphertext.length).toBeLessThan(1024 * 1024);

    unlockWithArmoredKey(me.privateKey);
    try {
      await expect(decryptMessage(ciphertext, [], "me@example.com")).rejects.toThrow();
    } finally {
      lock();
    }
  }, 60_000);
});

describe("encryptedAttachmentBudget", () => {
  it("is bounded by the inbound cap with one recipient group, and by the request with many", () => {
    const oneGroup = encryptedAttachmentBudget(2);
    // (25 MiB * 9/16) - 1 MiB: the inbound message cap governs.
    expect(oneGroup).toBe(Math.floor((25 * 1024 * 1024 * 9) / 16) - 1024 * 1024);
    // Ten Bcc recipients plus To plus Sent: the 64 MiB request governs.
    const twelve = encryptedAttachmentBudget(12);
    expect(twelve).toBe(Math.floor(((64 * 1024 * 1024) / 12) * 9 / 16) - 1024 * 1024);
    expect(twelve).toBeLessThan(oneGroup);
  });

  it("never reports a negative allowance, however many copies there are", () => {
    expect(encryptedAttachmentBudget(37)).toBeGreaterThanOrEqual(0);
    expect(encryptedAttachmentBudget(500)).toBe(0);
  });
});

/**
 * Splits an RFC 3156 multipart/signed message the way the server's
 * ExtractSignedParts does: exactly two parts, the CRLF before each boundary
 * belongs to the delimiter, first part verbatim.
 */
function splitSigned(message: string): { headers: string; signedPart: string; signature: string } {
  const [headers, body] = message.split("\r\n\r\n", 2).length === 2 ? [message.slice(0, message.indexOf("\r\n\r\n")), message.slice(message.indexOf("\r\n\r\n") + 4)] : ["", message];
  const boundary = /boundary="([^"]+)"/.exec(headers)?.[1] ?? "";
  const search = "\r\n" + body;
  const delim = "\r\n--" + boundary;
  const offsets: number[] = [];
  for (let i = search.indexOf(delim); i !== -1; i = search.indexOf(delim, i + 1)) offsets.push(i);
  expect(offsets).toHaveLength(3);
  const afterOpen = search.indexOf("\r\n", offsets[0] + delim.length) + 2;
  const signedPart = search.slice(afterOpen, offsets[1]);
  const afterSep = search.indexOf("\r\n", offsets[1] + delim.length) + 2;
  const sigPart = search.slice(afterSep, offsets[2]);
  const signature = sigPart.slice(sigPart.indexOf("-----BEGIN PGP SIGNATURE-----"));
  return { headers, signedPart, signature };
}

describe("signed-only deliveries", () => {
  it("builds multipart/signed that verifies over the exact signed bytes, with no recipient keys", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const delivery = await buildSignedDelivery(
        { from: "me@example.com", to: ["a@example.com"], cc: ["c@example.com"], subject: "Plans — ünïcode" },
        "text/html; charset=UTF-8",
        "<p>signed, not secret — ünïcode</p>",
        ["a@example.com", "c@example.com", "hidden@example.com"],
        [{ name: "n.txt", mimeType: "text/plain", dataBase64: btoa("note") }]
      );
      expect(delivery.recipients).toEqual(["a@example.com", "c@example.com", "hidden@example.com"]);
      const { headers, signedPart, signature } = splitSigned(delivery.ciphertext);
      const outerSubject = /Subject: (.*)/.exec(headers)?.[1] ?? "";
      expect(outerSubject).toMatch(/^=\?UTF-8\?B\?/);
      expect(decodeRFC2047(outerSubject)).toBe("Plans — ünïcode");
      expect(headers).not.toContain("[Encrypted]");
      expect(headers).not.toContain("hidden@example.com");
      expect(headers).toMatch(/Content-Type: multipart\/signed; micalg="pgp-sha\d+"; protocol="application\/pgp-signature"/);
      expect(delivery.ciphertext).not.toContain("-----BEGIN PGP MESSAGE-----");
      // 7-bit safe: no raw non-ASCII in the signed part.
      expect(/[^\x00-\x7f]/.test(signedPart)).toBe(false);

      const bytes = new TextEncoder().encode(signedPart);
      const result = await verifySignedMessage(toBase64(bytes), signature, [bound(me, "me@example.com")], "me@example.com");
      expect(result.verified).toBe(true);
      expect(result.body).toContain("signed, not secret — ünïcode");
      expect(result.protectedHeaders.subject).toBe("Plans — ünïcode");
      expect(result.attachments.map((a) => a.name)).toEqual(["n.txt"]);
    } finally {
      lock();
    }
  }, 30000);

  it("fails verification when one signed byte changes", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const delivery = await buildSignedDelivery({ from: "me@example.com", to: ["a@example.com"], subject: "s" }, "text/plain", "body", ["a@example.com"]);
      const { signedPart, signature } = splitSigned(delivery.ciphertext);
      const tampered = new TextEncoder().encode(signedPart.replace("Subject: s", "Subject: t"));
      const result = await verifySignedMessage(toBase64(tampered), signature, [bound(me, "me@example.com")], "me@example.com");
      expect(result.verified).toBe(false);
    } finally {
      lock();
    }
  }, 30000);
});

describe("sender name in From", () => {
  // The server compares the name it reads back (Go net/mail) with the one it holds.
  const decoded = (header: string) =>
    header.replace(/\s*<[^>]+>$/, "").replace(/\?=\r\n =\?/g, "?==?").replace(/^"(.*)"$/, (_m, q: string) => q.replace(/\\(.)/g, "$1"));

  it("is the bare address without a name", () => {
    expect(namedAddress("me@example.com")).toBe("me@example.com");
    expect(namedAddress("me@example.com", "  ")).toBe("me@example.com");
  });

  it("quotes a plain name, escaping quotes and backslashes", () => {
    expect(namedAddress("me@example.com", 'Ada "The" \\ Lovelace')).toBe('"Ada \\"The\\" \\\\ Lovelace" <me@example.com>');
  });

  it("encodes any other name in words of at most 75 characters, split between characters", () => {
    for (const name of ["Zoë Ångström-Lindqvist", "علی\u200cرضا", "𝒜".repeat(64), "日本語の名前".repeat(10)]) {
      const header = namedAddress("me@example.com", name);
      const words = header.replace(/ <me@example\.com>$/, "").split("\r\n ");
      expect(words.every((w) => w.length <= 75 && /^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/.test(w))).toBe(true);
      expect(decodeRFC2047(decoded(header))).toBe(name);
    }
  });

  it("goes in a signed message's From only when given", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const envelope = { from: "me@example.com", to: ["a@example.com"], subject: "s" };
      const named = await buildSignedDelivery({ ...envelope, fromName: "Zoë" }, "text/plain", "body", ["a@example.com"]);
      expect(named.ciphertext).toMatch(/^From: =\?UTF-8\?B\?Wm/m);
      expect(named.ciphertext).toContain(" <me@example.com>\r\n");
      const bare = await buildSignedDelivery(envelope, "text/plain", "body", ["a@example.com"]);
      expect(bare.ciphertext).toMatch(/^From: me@example\.com\r$/m);
    } finally {
      lock();
    }
  }, 30000);

  it("goes only inside an encrypted message and its Sent copy", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    const name = "Zoë \"Z\" Ångström, Berlin";
    const envelope = { from: "me@example.com", to: ["a@example.com"], subject: "s" };
    const built = async (e: typeof envelope & { fromName?: string }) => [
      (await buildEncryptedDeliveries(e, "text/plain", "body", [{ recipients: ["a@example.com"], publicKeys: [me.publicKey] }], true))[0].ciphertext,
      await buildEncryptedSentCopy(e, "text/plain", "body", true)
    ];
    try {
      for (const raw of await built({ ...envelope, fromName: name })) {
        expect(raw).toMatch(/^From: me@example\.com\r$/m);
        const from = (await decryptForList(raw)).protectedHeaders.from!;
        expect(from).toBe('"Zoë \\"Z\\" Ångström, Berlin" <me@example.com>');
        expect(displayName(from)).toBe(name);
      }
      for (const raw of await built(envelope)) expect((await decryptForList(raw)).protectedHeaders.from).toBeUndefined();
    } finally {
      lock();
    }
  }, 30000);
});

describe("encrypted drafts and sealed state", () => {
  it("refuses to build a draft without a sender address", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      await expect(
        buildEncryptedDraft({ from: "  ", to: ["a@example.com"], subject: "Plans" }, "text/plain", "x")
      ).rejects.toThrow(/sender address/i);
    } finally {
      lock();
    }
  });

  it("round-trips recipients, subject, body and attachments through a draft", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const draft = await buildEncryptedDraft(
        { from: "me@example.com", to: ["a@example.com"], cc: ["c@example.com"], bcc: ["hidden@example.com"], subject: "Plans" },
        "text/html; charset=UTF-8",
        "<p>draft</p>",
        [{ name: "n.txt", mimeType: "text/plain", dataBase64: btoa("note") }]
      );
      // Bcc never appears outside the ciphertext.
      const [outerHeaders] = draft.split("\r\n\r\n");
      expect(outerHeaders).not.toContain("hidden@example.com");
      expect(outerHeaders).toContain("Subject: [Encrypted] Email sent by Krotri Mail");

      const result = await decryptMessage(draft, [], "me@example.com");
      expect(result.protectedHeaders).toEqual({
        subject: "Plans",
        to: "a@example.com",
        cc: "c@example.com",
        bcc: "hidden@example.com"
      });
      expect(result.body.trim()).toBe("<p>draft</p>");
      expect(result.attachments.map((a) => a.name)).toEqual(["n.txt"]);
    } finally {
      lock();
    }
  });

  it("a delivery protects the Subject only, as before", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const copy = await buildEncryptedSentCopy(
        { from: "me@example.com", to: ["a@example.com"], subject: "S" },
        "text/plain",
        "b",
        false
      );
      const result = await decryptMessage(copy, [], "me@example.com");
      expect(result.protectedHeaders).toEqual({ subject: "S" });
    } finally {
      lock();
    }
  });

  it("seals text to the own key and opens it again", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    unlockWithArmoredKey(me.privateKey);
    try {
      const sealed = await sealToSelf('{"to":"a@example.com"}');
      expect(sealed).toContain("-----BEGIN PGP MESSAGE-----");
      expect(sealed).not.toContain("a@example.com");
      expect(await openSealedToSelf(sealed)).toBe('{"to":"a@example.com"}');
    } finally {
      lock();
    }
    await expect(openSealedToSelf("-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----")).rejects.toThrow();
  });
});


describe("detached MIME signatures inside encryption", () => {
  it.each([false, true])("reports an unchecked signature, not unsigned (mixed wrapper=%s)", async (wrapped) => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const recipient = await generateTestKey("Recipient", "recipient@example.com");
    unlockWithArmoredKey(sender.privateKey);
    try {
      const delivery = await buildSignedDelivery(
        { from: "sender@example.com", to: ["recipient@example.com"], subject: "signed then encrypted" },
        "text/plain", "signed body", ["recipient@example.com"]
      );
      const entity = wrapped
        ? 'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n--outer\r\n' + delivery.ciphertext + '\r\n--outer--\r\n'
        : delivery.ciphertext;
      const ciphertext = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: entity }),
        encryptionKeys: await openpgp.readKey({ armoredKey: recipient.publicKey }),
        format: "armored"
      });
      unlockWithArmoredKey(recipient.privateKey);
      const result = await decryptMessage(ciphertext, [bound(sender, "sender@example.com")], "sender@example.com");
      expect(result.body.trim()).toBe("signed body");
      expect(result.verified).toBe(false);
      expect(signatureState(
        { messageId: "1", sender: "sender@example.com", subject: "", status: "unread", atUtc: "", pgpEncrypted: true },
        { ...result, error: "", bodyFromVerifiedPart: true }, false
      )).toBe("unchecked");
    } finally {
      lock();
    }
  });
});

// Issue #450: a key that arrives in the message must never make that message's
// signature read as verified. A forger signs with their own key and attaches it
// (Autocrypt header, or gossip inside the ciphertext); checking the signature
// against it proves only that the attached key made the signature.
//
// Two ways such a key can reach the reader:
//  - Not pinned (no DKIM over Autocrypt, or harvest off): the server never
//    offers it as a signer key, so there is nothing to verify against.
//  - Pinned by the DKIM-gated harvest: the server sends it with
//    source "autocrypt" and verified false. It is the sender's domain vouching,
//    which is continuity at best, so the badge says "a key you have not
//    confirmed" — never "signature verified" — until a person confirms it.
describe("a key that arrives in the message never counts as verified (#450)", () => {
  function harvested(key: TestKey, ...addresses: string[]) {
    return { addresses, publicKey: key.publicKey, source: "autocrypt", verified: false };
  }

  it("cannot verify against a key the message carries but the address book does not hold", async () => {
    const forger = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");
    const ciphertext = await encryptSignedFor(victim.publicKey, forger.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      // The server ships only address-book keys; the attached key is not one.
      const result = await decryptMessage(ciphertext, [], "bob@example.com");
      expect(result.signed).toBe(true);
      expect(result.verified).toBe(false);
      expect(result.signerUnconfirmed).toBe(false);
      expect(signatureState({ messageId: "1", sender: "bob@example.com", subject: "", status: "unread", atUtc: "", pgpEncrypted: true }, { ...result, error: "", bodyFromVerifiedPart: true }, false)).toBe("unchecked");
    } finally {
      lock();
    }
  }, 30000);

  it("does not report verified for an encrypted message signed by an unconfirmed Autocrypt key", async () => {
    const forger = await generateTestKey("Bob", "bob@example.com");
    const victim = await generateTestKey("Victim", "victim@example.com");
    const ciphertext = await encryptSignedFor(victim.publicKey, forger.privateKey, "hello");

    unlockWithArmoredKey(victim.privateKey);
    try {
      const result = await decryptMessage(ciphertext, [harvested(forger, "bob@example.com")], "bob@example.com");
      expect(result.signed).toBe(true);
      expect(result.verified).toBe(false);
      expect(result.signerUnconfirmed).toBe(true);
      const state = signatureState(
        { messageId: "1", sender: "bob@example.com", subject: "", status: "unread", atUtc: "", pgpEncrypted: true },
        { ...result, error: "", bodyFromVerifiedPart: true },
        false
      );
      expect(state).toBe("unconfirmed");
    } finally {
      lock();
    }
  }, 30000);

  it("does not report verified for a signed-only message signed by an unconfirmed Autocrypt key", async () => {
    const forger = await generateTestKey("Sender", "sender@example.com");
    const { signedPartBase64, armoredSignature } = await signedPartWith(forger.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(
      signedPartBase64,
      armoredSignature,
      [harvested(forger, "sender@example.com")],
      "sender@example.com"
    );
    expect(result.verified).toBe(false);
    expect(result.signerUnconfirmed).toBe(true);
  }, 30000);

  it("reports verified once a person has confirmed the harvested key", async () => {
    const sender = await generateTestKey("Sender", "sender@example.com");
    const { signedPartBase64, armoredSignature } = await signedPartWith(sender.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(
      signedPartBase64,
      armoredSignature,
      [{ ...harvested(sender, "sender@example.com"), verified: true }],
      "sender@example.com"
    );
    expect(result.verified).toBe(true);
    expect(result.signerUnconfirmed).toBe(false);
  }, 30000);

  it("still names a mismatch when an unconfirmed key bound to someone else signed", async () => {
    const mallory = await generateTestKey("Mallory", "mallory@evil.example");
    const { signedPartBase64, armoredSignature } = await signedPartWith(mallory.privateKey, SIGNED_PART);

    const result = await verifySignedMessage(
      signedPartBase64,
      armoredSignature,
      [harvested(mallory, "mallory@evil.example")],
      "bob@example.com"
    );
    expect(result.verified).toBe(false);
    expect(result.signerUnconfirmed).toBe(false);
    expect(result.signerFingerprint).not.toBe("");
  }, 30000);
});

describe("decryptForList", () => {
  it("returns the protected Subject and From and the body, signed or not, without decoding attachments", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    const alex = await generateTestKey("Alex", "alex@example.com");
    const entity = [
      "Subject: =?UTF-8?B?UXVhcnRlcmx5IHBsYW4g4pyT?=",
      "From: Alex Doe <alex@example.com>",
      'Content-Type: multipart/mixed; boundary="b1"; protected-headers="v1"',
      "",
      "--b1",
      'Content-Type: text/rfc822-headers; protected-headers="v1"',
      "",
      "Subject: Quarterly plan",
      "",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Numbers attached.",
      "--b1",
      'Content-Type: application/pdf; name="plan.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      btoa("%PDF-1.7 not decoded"),
      "--b1--",
      ""
    ].join("\r\n");
    const ciphertext = await encryptSignedFor(me.publicKey, alex.privateKey, entity);
    unlockWithArmoredKey(me.privateKey);
    try {
      const out = await decryptForList(ciphertext);
      expect(out.protectedHeaders.subject).toBe("Quarterly plan \u2713");
      expect(out.protectedHeaders.from).toBe("Alex Doe <alex@example.com>");
      expect(out.body).toBe("Numbers attached.");
      expect(out.bodyMode).toBe("plain");
    } finally {
      lock();
    }
  });

  it("refuses while the vault is locked", async () => {
    const me = await generateTestKey("Me", "me@example.com");
    const ciphertext = await encryptSignedFor(me.publicKey, me.privateKey, "Subject: x\r\nContent-Type: text/plain\r\n\r\nbody");
    lock();
    await expect(decryptForList(ciphertext)).rejects.toThrow();
  });
});

// The vault is locked while the engine works, and another key is open by the
// time it answers: the result was made with the earlier key, so it is dropped.
describe("work that was under way when the vault locked", () => {
  const envelope = { from: "ann@example.com", to: ["bob@example.com"], subject: "s" };
  it.each<[string, "encrypt" | "decrypt" | "signDetached", (own: TestKey, sealed: string) => Promise<unknown>]>([
    ["a signed delivery's encryption", "encrypt", (own) => buildEncryptedDeliveries(envelope, "text/plain", "x", [{ recipients: ["bob@example.com"], publicKeys: [own.publicKey] }], true)],
    ["a signature", "signDetached", () => buildSignedDelivery(envelope, "text/plain", "x", ["bob@example.com"])],
    ["the Sent copy", "encrypt", () => buildEncryptedSentCopy(envelope, "text/plain", "x", false)],
    ["a draft", "encrypt", () => buildEncryptedDraft(envelope, "text/plain", "x")],
    ["a sealed text", "encrypt", () => sealToSelf("x")],
    ["opening a sealed text", "decrypt", (_own, sealed) => openSealedToSelf(sealed)],
    ["reading a message", "decrypt", (_own, sealed) => decryptMessage(sealed, [], "ann@example.com")],
    ["a list row", "decrypt", (_own, sealed) => decryptForList(sealed)]
  ])("throws away %s", async (_name, method, work) => {
    const own = await generateTestKey("Ann", "ann@example.com");
    unlockWithArmoredKey(own.privateKey);
    const sealed = await sealToSelf("kept");
    const { wasmEngine } = await import("./pgpEngineWasm");
    const real = wasmEngine[method].bind(wasmEngine) as (...args: unknown[]) => Promise<never>;
    const spy = vi.spyOn(wasmEngine, method as "encrypt").mockImplementationOnce(async (...args: unknown[]) => {
      const done = await real(...args);
      lock();
      unlockWithArmoredKey(own.privateKey);
      return done;
    });
    try {
      await expect(work(own, sealed)).rejects.toThrow(VaultLockedError);
      expect(spy).toHaveBeenCalled();
    } finally {
      spy.mockRestore();
      lock();
    }
  });
});
