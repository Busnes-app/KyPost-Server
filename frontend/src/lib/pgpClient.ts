// pgpClient: the OpenPGP operations that must happen in the browser once the
// private key is client-protected, because the server has no copy it can
// open.
//
// The gopenpgp WebAssembly library runs behind lib/pgpEngine.ts and is loaded lazily: it is large and no page needs it until
// the user actually touches PGP.

import { openWithAddressKeys, type AddressSearch } from "./addressKeys";
import { firstAddressFromText } from "./addressText";
import { ENCRYPTED_SUBJECT } from "../brand";
import { type BoundSignerKey } from "../api/pgp";
import { keySession, requireUnlockedKeyMaterial } from "./keyVault";
import { NoMessageKeyError, pgpEngine, type KeyInfo, type PgpEngine, type SignatureCheck } from "./pgpEngine";
import { parseKeyring } from "./pgpKeyring";
import { arrivalReceipt, messageProtection, parseMimeContent, type BodyMode, type MessageProtection, type MimeAttachment, type ProtectedHeaders } from "./mimeContent";

/** The unlocked ring. */
export const openRing = () => parseKeyring(requireUnlockedKeyMaterial());

/** Every ring member, armored, for the engine to try. */
async function ringKeys(): Promise<string[]> {
  return (await openRing()).keys.map((key) => key.armored);
}

/** Opens a message with the ring's own keys, then with the keys of the account's hidden addresses. */
async function openMessage(armoredMessage: string, verificationKeys: string[], search?: AddressSearch) {
  const engine = await pgpEngine();
  const ring = await openRing();
  const open = (decryptionKeys: string[]) => engine.decrypt({ armoredMessage, decryptionKeys, verificationKeys, maxBytes: MAX_DECRYPTED_BYTES });
  try {
    return await open(ring.keys.map((key) => key.armored));
  } catch (e) {
    if (!(e instanceof NoMessageKeyError)) throw e;
    return openWithAddressKeys(ring, armoredMessage, open, search);
  }
}

export type GeneratedIdentity = {
  armoredPrivateKey: string;
  armoredPublicKey: string;
  fingerprint: string;
};

/**
 * Generates a new keypair in the browser. The private key never leaves it
 * unwrapped.
 *
 * curve25519Legacy, not openpgp.js v6's modern `type: "curve25519"`. The
 * "legacy" name is misleading: it is the RFC 4880-compatible EdDSA/Curve25519
 * key that GnuPG, Thunderbird, and this server's own gopenpgp generator all
 * produce and accept. The modern option emits an RFC 9580 v6 key that much
 * of the ecosystem still rejects, which for a mail client means recipients
 * silently unable to read anything you send them.
 */
export async function generateIdentity(
  name: string,
  email: string,
  additionalEmails: string[] = [],
  profile: "v4" | "v6" = "v4"
): Promise<GeneratedIdentity> {
  // Every address the account has proven it owns becomes a User ID. Both WKD
  // serving and Autocrypt advertising refuse a key that does not carry the
  // address in question, so a key with only the primary address silently
  // fails to publish for verified aliases.
  const seen = new Set([email.trim().toLowerCase()]);
  const userIDs = [{ name, email: email.trim() }];
  for (const extra of additionalEmails) {
    const addr = extra.trim();
    if (!addr || seen.has(addr.toLowerCase())) {
      continue;
    }
    seen.add(addr.toLowerCase());
    userIDs.push({ name, email: addr });
  }
  return (await pgpEngine()).generate(userIDs, profile);
}

/**
 * Reads an armored private key the user is importing, unlocking it with
 * passphrase if it carries one.
 *
 * The returned private key is always decrypted: it is about to be wrapped
 * under the account password instead, so carrying its original passphrase
 * forward would mean two secrets to lose rather than one.
 */
export async function importIdentity(
  armoredPrivateKey: string,
  passphrase: string
): Promise<GeneratedIdentity> {
  return (await pgpEngine()).importPrivate(armoredPrivateKey, passphrase);
}

export type DecryptedMessage = {
  receipt?: string;
  quantumSafe?: boolean;
  protection?: MessageProtection;
  body: string;
  /**
   * Which MIME part `body` came from, read off the decrypted entity's own
   * Content-Type — the client-side counterpart to the server's `bodyMode`.
   *
   * Undefined only for an inline-PGP message, which decrypts to bare text with
   * no MIME headers to read. Route it through displayBody (pages/read/body.ts)
   * so that one case gets the fallback and nothing else does.
   */
  bodyMode?: BodyMode;
  signed: boolean;
  verified: boolean;
  signerFingerprint: string;
  /**
   * A good signature from a key the address book binds to this sender, but one
   * that only ever arrived in mail (Autocrypt harvest) and no person confirmed.
   * `verified` stays false: such a key came from a message, and a key that
   * arrives in a message proves nothing about who sent it. See issue #450.
   */
  signerUnconfirmed: boolean;
  /**
   * The address book binds a key to this sender but it fails its TOFU pin, so
   * the server withheld the key material and nothing could be checked. Distinct
   * from having no key at all — see read/signature.ts.
   */
  signerConflict: boolean;
  /** Decoded in memory from the entity this browser checked. Never posted anywhere. */
  attachments: MimeAttachment[];
  /** Parts refused by the MIME limits rather than decoded. */
  attachmentsOmitted: number;
  /** Headers carried inside the ciphertext: the real Subject, and for a draft its recipients. */
  protectedHeaders: ProtectedHeaders;
};

/**
 * Plaintext ceiling for one decrypted message, mirroring
 * mailmsg.MaxInboundMessageBytes. openpgp.js applies it to the decompressed
 * stream, so a small compressed packet that inflates past it fails inside
 * the library instead of after the allocation it was aiming for.
 */
export const MAX_DECRYPTED_BYTES = 25 * 1024 * 1024;

/** What the address book says about one signer key: who it is bound to, and whether a person confirmed it. */
type SignerBinding = { addresses: string[]; unconfirmed: boolean };

/**
 * Reads the bound signer keys and indexes each one's bound addresses by
 * fingerprint, so a signature can be checked against the addresses the ADDRESS
 * BOOK gives its key rather than against anything the key says about itself.
 *
 * Nothing here parses a User ID, and that is the point. The browser used to
 * decide "does this key belong to the sender" by comparing the parsed email of
 * each User ID — openpgp.js's parse, while the server had pinned the key using
 * go-crypto's. The two disagree on adversarial User IDs in both directions, so
 * the browser could vouch for a key the server's own binding rejected. Worse,
 * the check was forgeable on its own terms whichever parser won: User IDs are
 * self-asserted and a key may carry as many as its owner likes, so one key with
 * `Mallory <mallory@evil.example>` and `Bob <bob@example.com>` is pinned under
 * Mallory's contact and then verifies mail claiming to be from Bob.
 *
 * The server now sends the binding it applied — see boundSignerKeys in
 * pgp_receive.go — and this compares address strings.
 */
async function readBoundSignerKeys(
  engine: PgpEngine,
  signerKeys: BoundSignerKey[]
): Promise<{ keys: string[]; infos: KeyInfo[]; bindingByFingerprint: Map<string, SignerBinding> }> {
  const keys: string[] = [];
  const infos: KeyInfo[] = [];
  const bindingByFingerprint = new Map<string, SignerBinding>();
  for (const entry of signerKeys) {
    const trimmed = entry?.publicKey?.trim();
    if (!trimmed) {
      continue;
    }
    try {
      const info = await engine.inspect(trimmed);
      keys.push(trimmed);
      infos.push(info);
      bindingByFingerprint.set(info.fingerprint, {
        addresses: (entry.addresses ?? []).map((a) => a.trim().toLowerCase()),
        // An Autocrypt key was taken from a message. The DKIM gate on the
        // harvest makes it the sender DOMAIN's word, not a person's, so until
        // someone confirms it, it can never make a signature read as verified.
        unconfirmed: entry.source === "autocrypt" && entry.verified !== true
      });
    } catch {
      // One unparseable contact key must not cost every other signer their
      // verification.
    }
  }
  return { keys, infos, bindingByFingerprint };
}

/**
 * Finds the first signature that checks out and judges it against the address
 * book binding. Shared by the encrypted and signed-only paths so the two can
 * never disagree about what "verified" means.
 *
 * A cryptographically valid signature from SOME key in the address book proves
 * only that someone signed this. The badge claims the SENDER signed it, so the
 * key that actually produced the signature must be one the address book binds
 * to the sender's address. Without this, an attacker whose key the reader had
 * auto-pinned (Autocrypt harvest and WKD auto-trust both pin without asking)
 * could sign a message, put anyone in the From header, and be vouched for.
 */
function judgeSignatures(
  signatures: SignatureCheck[],
  verificationKeys: KeyInfo[],
  bindingByFingerprint: Map<string, SignerBinding>,
  senderAddress: string
): { verified: boolean; signerUnconfirmed: boolean; signerFingerprint: string } {
  const wanted = senderAddress.trim().toLowerCase();
  for (const signature of signatures) {
    if (!signature.valid) {
      // Try the next signature; an unverifiable one is not fatal.
      continue;
    }
    const { keyID, fingerprint } = signature;
    const match = verificationKeys.find((k) =>
      (keyID !== "" && k.keyIDs.includes(keyID)) || (fingerprint !== "" && k.fingerprints.includes(fingerprint))
    );
    const signerFingerprint = match ? match.fingerprint : keyID || fingerprint;
    const binding = match ? bindingByFingerprint.get(signerFingerprint) : undefined;
    const bound = Boolean(wanted && binding?.addresses.includes(wanted));
    return {
      verified: bound && !binding?.unconfirmed,
      signerUnconfirmed: bound && Boolean(binding?.unconfirmed),
      signerFingerprint
    };
  }
  return { verified: false, signerUnconfirmed: false, signerFingerprint: "" };
}

/**
 * Decrypts a PGP/MIME payload the server handed through untouched, using the
 * unlocked key. Throws VaultLockedError if the vault is locked.
 *
 * signerKeys are the contact keys the server holds, each labelled with the
 * addresses the address book binds it to. Which one signed is not known in
 * advance, so all are offered and whichever actually produced the signature is
 * identified — but `verified` is true only when that key is bound to
 * senderAddress and is not an unconfirmed Autocrypt key (`signerUnconfirmed`).
 * `verified` means "the sender signed this", not "somebody did".
 *
 * search names the addresses the message is written to, for one that hides which key it needs.
 */
export async function decryptMessage(
  payload: string,
  signerKeys: BoundSignerKey[],
  senderAddress: string,
  search?: AddressSearch
): Promise<DecryptedMessage> {
  const stillOpen = keySession();
  const engine = await pgpEngine();

  const { keys: verificationKeys, infos, bindingByFingerprint } = await readBoundSignerKeys(engine, signerKeys);
  const result = await openMessage(extractArmoredMessage(payload), verificationKeys, search);

  stillOpen();

  const signatures = result.signatures;
  const signed = signatures.length > 0;
  const verdict = judgeSignatures(signatures, infos, bindingByFingerprint, senderAddress);

  // The decrypted payload is a MIME entity, not display text: headers,
  // boundaries and an encoded body. Parsing it here keeps the reader from
  // showing "Content-Type: text/html" and a boundary marker as part of the
  // message, and recovers the render mode from the part's own Content-Type so
  // nothing downstream has to sniff the bytes. An inline-PGP message has no MIME
  // headers; parseMimeContent returns null and the raw text is the body.
  const raw = result.data;
  const parsed = parseMimeContent(raw);

  return {
    receipt: arrivalReceipt(raw),
    body: parsed ? parsed.body : raw,
    protection: messageProtection(raw, senderAddress, verdict.verified),
    quantumSafe: result.quantumSafe === true,
    bodyMode: parsed?.mode,
    // MIME detached signatures are present but unchecked; only the packet
    // verification above can establish a sender-bound verification result.
    signed: signed || Boolean(parsed?.hasDetachedSignature),
    ...verdict,
    signerConflict: hasSignerConflict(signerKeys),
    attachments: parsed?.attachments ?? [],
    attachmentsOmitted: parsed?.attachmentsOmitted ?? 0,
    protectedHeaders: parsed?.protectedHeaders ?? {}
  };
}

/**
 * Decrypts a message only for its inbox row: the protected headers and the
 * display body, nothing else. No signature is checked (a row shows no badge;
 * the reader still verifies on open) and no attachment is decoded, so a row
 * costs the decrypt and a header parse. Throws VaultLockedError if locked.
 */
export async function decryptForList(payload: string): Promise<{ protectedHeaders: ProtectedHeaders; body: string; bodyMode?: BodyMode }> {
  const stillOpen = keySession();
  // A message that doesn't name its key keeps its placeholder until it is opened: trying every
  // address is too much work for a row.
  const result = await openMessage(extractArmoredMessage(payload), []);
  stillOpen();
  const parsed = parseMimeContent(result.data, { maxAttachments: 0, maxAttachmentBytes: 0 });
  return { protectedHeaders: parsed?.protectedHeaders ?? {}, body: parsed ? parsed.body : result.data, bodyMode: parsed?.mode };
}

/**
 * Verifies a detached signature over an RFC 3156 signed part, and returns the
 * body parsed out of the part it just verified.
 *
 * That pairing is the contract, not a convenience. The caller renders this
 * `body` in place of the server's, so the badge describes the bytes on screen.
 * Returning a verdict while the reader looks at a separately-parsed copy from
 * the inbox response would make "signature verified" a decoration: the two
 * copies come from different parsers and, against a hostile server, from
 * different content entirely.
 *
 * signedPartBase64 is base64 because these are the exact bytes the sender
 * hashed — headers, CRLFs and transfer encoding intact. Anything that
 * re-encodes them on the way here (JSON's UTF-8, a MIME re-serialization)
 * breaks the hash and turns every signed message into a warning.
 *
 * `verified` is true only when the key that actually produced the signature is
 * one the ADDRESS BOOK binds to senderAddress — see readBoundSignerKeys. A
 * valid signature from any other key the reader happens to hold sets
 * signerFingerprint and leaves verified false, which the badge renders as
 * "does not match sender" rather than as a pass.
 *
 * No private key, so no vault unlock: this works while the vault is locked.
 */
export async function verifySignedMessage(
  signedPartBase64: string,
  armoredSignature: string,
  signerKeys: BoundSignerKey[],
  senderAddress: string
): Promise<DecryptedMessage> {
  const engine = await pgpEngine();

  const raw = atob(signedPartBase64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i);
  }

  // Decoded as text only to READ it. Verification below uses the bytes.
  const partText = new TextDecoder("utf-8").decode(bytes);
  const parsed = parseMimeContent(partText);
  const body = parsed ? parsed.body : partText;
  const bodyMode = parsed?.mode;

  const { keys: verificationKeys, infos, bindingByFingerprint } = await readBoundSignerKeys(engine, signerKeys);

  let verdict = { verified: false, signerUnconfirmed: false, signerFingerprint: "" };
  try {
    // No bound key means nothing to check the signature against. Short-circuit
    // rather than calling verify with an empty key list: the outcome is the
    // same "could not be checked" state, but it is stated here instead of
    // arriving as an exception from inside openpgp.js.
    if (verificationKeys.length === 0) {
      throw new Error("no key is bound to this sender");
    }
    // Bytes, not text: the part is already in canonical CRLF form and must
    // reach the hash untouched.
    const checks = await engine.verifyDetached({ data: bytes, armoredSignature, verificationKeys });
    verdict = judgeSignatures(checks, infos, bindingByFingerprint, senderAddress);
  } catch {
    // An unreadable signature, or no key to check it with. The message stays
    // readable and the badge says it could not be checked — never that it
    // failed, which would accuse a sender on the strength of our own gap.
  }

  return {
    body,
    bodyMode,
    // The caller only reaches this function for a message the server flagged as
    // carrying a detached signature, so `signed` is what got us here.
    signed: true,
    ...verdict,
    signerConflict: hasSignerConflict(signerKeys),
    attachments: parsed?.attachments ?? [],
    attachmentsOmitted: parsed?.attachmentsOmitted ?? 0,
    protectedHeaders: parsed?.protectedHeaders ?? {}
  };
}

/**
 * Whether the address book binds a key to this sender that fails its TOFU pin.
 *
 * The server sends such an entry with its addresses but no key material, so it
 * contributes nothing to verification — which is exactly why the reader needs
 * to be told it exists. A changed key is the one event TOFU is for, and without
 * this it rendered as the same shrug as an unknown correspondent.
 */
function hasSignerConflict(signerKeys: BoundSignerKey[]): boolean {
  return signerKeys.some((k) => k?.conflict === true);
}

/** A compose attachment as it goes into the encrypted entity: already base64. */
export type EncryptedAttachment = {
  name: string;
  mimeType: string;
  dataBase64: string;
};

/** Mirror of maxClientCiphertextBytes in pgp_send_client.go. */
const MAX_SEND_PGP_REQUEST_BYTES = 64 * 1024 * 1024;

/**
 * How many decoded attachment bytes one encrypted send can carry, given how
 * many ciphertext copies the request holds (one per delivery group plus the
 * Sent copy).
 *
 * Two ceilings, both server-side: every copy must fit the inbound message cap
 * or the recipient's server refuses it, and all copies together must fit the
 * send-pgp request. Attachments are base64 inside the entity and the entity is
 * armored again, so 16/9 of the raw bytes reach the wire; 1 MiB is left for
 * headers, body and armor overhead. This is checked before encrypting so the
 * refusal names the limit instead of arriving as a 413 after the work.
 */
export function encryptedAttachmentBudget(copies: number): number {
  const perCopy = Math.min(MAX_DECRYPTED_BYTES, MAX_SEND_PGP_REQUEST_BYTES / Math.max(1, copies));
  // Never negative: past ~36 copies the headroom exceeds the share, and a
  // negative allowance would refuse a send that carries no files at all.
  return Math.max(0, Math.floor((perCopy * 9) / 16) - 1024 * 1024);
}

/** One encrypted delivery: a full PGP/MIME message plus its recipients. */
export type EncryptedDelivery = {
  recipients: string[];
  ciphertext: string;
};

/**
 * The outer, unencrypted envelope of a PGP/MIME message.
 *
 * These headers are the message as far as a receiving MTA is concerned:
 * /api/mail/send-pgp relays the bytes verbatim and synthesizes nothing. An
 * earlier version of this module emitted only Content-Type and MIME-Version,
 * producing messages with no From, To, Subject, or Date — malformed, and
 * rejected or rendered blank by receiving clients. The server now refuses
 * such a delivery (validateClientDeliveryShape) rather than relaying it.
 *
 * bcc is deliberately absent: BCC recipients get their own delivery and must
 * not appear in anyone's headers, exactly as the server-side path does it.
 */
export type MessageEnvelope = {
  from: string;
  /**
   * The sender name for `from`, only when it is the user's own primary
   * address (senderName's `address`); never for a masked, plus or shared one.
   * Signed mail carries it in From, where the server refuses a stale one.
   * Encrypted mail carries it only in the protected From inside.
   */
  fromName?: string;
  to: string[];
  cc?: string[];
  subject: string;
  date?: Date;
};

/**
 * Encrypts (and optionally signs) a message body once per delivery group.
 *
 * BCC recipients get their own delivery each, so they never appear in one
 * another's encryption key list — the same split the server-side path makes,
 * and the reason this takes groups rather than one flat recipient list.
 *
 * The real Subject is moved inside the encrypted part as a protected header
 * and replaced on the outside with a placeholder, mirroring
 * pgpmail.EncryptMIME. Encrypting the body while leaving the subject in
 * cleartext would give away most of what encryption was for.
 */
export async function buildEncryptedDeliveries(
  envelope: MessageEnvelope,
  contentType: string,
  body: string,
  groups: { recipients: string[]; publicKeys: string[] }[],
  sign: boolean,
  attachments: EncryptedAttachment[] = []
): Promise<EncryptedDelivery[]> {
  const stillOpen = keySession();
  const engine = await pgpEngine();
  const ring = sign ? await parseKeyring(requireUnlockedKeyMaterial()) : undefined;
  const protectedContent = buildProtectedContent(contentType, body, { subject: envelope.subject, from: protectedFrom(envelope) }, attachments);

  const deliveries: EncryptedDelivery[] = [];
  for (const group of await splitEncryptionGroups(groups)) {
    if (group.recipients.length === 0 || group.publicKeys.length === 0) {
      continue;
    }
    const encryptionKeys = await readPublicKeys(engine, group.publicKeys);
    const versions = await Promise.all(encryptionKeys.map(async key => (await engine.inspect(key)).version));
    const version = versions[0];
    if (!version || versions.some(v => v !== version)) throw new Error("Cannot mix v4 and v6 keys in one delivery group.");
    const signingKey = sign ? ring?.activeKeys.find(key => key.info.version === version)?.armored : undefined;
    if (sign && !signingKey) throw new Error(`Add your v${version} certificate in Security before signing this delivery.`);
    const armored = await engine.encrypt({ text: protectedContent, encryptionKeys, signingKey });
    deliveries.push({
      recipients: group.recipients,
      ciphertext: wrapAsPGPMime(envelope, armored)
    });
  }
  if (sign) stillOpen();
  return deliveries;
}

/**
 * Builds a signed, unencrypted delivery: RFC 3156 multipart/signed with a
 * detached signature over the exact bytes of the signed part. Needs no
 * recipient keys, so every recipient shares one delivery; Bcc addresses are
 * envelope recipients only and never appear in the headers.
 *
 * The signed part is the same protected-headers entity an encrypted send
 * carries (Subject repeated inside, body, attachments), base64 so it is 7-bit
 * safe. The signature is a binary signature over those bytes, which is what
 * verifySignedMessage and GnuPG both hash.
 */
export async function buildSignedDelivery(
  envelope: MessageEnvelope,
  contentType: string,
  body: string,
  recipients: string[],
  attachments: EncryptedAttachment[] = []
): Promise<EncryptedDelivery> {
  const signedPart = buildProtectedContent(contentType, body, { subject: envelope.subject }, attachments, true);
  const stillOpen = keySession();
  const { armoredSignature, hashAlgorithm } = await (await pgpEngine()).signDetached(
    new TextEncoder().encode(signedPart),
    await signOnlyKey()
  );
  stillOpen();
  const hash = MICALG_BY_HASH[hashAlgorithm] ?? "pgp-sha256";
  return { recipients, ciphertext: wrapAsSignedMime(envelope, signedPart, armoredSignature, hash) };
}

/** RFC 3156 micalg names by OpenPGP hash algorithm id (RFC 9580 section 9.5). */
const MICALG_BY_HASH: Record<number, string> = {
  2: "pgp-sha1",
  8: "pgp-sha256",
  9: "pgp-sha384",
  10: "pgp-sha512",
  11: "pgp-sha224",
  12: "pgp-sha3-256",
  14: "pgp-sha3-512"
};

/** Bare addresses for a header: a name could hold a comma. One without an address stays as it is, so its copy still counts. */
const bareList = (recipients: string[] = []) => recipients.map((r) => firstAddressFromText(r) || r).join(", ") || undefined;

/**
 * Builds the Sent-folder copy: the same protected content the recipients get,
 * encrypted to the SENDER'S OWN key and wrapped as PGP/MIME.
 *
 * This used to be the composer's raw HTML, posted to the server in the clear.
 * On a client-custody account that quietly gave away everything the deliveries
 * were protecting — the body and the real subject of every message — to a
 * server whose stated property is that it cannot read your mail.
 *
 * The encryption key is derived from the UNLOCKED PRIVATE KEY in this browser,
 * not fetched from the server. That matters: if the server supplied "your"
 * public key, a compromised or hostile one could hand back an attacker's key
 * and every Sent copy would be encrypted to them, with nothing on screen
 * looking any different.
 *
 * Signing is optional and mirrors the send: a copy of a signed message is
 * signed. It changes nothing about who can read it.
 *
 * copies records inside it who got an encrypted and who a readable copy; the reader shows it.
 */
export async function buildEncryptedSentCopy(
  envelope: MessageEnvelope,
  contentType: string,
  body: string,
  sign: boolean,
  attachments: EncryptedAttachment[] = [],
  classicalRecipients: string[] = [],
  copies?: { encrypted: string[]; readable: string[] }
): Promise<string> {
  const stillOpen = keySession();
  const ownKey = await selfEncryptionKey();
  const armored = await (await pgpEngine()).encrypt({
    text: buildProtectedContent(contentType, body, { subject: envelope.subject, from: protectedFrom(envelope), classicalRecipients: classicalRecipients.join(", ") || undefined,
      encryptedRecipients: bareList(copies?.encrypted), readableRecipients: bareList(copies?.readable) }, attachments),
    // The private key itself: its public half is derived here, never fetched.
    encryptionKeys: [ownKey],
    signingKey: sign ? ownKey : undefined
  });
  stillOpen();
  return wrapAsPGPMime(envelope, armored);
}

/**
 * Builds a draft: the whole compose state, encrypted to the sender's own key
 * and wrapped as PGP/MIME, for a verbatim IMAP APPEND.
 *
 * To, Cc and Bcc travel inside the ciphertext as protected headers next to
 * the Subject, because they are what the composer needs back and Bcc must not
 * appear on the outside at all. The outer envelope carries To and Cc as the
 * Sent copy does, so a mail client lists the draft sensibly.
 */
export async function buildEncryptedDraft(
  envelope: MessageEnvelope & { bcc?: string[] },
  contentType: string,
  body: string,
  attachments: EncryptedAttachment[] = []
): Promise<string> {
  const content = buildProtectedContent(
    contentType,
    body,
    { subject: envelope.subject, to: envelope.to.join(", "), cc: (envelope.cc ?? []).join(", "), bcc: (envelope.bcc ?? []).join(", ") },
    attachments
  );
  const stillOpen = keySession();
  const armored = await (await pgpEngine()).encrypt({ text: content, encryptionKeys: [await selfEncryptionKey()] });
  stillOpen();
  return wrapAsPGPMime(envelope, armored);
}

/**
 * Seals text to the sender's own key, for state that must survive a reload
 * without sitting in web storage as plaintext. Opened by openSealedToSelf
 * once the vault is unlocked again.
 */
export async function sealToSelf(text: string): Promise<string> {
  const stillOpen = keySession();
  const sealed = await (await pgpEngine()).encrypt({ text, encryptionKeys: [await selfEncryptionKey()] });
  stillOpen();
  return sealed;
}

export async function openSealedToSelf(armored: string): Promise<string> {
  const stillOpen = keySession();
  const engine = await pgpEngine();
  const result = await engine.decrypt({ armoredMessage: armored, decryptionKeys: await ringKeys(), verificationKeys: [], maxBytes: MAX_DECRYPTED_BYTES });
  stillOpen();
  return result.data;
}

// Matches pgpmail.OuterPlaceholderSubject so both send paths look identical
// on the wire. New mail gets the build profile's subject. Every build reads
// both profiles' subjects (ky-ui README "Mail vectors"); the Ky one is also
// what mail and scheduled sends from before the rename carry.
export const OUTER_PLACEHOLDER_SUBJECT = ENCRYPTED_SUBJECT;
export const LEGACY_OUTER_PLACEHOLDER_SUBJECT = "[Encrypted] Email Sent by KyPost";
export const HOSTED_OUTER_PLACEHOLDER_SUBJECT = "[Encrypted] Email sent by Krotri Mail";
export const isOuterPlaceholderSubject = (subject: string) =>
  subject === OUTER_PLACEHOLDER_SUBJECT || subject === LEGACY_OUTER_PLACEHOLDER_SUBJECT || subject === HOSTED_OUTER_PLACEHOLDER_SUBJECT;

/**
 * Wraps the real content in an RFC 5322 protected-headers part carrying the
 * true Subject, mirroring pgpmail.protectContent. The receiving side lifts it
 * back out (mimeContent.ts readProtectedHeaders).
 *
 * Attachments follow the body as their own parts of the same multipart/mixed,
 * base64 in 76-column lines with the headers mailmsg.Build writes, so the
 * entity a recipient decrypts is the one the server-side path used to make.
 */
function buildProtectedContent(
  contentType: string,
  body: string,
  protectedHeaders: ProtectedHeaders,
  attachments: EncryptedAttachment[] = [],
  encodeBody = false
): string {
  // A signed part must be 7-bit safe, headers included; an encrypted one is
  // never seen by transport, and readers decode either form.
  const clean = encodeBody ? encodeHeaderWord(sanitizeHeaderValue(protectedHeaders.subject ?? "")) : sanitizeHeaderValue(protectedHeaders.subject ?? "");
  const boundary = `kypost-protected-${randomToken()}`;
  const lines = [`Content-Type: multipart/mixed; boundary="${boundary}"; protected-headers="v1"`, ""];
  if (protectedHeaders.classicalRecipients) lines.unshift(`X-KyPost-Classical-Recipients: ${sanitizeHeaderValue(protectedHeaders.classicalRecipients)}`);
  if (protectedHeaders.encryptedRecipients) lines.unshift(`X-KyPost-Encrypted-Recipients: ${sanitizeHeaderValue(protectedHeaders.encryptedRecipients)}`);
  if (protectedHeaders.readableRecipients) lines.unshift(`X-KyPost-Readable-Recipients: ${sanitizeHeaderValue(protectedHeaders.readableRecipients)}`);
  // Address headers are protected only when a caller asks: a draft's recipients,
  // and From when the sender has a name, which never goes outside. They sit
  // in the entity's own header block, where readProtectedHeaders finds them;
  // the legacy-display part below stays Subject-only for other clients.
  for (const name of ["Bcc", "Cc", "To", "From"] as const) {
    const value = sanitizeHeaderValue(protectedHeaders[name.toLowerCase() as "to" | "cc" | "bcc" | "from"] ?? "");
    if (value) lines.unshift(`${name}: ${value}`);
  }
  if (clean) {
    lines.unshift(`Subject: ${clean}`);
    lines.push(
      `--${boundary}`,
      'Content-Type: text/rfc822-headers; protected-headers="v1"',
      "Content-Disposition: inline",
      "",
      `Subject: ${clean}`,
      ""
    );
  }
  if (encodeBody) {
    // A signed part travels in the clear and must be 7-bit safe (RFC 3156
    // section 5): base64 keeps every byte the signature covers intact.
    lines.push(`--${boundary}`, `Content-Type: ${contentType}`, "Content-Transfer-Encoding: base64", "", ...wrapBase64(base64Utf8(body)), "");
  } else {
    lines.push(`--${boundary}`, `Content-Type: ${contentType}`, "", body, "");
  }
  for (const attachment of attachments) {
    const name = attachmentFilenameParams(attachment.name);
    lines.push(
      `--${boundary}`,
      `Content-Type: ${attachmentMediaType(attachment.mimeType)}${name.contentType}`,
      "Content-Transfer-Encoding: base64",
      `Content-Disposition: attachment${name.disposition}`,
      "",
      ...wrapBase64(attachment.dataBase64),
      ""
    );
  }
  lines.push(`--${boundary}--`, "");
  return lines.join("\r\n");
}

/** A syntactically valid media type, or the binary fallback the server uses. */
function attachmentMediaType(mimeType: string): string {
  const clean = sanitizeHeaderValue(mimeType).split(";")[0].trim().toLowerCase();
  return /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(clean) ? clean : "application/octet-stream";
}

/**
 * The name= and filename= parameter strings for one attachment.
 *
 * An ASCII-safe quoted value always goes out, because that is what every
 * reader understands; when the name has anything else, the RFC 2231 form
 * carries the real name alongside it, which is how Go's mime.FormatMediaType
 * and the clients this is tested against exchange non-ASCII filenames.
 */
function attachmentFilenameParams(rawName: string): { contentType: string; disposition: string } {
  const name = sanitizeHeaderValue(rawName) || "attachment";
  const ascii = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  const needsExtended = ascii !== name;
  const extended = needsExtended ? `; filename*=utf-8''${encodeRFC2231(name)}` : "";
  return {
    contentType: `; name="${ascii}"${needsExtended ? extended.replace("filename*", "name*") : ""}`,
    disposition: `; filename="${ascii}"${extended}`
  };
}

/** RFC 2231 percent-encoding: everything outside the attribute-char set. */
function encodeRFC2231(value: string): string {
  return Array.from(new TextEncoder().encode(value), (b) => {
    const c = String.fromCharCode(b);
    return /[A-Za-z0-9!#$&+\-.^_`|~]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }).join("");
}

/** RFC 2045 76-column lines, as mailmsg.writeWrappedBase64 emits them. */
function wrapBase64(encoded: string): string[] {
  const clean = encoded.replace(/\s+/g, "");
  const out: string[] = [];
  for (let i = 0; i < clean.length; i += 76) {
    out.push(clean.slice(i, i + 76));
  }
  return out;
}

async function readPublicKeys(engine: PgpEngine, armoredKeys: string[]) {
  const keys: string[] = [];
  for (const armored of armoredKeys) {
    const trimmed = armored?.trim();
    if (!trimmed) {
      continue;
    }
    try {
      await engine.inspect(trimmed);
      keys.push(trimmed);
    } catch {
      throw new Error("A recipient key could not be read. Refresh the recipients before sending.");
    }
  }
  return keys;
}

// RFC 3156 boundary. Fixed rather than random: it is only required to not
// occur in the body, and an ASCII-armored PGP block cannot contain it.
const PGP_MIME_BOUNDARY = "kypost-pgp-boundary";

/** Flattens CR/LF so a header value cannot inject extra headers. */
function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim();
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Wraps an armored PGP message as a complete RFC 5322 message with an RFC
 * 3156 multipart/encrypted body.
 *
 * This emits the full envelope — From, To, Cc, Subject, Date, MIME-Version —
 * not just the Content-Type. /api/mail/send-pgp relays these bytes verbatim,
 * so anything omitted here is simply absent from the delivered mail.
 *
 * The server's outbound scan accepts exactly the line written before the first
 * boundary. Exported for the fixture that holds both sides to it
 * (testdata/pgp-mime-web.eml).
 */
export function wrapAsPGPMime(envelope: MessageEnvelope, armoredMessage: string): string {
  const from = sanitizeHeaderValue(envelope.from);
  if (!from) {
    // The server binds every delivery's From to the account and refuses an
    // empty one; better to say so here than to emit an unparseable header.
    throw new Error("No sender address is known for this account yet. Reload and try again.");
  }
  const boundary = `${PGP_MIME_BOUNDARY}-${randomToken()}`;
  const headers = [
    `From: ${from}`,
    `To: ${envelope.to.map(sanitizeHeaderValue).filter(Boolean).join(", ")}`
  ];
  const cc = (envelope.cc ?? []).map(sanitizeHeaderValue).filter(Boolean);
  if (cc.length > 0) {
    headers.push(`Cc: ${cc.join(", ")}`);
  }
  // The real subject is inside the ciphertext as a protected header; this is
  // the placeholder the server-side path uses too.
  headers.push(`Subject: ${OUTER_PLACEHOLDER_SUBJECT}`);
  headers.push(`Date: ${(envelope.date ?? new Date()).toUTCString()}`);
  headers.push("MIME-Version: 1.0");
  headers.push(`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`);

  return [
    ...headers,
    "",
    "This is an OpenPGP/MIME encrypted message (RFC 3156).",
    `--${boundary}`,
    "Content-Type: application/pgp-encrypted",
    "Content-Description: PGP/MIME version identification",
    "",
    "Version: 1",
    "",
    `--${boundary}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    "Content-Description: OpenPGP encrypted message",
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    armoredMessage.trim(),
    "",
    `--${boundary}--`,
    ""
  ].join("\r\n");
}

/**
 * Wraps a signed part and its detached signature as a complete RFC 5322
 * message with an RFC 3156 multipart/signed body. Unlike the encrypted
 * wrapper the real Subject goes on the outside: nothing here is secret, only
 * attributable. The CRLF before each boundary belongs to the delimiter (RFC
 * 2046 5.1.1), so the signed part is reproduced byte for byte.
 */
function wrapAsSignedMime(envelope: MessageEnvelope, signedPart: string, armoredSignature: string, micalg: string): string {
  const from = sanitizeHeaderValue(envelope.from);
  if (!from) {
    throw new Error("No sender address is known for this account yet. Reload and try again.");
  }
  const boundary = `${PGP_MIME_BOUNDARY}-${randomToken()}`;
  const headers = [
    `From: ${namedAddress(from, envelope.fromName)}`,
    `To: ${envelope.to.map(sanitizeHeaderValue).filter(Boolean).join(", ")}`
  ];
  const cc = (envelope.cc ?? []).map(sanitizeHeaderValue).filter(Boolean);
  if (cc.length > 0) {
    headers.push(`Cc: ${cc.join(", ")}`);
  }
  headers.push(`Subject: ${encodeHeaderWord(sanitizeHeaderValue(envelope.subject))}`);
  headers.push(`Date: ${(envelope.date ?? new Date()).toUTCString()}`);
  headers.push("MIME-Version: 1.0");
  headers.push(`Content-Type: multipart/signed; micalg="${micalg}"; protocol="application/pgp-signature"; boundary="${boundary}"`);

  return [
    ...headers,
    "",
    "This is an OpenPGP/MIME signed message (RFC 4880 and 3156).",
    `--${boundary}`,
    signedPart,
    `--${boundary}`,
    'Content-Type: application/pgp-signature; name="signature.asc"',
    "Content-Description: OpenPGP digital signature",
    'Content-Disposition: attachment; filename="signature.asc"',
    "",
    armoredSignature.trim(),
    "",
    `--${boundary}--`,
    ""
  ].join("\r\n");
}

const quotedName = (name: string) => `"${name.replace(/["\\]/g, "\\$&")}"`;

/** The From inside an encrypted message: only when there is a name to protect, and as it is, like the subject beside it. */
function protectedFrom(envelope: MessageEnvelope): string | undefined {
  const name = sanitizeHeaderValue(envelope.fromName ?? "");
  return name ? `${quotedName(name)} <${envelope.from}>` : undefined;
}

/**
 * `"Name" <address>`, or the bare address without a name. A non-ASCII name
 * goes as RFC 2047 words of at most 75 characters, one per folded line and
 * split between characters; readers (Go's net/mail among them) join adjacent
 * words without a space, so the server reads back exactly the name it holds.
 */
export function namedAddress(address: string, name?: string): string {
  const clean = sanitizeHeaderValue(name ?? "");
  if (!clean) return address;
  if (/^[\x20-\x7e]*$/.test(clean)) return `${quotedName(clean)} <${address}>`;
  const words: string[] = [];
  let word = "";
  for (const ch of clean) {
    // 45 bytes is 60 base64 characters, 72 with the =?UTF-8?B?...?= frame.
    if (word && new TextEncoder().encode(word + ch).length > 45) {
      words.push(word);
      word = "";
    }
    word += ch;
  }
  words.push(word);
  return `${words.map((w) => `=?UTF-8?B?${base64Utf8(w)}?=`).join("\r\n ")} <${address}>`;
}

/** An RFC 2047 encoded word when the value is not plain ASCII, else as is. */
function encodeHeaderWord(value: string): string {
  return /^[\x20-\x7e]*$/.test(value) ? value : `=?UTF-8?B?${base64Utf8(value)}?=`;
}

/** UTF-8 text as standard base64. */
function base64Utf8(text: string): string {
  let binary = "";
  for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Pulls the armored PGP block out of whatever the server passed through —
 * either a bare armored message or a full multipart/encrypted body.
 */
export function extractArmoredMessage(payload: string): string {
  const begin = payload.indexOf("-----BEGIN PGP MESSAGE-----");
  const endMarker = "-----END PGP MESSAGE-----";
  const end = payload.indexOf(endMarker);
  if (begin === -1 || end === -1) {
    return payload.trim();
  }
  return payload.slice(begin, end + endMarker.length);
}

async function activeKeyForVersion(version: number): Promise<string> {
  const ring = await parseKeyring(requireUnlockedKeyMaterial());
  const key = ring.activeKeys.find(key => key.info.version === version);
  if (!key) throw new Error(`No active v${version} certificate. Restore the complete current keyring.`);
  return key.armored;
}

/** Prefer v4 for sign-only outside interoperability, but preserve v6-only identities. */
async function signOnlyKey(): Promise<string> {
  const ring = await parseKeyring(requireUnlockedKeyMaterial());
  const v4 = ring.activeKeys.find(key => key.info.version === 4);
  if (v4) return v4.armored;
  const fallback = ring.activeKeys[0];
  if (fallback) return fallback.armored;
  throw new Error("No active signing certificate. Restore the complete current keyring.");
}

async function selfEncryptionKey(): Promise<string> {
  const raw = requireUnlockedKeyMaterial();
  const ring = await parseKeyring(raw);
  if (ring.kind === "legacy") return ring.activeKey.armored;
  const { getPGPBootstrap } = await import("../api/pgp");
  const snapshot = await getPGPBootstrap();
  const { validateKeyringSnapshot } = await import("./pgpKeyring");
  await validateKeyringSnapshot(raw, { ...snapshot, keyring: snapshot.keyring });
  if (snapshot.v6Ready === true) return activeKeyForVersion(6);
  const v4 = ring.activeKeys.find(key => key.info.version === 4);
  if (v4) return v4.armored;
  const v6 = ring.activeKeys.find(key => key.info.version === 6);
  if (v6) return v6.armored;
  return activeKeyForVersion(4);
}

export type EncryptionGroup = { recipients: string[]; publicKeys: string[]; quantumSafe?: boolean };

/** Partition by actual certificate version and PQ encryption material, never a server hint. */
export async function splitEncryptionGroups(groups: EncryptionGroup[]): Promise<EncryptionGroup[]> {
  const engine = await pgpEngine();
  const out: EncryptionGroup[] = [];
  for (const group of groups) {
    if (group.recipients.length !== group.publicKeys.length) throw new Error("Every recipient needs exactly one key.");
    const buckets = new Map<string, EncryptionGroup>();
    for (const [index, recipient] of group.recipients.entries()) {
      const key = group.publicKeys[index];
      const info = await engine.inspect(key);
      if (info.count !== 1 || info.isPrivate || (info.version !== 4 && info.version !== 6)) throw new Error("Invalid recipient certificate.");
      const bucket = `${info.version}:${info.encryptionAlgorithm === 35 ? "pq" : "classical"}`;
      let target = buckets.get(bucket);
      if (!target) { target = { recipients: [], publicKeys: [], quantumSafe: info.encryptionAlgorithm === 35 }; buckets.set(bucket, target); }
      target.recipients.push(recipient);
      target.publicKeys.push(key);
    }
    out.push(...buckets.values());
  }
  return out;
}

/** Send admission must describe the actual unlocked material, never a newer bootstrap. */
export async function unlockedMaterialGeneration(): Promise<number | undefined> {
  const ring = await parseKeyring(requireUnlockedKeyMaterial());
  return ring.kind === "keyring" ? ring.metadata.materialGeneration : undefined;
}
