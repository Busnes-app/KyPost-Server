// Device enrollment: deriving and verifying the short authentication string,
// and sealing the private key to a paired device.
//
// THE SECURITY OF THIS WHOLE FEATURE IS ONE COMPARISON.
//
// The server stores and serves the device's public key, so the server is the
// party that can substitute its own — and then open anything sealed to it. The
// device derives the code from the key in its own keystore, which the server
// cannot influence; the browser derives it from the key the server handed over.
// If they differ, the server substituted. The browser must refuse to seal.
//
// The check gates the seal and never merely reports on it. Verifying on the
// device instead would be too late: by the time the phone finds it cannot open
// the envelope, the browser has already sealed to the attacker's key.
//
// Do NOT model this on backend/internal/mfa/number_match.go. That verifies on
// the server because only the server knows the right answer, which is correct
// there and exactly inverted here — in enrollment the server is the adversary,
// so a server-side check would be decoration.
//
// Every constant and layout below is normative and shared with the Android and
// Qt clients. See the NORMATIVE sections of
// docs/DEVICE_ENROLLMENT.md. Changing any of
// it is a wire-format break and must move the version tag with it.

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { validateKeyringSnapshot } from "./pgpKeyring";
import { engineModule } from "./pgpEngine";

/** Seconds per code bucket. Matches GET /api/pgp/qr/token's TTL deliberately. */
export const CODE_BUCKET_SECONDS = 120;

/** Crockford base32 — excludes the character pairs people transcribe wrongly. */
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// Fourteen characters at five bits each -- 70 bits.
//
// This was 10 (50 bits), and 50 is not enough. The comparison has NO COMMITMENT
// STEP: nothing the browser contributes enters the preimage, so every input is
// fixed, public or attacker-chosen and the search is entirely OFFLINE -- a work
// factor, not a per-attempt probability. An adversary who can write the device
// table (explicitly in this design's threat model: "a compromised database")
// grinds a key, or the deviceId, whose code collides with the honest device's at
// a chosen FUTURE bucket, then waits for it to arrive. That is ~2^50 SHA-256
// compressions: roughly 14 GPU-hours and a few dollars per 120-second window.
//
// The original argument -- "2^47 in 120 seconds, short of 2^50 with margin" --
// assumed an online bound. Refusing future buckets (which acceptBucket below
// does) does not prevent precomputing INTO one. 70 bits puts the same search at
// ~2^70, about a million GPU-years per window.
//
// The principled fix is a commitment, not length: Matrix's SAS is SHORTER than
// even the old code at 36-39 bits and is sound, because m.key.verification.accept
// carries a required hash commitment to the peer's ephemeral key, so the attacker
// gets exactly one online guess. That needs a browser-to-device channel this
// protocol does not have. Tracked as decision 8 in the 2c crypto-core spec.
const CODE_LENGTH = 14;
const CODE_BITS = CODE_LENGTH * 5; // 70

// v1 -> v2 (2026-08-05): the AAD stopped being pipe-delimited concatenation and
// became length-prefixed. See buildEnvelopeAad.
const envelopeDomain = (version: EnvelopeVersion) => `kypost-device-envelope/v${version}`;
const RAW_KEY_BYTES = 65; // 0x04 || X(32) || Y(32)

/**
 * v4 carries one armored key, v5 the complete ring (P-256 HPKE). v6 upgrades
 * either payload to X-Wing HPKE, with its own binding domain and SAS v2.
 * The custom ECDH+HKDF+GCM v2/v3 formats are retired: never sealed here, and
 * the server refuses them for new deliveries (docs/DEVICE_ENROLLMENT.md).
 */
export type HpkeDeviceEnvelope = ({
  v: 4 | 5;
  alg: "HPKE-Base-P256-SHA256-A256GCM";
} | {
  v: 6;
  alg: "HPKE-Base-XWing-SHA256-A256GCM";
}) & { enc: string; ct: string };

type EnvelopeVersion = 4 | 5 | 6;

/**
 * Prefer v6 X-Wing when advertised; otherwise v5 (the complete ring) for a
 * converted account, v4 (the single key) for a legacy one. Null when the device does not
 * advertise it; there is no v2/v3 fallback, the device's app must be updated.
 */
export function deviceEnvelopeVersion(converted: boolean, advertised: readonly number[]): EnvelopeVersion | null {
  if (advertised.includes(6)) return 6;
  const version = converted ? 5 : 4;
  return advertised.includes(version) ? version : null;
}

// The ArrayBuffer type argument is load-bearing, not decoration: TypeScript 7
// defaults a bare Uint8Array to ArrayBufferLike, which WebCrypto's BufferSource
// rejects because it admits SharedArrayBuffer. Dropping it fails the build.
function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

// The Go runtime and caller can have different realm constructors. Validate
// bridge byte views without instanceof, and refuse shared backing memory.
function isBridgeBytes(value: unknown): value is Uint8Array<ArrayBuffer> {
  return ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === "[object Uint8Array]" &&
    Object.prototype.toString.call(value.buffer) === "[object ArrayBuffer]";
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/**
 * Decodes and shape-checks the device's published public key.
 *
 * The server validates X-Wing publication; legacy P-256 keys were stored
 * opaquely. Rejecting the wrong shape here keeps a malformed
 * value from reaching the hash as bytes that happen to differ from what the
 * device hashed.
 */
function decodeRawKey(publicKeyB64: string): Uint8Array<ArrayBuffer> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = base64ToBytes(publicKeyB64);
  } catch {
    throw new Error("device public key is not valid base64");
  }
  if (raw.length === 1216) return raw;
  if (raw.length !== RAW_KEY_BYTES) {
    throw new Error(`device public key must be ${RAW_KEY_BYTES} or 1216 bytes, got ${raw.length}`);
  }
  if (raw[0] !== 0x04) {
    throw new Error("device public key is not an uncompressed SEC1 point");
  }
  return raw;
}

/** The 120-second bucket containing a unix timestamp. */
export function bucketFor(unixSeconds: number): number {
  return Math.floor(unixSeconds / CODE_BUCKET_SECONDS);
}

function uint16BE(n: number): Uint8Array {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

/**
 * uint64 big-endian. Built through BigInt because a bucket is comfortably
 * inside Number's safe range today but the field is eight bytes on the wire,
 * and doing it with bit shifts would silently truncate above 2^31.
 */
function uint64BE(n: number): Uint8Array {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Derives the fourteen-character code for a key, device and bucket.
 *
 * Hashes the raw key bytes (SAS v2 domain/length for X-Wing), not base64 text: hashing the transport
 * encoding would make padding or alphabet drift between implementations a
 * silent mismatch that presents to the user as a hostile server.
 *
 * Legacy P-256 keeps its original preimage. X-Wing uses a distinct SAS v2
 * domain and a u16-prefixed full key, followed by the same ID and bucket.
 */
export async function deriveEnrollmentCode(
  publicKeyB64: string,
  deviceId: string,
  bucket: number,
): Promise<string> {
  const raw = decodeRawKey(publicKeyB64);
  const id = new TextEncoder().encode(deviceId);

  if (!id.length || id.length > 0xffff || !Number.isSafeInteger(bucket) || bucket < 0) {
    throw new Error("Invalid enrollment device ID or bucket");
  }
  // SAS v2 domain and key length are present only for X-Wing. Legacy SAS is unchanged.
  const prefix = raw.length === 1216 ? new TextEncoder().encode("kypost-device-sas/v2") : new Uint8Array();
  const keyLength = raw.length === 1216 ? uint16BE(raw.length) : new Uint8Array();
  const preimage = new Uint8Array(prefix.length + keyLength.length + raw.length + 2 + id.length + 8);
  preimage.set(prefix);
  preimage.set(keyLength, prefix.length);
  let off = prefix.length + keyLength.length;
  preimage.set(raw, off);
  off += raw.length;
  preimage.set(uint16BE(id.length), off);
  off += 2;
  preimage.set(id, off);
  off += id.length;
  preimage.set(uint64BE(bucket), off);

  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", preimage));

  // First 70 bits, most-significant first, five bits per character.
  let out = "";
  for (let i = 0; i < CODE_BITS; i += 5) {
    let v = 0;
    for (let b = 0; b < 5; b += 1) {
      const bit = i + b;
      const byte = digest[bit >>> 3];
      v = (v << 1) | ((byte >>> (7 - (bit & 7))) & 1);
    }
    out += CROCKFORD[v];
  }
  return out;
}

/**
 * Applies Crockford's decode rules so a user's transcription compares equal:
 * uppercase, strip separators, I/L are 1 and O is 0.
 */
export function normalizeEnrollmentCode(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/[IL]/g, "1")
    .replace(/O/g, "0");
}

/**
 * Group sizes for the displayed code: `5R9K-6FW-A18A-8YP`, not `5R9K6FW-A18A8YP`.
 *
 * At 14 characters, two groups of seven are long runs that are easy to lose your place in. Four
 * groups of at most four is the pattern people already read off bank cards, and short runs make an
 * omitted character visible as a wrong-length group rather than a silently mistyped one. The code
 * is transcribed across two devices, so that is the failure this prevents.
 *
 * The Android client groups identically -- see `EnrollmentCodeFormat.kt` in kypost-android. The two
 * must move together: a display disagreement between the two screens showing the same code reads to
 * the user as the codes not matching, which is this feature's one alarm.
 */
const CODE_GROUPS = [4, 3, 4, 3];

export function formatEnrollmentCode(code: string): string {
  const parts: string[] = [];
  let index = 0;
  for (const size of CODE_GROUPS) {
    if (index >= code.length) break;
    parts.push(code.slice(index, index + size));
    index += size;
  }
  // Anything past the last group is appended rather than dropped. A hardcoded slice is how this
  // function silently truncated the code when CODE_LENGTH grew from 10 to 14 -- and because the
  // short code is a prefix of the long one, the truncated form looked entirely plausible.
  if (index < code.length) parts.push(code.slice(index));
  return parts.join("-");
}

/**
 * Constant-time-ish comparison of two already-normalised codes.
 *
 * Seventy bits typed by a human is not a timing-attack target in any practical
 * sense, but an early-return compare on a security decision is the kind of
 * thing that gets copied into somewhere it does matter.
 */
function codesEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Whether the typed code matches what the device would have displayed.
 *
 * Accepts the current bucket and the immediately preceding one — the phone may
 * have rendered just before a boundary the browser has already crossed — and
 * never a future one, because accepting a window that has not started lets an
 * attacker precompute into it.
 *
 * Returns false rather than throwing on malformed input: a mismatch and a typo
 * are the same answer to the caller, which is "do not seal".
 */
export async function verifyEnrollmentCode(
  publicKeyB64: string,
  deviceId: string,
  typed: string,
  nowUnixSeconds: number = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  const candidate = normalizeEnrollmentCode(typed);
  if (candidate.length !== CODE_LENGTH) return false;
  for (const ch of candidate) {
    if (!CROCKFORD.includes(ch)) return false;
  }

  const current = bucketFor(nowUnixSeconds);
  for (const bucket of [current, current - 1]) {
    let expected: string;
    try {
      expected = await deriveEnrollmentCode(publicKeyB64, deviceId, bucket);
    } catch {
      return false;
    }
    if (codesEqual(expected, candidate)) return true;
  }
  return false;
}

/**
 * The envelope binding (the HPKE `info`), as LENGTH-PREFIXED fields.
 *
 *   info || uint16BE(len(deviceId)) || deviceId || uint16BE(len(fp)) || fp
 *
 * It used to be `info|deviceId|fingerprint`, which is ambiguous: an envelope
 * sealed under (deviceId "dev|BADC0FFEE", fp "0123...") produces byte-identical
 * AAD to one sealed under (deviceId "dev", fp "BADC0FFEE|0123..."), and each
 * opens under the other. Not exploitable as it stood -- cross-device replay
 * already fails at the KEM, whose context includes the device's public key, and two
 * fixed-length hex fingerprints cannot collide across the boundary -- but Matrix
 * moved to a structured transcript precisely because this class produced real
 * key-binding CVEs. Length prefixing removes the class instead of re-arguing
 * reachability every time a field's charset changes.
 *
 * The fingerprint is normalised here (uppercase, whitespace stripped) because the
 * clients' natural fingerprint producers emit it space-grouped, and an info that
 * cannot authenticate surfaces to the user as a substituted-key alarm.
 */
export function buildEnvelopeAad(deviceId: string, pgpFingerprint: string): Uint8Array<ArrayBuffer> {
  return envelopeAad(deviceId, pgpFingerprint, 4);
}

function envelopeAad(deviceId: string, pgpFingerprint: string, version: EnvelopeVersion): Uint8Array<ArrayBuffer> {
  const enc = new TextEncoder();
  const info = enc.encode(envelopeDomain(version));
  const id = enc.encode(deviceId);
  const fp = enc.encode(pgpFingerprint.toUpperCase().replace(/\s/g, ""));
  if (id.length > 0xffff || fp.length > 0xffff) {
    throw new Error("AAD field too long to length-prefix");
  }
  const out = new Uint8Array(info.length + 2 + id.length + 2 + fp.length);
  let o = 0;
  out.set(info, o);
  o += info.length;
  out[o++] = (id.length >> 8) & 0xff;
  out[o++] = id.length & 0xff;
  out.set(id, o);
  o += id.length;
  out[o++] = (fp.length >> 8) & 0xff;
  out[o++] = fp.length & 0xff;
  out.set(fp, o);
  return out;
}

/**
 * Seals the armored private key to a device.
 *
 * CALLERS MUST HAVE VERIFIED THE CODE FIRST. This function cannot check that
 * for itself — it is handed a key and told to seal — which is exactly why the
 * comparison belongs at the call site and gates reaching here at all.
 *
 * The HPKE info binds the device id and the identity fingerprint, so an envelope
 * minted for one device cannot be replayed at another, and one that outlives an
 * identity rotation fails authentication instead of decrypting into a key the
 * account no longer advertises.
 */
export async function sealEnvelopeForDevice(
  publicKeyB64: string,
  deviceId: string,
  pgpFingerprint: string,
  armoredPrivateKey: string,
  version: 4 | 6 = base64ToBytes(publicKeyB64).length === 1216 ? 6 : 4,
): Promise<HpkeDeviceEnvelope> {
  return sealHpkePayload(publicKeyB64, deviceId, pgpFingerprint, armoredPrivateKey, version);
}

/** Complete-ring preparation only: no upload or capability negotiation. Never deliver this through v4. */
export async function sealKeyringForDevice({ publicKeyB64, deviceId, typedCode, raw, snapshot, version = base64ToBytes(publicKeyB64).length === 1216 ? 6 : 5 }: {
  publicKeyB64: string;
  deviceId: string;
  typedCode: string;
  raw: string;
  snapshot: Parameters<typeof validateKeyringSnapshot>[1];
  version?: 5 | 6;
}): Promise<HpkeDeviceEnvelope> {
  const ring = await validateKeyringSnapshot(raw, snapshot);
  const fingerprint = ring.activeKey.info.fingerprint;
  if (!deviceId || new TextEncoder().encode(deviceId).length > 0xffff) {
    throw new Error("Invalid enrollment device ID. Pair the device again.");
  }
  // Compare after parsing, immediately before sealing to the same key and ID.
  if (!await verifyEnrollmentCode(publicKeyB64, deviceId, typedCode)) {
    throw new Error("Device verification code does not match. Check the code on the device.");
  }
  const envelope = await sealHpkePayload(publicKeyB64, deviceId, fingerprint, raw, version);
  if (new TextEncoder().encode(JSON.stringify(envelope)).length > 512 << 10) {
    throw new Error("The complete device envelope exceeds 512 KiB. No key was delivered.");
  }
  return envelope;
}

// RFC 9180 mode_base, suite 0x0010/0x0001/0x0002; info is the length-prefixed
// binding above and the HPKE aad is empty. The opener rebuilds info from its own ID.
async function sealHpkePayload(
  publicKeyB64: string, deviceId: string, pgpFingerprint: string, plaintext: string, version: EnvelopeVersion,
): Promise<HpkeDeviceEnvelope> {
  const rawKey = decodeRawKey(publicKeyB64);
  if (version === 6) {
    if (rawKey.length !== 1216) throw new Error("v6 requires an X-Wing device key");
    const bridge = await (await engineModule()).loadBridge();
    const payload = new TextEncoder().encode(plaintext);
    let out;
    try { out = bridge.xwingSeal({ publicKey: rawKey, info: envelopeAad(deviceId, pgpFingerprint, version), plaintext: payload }); }
    finally { payload.fill(0); }
    if (out.error) throw new Error(out.error);
    if (!isBridgeBytes(out.enc) || !isBridgeBytes(out.ct)) throw new Error("Invalid X-Wing bridge response");
    return { v: 6, alg: "HPKE-Base-XWing-SHA256-A256GCM", enc: bytesToBase64(out.enc), ct: bytesToBase64(out.ct) };
  }
  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const recipientPublicKey = await suite.kem.deserializePublicKey(rawKey);
  const { enc, ct } = await suite.seal(
    { recipientPublicKey, info: envelopeAad(deviceId, pgpFingerprint, version) },
    new TextEncoder().encode(plaintext),
  );
  return {
    v: version,
    alg: "HPKE-Base-P256-SHA256-A256GCM",
    enc: bytesToBase64(new Uint8Array(enc)),
    ct: bytesToBase64(new Uint8Array(ct)),
  };
}

/**
 * How many buckets back the diagnostic looks: 15, or 30 minutes.
 *
 * Long enough to cover a user who started the ceremony and walked away, short
 * enough that the walk stays cheap. This bound is NOT a security parameter —
 * widening it cannot make anything sealable, because nothing downstream of this
 * function seals. See explainEnrollmentFailure.
 */
const DIAGNOSTIC_BUCKETS = 15;

export type EnrollmentFailure = "malformed" | "expired" | "mismatch";

/**
 * Why verifyEnrollmentCode said no — for CHOOSING ERROR COPY, never for deciding.
 *
 * The gate cannot distinguish a stale code from a substituted key: both are
 * simply `false`. But they mean opposite things to the person typing. One says
 * the code timed out and the phone should mint another; the other says the key
 * this server handed over is not the key on that phone. Showing the second
 * message for the first cause teaches users to ignore the only alarm this
 * feature has.
 *
 * CALL THIS ONLY AFTER verifyEnrollmentCode HAS ALREADY REFUSED. It is
 * deliberately a separate function rather than a richer return type on the
 * gate: the gate still accepts the current and previous bucket and nothing
 * else, so no conclusion reached here can widen what gets sealed. A single
 * function that both decided and explained would be one careless edit away from
 * accepting what it was only ever meant to describe.
 */
export async function explainEnrollmentFailure(
  publicKeyB64: string,
  deviceId: string,
  typed: string,
  nowUnixSeconds: number = Math.floor(Date.now() / 1000),
): Promise<EnrollmentFailure> {
  const candidate = normalizeEnrollmentCode(typed);
  if (candidate.length !== CODE_LENGTH) return "malformed";
  for (const ch of candidate) {
    if (!CROCKFORD.includes(ch)) return "malformed";
  }

  // Starts at current-2: the gate already tried the current and previous
  // buckets, so reaching here means neither matched.
  const current = bucketFor(nowUnixSeconds);
  for (let back = 2; back <= DIAGNOSTIC_BUCKETS; back += 1) {
    let expected: string;
    try {
      expected = await deriveEnrollmentCode(publicKeyB64, deviceId, current - back);
    } catch {
      // A key that will not decode cannot have produced this code honestly.
      return "mismatch";
    }
    if (codesEqual(expected, candidate)) return "expired";
  }
  return "mismatch";
}

/** Open using the version and binding from the verified delivery, never envelope-supplied context.
 * privateKey is the 32-byte X-Wing seed for v6 or the raw P-256 scalar for v4/v5.
 * Callers own this memory; nothing is persisted here.
 */
export async function openDeviceEnvelope({ envelope, version, privateKey, deviceId, fingerprint }: {
  envelope: unknown; version: EnvelopeVersion; privateKey: Uint8Array<ArrayBuffer>; deviceId: string; fingerprint: string;
}): Promise<string> {
  if (typeof envelope !== "object" || envelope === null || Object.keys(envelope).length !== 4 ||
      !("v" in envelope) || envelope.v !== version || !("alg" in envelope) ||
      envelope.alg !== (version === 6 ? "HPKE-Base-XWing-SHA256-A256GCM" : "HPKE-Base-P256-SHA256-A256GCM") ||
      !("enc" in envelope) || typeof envelope.enc !== "string" || !("ct" in envelope) || typeof envelope.ct !== "string") {
    throw new Error("Invalid device envelope framing");
  }
  const enc = base64ToBytes(envelope.enc), ct = base64ToBytes(envelope.ct);
  if (bytesToBase64(enc) !== envelope.enc || bytesToBase64(ct) !== envelope.ct || ct.length < 16 ||
      enc.length !== (version === 6 ? 1120 : 65) || (version !== 6 && enc[0] !== 4)) {
    throw new Error("Invalid device envelope framing");
  }
  const info = envelopeAad(deviceId, fingerprint, version);
  if (version === 6) {
    const bridge = await (await engineModule()).loadBridge();
    const out = bridge.xwingOpen({ seed: privateKey, enc, ct, info });
    if (out.error) throw new Error(out.error);
    if (!isBridgeBytes(out.plaintext)) throw new Error("Invalid X-Wing bridge response");
    try { return new TextDecoder("utf-8", { fatal: true }).decode(out.plaintext); }
    finally { out.plaintext.fill(0); }
  }
  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const recipientKey = await suite.kem.deserializePrivateKey(privateKey);
  const plaintext = new Uint8Array(await suite.open({ recipientKey, enc, info }, ct));
  try { return new TextDecoder("utf-8", { fatal: true }).decode(plaintext); }
  finally { plaintext.fill(0); }
}
