// Complete sealed vault plaintext validation. Recovery inspection must never
// install a ring as a committed account update.
import { pgpEngine, type KeyInfo } from "./pgpEngine";

const MAX_KEYRING_BYTES = 512 << 10;
const MAX_KEYS = 16;
const MAX_FINGERPRINTS = 256;

export type KeyringMetadata = {
  version: 1 | 2;
  materialGeneration: number;
  primaryFingerprints: string[];
  keyFingerprints: string[];
  /** Fingerprint of the member whose secret new hidden addresses' keys are calculated from. */
  addressSecret?: string;
};

/** One ring member: its armor exactly as stored, and what the engine read from it. */
export type RingKey = { armored: string; info: KeyInfo; revocationCertificate?: string };

/**
 * `keys` are the ones mail is encrypted to, signed and opened with. The members in
 * `addressSecrets` are none of these: they only calculate the keys of hidden addresses
 * (lib/addressKeys.ts). They stand apart so that no reader of `keys` has to leave them out, and
 * so that a writer, who must keep them, sees them.
 */
export type ParsedKeyring = {
  activeKey: RingKey;
  activeKeys: RingKey[];
  keys: RingKey[];
  addressSecrets: RingKey[];
} & ({ kind: "legacy" } | { kind: "keyring"; metadata: KeyringMetadata });

function invalid(): never {
  throw new Error("The PGP keyring is invalid or unsupported. Restore a complete supported backup.");
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function readSingleKey(armor: string): Promise<RingKey> {
  // OpenPGP armor readers may stop at the first block. Reject trailing blocks
  // rather than silently discarding a second historical key.
  const trimmed = armor.trim();
  if (!trimmed.startsWith("-----BEGIN PGP PRIVATE KEY BLOCK-----") ||
      !trimmed.endsWith("-----END PGP PRIVATE KEY BLOCK-----") ||
      trimmed.split("-----BEGIN PGP ").length !== 2) invalid();
  const info = await (await pgpEngine()).inspect(trimmed);
  // One key per block, and every secret packet decrypted: a ring must not
  // silently accept a still-passphrase-protected historical subkey.
  if (info.count !== 1 || !info.isPrivate || info.locked) invalid();
  return { armored: armor, info };
}

/** Validate the complete payload before exposing any member to a decrypt call. */
export async function parseKeyring(raw: string): Promise<ParsedKeyring> {
  try {
    if (!raw.trimStart().startsWith("{")) {
      // Preserve the existing armor reader: legacy exports may carry preambles,
      // large certification/UID sets or a GNU dummy primary with live subkeys.
      const info = await (await pgpEngine()).inspect(raw);
      if (!info.isPrivate || info.addressSecret) invalid();
      const activeKey = { armored: raw, info };
      return { kind: "legacy", activeKey, activeKeys: [activeKey], keys: [activeKey], addressSecrets: [] };
    }
    if (raw.length > MAX_KEYRING_BYTES || new TextEncoder().encode(raw).length > MAX_KEYRING_BYTES) invalid();
    const value: unknown = JSON.parse(raw);
    if (!record(value) || (value.format !== "kypost-pgp-keyring-v1" && value.format !== "kypost-pgp-keyring-v2") ||
        typeof value.materialGeneration !== "number" || !Number.isSafeInteger(value.materialGeneration) || value.materialGeneration < 1 ||
        !Array.isArray(value.keyFingerprints) || value.keyFingerprints.length < 1 || value.keyFingerprints.length > MAX_FINGERPRINTS || !value.keyFingerprints.every((item: unknown) => typeof item === "string") ||
        !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > MAX_KEYS) invalid();

    const keys: RingKey[] = [];
    const addressSecrets: RingKey[] = [];
    const primaryFingerprints = new Set<string>();
    for (const entry of value.keys) {
      if (!record(entry) || typeof entry.fingerprint !== "string" || typeof entry.privateKey !== "string" ||
          (entry.revocationCertificate !== undefined && typeof entry.revocationCertificate !== "string")) invalid();
      const key = await readSingleKey(entry.privateKey);
      const fingerprint = key.info.fingerprint;
      if (entry.fingerprint.toUpperCase() !== fingerprint || primaryFingerprints.has(fingerprint)) invalid();
      primaryFingerprints.add(fingerprint);
      (key.info.addressSecret ? addressSecrets : keys).push({ ...key, ...(typeof entry.revocationCertificate === "string" ? { revocationCertificate: entry.revocationCertificate } : {}) });
    }
    const inventory = [...keys, ...addressSecrets].flatMap(key => key.info.fingerprints);
    const declared = value.keyFingerprints.map((fingerprint: string) => fingerprint.toUpperCase());
    if (inventory.length > MAX_FINGERPRINTS || new Set(inventory).size !== inventory.length || new Set(declared).size !== declared.length ||
        inventory.length !== declared.length || !inventory.every(fingerprint => declared.includes(fingerprint))) invalid();
    const activeKeys: RingKey[] = [];
    if (value.format === "kypost-pgp-keyring-v1") {
      if (typeof value.activeFingerprint !== "string") invalid();
      const fingerprint = value.activeFingerprint.toUpperCase();
      const key = keys.find(key => key.info.fingerprint === fingerprint);
      if (!key) invalid();
      activeKeys.push(key);
    } else {
      if (!record(value.active) || "activeFingerprint" in value ||
          Object.keys(value.active).some(version => version !== "v4" && version !== "v6")) invalid();
      for (const [slot, version] of [["v4", 4], ["v6", 6]] as const) {
        const fingerprint = value.active[slot];
        if (fingerprint === undefined) continue;
        if (typeof fingerprint !== "string" || !new RegExp(`^[a-f0-9]{${version === 4 ? 40 : 64}}$`, "i").test(fingerprint)) invalid();
        const key = keys.find(key => key.info.fingerprint === fingerprint.toUpperCase());
        if (!key || key.info.version !== version) invalid();
        activeKeys.push(key);
      }
    }
    // The public identity stays v4; P4 selects a certificate per delivery.
    // Legacy single-key writers still refuse rings.
    const activeKey = activeKeys[0];
    if (!activeKey) invalid();
    const metadata: KeyringMetadata = { version: value.format === "kypost-pgp-keyring-v1" ? 1 : 2, materialGeneration: value.materialGeneration,
      primaryFingerprints: [...primaryFingerprints].sort(), keyFingerprints: inventory.slice().sort() };
    return { kind: "keyring", activeKey, activeKeys, keys, addressSecrets, metadata };
  } catch {
    // Parser errors can contain hostile input; never surface key material.
    return invalid();
  }
}

/** Treat server/file metadata as untrusted until all bounds and inventories hold. */
export function parseKeyringMetadata(value: unknown): KeyringMetadata {
  if (!record(value) || (value.version !== 1 && value.version !== 2) || typeof value.materialGeneration !== "number" ||
      !Number.isSafeInteger(value.materialGeneration) || value.materialGeneration < 1) invalid();
  function inventory(value: unknown, limit: number): string[] {
    if (!Array.isArray(value) || value.length < 1 || value.length > limit ||
        !value.every((item: unknown): item is string => typeof item === "string" && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(item))) invalid();
    const normalized = value.map(item => item.toUpperCase()).sort();
    if (new Set(normalized).size !== normalized.length) invalid();
    return normalized;
  }
  const primaryFingerprints = inventory(value.primaryFingerprints, MAX_KEYS);
  const keyFingerprints = inventory(value.keyFingerprints, MAX_FINGERPRINTS);
  if (!primaryFingerprints.every(fingerprint => keyFingerprints.includes(fingerprint))) invalid();
  const metadata: KeyringMetadata = { version: value.version, materialGeneration: value.materialGeneration, primaryFingerprints, keyFingerprints };
  if (value.addressSecret === undefined) return metadata;
  if (typeof value.addressSecret !== "string" || !/^[a-f0-9]{64}$/i.test(value.addressSecret) ||
      !primaryFingerprints.includes(value.addressSecret.toUpperCase())) invalid();
  return { ...metadata, addressSecret: value.addressSecret.toUpperCase() };
}

// The public packet multiset: User ID order may differ between the stored
// public key and the ring, so compare packets, not the serialization.
function packetSet(info: KeyInfo): string {
  return JSON.stringify(info.packets.map(p => Array.from(p, b => b.toString(16).padStart(2, "0")).join("")).sort());
}

/** Matches every member and current public packet; matching an active key alone is insufficient. */
export async function validateKeyringSnapshot(raw: string, snapshot: {
  fingerprint: string; publicKey: string; publicKeyV6?: string; keyring: unknown;
}) {
  const ring = await parseKeyring(raw);
  if (ring.kind !== "keyring") invalid();
  // The ring can't say which secret is in use, so that part is checked against the member itself.
  const { addressSecret, ...metadata } = parseKeyringMetadata(snapshot.keyring);
  const activeKey = typeof snapshot.fingerprint === "string"
    ? ring.activeKeys.find(key => key.info.fingerprint === snapshot.fingerprint.toUpperCase()) : undefined;
  if (JSON.stringify(metadata) !== JSON.stringify(ring.metadata) || !activeKey ||
      (addressSecret !== undefined && !ring.addressSecrets.some(key => key.info.fingerprint === addressSecret))) {
    throw new Error("This backup does not contain the current complete keyring. Older backups cannot recover newer keys; keep this copy for a future merge into an unlocked current ring.");
  }
  try {
    if (typeof snapshot.publicKey !== "string" || new TextEncoder().encode(snapshot.publicKey).length > MAX_KEYRING_BYTES) invalid();
    // Both sides are serialized by the same engine, so every User ID,
    // signature and revocation packet must be present in both.
    const key = await (await pgpEngine()).inspect(snapshot.publicKey);
    if (key.count !== 1 || key.isPrivate || packetSet(key) !== packetSet(activeKey.info)) invalid();
    if (snapshot.publicKeyV6) {
      const v6 = ring.activeKeys.find(key => key.info.version === 6);
      const info = await (await pgpEngine()).inspect(snapshot.publicKeyV6);
      if (!v6 || info.isPrivate || info.count !== 1 || packetSet(info) !== packetSet(v6.info)) invalid();
    }
  } catch {
    throw new Error("The backup's public key does not match the current keyring. Public identities or revocations may have changed; no key was restored.");
  }
  return { ...ring, activeKey, metadata: { ...ring.metadata, ...(addressSecret !== undefined ? { addressSecret } : {}) } };
}

type Snapshot = { fingerprint: string; publicKey: string; keyring?: KeyringMetadata | null };

/** Writes a whole v2 ring from an old one plus new members, and reads it back. */
async function growRing(ring: ParsedKeyring, active: { v4: string; v6: string }, added: RingKey[]) {
  const keys = [...ring.keys, ...ring.addressSecrets, ...added];
  const plaintext = JSON.stringify({ format: "kypost-pgp-keyring-v2",
    materialGeneration: ring.kind === "keyring" ? ring.metadata.materialGeneration + 1 : 1,
    active,
    keyFingerprints: keys.flatMap(key => key.info.fingerprints),
    keys: keys.map(key => ({ fingerprint: key.info.fingerprint, privateKey: key.armored,
      ...(key.revocationCertificate !== undefined ? { revocationCertificate: key.revocationCertificate } : {}) })) });
  const parsed = await parseKeyring(plaintext);
  if (parsed.kind !== "keyring") invalid();
  return { plaintext, metadata: parsed.metadata };
}

/**
 * The member a ring's hidden addresses are to use: the one it has already, when an earlier write
 * put it there and its name was not kept, or a new one. With two there is no telling which.
 */
async function addressSecretFor(ring: ParsedKeyring): Promise<{ secret: RingKey; isNew: boolean }> {
  if (ring.addressSecrets.length > 1) invalid();
  if (ring.addressSecrets.length === 1) return { secret: ring.addressSecrets[0], isNew: false };
  const secret = await readSingleKey((await (await pgpEngine()).newAddressSecret()).armoredPrivateKey);
  if (!secret.info.addressSecret) invalid();
  return { secret, isNew: true };
}

/** Add the PQ member, and with it the address secret when asked for, without editing, retiring or dropping any existing packet. */
export async function addPQCertificate(raw: string, snapshot: Snapshot, generated: { armoredPrivateKey: string }, withAddressSecret = false) {
  const ring = snapshot.keyring ? await validateKeyringSnapshot(raw, { ...snapshot, keyring: snapshot.keyring }) : await parseKeyring(raw);
  const v4 = ring.activeKeys.find(key => key.info.version === 4);
  if (!v4 || v4.info.fingerprint !== snapshot.fingerprint.toUpperCase() || ring.activeKeys.some(key => key.info.version === 6)) invalid();
  const engine = await pgpEngine();
  if (packetSet(await engine.inspect(snapshot.publicKey)) !== packetSet(v4.info)) invalid();
  const pq = await readSingleKey(generated.armoredPrivateKey);
  if (pq.info.version !== 6 || JSON.stringify(pq.info.algorithms) !== "[30,35]") invalid();
  const active = { v4: v4.info.fingerprint, v6: pq.info.fingerprint };
  if (!withAddressSecret) return growRing(ring, active, [pq]);
  const { secret, isNew } = await addressSecretFor(ring);
  const { plaintext, metadata } = await growRing(ring, active, isNew ? [pq, secret] : [pq]);
  return { plaintext, metadata: { ...metadata, addressSecret: secret.info.fingerprint } };
}

/** Give a ring that already has both certificates its address secret. A secret that is only unnamed changes no byte of it. */
export async function addAddressSecret(raw: string, snapshot: Snapshot & { publicKeyV6: string }) {
  if (!snapshot.keyring || snapshot.keyring.addressSecret !== undefined) invalid();
  const ring = await validateKeyringSnapshot(raw, { ...snapshot, keyring: snapshot.keyring });
  const v4 = ring.activeKeys.find(key => key.info.version === 4), v6 = ring.activeKeys.find(key => key.info.version === 6);
  if (!v4 || !v6) invalid();
  const { secret, isNew } = await addressSecretFor(ring);
  const { plaintext, metadata } = isNew
    ? await growRing(ring, { v4: v4.info.fingerprint, v6: v6.info.fingerprint }, [secret]) : { plaintext: raw, metadata: ring.metadata };
  return { plaintext, metadata: { ...metadata, addressSecret: secret.info.fingerprint } };
}
