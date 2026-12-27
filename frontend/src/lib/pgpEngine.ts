// pgpEngine: the OpenPGP operations the browser needs, run by gopenpgp
// compiled to WebAssembly (backend/cmd/pgpwasm), the same library and KyPost
// profile as the server. Keys and messages cross it armored, as they are
// stored. Tests drive openpgp.js through the same interface as an interop
// target (src/test/openpgpEngine.ts); production has no other engine.

export type KeyProfile = "v4" | "v6";

export type EngineKey = { armoredPrivateKey: string; armoredPublicKey: string; fingerprint: string };

export type KeyInfo = {
  fingerprint: string;
  version: number;
  isPrivate: boolean;
  /** Some secret packet is passphrase-encrypted or a GNU dummy. */
  locked: boolean;
  /** Keys in the input; the rest of this describes the first. */
  count: number;
  /** Unix seconds, 0 for none. */
  expires: number;
  /** Binary transferable public key, as the engine serializes it. */
  publicKey: Uint8Array;
  /** publicKey split into packets, for an order-free comparison. */
  packets: Uint8Array[];
  /** Primary first, then subkeys; upper-case hex. */
  keyIDs: string[];
  fingerprints: string[];
  algorithms: number[];
  encryptionAlgorithm: number;
  /** Fingerprint of the key a message would be encrypted to now; "" when there is none. */
  encryptionKey: string;
  /** Fingerprints of the members this copy revokes: the primary alone stands for the whole key. */
  revoked: string[];
  /** It carries the secret that hidden addresses' keys are calculated from (lib/addressKeys.ts), and is no key for mail. */
  addressSecret: boolean;
};

/** One key a message is encrypted to, from its unencrypted envelope. Both names are "" for a recipient the sender hid. */
export type MessageKey = { keyID: string; fingerprint: string; algorithm: number };

/** One signature found in a message. keyID or fingerprint may be "" when the packet omits it. */
export type SignatureCheck = { keyID: string; fingerprint: string; valid: boolean };

export interface PgpEngine {
  readonly name: string;
  generate(userIDs: { name: string; email: string }[], profile: KeyProfile): Promise<EngineKey>;
  /** Returns the key unlocked. */
  importPrivate(armoredKey: string, passphrase: string): Promise<EngineKey>;
  inspect(armoredKey: string): Promise<KeyInfo>;
  /** A ring member with a fresh secret for address keys. */
  newAddressSecret(): Promise<{ armoredPrivateKey: string; fingerprint: string }>;
  /** The key of one address, calculated from that member; always the same for the same three inputs. `certificate` is what is published of it. */
  addressKey(opts: { secret: string; address: string; version: 4 | 6 }): Promise<{ armoredPrivateKey: string; fingerprint: string; subkey: string; certificate: Uint8Array }>;
  messageKeys(armoredMessage: string): Promise<MessageKey[]>;
  /** One delivery group: every recipient key must be the same version. */
  encrypt(opts: { text: string; encryptionKeys: string[]; signingKey?: string }): Promise<string>;
  signDetached(data: Uint8Array, signingKey: string): Promise<{ armoredSignature: string; hashAlgorithm: number }>;
  /** decryptionKeys is the whole ring; the engine picks the member that opens it. */
  decrypt(opts: { armoredMessage: string; decryptionKeys: string[]; verificationKeys: string[]; maxBytes: number }):
    Promise<{ data: string; signatures: SignatureCheck[]; quantumSafe?: boolean }>;
  /** As decrypt, with the bytes exactly as they were encrypted, line ends and character set included. */
  decryptBytes(opts: { armoredMessage: string; decryptionKeys: string[]; verificationKeys: string[]; maxBytes: number }):
    Promise<{ data: Uint8Array; signatures: SignatureCheck[] }>;
  /** Re-encrypts a v4 encrypted message to the account's v6 key, preserving inner signatures byte-for-byte. */
  reencrypt(opts: { armoredMessage: string; decryptionKeys: string[]; encryptionKey: string; maxBytes: number }): Promise<string>;
  verifyDetached(opts: { data: Uint8Array; armoredSignature: string; verificationKeys: string[] }): Promise<SignatureCheck[]>;
  armor(data: Uint8Array, type: "PGP MESSAGE" | "PGP SIGNATURE" | "PGP PUBLIC KEY BLOCK"): Promise<string>;
  dearmor(armored: string): Promise<Uint8Array>;
}

/** The message is encrypted, but to none of the account's keys. */
export class NoMessageKeyError extends Error {
  constructor(message = "This message is not encrypted to any of your keys.") {
    super(message);
    this.name = "NoMessageKeyError";
  }
}

export class PgpEngineLoadError extends Error {
  constructor() {
    super("The encryption engine could not load. Check your connection and reload the page.");
    this.name = "PgpEngineLoadError";
  }
}

/**
 * The engine's module, fetched on first use. Every dynamic import of it goes
 * through here, so a fetch that fails (offline, or a tab older than the
 * deploy whose chunk is gone) is the same error as a failed engine load. A
 * failure is not remembered: the next call fetches again.
 */
export async function engineModule(): Promise<typeof import("./pgpEngineWasm")> {
  try {
    return await import("./pgpEngineWasm");
  } catch {
    throw new PgpEngineLoadError();
  }
}

/** The browser's engine. Loads the module on first use, not before. */
export async function pgpEngine(): Promise<PgpEngine> {
  return (await engineModule()).wasmEngine;
}
