import { isAccessOver, isSessionChanged } from "../api/client";
import { privateContacts, readBookOnly, signersIn } from "./contactBook";
import { pgpEngine } from "./pgpEngine";
import { knownSignerKeys } from "./pgpSession";

/** The public keys that may sign for a sender, by bare lower-case address. */
export type Signers = (address: string) => Promise<string[]>;

/**
 * Who may sign what, for a readable copy: the person's own keys for their own addresses, and
 * for anybody else the keys confirmed in the address book, as when the message is read. An
 * address book that can't be read leaves signatures unchecked, and the copy says so. An answer that
 * access has ended is thrown.
 */
export function exportSigners(ownKeys: string[], ownAddresses: string[], hosted: boolean): Signers {
  const own = new Set(ownAddresses.map(a => a.trim().toLowerCase()));
  let book: ReturnType<typeof readBookOnly> | undefined;
  const find = async (address: string) => {
    if (own.has(address)) {
      const engine = await pgpEngine();
      return Promise.all(ownKeys.map(async k => engine.armor((await engine.inspect(k)).publicKey, "PGP PUBLIC KEY BLOCK")));
    }
    // An export-only session gets no other list of keys (hosted), and reads the book only.
    if (hosted || privateContacts()) return (await signersIn((await (book ??= readBookOnly()))?.rows ?? [], address)).map(k => k.publicKey);
    return knownSignerKeys().filter(k => !k.conflict && k.publicKey && !(k.source === "autocrypt" && !k.verified) && k.addresses.some(a => a.trim().toLowerCase() === address)).map(k => k.publicKey);
  };
  const known = new Map<string, Promise<string[]>>();
  return address => {
    let keys = known.get(address);
    if (!keys) known.set(address, keys = address ? find(address).catch((e: unknown) => {
      if (isAccessOver(e) || isSessionChanged(e)) throw e;
      return [];
    }) : Promise.resolve([]));
    return keys;
  };
}
