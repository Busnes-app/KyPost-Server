// Pulling real addresses out of a raw From/To/Cc header value.
//
// This exists because a display name is attacker-controlled and is not
// authenticated by anything: DKIM, SPF and DMARC all validate the domain a
// message was sent from, never the human-readable label in front of it. So a
// message can be perfectly aligned and still arrive as
//
//     From: "evil@attacker.tld" <bob@corp.com>
//
// The previous implementation scanned for the first email-shaped run of
// characters anywhere in the value, which found the address inside the display
// name. Reply, Reply All and Forward all feed from here and carry the quoted
// original, so that silently addressed a whole thread to a party who never sent
// it, while the header on screen still showed Bob.
//
// The rule, shared verbatim with the Android and Linux clients: the real
// address is the LAST angle-addr (`<...>`), because RFC 5322 puts the
// display-name first and the addr-spec last. A bare value with no angle
// brackets is the address itself. Anything without an "@" is not an address and
// yields empty rather than being passed through as a pseudo-recipient.
//
// Extracted from ReadPage.tsx so it can be tested directly — see
// addressText.test.ts, whose vectors are mirrored in the other two clients.

import { bareEntry } from "./mailAddress";

/**
 * The entries of a comma-separated address list, trimmed, without empty ones. A comma inside
 * a quoted name splits nothing, so `"Smith, Bob" <bob@corp.com>` stays one recipient; a quote
 * that never closes is an ordinary character.
 */
export function splitRecipients(list: string): string[] {
  const entries = [""];
  let quoted = false, escaped = false;
  for (const char of list) {
    if (char === '"' && !escaped) quoted = !quoted;
    escaped = char === "\\" && quoted && !escaped;
    if (char === "," && !quoted) entries.push("");
    else entries[entries.length - 1] += char;
  }
  return (quoted ? list.split(",") : entries).map((entry) => entry.trim()).filter(Boolean);
}

// The addr-spec of one address entry: the last <...> group, else the bare value.
// Returns "" when the result is not address-shaped.
function addressOfEntry(entry: string): string {
  const trimmed = entry.trim();
  if (trimmed === "") {
    return "";
  }
  // Without its comments and quotes, `bob@x.test (Bob)` is an address too.
  const bare = bareEntry(trimmed);
  if (/^[^\s@"]+@[^\s@"]+$/.test(bare)) {
    return bare;
  }
  let candidate = trimmed;
  const close = trimmed.lastIndexOf(">");
  const open = close === -1 ? -1 : trimmed.lastIndexOf("<", close);
  if (open !== -1 && close > open) {
    candidate = trimmed.slice(open + 1, close).trim();
  }
  // Not address-shaped -> not an address. Better to send nowhere than to
  // populate a recipient field with a display name.
  return candidate.includes("@") ? candidate : "";
}

/** One value per entry of the list: its bare address, or "" for an entry that has none. */
export function entryAddresses(value: string): string[] {
  return splitRecipients(value).map(addressOfEntry);
}

export function firstAddressFromText(value: string): string {
  for (const entry of splitRecipients(value)) {
    const address = addressOfEntry(entry);
    if (address !== "") {
      return address;
    }
  }
  return "";
}

/** address without its "+tag": the part before the first + names the mailbox (mirrors Go sso.PlusBase). */
export function plusBase(address: string): string {
  const at = address.lastIndexOf("@");
  const plus = address.slice(0, Math.max(at, 0)).indexOf("+");
  return plus < 0 ? address : address.slice(0, plus) + address.slice(at);
}

export function listAddressesFromText(value: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of splitRecipients(value)) {
    const address = addressOfEntry(entry);
    if (address === "" || seen.has(address.toLowerCase())) {
      continue;
    }
    seen.add(address.toLowerCase());
    out.push(address);
  }
  return out;
}
