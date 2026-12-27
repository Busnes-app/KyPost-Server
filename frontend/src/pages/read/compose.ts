// Building reply/forward bodies and reply-all recipient lists from a message.
//
// Quoting routes through processEmailHtml with images off, the strict
// entry point (no sender CSS or colours, link blocking, img -> "[Image Blocked]", remote-content-blocking
// sanitize), so quoting a message whose images the user chose not to unblock
// does not fire its tracking pixels the moment they press Reply.

import { processEmailHtml } from "../../lib/emailHtml";
import { displayBody, displaySubject } from "./body";
import { firstAddressFromText, listAddressesFromText, plusBase } from "../../lib/addressText";
import type { DecryptedView, InboxEmail } from "./types";
import { formatTimestamp } from "./format";

export function ensureSubjectPrefix(subject: string | undefined, prefix: "Re:" | "Fwd:"): string {
  const base = (subject ?? "").trim();
  if (base === "") {
    return prefix;
  }
  const lowerPrefix = prefix.toLowerCase();
  if (base.toLowerCase().startsWith(lowerPrefix)) {
    return base;
  }
  return `${prefix} ${base}`;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Plain text as the editor holds it: one block per line, with its runs of spaces. */
function textLines(text: string, tag: "p" | "blockquote"): string {
  return text.trimEnd().split(/\r?\n/).map((line) => `<${tag}>${escapeHtml(line).replace(/ (?= )/g, "\u00a0") || "<br>"}</${tag}>`).join("");
}

// decrypted is the locally-decrypted view when there is one. Without it, quoting
// a client-protected account's mail quotes the envelope — an armored blob or
// nothing at all — and pairs the plaintext with the envelope's render mode. See
// read/body.ts.
/** hide: as for buildForwardBody. */
export function buildReplyBody(email: InboxEmail, decrypted?: DecryptedView, hide?: string[]): string {
  const time = formatTimestamp(email.atUtc);
  const sender = quotedSender(email, hide);
  const subject = displaySubject(email, decrypted) || "(no subject)";
  const quoted = displayBody(email, decrypted);
  const body = quoted.body;
  const isHtml = quoted.mode === "html" && Boolean(body);
  // The read view's pipeline with images off (see the header comment).
  const rendered = isHtml ? processEmailHtml(body, false) : textLines(body, "blockquote");
  return [
    "<p><br /></p>",
    `<p>On ${escapeHtml(time)}${sender ? `, ${escapeHtml(sender)} wrote` : ""}:</p>`,
    "<blockquote style=\"margin: 0 0 0 0.8rem; padding-left: 0.8rem; border-left: 3px solid var(--line, #c2c7d0);\">",
    `<p><strong>Subject:</strong> ${escapeHtml(subject)}</p>`,
    rendered,
    "</blockquote>"
  ].join("");
}

function bareAddresses(addresses: string[], hide: string[]): string {
  // Without tags on both sides: a receipt can name a tagged address, the header the same one plain.
  const hidden = new Set(hide.map((a) => plusBase(a).toLowerCase()));
  return addresses.filter((a) => /^[^\s@"<>]+@[^\s@"<>]+$/.test(a) && !hidden.has(plusBase(a).toLowerCase())).join(", ");
}

/** The sender a reply or forward quotes; "" leaves it out. */
function quotedSender(email: InboxEmail, hide?: string[]): string {
  return hide ? bareAddresses([firstAddressFromText(email.sender ?? "")], hide) : email.sender || "-";
}

/**
 * hide: the user's own addresses, for the quoted header to leave out where some of them are masked,
 * so it never says which address belongs to which. Then it shows nothing but bare addresses: whoever
 * wrote the message chose the names in it. Without hide the header is quoted as it is.
 */
export function buildForwardBody(email: InboxEmail, decrypted?: DecryptedView, hide?: string[]): string {
  const time = formatTimestamp(email.atUtc);
  const sentTo = hide ? bareAddresses(listAddressesFromText(email.sentTo ?? ""), hide) : email.sentTo || "-";
  const sender = quotedSender(email, hide);
  const subject = displaySubject(email, decrypted) || "(no subject)";
  const quoted = displayBody(email, decrypted);
  const body = quoted.body;
  const isHtml = quoted.mode === "html" && Boolean(body);
  // The read view's pipeline with images off (see the header comment).
  const rendered = isHtml ? processEmailHtml(body, false) : textLines(body, "p");
  return [
    "<p><br /></p>",
    "<p>---------- Forwarded message ----------</p>",
    sender ? `<p><strong>From:</strong> ${escapeHtml(sender)}</p>` : "",
    `<p><strong>Date:</strong> ${escapeHtml(time)}</p>`,
    `<p><strong>Subject:</strong> ${escapeHtml(subject)}</p>`,
    sentTo ? `<p><strong>To:</strong> ${escapeHtml(sentTo)}</p>` : "",
    rendered
  ].join("");
}

/**
 * The address a reply sends from, so a reply to a masked or plus address
 * never reveals the primary. Native mail carries `delivered`, the receipt's
 * envelope recipients (trusted, unlike headers, and set for Bcc): the To/Cc
 * address naming one keeps its tag, else the delivered own address; null when
 * none is the user's, so they must choose. Without a receipt (external IMAP,
 * Sent) it is the own To/Cc address, else "" for the account default, or null
 * when some of the own are masked. In Sent the address that wrote the message
 * comes first. Anywhere else a sender can be forged, so an own one that To and
 * Cc don't confirm leaves the choice to the user.
 */
export function replyFromAddress(email: InboxEmail, own: string[], delivered?: string[], masked: string[] = [], inSent = false): string | null {
  const mine = new Set(own.map((a) => a.toLowerCase()));
  const isMine = (a: string) => mine.has(a) || mine.has(plusBase(a));
  const headers = [...listAddressesFromText(email.sentTo ?? ""), ...listAddressesFromText(email.cc ?? "")].map((a) => a.toLowerCase());
  if (delivered) {
    const got = new Set(delivered.map((a) => a.toLowerCase()));
    const tagged = headers.find((a) => (got.has(a) || got.has(plusBase(a))) && isMine(a));
    return tagged ?? [...got].find((a) => mine.has(a)) ?? null;
  }
  const sender = firstAddressFromText(email.sender ?? "").toLowerCase();
  const to = headers.find(isMine);
  if (isMine(sender)) return inSent || sender === to ? sender : null;
  return to ?? (masked.length > 0 ? null : "");
}

/**
 * The sender in To, the others in Cc, without the user's own addresses, tagged or not: From alone says
 * who answers. For a message the user wrote, everybody else in To; the sender only if nobody else is left.
 */
export function buildReplyAllRecipients(email: InboxEmail, own: string[] = []): { to: string; cc: string } {
  const sender = firstAddressFromText(email.sender || "");
  const senderKey = sender.toLowerCase();
  const mine = new Set(own.map((a) => plusBase(a).toLowerCase()));
  const isMine = (a: string) => mine.has(plusBase(a).toLowerCase());
  const recipients = [
    ...listAddressesFromText(email.sentTo || ""),
    ...listAddressesFromText(email.cc || "")
  ];
  const cc: string[] = [];
  const seen = new Set<string>();
  for (const recipient of recipients) {
    const key = recipient.toLowerCase();
    if (!recipient || key === senderKey || seen.has(key) || isMine(recipient)) {
      continue;
    }
    seen.add(key);
    cc.push(recipient);
  }
  if (isMine(sender) && cc.length > 0) return { to: cc.join(", "), cc: "" };
  return { to: sender, cc: cc.join(", ") };
}

