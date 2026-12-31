// Attachment reading and the send-error decoding the compose window needs.
// Pure — no React — so the base64 stripping and the 409 shape are testable
// without mounting the app shell.

import { HttpError, toErrorMessage } from "../api/client";
import type { ComposeAttachment } from "./types";
import { DRIVE_NAME } from "../brand";

/** The server's file rule (GET /api/me outboundFiles); absent while outbound scanning is off. */
export type OutboundFiles = { localDomains: string[]; allowed: boolean; /** Outside mail before a payment: Drive's public links are closed too. */ granted?: boolean };

export const FILES_WARMUP = "New accounts can't send files until 7 days after their first payment.";

/** Attributes that are words, never an address. */
const WORDS = new Set(["alt", "title", "aria-label", "placeholder", "value"]);
/** Attributes that hold addresses among other text. */
const MIXED = new Set(["style", "srcset", "imagesrcset", "srcdoc"]);
/** Elements whose content is text, whatever it looks like. */
const TEXT_ONLY = new Set(["style", "script", "textarea", "title", "xmp", "iframe", "noembed", "noframes"]);
/** The named characters that can be part of "data:" or are skipped in an address. */
const NAMED: Record<string, string> = { "&colon;": ":", "&tab;": "", "&newline;": "" };

function isFile(attribute: string, value: string): boolean {
  if (WORDS.has(attribute)) return false;
  const address = value
    .replace(/&#(?:x([0-9a-f]+)|([0-9]+));?/gi, (_, hex, dec) => {
      const code = parseInt(hex ?? dec, hex ? 16 : 10);
      return code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&(?:colon|tab|newline);/gi, (name) => NAMED[name.toLowerCase()])
    .replace(/[\x00-\x20]/g, "")
    .toLowerCase();
  return MIXED.has(attribute) ? address.includes("data:") : address.startsWith("data:");
}

/**
 * How many files are inside the text itself: data: addresses, as a pasted picture is one. It
 * reads the text only and never builds a page from it. The server refuses the same ones where it
 * can read the message (outboundscan.htmlFile); testdata/files-in-text.json holds both to it.
 */
export function filesInText(html: string): number {
  const opening = /<!--|<([a-z][^\s/>]*)/gi;
  const attribute = /[\s/]*([^\s/>][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"'][^\s>]*)))?/y;
  let files = 0;
  for (let found = opening.exec(html); found; found = opening.exec(html)) {
    if (!found[1]) {
      const end = html.indexOf("-->", found.index + 4);
      if (end < 0) break;
      opening.lastIndex = end + 3;
      continue;
    }
    const tag = found[1].toLowerCase();
    let file = false;
    let at = opening.lastIndex;
    attribute.lastIndex = at;
    for (let a = attribute.exec(html); a; a = attribute.exec(html)) {
      file ||= isFile(a[1].toLowerCase(), a[2] ?? a[3] ?? a[4] ?? "");
      at = attribute.lastIndex;
    }
    const close = /[\s/]*>/y;
    close.lastIndex = at;
    if (!close.test(html)) break; // it never ends, so nothing shows it or what follows
    opening.lastIndex = close.lastIndex;
    if (TEXT_ONLY.has(tag)) {
      const ending = new RegExp(`</${tag}`, "gi");
      ending.lastIndex = close.lastIndex;
      const end = ending.exec(html)?.index ?? html.length;
      file ||= tag === "style" && isFile("style", html.slice(close.lastIndex, end));
      opening.lastIndex = end;
    }
    if (file) files++;
  }
  return files;
}

/**
 * Why these files can't go to these recipients, or "" when they can. Checked
 * before anything is encrypted: once it is, the server can't see the files.
 */
export function outboundFilesRefusal(rule: OutboundFiles | undefined, recipients: string[], files: number): string {
  if (!rule || files === 0) return "";
  if (!rule.allowed) return FILES_WARMUP;
  const local = new Set(rule.localDomains.map((d) => d.toLowerCase()));
  const outside = recipients.filter((r) => !local.has(r.slice(r.lastIndexOf("@") + 1).toLowerCase()));
  if (outside.length > 0 && rule.granted) return `Files can't be sent to outside recipients (${outside.join(", ")}) during your free months. Remove them.`;
  return outside.length > 0
    ? `Files can't be sent to outside recipients (${outside.join(", ")}). Remove them and share them with ${DRIVE_NAME} instead.`
    : "";
}

export function externalSendRefusal(error: unknown): { message: string; billingURL: string } | null {
  if (!(error instanceof HttpError) || error.status !== 403) return null;
  const body = error.body;
  if (typeof body !== "object" || body === null || !("code" in body) || body.code !== "external_send_blocked" ||
      !("error" in body) || typeof body.error !== "string" || !body.error.trim()) return null;
  const recipients: string[] = [];
  if ("recipientErrors" in body && Array.isArray(body.recipientErrors)) {
    for (const entry of body.recipientErrors) {
      if (typeof entry === "object" && entry !== null && "recipient" in entry && typeof entry.recipient === "string") {
        recipients.push(entry.recipient);
      }
    }
  }
  const billingURL = "billingUrl" in body && (body.billingUrl === "https://billing.krotri.app/billing" ||
    body.billingUrl === "https://billing.staging.krotri.app/billing") ? body.billingUrl : "";
  return { message: `${body.error}.${recipients.length ? ` Not sent to: ${recipients.join(", ")}.` : ""} Nothing was sent.`, billingURL };
}

/** The recipients a hosted server refused readable or wrongly encrypted copies for, or null for any other error. */
export function encryptionRequiredFrom409(error: unknown): string[] | null {
  if (!(error instanceof HttpError) || error.status !== 409) return null;
  const body = error.body as { code?: unknown; recipients?: unknown } | undefined;
  if (body?.code !== "encryption_required") return null;
  return Array.isArray(body.recipients) ? body.recipients.filter((r): r is string => typeof r === "string") : [];
}

/** Why isn't known: setup not finished, a masked address, or no such address all look alike. */
export function unreachableText(addresses: string[]): string {
  return `${addresses.join(", ")} can't get mail from here: there is no encryption key for ${addresses.length > 1 ? "these addresses" : "this address"} yet, or no such address.`;
}

export function mailSendErrorMessage(error: unknown): string {
  const changing = encryptionRequiredFrom409(error);
  const noKey = changing && (error as HttpError).body as { noKey?: unknown } | null;
  if (noKey && Array.isArray(noKey.noKey) && noKey.noKey.length > 0) return `${unreachableText(noKey.noKey.map(String))} Nothing was sent.`;
  if (changing) return `The encryption key for ${changing.join(", ") || "a recipient"} just changed. Nothing was sent. Try sending again.`;
  const external = externalSendRefusal(error);
  if (external) return external.message;
  if (error instanceof HttpError && error.status === 422) {
    const body = error.body;
    if (typeof body === "object" && body !== null && "code" in body && (body.code === "invalid_recipient" || body.code === "send_safety") &&
        "error" in body && typeof body.error === "string" && body.error.trim()) {
      return body.error;
    }
  }
  // The server's own words about mail that didn't go out, without the status number.
  if (error instanceof HttpError && error.status === 503 && typeof error.body === "object" && error.body !== null &&
      "outboxId" in error.body && "error" in error.body && typeof error.body.error === "string" && error.body.error.trim()) {
    return error.body.error;
  }
  // Too large, or no room for it now: plain text that says what to do.
  if (error instanceof HttpError && (error.status === 413 || error.status === 503)) return error.message.replace(/^request failed: \d+ - /, "");
  return toErrorMessage(error, "failed to send email");
}

// Mirror of the backend's derived maxMailAttachmentBytes in
// internal/api/server.go: (25 MiB request cap - 1 MiB overhead) * 3/4.
//
// The 3/4 is base64: attachments travel encoded inside the JSON body, so the
// decoded budget is necessarily smaller than the request cap. This previously
// read 25 MiB — the same figure as the request-body cap at the time — which let
// the UI accept a set of attachments the server then refused, with an error
// naming a limit the user had not exceeded.
export const MAX_ATTACHMENT_BYTES = Math.floor(((25 - 1) * 1024 * 1024) / 4) * 3;

// readFileAsAttachment reads a File and strips the "data:...;base64," prefix
// that FileReader.readAsDataURL prepends, yielding the raw base64 the API wants.
export function readFileAsAttachment(file: File): Promise<ComposeAttachment> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error(`failed to read ${file.name}`));
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const comma = result.indexOf(",");
      resolve({
        name: file.name,
        mimeType: file.type || "application/octet-stream",
        dataBase64: comma >= 0 ? result.slice(comma + 1) : result,
        size: file.size
      });
    };
    reader.readAsDataURL(file);
  });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// Pulls the keyless-recipient list out of /api/mail/send's 409 body, if
// that's what this error is. Returns null for anything else (a different
// error shape, a non-JSON body, or a keyless list that came back empty) so
// the caller can fall back to the generic message.
export function keylessRecipientsFrom409(error: unknown): string[] | null {
  if (!(error instanceof HttpError) || error.status !== 409) return null;
  const body = error.body as { keylessRecipients?: unknown } | undefined;
  const list = body?.keylessRecipients;
  if (!Array.isArray(list) || list.length === 0) return null;
  return list.filter((item): item is string => typeof item === "string");
}


/**
 * True when the server refused to keep a message marked Encrypt in Drafts as
 * readable text: a plain draft, or a held or scheduled send, whose copy
 * returns there.
 */
export function needsEncryptedDraft(error: unknown): boolean {
  return error instanceof HttpError && error.status === 409 && (error.body as { code?: unknown } | undefined)?.code === "encrypted_draft_required";
}

// Pulls the changed-key recipient list out of /api/mail/send's 409 body.
//
// Deliberately separate from keylessRecipientsFrom409: the two 409s mean
// opposite things. "No key on file" is an absence the pickup fallback exists to
// cover. A CHANGED key is the TOFU pin firing — the one signal that the key
// published for an address may have been substituted — and offering the pickup
// fallback there would mail the plaintext in the clear to whoever is in a
// position to have made the substitution. The server refuses those sends and
// this list is why; the message must not mention the fallback.
export function keyChangedRecipientsFrom409(error: unknown): string[] | null {
  if (!(error instanceof HttpError) || error.status !== 409) return null;
  const body = error.body as { keyChangedRecipients?: unknown } | undefined;
  const list = body?.keyChangedRecipients;
  if (!Array.isArray(list) || list.length === 0) return null;
  return list.filter((item): item is string => typeof item === "string");
}


// --- partial delivery of a client-side encrypted send -----------------------

/**
 * Mails one sealed pickup link per keyless recipient, and reports which ones
 * failed instead of throwing on the first.
 *
 * This runs AFTER the keyed ciphertext has already been posted and delivered,
 * which is what makes the distinction matter. Throwing here used to abandon
 * every recipient after the failing one and surface a bare "send failed" — so
 * the user retried, and the retry delivered the keyed copy a second time while
 * the recipients who had been skipped still got nothing. Neither half of that
 * is recoverable by the caller, so neither is treated as an exception: every
 * address is attempted, and what did not go out comes back as data.
 */
export async function deliverSealedPickupLinks(
  addresses: string[],
  send: (address: string) => Promise<void>
): Promise<string[]> {
  const failed: string[] = [];
  for (const address of addresses) {
    try {
      await send(address);
    } catch {
      failed.push(address);
    }
  }
  return failed;
}

/** Joins the non-empty warnings a single send can produce. */
export function combineWarnings(...parts: string[]): string {
  return parts.filter((p) => p.trim() !== "").join("; ");
}

/**
 * Describes the secure links that never went out. Wording mirrors the server's
 * partialDeliveryWarning so the two send paths read the same, and it names the
 * addresses because the user's only recovery is to reach those people another
 * way — a count alone would not tell them who.
 */
export function secureLinkWarning(failed: string[], total: number): string {
  if (failed.length === 0) return "";
  return `${failed.length} of ${total} secure links could not be sent: ${failed.join(", ")}`;
}
