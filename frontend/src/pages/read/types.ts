import type { MessageProtection, MimeAttachment, ProtectedHeaders } from "../../lib/mimeContent";
import type { DraftComposePayload, InboxFolder } from "../../app/types";

// Shared shapes for the read view: the message record the inbox API returns,
// its decrypted counterpart, and the list's sort/swipe state.
export type InboxEmail = {
  receipt?: string;
  /** The delivery receipt's recipients, once the body is loaded; empty when it could not be. */
  deliveredTo?: string[];
  messageId: string;
  sender: string;
  sentTo?: string;
  cc?: string;
  bcc?: string;
  subject: string;
  body?: string;
  /**
   * Which MIME part `body` came from, as reported by the server. Absent means
   * the server could not know — a client-protected account's PGP mail, which
   * only this browser can decrypt, or a mail-cache entry written before the
   * field existed. Route it through displayBody (read/body.ts) rather than
   * reading it directly: this describes the message the server sent, and for a
   * client-protected account that is the envelope, not the plaintext.
   */
  bodyMode?: "html" | "plain";
  label?: string;
  keywords?: string[];
  /** On the server's own notice that a message wasn't sent: that message's id in Drafts. */
  returnedDraft?: string;
  status: string;
  detail?: string;
  atUtc: string;
  /** When this email came back from snooze; the list sorts by it. */
  wokenAt?: string;
  hasAttachments?: boolean;
  pgpEncrypted?: boolean;
  pgpSigned?: boolean;
  pgpVerified?: boolean;
  pgpSignerFingerprint?: string;
  pgpDecryptError?: string;
  /** Plain-text excerpt, sent with preview=1 for unencrypted bodies the server holds. */
  preview?: string;
  /**
   * Only ever set on a `since=` delta response: "new" means the entry carries a
   * body and the client should insert it, "updated" means flags or label moved
   * and the body is deliberately absent because the client already has it.
   * Absent entirely on a full snapshot. See applyInboxDelta.
   */
  changeType?: "new" | "updated";
};

/**
 * GET /api/mail/body. The flags are the server's last word on a message: rows from
 * search, or below the list's window, may lack them. An older server leaves them out.
 */
export type MessageBody = Pick<InboxEmail, "bodyMode" | "receipt" | "pgpEncrypted" | "pgpSigned" | "pgpDecryptError" | "hasAttachments"> & {
  body: string;
  deliveredTo?: string[];
};

// DecryptedView is one locally-decrypted message: the plaintext body plus
// what the signature check found. Held in component state only, so it is
// gone on reload along with the key that produced it.
export type DecryptedView = {
  receipt?: string;
  protection?: MessageProtection;
  protectedHeaders?: ProtectedHeaders;
  body: string;
  /**
   * Which MIME part `body` came from, read by pgpClient off the decrypted
   * entity's own Content-Type. Undefined only for inline PGP, which decrypts to
   * bare text with no MIME headers. Route it through displayBody, never
   * directly: the server's `bodyMode` describes the envelope and says nothing
   * about a plaintext only this browser has.
   */
  bodyMode?: "html" | "plain";
  signed: boolean;
  verified: boolean;
  signerFingerprint: string;
  error: string;
  /** Encrypted to none of this account's keys, in a mailbox that is not theirs alone. No error. */
  noAccess?: boolean;
  /** The message hides whose key it needs, and more addresses can be tried from this one on. No error. */
  moreKeysFrom?: number;
  /**
   * True when `body` was parsed out of bytes this browser cryptographically
   * checked — the decrypted plaintext, or the verified signed part.
   *
   * displayBody must branch on this and not on `body`'s truthiness. A signed
   * part can legitimately parse to nothing (an attachment-only signed message),
   * and the failure path deliberately stores an empty body with an empty error
   * so the reader keeps the message when a payload fetch fails. Those two look
   * identical without this flag, and treating the first like the second is what
   * let the server's render of an UNSIGNED third part appear under a
   * "signature verified" badge.
   */
  bodyFromVerifiedPart: boolean;
  /**
   * The address book holds a key for this sender whose fingerprint no longer
   * matches its TOFU pin. The server sends such an entry with no key material,
   * so verification cannot run — but the reason is a changed key, not a missing
   * one, and the badge says so.
   */
  signerConflict: boolean;
  /**
   * The signature is good and its key is bound to the sender, but that key
   * only ever arrived in mail and nobody confirmed it — see read/signature.ts.
   * Optional: every failure path leaves it unset, which reads as false.
   */
  signerUnconfirmed?: boolean;
  /**
   * Attachments decoded out of the same bytes as `body`. Held in memory here
   * and handed to the user as blob downloads; never posted back to the server,
   * which for a client-protected account has no business seeing them.
   */
  attachments?: MimeAttachment[];
  /** Parts the MIME limits refused. Shown as a count so nothing is silently missing. */
  attachmentsOmitted?: number;
  /** The real Subject from inside the ciphertext; the outer one is a placeholder. */
  subject?: string;
};

// AttachmentInfo mirrors the /api/mail/attachments wire shape.
export type AttachmentInfo = {
  index: number;
  name: string;
  mimeType: string;
  size: number;
  /** iTIP METHOD of a text/calendar part; absent otherwise. */
  calendarMethod?: string;
};

export type ReadPageProps = {
  onOpenDraft?: (payload: DraftComposePayload) => void;
  /** Empty-state call to action. Absent hides the button. */
  onCompose?: () => void;
  /** The account's folders, for their RFC 6154 roles (a Trash not named "Trash"). */
  folders?: InboxFolder[];
  /** KyCalendar's origin when it is in the suite app list; "" hides Reply with meeting. */
  calendarOrigin?: string;
  /** Element's origin when Chat may be offered (api/kymessage.ts chatOrigin); "" hides it. */
  chatOrigin?: string;
};

export type InboxResponse = {
  tabs: string[];
  byTab: Record<string, InboxEmail[]>;
};

export type InboxAction = "delete" | "archive" | "spam" | "read" | "unread" | "snooze" | "flag" | "unflag";

export type InboxActionResponse = {
  ok: boolean;
  action: InboxAction;
  processed: number;
  failed: Array<{ messageId: string; error: string }>;
  /** flag/unflag: KyCalendar's answer per message ("created", "failed", ...) when it takes part. */
  tasks?: Record<string, string>;
};

// KeywordActionResponse is the same /api/inbox/actions response shape used
// for the "label"/"unlabel" actions — a subset of InboxActionResponse since
// those aren't part of the InboxAction union. handleInboxActions always
// returns HTTP 200 and signals per-message failure via `failed`, so callers
// must check it explicitly rather than treating a 200 as success.
export type KeywordActionResponse = {
  failed: Array<{ messageId: string; error: string }>;
};

export type SortKey = "time" | "subject" | "sender";
export type SortDirection = "asc" | "desc";
export const EMAILS_PER_PAGE = 20;
export const SWIPE_HINT_THRESHOLD = 0.15;
export const SWIPE_ACTIVATE_THRESHOLD = 0.5;
export const SWIPE_DISMISS_RATIO = 1.08;
export const SWIPE_MAX_OFFSET_RATIO = 0.92;
export const SWIPE_HAPTICS_STORAGE_KEY = "kypost-read-swipe-haptics-enabled";

export type SwipeTone = "archive" | "delete";
export type SwipeRowState = {
  offset: number;
  phase: "dragging" | "snapback" | "dismiss";
  tone: SwipeTone;
  showHint: boolean;
  armed: boolean;
};


/** Wide enough for the list and a reading pane side by side; below it the reader is a modal. */
export const READING_PANE_QUERY = "(min-width: 1100px)";
