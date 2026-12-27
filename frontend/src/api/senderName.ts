import { getJSON, HttpError, putJSON } from "./client";
import { confirmedAccount, type AccountConfirm } from "./stepup";

/** Mirrors backend senderNameView (GET|PUT /api/mail/sender-name). */
export type SenderName = {
  /** The user's own choice; null follows identityName, "" sends the address only. */
  name: string | null;
  /** The name from the latest sign-in. */
  identityName: string;
  /** What mail from `address` carries now; "" is the address only. */
  effective: string;
  /** The one From that may carry the name; "" when none. */
  address: string;
  /** A later check refused `name`: it isn't used until one is chosen again. */
  nameRefused?: boolean;
};

/** As config.MaxSenderNameRunes; the server also refuses addresses, controls and invisible characters. */
export const MAX_SENDER_NAME = 64;

export function getSenderName(): Promise<SenderName> {
  return getJSON<SenderName>("/api/mail/sender-name");
}

/** The name goes out on the user's mail, so the server re-proves the caller. */
export function putSenderName(name: string | null, confirm: AccountConfirm): Promise<SenderName> {
  return confirmedAccount(confirm, { name }, (b, h) => putJSON<SenderName>("/api/mail/sender-name", b, h), "Change your sender name.");
}

/**
 * The current name and address when a browser-built send was refused because one
 * of them changed while it was written (409 senderNameChanged), else undefined.
 */
export function changedSenderName(error: unknown): Pick<SenderName, "effective" | "address"> | undefined {
  if (!(error instanceof HttpError) || error.status !== 409 || typeof error.body !== "object" || error.body === null) return undefined;
  const { senderNameChanged, senderName, address } = error.body as { senderNameChanged?: unknown; senderName?: unknown; address?: unknown };
  if (senderNameChanged !== true || typeof senderName !== "string") return undefined;
  // Without an address nothing says which From may carry the name, so none does.
  return { effective: senderName, address: typeof address === "string" ? address : "" };
}
