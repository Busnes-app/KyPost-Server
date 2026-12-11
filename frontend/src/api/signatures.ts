import { getJSON, putJSON } from "./client";
import { confirmedAccount, type AccountConfirm } from "./stepup";

/** Mirrors backend config.Signature. `text` is plain text, never markup. */
export type Signature = { id: string; name: string; text: string };

/** Mirrors backend config.UserSignatureSettings (GET|PUT /api/mail/signatures). */
export type SignatureSettings = {
  signatures: Signature[];
  /** Used when the From address has no entry in byAddress; "" means none. */
  defaultId: string;
  /** Lowercase address -> signature id; "" there means no signature for that address. */
  byAddress: Record<string, string>;
  onReply: boolean;
  onForward: boolean;
};

export const MAX_SIGNATURES = 10;
export const MAX_SIGNATURE_NAME = 60;
export const MAX_SIGNATURE_TEXT = 2000;

export function getSignatures(): Promise<SignatureSettings> {
  return getJSON<SignatureSettings>("/api/mail/signatures");
}

/** Signatures go out in the user's name, so the server re-proves the caller. */
export function putSignatures(settings: SignatureSettings, confirm: AccountConfirm): Promise<SignatureSettings> {
  return confirmedAccount(confirm, settings, (b, h) => putJSON<SignatureSettings>("/api/mail/signatures", b, h), "Change your email signatures.");
}
