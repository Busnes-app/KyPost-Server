import { getJSON, putJSON } from "./client";
import { confirmedAccount, type AccountConfirm } from "./stepup";

export type RemoteMode = "off" | "on" | "contacts";

/** Mirrors backend config.OutOfOffice (PUT /api/mail/out-of-office). Texts are plain text. */
export type OutOfOffice = {
  enabled: boolean;
  /** RFC 3339 instant, or "" for no start. */
  start: string;
  /** RFC 3339 instant, or "" for no end. */
  end: string;
  /** IANA zone the times were entered in. */
  timeZone: string;
  localMessage: string;
  remote: RemoteMode;
  remoteMessage: string;
  /** Show the dated period as an out-of-office event in KyCalendar. */
  calendarAway: boolean;
  /** Also answer new invitations Tentative during it (needs calendarAway). */
  calendarTentative: boolean;
};

/** GET /api/mail/out-of-office adds what the server decides. */
export type OutOfOfficeView = OutOfOffice & {
  /** On and inside its period right now. */
  active: boolean;
  /** The administrator lets replies go to outside senders. */
  remoteAllowed: boolean;
  /** The outside reply can go to the user's contacts only; false on servers that can't read them. */
  contactsAllowed?: boolean;
  /** KyCalendar is paired and takes this user's period. */
  calendarAvailable: boolean;
  /** After a save: "synced", or "failed" when KyCalendar did not take it. */
  calendarSync?: "synced" | "failed";
};

export const MAX_OUT_OF_OFFICE_TEXT = 4000;

export function getOutOfOffice(): Promise<OutOfOfficeView> {
  return getJSON<OutOfOfficeView>("/api/mail/out-of-office");
}

/**
 * The reply goes out in the user's name, so the server re-proves the caller.
 * Without confirm (Turn off, texts unchanged) the server needs none.
 */
export function putOutOfOffice(o: OutOfOffice, confirm?: AccountConfirm): Promise<OutOfOfficeView> {
  const { enabled, start, end, timeZone, localMessage, remote, remoteMessage, calendarAway, calendarTentative } = o;
  const body = { enabled, start, end, timeZone, localMessage, remote, remoteMessage, calendarAway, calendarTentative };
  return confirmedAccount(confirm, body, (b, h) => putJSON<OutOfOfficeView>("/api/mail/out-of-office", b, h), "Change your out-of-office reply.");
}
