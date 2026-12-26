import { APP_NAME } from "../../brand";
import { splitRecipients } from "../../lib/addressText";
import { mailAddress } from "../../lib/mailAddress";
import type { MessageProtection, ProtectedHeaders } from "../../lib/mimeContent";
import { ChevronIcon, LockIcon } from "./icons";

/**
 * Who got one kind of copy, from inside the message. any follows from the header alone: what
 * can't be shown still got that copy. Only what mailAddress takes is ever shown.
 */
function recipients(list = "") {
  const entries = splitRecipients(list).map(mailAddress);
  const shown = [...new Set(entries.filter(Boolean))];
  return { any: list.trim() !== "", shown, hidden: shown.length === 0 || entries.some((a) => !shown.includes(a)) };
}

function copyFor(kind: string, { shown, hidden }: ReturnType<typeof recipients>): string {
  if (shown.length === 0) return `Some people got ${kind === "Encrypted" ? "an encrypted" : "a readable"} copy; this message doesn't say clearly who. `;
  return `${kind} copy for: ${shown.join(", ")}${hidden ? ", and others who can't be shown" : ""}. `;
}

export function MessageProtectionDetails({ protection, headers = {} }: { protection?: MessageProtection; headers?: ProtectedHeaders }) {
  const arrival = protection === "arrival";
  const readable = recipients(headers.readableRecipients);
  const encrypted = recipients(headers.encryptedRecipients);
  // Our own Sent copy says how each copy went out. It can only take the claim below back.
  // Callers pass headers only for a message in Sent.
  if (readable.any) {
    return (
      <details className="email-reader-protection">
        <summary>
          <LockIcon />
          <span>{encrypted.any ? "Partly encrypted" : "Not end-to-end encrypted"}</span>
          <ChevronIcon />
        </summary>
        <p>{encrypted.any ? copyFor("Encrypted", encrypted) : ""}{`${copyFor("Readable", readable)}${APP_NAME}'s server could read that copy while delivering it. The copy stored here is encrypted.`}</p>
      </details>
    );
  }
  return (
    <details className="email-reader-protection">
      <summary>
        <LockIcon />
        <span>{arrival ? "Encrypted on arrival" : "End-to-end encrypted by sender"}</span>
        <ChevronIcon />
      </summary>
      <p>{arrival
        ? `${APP_NAME} encrypted this copy when it arrived, before storing it. This protection starts at arrival, not at send time.`
        : "This message was already encrypted when it arrived. Your device opened it with your mail key. Encryption does not verify who sent it."}</p>
    </details>
  );
}
