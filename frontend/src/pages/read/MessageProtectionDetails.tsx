import { APP_NAME } from "../../brand";
import type { MessageProtection, ProtectedHeaders } from "../../lib/mimeContent";
import { ChevronIcon, LockIcon } from "./icons";

/** Only things that look like addresses: the list comes from inside the message. */
const addresses = (list = "") => list.split(",").map((a) => a.trim()).filter((a) => /^[^\s@<>]+@[^\s@<>]+$/.test(a));

export function MessageProtectionDetails({ protection, headers = {} }: { protection: MessageProtection; headers?: ProtectedHeaders }) {
  const arrival = protection === "arrival";
  const readable = addresses(headers.readableRecipients);
  const encrypted = addresses(headers.encryptedRecipients);
  // Our own Sent copy says how each copy went out. It can only take the claim below back.
  if (readable.length > 0) {
    return (
      <details className="email-reader-protection">
        <summary>
          <LockIcon />
          <span>{encrypted.length > 0 ? "Partly encrypted" : "Not end-to-end encrypted"}</span>
          <ChevronIcon />
        </summary>
        <p>{encrypted.length > 0 ? `Encrypted copy for: ${encrypted.join(", ")}. ` : ""}{`Readable copy for: ${readable.join(", ")}. ${APP_NAME}'s server could read that copy while delivering it. The copy stored here is encrypted.`}</p>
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
