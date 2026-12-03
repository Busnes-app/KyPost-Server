import { APP_NAME } from "../../brand";
import type { MessageProtection } from "../../lib/mimeContent";
import { ChevronIcon, LockIcon } from "./icons";

export function MessageProtectionDetails({ protection }: { protection: MessageProtection }) {
  const arrival = protection === "arrival";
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
