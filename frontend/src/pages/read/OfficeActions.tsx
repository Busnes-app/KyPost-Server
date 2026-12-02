import { useState } from "react";
import { driveErrorCode, openInDrive } from "../../api/kydrive";
import { toErrorMessage } from "../../api/client";
import { APP_NAME, DRIVE_NAME } from "../../brand";

const refusals: Record<string, string> = {
  too_large: `This file is larger than ${DRIVE_NAME} accepts.`,
  quota: `Your ${DRIVE_NAME} is full.`,
  sharing_off: `${APP_NAME} is not allowed to use your ${DRIVE_NAME}. Turn it on in ${DRIVE_NAME} settings.`,
  kydrive_off: `${DRIVE_NAME} is not available for your account.`,
  encrypted: "Attachments of encrypted mail stay on your device.",
  unsupported_type: `This attachment cannot be opened in ${DRIVE_NAME}.`,
  editor_off: `${DRIVE_NAME} has no document viewer.`,
  too_many_tickets: "Close another opened attachment first."
};

/**
 * Open (read-only, a 24-hour viewing copy) and Edit in KyDrive (a saved copy)
 * for one received Office or PDF attachment. The reader renders it only for
 * a viewable type of an unencrypted message; the server checks both again.
 */
export function OfficeActions({ messageId, folder, index, name, origin }: { messageId: string; folder: string; index: number; name: string; origin: string }) {
  const [busy, setBusy] = useState<"" | "view" | "edit">("");
  const [error, setError] = useState("");
  const run = (mode: "view" | "edit") => {
    setBusy(mode);
    setError("");
    openInDrive(mode, messageId, folder, index, origin)
      .catch((e: unknown) => setError(refusals[driveErrorCode(e)] ?? toErrorMessage(e, `Could not open it in ${DRIVE_NAME}.`)))
      .finally(() => setBusy(""));
  };
  return (
    <span className="email-attachment-drive">
      <button type="button" className="btn-ghost" aria-label={`Open ${name} read-only`} disabled={busy !== ""} onClick={() => run("view")}>
        {busy === "view" ? "Opening…" : "Open"}
      </button>
      <button type="button" className="btn-ghost" aria-label={`Edit ${name} in ${DRIVE_NAME}`} disabled={busy !== ""} onClick={() => run("edit")}>
        {busy === "edit" ? `Saving to ${DRIVE_NAME}…` : `Edit in ${DRIVE_NAME}`}
      </button>
      {error ? <span className="email-attachments-error" role="alert"> {error}</span> : null}
    </span>
  );
}
