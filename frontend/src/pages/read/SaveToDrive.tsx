import { useState } from "react";
import { saveAttachmentToDrive, driveErrorCode, type DriveSaved } from "../../api/kydrive";
import { toErrorMessage } from "../../api/client";
import { APP_NAME, DRIVE_NAME } from "../../brand";

const refusals: Record<string, string> = {
  too_large: `This file is larger than ${DRIVE_NAME} accepts.`,
  quota: `Your ${DRIVE_NAME} is full.`,
  sharing_off: `${APP_NAME} is not allowed to save to your ${DRIVE_NAME}. Turn it on in ${DRIVE_NAME} settings.`,
  kydrive_off: `${DRIVE_NAME} is not available for your account.`
};

/** "Save to KyDrive" for one received attachment; KyPost's server copies the part. */
export function SaveToDrive({ messageId, folder, index, name }: { messageId: string; folder: string; index: number; name: string }) {
  const [state, setState] = useState<"idle" | "saving" | DriveSaved>("idle");
  const [error, setError] = useState("");
  if (typeof state === "object") {
    return (
      <span className="email-attachment-drive" role="status">
        Saved to {DRIVE_NAME} in {state.folder} as {state.name}.{" "}
        {state.appUrl?.startsWith("https://") ? <a href={state.appUrl} target="_blank" rel="noopener noreferrer">Open {DRIVE_NAME}</a> : null}
      </span>
    );
  }
  return (
    <span className="email-attachment-drive">
      <button
        type="button"
        className="btn-ghost"
        aria-label={`Save ${name} to ${DRIVE_NAME}`}
        disabled={state === "saving"}
        onClick={() => {
          setState("saving");
          setError("");
          saveAttachmentToDrive(messageId, folder, index)
            .then(setState)
            .catch((e: unknown) => {
              setState("idle");
              setError(refusals[driveErrorCode(e)] ?? toErrorMessage(e, `Could not save to ${DRIVE_NAME}.`));
            });
        }}
      >
        {state === "saving" ? `Saving to ${DRIVE_NAME}…` : `Save to ${DRIVE_NAME}`}
      </button>
      {error ? <span className="email-attachments-error" role="alert"> {error}</span> : null}
    </span>
  );
}
