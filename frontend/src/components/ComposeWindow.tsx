import { useRef, useState } from "react";
import { ContactPickerModal } from "./ContactPickerModal";
import { PgpUnlockDialog } from "./PgpUnlockDialog";
import { RecipientField } from "./RecipientField";
import { ScheduleDialog } from "./ScheduleDialog";
import { SendHoldBar } from "./SendHoldBar";
import { SessionMovedNotice } from "./SessionMovedNotice";
import { useDialogOpen } from "../hooks/useDialogOpen";
import { brokenKeyText, cannotMixText, type CloseBlocked, type Compose, type ComposeCopies } from "../hooks/useCompose";
import { useAuth } from "../auth";
import { contactToToken } from "../lib/recipients";
import { isClientProtected } from "../lib/pgpSession";
import { formatBytes, unreachableText } from "../app/compose";
import { CloseIcon } from "../pages/read/icons";
import { useMailboxes, type UserMailbox } from "../app/mailboxes";
import { openNewMeeting } from "../lib/meetingLink";
import { ComposeDrive, DriveAttachMenu } from "./ComposeDrive";
import { APP_NAME, DRIVE_NAME, MASKED } from "../brand";

/** Said when Close was pressed and the text could not be stored. */
const CLOSE_BLOCKED: Record<CloseBlocked, string> = {
  loading: "This message isn't stored yet, because your mail key hasn't loaded. It is kept as soon as the key is ready; then close again. If you close now, the text is lost.",
  locked: "This message isn't stored, because your PGP key is locked. Unlock the key to keep it, then close again. If you close now, the text is lost.",
  failed: "This message couldn't be stored in this browser. Copy the text somewhere safe or use Save Draft. If you close now, the text is lost.",
  kept: "This message isn't stored, because your earlier unsent draft is. Use Save Draft to keep it. If you close now, the text is lost."
};

/** On a hosted server: what each person gets, said before Send. */
function copiesNote({ encrypted, readable, problem }: ComposeCopies, linked: boolean): string {
  if (problem) return problem;
  const names = readable.join(", ");
  const parts = encrypted.length > 0 ? [`Encrypted for: ${encrypted.join(", ")}.`] : readable.length > 0 ? ["Not end-to-end encrypted."] : [];
  if (readable.length > 0) {
    parts.push(linked
      ? `One-time link for: ${names}.`
      : `Readable copy for: ${names}. No encryption key is available for them, so ${APP_NAME}'s server can read that copy while delivering it.`);
  }
  return parts.join(" ");
}

// Not "", which is the default address, and never an address.
const undecided = "?";

/** The compose dialog. All state lives in useCompose, which App owns so pages can open it. */
export function ComposeWindow({ compose, mailboxes, calendarOrigin = "" }: { compose: Compose; mailboxes: UserMailbox[]; calendarOrigin?: string }) {
  const { known: mailboxesKnown = true } = useMailboxes();
  const {
    composeOpen, composeSending, composeSavingDraft, composeError, composeEncryptBlocked, turnOffComposeEncrypt, composeBillingURL, composeCloseBlocked, composeSuccess, composeNotice, setComposeNotice, composeAutosaveFailed,
    composeFrom, setComposeFrom, composeFromChoices, composeFromRequired, composeAccountOnly, sendAsOptions,
    composeTo, setComposeTo, composeCc, setComposeCc, composeBcc, setComposeBcc, addTokenToField,
    composeSubject, setComposeSubject, composeAttachments, removeComposeAttachment, handleAttachmentPick, composeFilesBlocked,
    composeEncrypt, setComposeEncrypt, setComposeEncryptOverridden, composeSign, composeFromMasked, composeCheckText, textChecked, setComposeSign, composeSignOverridden,
    composeSendLinkForKeyless, setComposeSendLinkForKeyless, composeRecipientTiers, composeRecipientKeyWarning, composeQuantumWarning, composeHosted, composeCopies, composeCannotMix, composeCanSplit, splitCompose, sendWithoutBrokenKeys,
    composeUnlockOpen, setComposeUnlockOpen, composeSnapshotPending, restoreComposeSnapshot, settleSendAfterUnlock,
    quillEditorRef, attachmentInputRef,
    closeComposeWindow, closeComposeAnyway, trashComposeDraft, sendComposeEmail, saveComposeDraft, drive,
    composeHolds, cancelHeldSend, dismissHeldSend, composeQueued, dismissComposeQueued
  } = compose;
  // On a hosted server a chip says what that person gets, not how their key was found.
  const copyLabels = composeHosted === true ? Object.fromEntries([
    ...(composeCopies?.encrypted ?? []).map((a) => [a.toLowerCase(), "🔒 encrypted"]),
    ...(composeCopies?.readable ?? []).map((a) => [a.toLowerCase(), composeSendLinkForKeyless ? "one-time link" : "readable copy"]),
    ...(composeCopies?.broken ?? []).map((a) => [a.toLowerCase(), "⚠️ key can't be used"]),
    ...(composeCopies?.unreachable ?? []).map((a) => [a.toLowerCase(), "⚠️ can't be sent to"])
  ]) as Record<string, string> : undefined;
  const uploading = drive.driveUploads.length > 0;
  const [contactPickerOpen, setContactPickerOpen] = useState(false);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const auth = useAuth();
  const composeDialogRef = useRef<HTMLDialogElement | null>(null);
  const saveDraftRef = useRef<HTMLButtonElement | null>(null);
  useDialogOpen(composeDialogRef, composeOpen);

  return (
    <>
      <dialog
        ref={composeDialogRef}
        className="compose-backdrop"
        aria-labelledby="compose-window-title"
        onCancel={(event) => {
          // A dismissed file picker's cancel bubbles up to here.
          if (event.target !== event.currentTarget) return;
          // composeOpen closes it: the text may have to be stored first.
          event.preventDefault();
          if (composeSending || composeSavingDraft) return;
          void closeComposeWindow();
        }}
        // A browser may close it anyway, at a second Escape. The text is still
        // in here, so it comes back.
        onClose={() => { if (composeOpen) composeDialogRef.current?.showModal(); }}
        onClick={(event) => {
          if (event.target === composeDialogRef.current && !composeSending && !composeSavingDraft) {
            void closeComposeWindow();
          }
        }}
      >
          <section
            className={`compose-window${composeSending ? " compose-window-sending" : ""}`}
            onClick={(event) => event.stopPropagation()}
          >
            <div className="compose-topbar">
              <h2 id="compose-window-title">New message</h2>
              <button
                type="button"
                className="compose-close btn-ghost icon-button"
                aria-label="Close"
                title="Close"
                onClick={() => void closeComposeWindow()}
                disabled={composeSending || composeSavingDraft}
              >
                <CloseIcon />
              </button>
            </div>
            <p className="compose-connection-hint">Send and Save Draft use this mailbox's mail connection. Check your mail account settings if the connection is unavailable.</p>
            {composeQuantumWarning ? <p className="compose-pgp-warning" role="status">{composeQuantumWarning}</p> : null}
            {composeRecipientKeyWarning ? (
              <p className="compose-pgp-warning">{composeRecipientKeyWarning}</p>
            ) : null}

            {composeHosted === true ? (
              <div role="status">
                {composeCopies && (composeCopies.problem || composeCopies.encrypted.length + composeCopies.readable.length > 0) ? (
                  <p className={composeCopies.problem || composeCopies.readable.length > 0 ? "compose-pgp-warning" : "compose-connection-hint"}>
                    {composeCannotMix === true ? cannotMixText(composeCopies.readable, composeFromMasked === true) : copiesNote(composeCopies, composeSendLinkForKeyless)}
                  </p>
                ) : null}
                {composeCannotMix === true && composeCanSplit === true ? (
                  <div className="compose-copies-action">
                    <button type="button" disabled={composeSending || composeSavingDraft} onClick={() => void splitCompose()}>Split into two messages</button>
                  </div>
                ) : null}
                {composeCopies?.unreachable ? <p className="compose-pgp-warning">{unreachableText(composeCopies.unreachable)}</p> : null}
                {composeCopies?.broken ? (
                  <div className="compose-copies-action">
                    <p className="compose-pgp-warning">{brokenKeyText(composeCopies.broken)}</p>
                    <button type="button" disabled={composeSending || composeSavingDraft} onClick={sendWithoutBrokenKeys}>
                      {composeSendLinkForKeyless ? "Send them a one-time link" : "Send them a readable copy"}
                    </button>
                  </div>
                ) : null}
              </div>
            ) : null}

            <SessionMovedNotice />
            {composeError ? <p className="notice notice-error" role="alert" style={{ margin: 0 }}>
              {composeError}{composeBillingURL ? <> <a href={composeBillingURL} target="_blank" rel="noopener noreferrer">Open billing</a></> : null}
            </p> : null}
            {composeEncryptBlocked ? (
              <div className="notice notice-error compose-encrypt-blocked" role="alert">
                <span>{composeEncryptBlocked}</span>
                {/* A new tab: this window holds the message, and attachments live nowhere else. */}
                <a href="/settings/account?tab=mail" target="_blank" rel="noopener noreferrer">Set up a key</a>
                {composeHosted === true ? null : <button type="button" onClick={() => {
                  turnOffComposeEncrypt();
                  saveDraftRef.current?.focus();
                }}>Turn off Encrypt</button>}
              </div>
            ) : null}
            {composeCloseBlocked ? (
              <div className="notice notice-error compose-encrypt-blocked" role="alert">
                <span>{CLOSE_BLOCKED[composeCloseBlocked]}</span>
                {/* A hosted member's key opens by itself, never from a prompt. */}
                {composeCloseBlocked === "locked" && !auth.keyring ? <button type="button" onClick={() => setComposeUnlockOpen(true)}>Unlock key</button> : null}
                <button type="button" onClick={closeComposeAnyway} disabled={composeSending || composeSavingDraft}>Close and lose the text</button>
              </div>
            ) : null}
            <PgpUnlockDialog
              open={composeUnlockOpen}
              reason={composeSnapshotPending.current ? "to restore your unsent draft" : composeCloseBlocked === "locked" ? "to keep this message" : "to sign and encrypt this message"}
              onUnlocked={() => {
                setComposeUnlockOpen(false);
                if (composeSnapshotPending.current) {
                  setComposeNotice("");
                  void restoreComposeSnapshot();
                }
                settleSendAfterUnlock(true);
              }}
              onCancel={() => {
                setComposeUnlockOpen(false);
                composeSnapshotPending.current = false;
                settleSendAfterUnlock(false);
              }}
            />
            <ScheduleDialog
              open={scheduleOpen}
              onSchedule={(at) => {
                setScheduleOpen(false);
                void sendComposeEmail(at);
              }}
              onCancel={() => setScheduleOpen(false)}
            />
            {composeSuccess ? <p className="notice notice-success" style={{ margin: 0 }}>{composeSuccess}</p> : null}
            {composeNotice ? <p className="notice notice-warning">{composeNotice}</p> : null}
            {composeCheckText === true ? (
              <div className="notice notice-warning" role="alert">
                <p style={{ margin: 0 }}>This message now comes from a {MASKED.one}. Take out anything that names you, such as a signature.</p>
                <button type="button" onClick={textChecked}>I've checked the text</button>
              </div>
            ) : null}
            <div role="status">{composeAutosaveFailed ? <p className="notice notice-warning">Autosave unavailable. Keep this window open and copy your text somewhere safe before leaving.</p> : null}</div>

            <div className="compose-form-grid">
              {mailboxes.length > 1 || composeFromChoices.length > 1 || (composeFromRequired && !composeAccountOnly) ? (
                <label className="compose-field-row">
                  <span>From</span>
                  <select
                    value={composeFrom}
                    onChange={(event) => setComposeFrom(event.target.value)}
                    disabled={composeSending || composeSavingDraft}
                  >
                    {composeFromRequired && !composeFrom ? <option value="" disabled>Choose an address…</option> : null}
                    {composeFromChoices.map((address) => (
                      <option key={address} value={address}>{address}</option>
                    ))}
                  </select>
                </label>
              ) : sendAsOptions.length > 0 || composeFromRequired ? (
                <label className="compose-field-row">
                  <span>From</span>
                  <select
                    value={composeFromRequired && !composeFrom ? undecided : composeFrom}
                    onChange={(event) => setComposeFrom(event.target.value)}
                    disabled={composeSending || composeSavingDraft}
                  >
                    {composeFromRequired && !composeFrom ? <option value={undecided} disabled>Choose an address…</option> : null}
                    <option value="">Default (your account address)</option>
                    {sendAsOptions.map((alias) => (
                      <option key={alias.id} value={alias.email}>
                        {alias.displayName ? `${alias.displayName} <${alias.email}>` : alias.email}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
              <div className="compose-field-row">
                <span>To</span>
                <RecipientField
                  label="To"
                  state={composeTo}
                  onDraftChange={(draft) => setComposeTo((prev) => ({ ...prev, draft }))}
                  onAddToken={(token) => addTokenToField("to", token)}
                  onRemoveToken={(index) => setComposeTo((prev) => ({ ...prev, tokens: prev.tokens.filter((_, i) => i !== index) }))}
                  tiers={composeRecipientTiers}
                  labels={copyLabels}
                  disabled={composeSending || composeSavingDraft}
                />
              </div>
              <div className="compose-field-row">
                <span>Cc</span>
                <RecipientField
                  label="Cc"
                  state={composeCc}
                  onDraftChange={(draft) => setComposeCc((prev) => ({ ...prev, draft }))}
                  onAddToken={(token) => addTokenToField("cc", token)}
                  onRemoveToken={(index) => setComposeCc((prev) => ({ ...prev, tokens: prev.tokens.filter((_, i) => i !== index) }))}
                  tiers={composeRecipientTiers}
                  labels={copyLabels}
                  disabled={composeSending || composeSavingDraft}
                />
              </div>
              <div className="compose-field-row">
                <span>Bcc</span>
                <RecipientField
                  label="Bcc"
                  state={composeBcc}
                  onDraftChange={(draft) => setComposeBcc((prev) => ({ ...prev, draft }))}
                  onAddToken={(token) => addTokenToField("bcc", token)}
                  onRemoveToken={(index) => setComposeBcc((prev) => ({ ...prev, tokens: prev.tokens.filter((_, i) => i !== index) }))}
                  tiers={composeRecipientTiers}
                  labels={copyLabels}
                  disabled={composeSending || composeSavingDraft}
                />
              </div>
              <label className="compose-field-row">
                <span>Subject</span>
                <input type="text" value={composeSubject} onChange={(event) => setComposeSubject(event.target.value)} placeholder="Subject" disabled={composeSending || composeSavingDraft} />
              </label>
            </div>

            {composeAttachments.length > 0 ? (
              <div className="compose-attachments">
                {composeAttachments.map((attachment, index) => (
                  <span key={`${attachment.name}-${index}`} className="compose-attachment-chip">
                    <span className="compose-attachment-name">{attachment.name}</span>
                    <span className="compose-attachment-size">({formatBytes(attachment.size)})</span>
                    {drive.driveStatus.available ? (
                      <button
                        type="button"
                        className="compose-attachment-remove"
                        aria-label={`Upload ${attachment.name} to ${DRIVE_NAME} and send a link`}
                        title={`Upload to ${DRIVE_NAME} and send a link`}
                        onClick={() => void drive.attachmentToDrive(index)}
                        disabled={composeSending || composeSavingDraft}
                      >
                        Link
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="compose-attachment-remove"
                      aria-label={`Remove ${attachment.name}`}
                      onClick={() => removeComposeAttachment(index)}
                      disabled={composeSending || composeSavingDraft}
                    >
                      ✕
                    </button>
                  </span>
                ))}
              </div>
            ) : null}
            <ComposeDrive compose={compose} />

            <div
              ref={quillEditorRef}
              className="compose-editor compose-editor-html"
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.preventDefault();
                }
              }}
            />
            <footer className="compose-footer">
            <div className="compose-security" role="group" aria-label="Message security">
                {composeHosted === true ? null : <label style={{ display: "flex", alignItems: "center", gap: 4, fontSize: "0.85rem" }}>
                  <input
                    type="checkbox"
                    checked={composeEncrypt}
                    disabled={composeSending || composeSavingDraft}
                    onChange={(e) => {
                      setComposeEncryptOverridden(true);
                      setComposeEncrypt(e.target.checked);
                    }}
                  />
                  Encrypt
                </label>}
                <label style={{ display: "flex", alignItems: "center", gap: 4, fontSize: "0.85rem" }}>
                  <input type="checkbox" checked={composeSign} disabled={composeFromMasked === true || composeSending || composeSavingDraft} aria-describedby={composeFromMasked === true ? "compose-sign-masked" : undefined} onChange={(e) => {
                    composeSignOverridden.current = true;
                    setComposeSign(e.target.checked);
                  }} />
                  Sign
                </label>
                {!composeSign ? <span className="ky-status">Unsigned</span> : null}
                {composeFromMasked === true ? <span id="compose-sign-masked" className="compose-files-blocked">Mail from a {MASKED.one} isn't signed: a signature would name your key.</span> : null}
                {composeHosted === true ? (composeSendLinkForKeyless || (composeCopies?.readable.length ?? 0) > 0) && (
                  <label
                    style={{ display: "flex", alignItems: "center", gap: 4, fontSize: "0.85rem" }}
                    title="People without an encryption key get a one-time link instead of a readable copy. The key is in the link, so anyone who can read that email can open the message."
                  >
                    <input
                      type="checkbox"
                      checked={composeSendLinkForKeyless}
                      disabled={composeSending || composeSavingDraft}
                      onChange={(e) => setComposeSendLinkForKeyless(e.target.checked)}
                    />
                    One-time link instead of a readable copy
                  </label>
                ) : composeEncrypt ? (
                  <label
                    style={{ display: "flex", alignItems: "center", gap: 4, fontSize: "0.85rem" }}
                    title={
                      isClientProtected()
                        ? "Recipients with no PGP key get a one-time link instead. The message is encrypted in your browser " +
                          "and this server only stores ciphertext — but the key is in the link, so anyone who can read that " +
                          "email can read the message. Weaker than PGP."
                        : "Recipients with no PGP key get a one-time link instead. The message is stored on this server in " +
                          "plaintext for 7 days, and the link travels as ordinary unencrypted mail. Weaker than PGP."
                    }
                  >
                    <input
                      type="checkbox"
                      checked={composeSendLinkForKeyless}
                      onChange={(e) => setComposeSendLinkForKeyless(e.target.checked)}
                    />
                    {isClientProtected() ? "Secure link if no key (browser-sealed)" : "Secure link if no key (server-held, 7 days)"}
                  </label>
                ) : null}
                <input
                  ref={attachmentInputRef}
                  type="file"
                  multiple
                  style={{ display: "none" }}
                  onChange={(event) => void handleAttachmentPick(event)}
                />
            </div>
            <div className="compose-actionbar" role="group" aria-label="Message actions">
                <button type="button" className="compose-send btn-primary" onClick={() => void sendComposeEmail()} disabled={composeSending || composeSavingDraft || uploading}>{composeSending ? "Sending..." : "Send"}</button>
                <button type="button" className="compose-save-draft" onClick={() => setScheduleOpen(true)} disabled={composeSending || composeSavingDraft || uploading}>Schedule…</button>
                <button ref={saveDraftRef} type="button" className="compose-save-draft" onClick={() => void saveComposeDraft()} disabled={composeSending || composeSavingDraft}>Save Draft</button>
                <button type="button" className="compose-attach" onClick={() => attachmentInputRef.current?.click()} disabled={composeSending || composeSavingDraft || composeFilesBlocked !== ""} title={composeFilesBlocked || undefined}>Attach</button>
                {composeFilesBlocked ? <span className="compose-files-blocked">{composeFilesBlocked}</span> : null}
                {/* Warm-up allows no files at all, Drive links included (owner, 4 Dec). */}
                {drive.driveStatus.available && !composeFilesBlocked ? <DriveAttachMenu onPick={(mode) => void drive.attachFromDrive(mode)} disabled={composeSending || composeSavingDraft} /> : null}
                <button type="button" className="compose-attach" onClick={() => setContactPickerOpen(true)} disabled={composeSending || composeSavingDraft}>Contacts</button>
                {/* The invitation would go out from the account's own address. */}
                {calendarOrigin && mailboxesKnown && !composeFromMasked && !(composeFromRequired && !composeFrom) ? (
                  <button type="button" className="compose-attach" onClick={() => openNewMeeting(calendarOrigin, {
                    title: composeSubject,
                    attendees: [...composeTo.tokens, ...composeCc.tokens].map((t) => t.email)
                  })}>New meeting</button>
                ) : null}
                <button type="button" className="compose-trash btn-ghost btn-danger" onClick={trashComposeDraft} disabled={composeSending || composeSavingDraft}>Trash</button>
            </div>
            </footer>
          </section>
      </dialog>
      {composeHolds.length > 0 || composeQueued ? (
        <div className="send-hold-stack">
          {composeQueued ? (
            <div className="send-hold-bar" role="status">
              <span>{composeQueued}</span>
              <button type="button" onClick={dismissComposeQueued}>Dismiss</button>
            </div>
          ) : null}
          {composeHolds.map((held) => (
            <SendHoldBar key={held.id} held={held} onCancel={() => void cancelHeldSend(held.id)} onDismiss={() => dismissHeldSend(held.id)} />
          ))}
        </div>
      ) : null}
      <ContactPickerModal
        isOpen={contactPickerOpen}
        onClose={() => setContactPickerOpen(false)}
        toTokens={composeTo.tokens}
        ccTokens={composeCc.tokens}
        bccTokens={composeBcc.tokens}
        onAdd={(field, contact) => {
          const token = contactToToken(contact);
          if (token) addTokenToField(field, token);
        }}
      />
    </>
  );
}
