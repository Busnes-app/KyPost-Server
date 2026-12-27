import { useEffect, useEffectEvent, useRef, useState, type ChangeEvent } from "react";
// Quill (and its theme CSS) is the editor for one dialog, but a static import
// puts it in the entry chunk, so the login page pays for it too. loadQuill
// below fetches it when compose first opens.
import type Quill from "quill";
import { HttpError, isSessionChanged, mailboxHeaders, postJSON, selectedMailboxId, toErrorMessage } from "../api/client";
import { cancelScheduled, getSendDelay } from "../api/scheduled";
import { changedSenderName, getSenderName, type SenderName } from "../api/senderName";
import {
  checkPGPRecipients,
  createSealedPickup,
  getPGPBootstrap,
  getPGPDiscoverySettings,
  resolveHostedRecipients,
  resolveRecipientKeys,
  sendClientEncryptedMail,
  type DiscoverySettings,
  type PGPRecipientTier,
  type ResolvedRecipientKey
} from "../api/pgp";
import { listSendAsAliases, type SendAsAlias } from "../api/sendas";
import { getSignatures, type SignatureSettings } from "../api/signatures";
import { insertSignature, signatureBlock, signatureTextFor, swapSignature, type ComposeKind } from "../app/signatures";
import { cleanAddressList, isDuplicateInField, parseRecipientField, pickupFallbackFlag, serializeRecipientField, splitAddressList } from "../lib/recipients";
import type { RecipientFieldState, RecipientToken } from "../lib/recipients";
import { accountAddress, isClientProtected, loadPGPSession, needsUnlock, pgpCustody, subscribePGPSession } from "../lib/pgpSession";
import { isUnlocked } from "../lib/keyVault";
import { unlockedMaterialGeneration, splitEncryptionGroups, buildEncryptedDeliveries, buildEncryptedDraft, buildEncryptedSentCopy, buildSignedDelivery, encryptedAttachmentBudget, OUTER_PLACEHOLDER_SUBJECT } from "../lib/pgpClient";
import { sealPickup } from "../lib/pickupCrypto";
import { mailboxName, type UserMailbox } from "../app/mailboxes";
import { plusBase } from "../lib/addressText";
import { mailAddress, mailDomain } from "../lib/mailAddress";
import type { ComposeAttachment, DraftComposePayload } from "../app/types";
import {
  MAX_ATTACHMENT_BYTES,
  FILES_WARMUP,
  outboundFilesRefusal,
  filesInText,
  type OutboundFiles,
  readFileAsAttachment,
  formatBytes,
  keylessRecipientsFrom409,
  mailSendErrorMessage,
  needsEncryptedDraft,
  externalSendRefusal,
  keyChangedRecipientsFrom409,
  encryptionRequiredFrom409,
  unreachableText,
  deliverSealedPickupLinks,
  combineWarnings,
  secureLinkWarning
} from "../app/compose";
import {
  canStoreSnapshot,
  clearDraftSnapshot,
  clearOtherDraftSnapshots,
  hasContent,
  loadDraftSnapshot,
  purgeExpiredDraftSnapshots,
  restoreNotice,
  saveDraftSnapshot,
  sealStoredSnapshot,
  type DraftInput
} from "../app/draftAutosave";
import { useComposeDrive } from "./useComposeDrive";
import { APP_NAME, DRIVE_NAME, HOSTED_MAIL_DOMAIN, MASKED } from "../brand";

// loadQuill pulls the editor and its theme CSS in one chunk. The module is
// cached after the first call, so reopening compose costs nothing.
async function loadQuill(): Promise<typeof Quill> {
  const [quill] = await Promise.all([import("quill"), import("quill/dist/quill.snow.css")]);
  return quill.default;
}

/**
 * Puts html into the editor without losing any of it. Quill drops an element it does not
 * know from its root, with the text inside: <pre>, <div> and plain lists, so most quoted
 * mail and drafts of other clients. Its own converter keeps that text but folds runs of
 * spaces, so it only steps in when something would be missing.
 */
function fillEditor(editor: Quill, html: string) {
  const held = () => [(editor.root.textContent ?? "").replace(/\s+/g, ""), editor.root.querySelectorAll("img").length].join("\n");
  editor.root.innerHTML = html;
  const given = held();
  editor.update();
  if (held() !== given) editor.setContents(editor.clipboard.convert({ html }));
}

export type Compose = ReturnType<typeof useCompose>;

/** A sent message the server holds for the Send delay, with what reopens it if canceled. */
export type HeldSend = {
  id: string;
  /** The signed-in user who sent it; another user's session never shows or reopens it. */
  userId?: string;
  mailbox: string;
  /** When the hold ends, in this browser's clock; the Cancel button goes then. */
  endsAt: number;
  draft: DraftComposePayload;
  from: string;
  encrypt: boolean;
  sign: boolean;
  canceling?: boolean;
  /** Release had started, so the server refused the cancel. */
  late?: boolean;
  error?: string;
};

/** Why text could not be stored when Close was pressed. "kept": an earlier unsent draft holds the one place there is. */
export type CloseBlocked = "loading" | "locked" | "failed" | "kept";

/**
 * The text of a message, for telling whether any was typed: the editor
 * rewrites the markup and spacing of what it is given, so those don't count.
 */
function contentText({ to, cc, bcc, subject, body, attachments }: Omit<DraftInput, "mailbox" | "from" | "encrypt">): string {
  const content = new DOMParser().parseFromString(body, "text/html").body;
  return JSON.stringify([
    to, cc, bcc, subject, content.textContent.replace(/\s+/g, ""), content.querySelectorAll("img").length, attachments.map((a) => [a.name, a.size])
  ]);
}

/** A send started under a sign-in that has since changed; nothing was sent. */
class SendSessionChanged extends Error {}

/** The sign-in a send started under. */
type SendOwner = { session: object; userId?: string };

/**
 * What each recipient of the open message gets on a hosted server. broken: their confirmed
 * key can't be used, and the user hasn't said to go on without it. problem: it can't be told
 * or the send would stop, and why.
 */
export type ComposeCopies = { encrypted: string[]; readable: string[]; broken?: string[]; unreachable?: string[]; problem?: string };

/** People whose confirmed key in Contacts has expired, was revoked or is damaged. */
export function brokenKeyText(broken: string[]): string {
  return `The key you confirmed for ${broken.join(", ")} can't be used: it has expired, was revoked or is damaged. Ask them for their new key and update the contact, or go on without it.`;
}

/** The lists of a message, with Cc or a single person from Bcc in To when nobody else is there; null without anyone who can move. */
function withSomeoneInTo([to, cc, bcc]: string[][]) {
  if (to.length > 0) return { to, cc, bcc };
  if (cc.length > 0) return { to: cc, cc: [], bcc };
  return bcc.length === 1 ? { to: bcc, cc: [], bcc: [] } : null;
}

/** An unsigned message can't have encrypted and readable copies at once: who is left out, why, and what helps. */
export function cannotMixText(readable: string[], masked: boolean): string {
  const why = masked
    ? `Mail from a ${MASKED.one} isn't signed, because a signature would name your key, and an unsigned message can't have encrypted and readable copies at once. To send one message, choose another From address.`
    : "This message isn't signed because Sign is off, and an unsigned message can't have encrypted and readable copies at once. To send one message, turn on Sign.";
  return `These people can't get the same message: ${readable.join(", ")}. Send it in two messages, or take them out. ${why}`;
}

/** Send stopped for an unlock; it continues once the key is unlocked. */
class SendNeedsUnlock extends Error {}

/** What the send routes answer; delayed, id and sendAt describe a Send delay hold. */
type SendResult = { warning?: string; delayed?: boolean; queued?: boolean; message?: string; id?: string; sendAt?: string };

/** Compose state, autosave, PGP send paths and draft saving; rendered by ComposeWindow. */
export function useCompose({ userId, mailboxes, mailboxesKnown = true, outboundFiles, hosted = false }: { userId?: string; mailboxes: UserMailbox[]; /** False while the list is loading or could not be read. */ mailboxesKnown?: boolean; outboundFiles?: OutboundFiles; hosted?: boolean }) {
  const composeFilesBlocked = outboundFiles && !outboundFiles.allowed ? FILES_WARMUP : "";
  const filesBlockedRef = useRef("");
  filesBlockedRef.current = composeFilesBlocked;
  // Compose stays on the mailbox it was opened in, whatever happens to the selection.
  const [composeMailbox, setComposeMailbox] = useState("");
  const [composeOpen, setComposeOpen] = useState(false);
  const [composeFrom, setComposeFrom] = useState("");
  // The sender name and the one address it goes beside, read when compose opens; null sends every From bare.
  const [senderName, setSenderName] = useState<SenderName | null>(null);
  // A message whose own address is unknown or gone: the user picks From, never the primary by default.
  const [composeFromRequired, setComposeFromRequired] = useState(false);
  // A masked address was chosen, and the text may still hold a signature.
  const [composeCheckText, setComposeCheckText] = useState(false);
  // The text came from a saved draft, perhaps written elsewhere: checked if its From is a masked address.
  const draftUnchecked = useRef(false);
  // The From a message came with, while the mailbox list that can confirm it is not here yet.
  const awaitedFrom = useRef<string | null>(null);
  const [sendAsOptions, setSendAsOptions] = useState<SendAsAlias[]>([]);
  /** The From of an opened message on an account without mailboxes, kept if it is a send-as alias. */
  const [wantedAlias, setWantedAlias] = useState("");
  const [composeTo, setComposeTo] = useState<RecipientFieldState>({ tokens: [], draft: "" });
  const [composeCc, setComposeCc] = useState<RecipientFieldState>({ tokens: [], draft: "" });
  const [composeBcc, setComposeBcc] = useState<RecipientFieldState>({ tokens: [], draft: "" });
  const [composeSubject, setComposeSubject] = useState("");
  const [composeHtmlBody, setComposeHtmlBody] = useState("");
  const [composeSending, setComposeSending] = useState(false);
  const [composeUnlockOpen, setComposeUnlockOpen] = useState(false);
  /** A sealed snapshot was found while the vault was locked; restore on unlock. */
  const composeSnapshotPending = useRef(false);
  /** Counts restores: only the newest one may fill the window. */
  const restoreRun = useRef(0);
  /** A send waiting on the unlock prompt: what to call again once unlocked. */
  const sendAfterUnlock = useRef<{ sendAt?: Date; driveChecked: boolean } | null>(null);
  // Set while this compose window leaves another mailbox's snapshot in place; autosave must not replace it.
  const composeSnapshotKept = useRef(false);
  /**
   * What the window held when it was opened, last stored, or saved to Drafts:
   * closing loses nothing while it still holds that. encrypt is unset for a
   * message as it was opened.
   */
  const composeSafe = useRef<{ text: string; encrypt?: boolean }>({ text: "" });
  /** The newest close, and every reset: an older close still storing gives up. */
  const closeRun = useRef(0);
  // composeOpen as of the last render, for callers holding an older closure.
  const composeOpenNow = useRef(false);
  // Opt-in: send keyless recipients a one-time pickup link rather than
  // failing the send. Off by default because it is weaker than PGP. For
  // client-custody accounts this drives a browser-side sealed-pickup flow;
  // for server-custody accounts it travels to the server as
  // allowPickupFallback on the /api/mail/send body, where it is not merely a
  // client-side branch — the server itself refuses the downgrade unless the
  // flag is set.
  const [composeSendLinkForKeyless, setComposeSendLinkForKeyless] = useState(false);
  const [composeSavingDraft, setComposeSavingDraft] = useState(false);
  const [composeError, setComposeError] = useState("");
  const [composeBillingURL, setComposeBillingURL] = useState("");
  // Encrypt is ticked and Drafts would get a readable copy: what was refused.
  // Shown with "Set up a key" and "Turn off Encrypt" until one is done.
  const [composeEncryptBlocked, setComposeEncryptBlocked] = useState("");
  // Close was pressed and the text could not be stored: why. The window stays
  // open until it is stored or the user gives it up.
  const [composeCloseBlocked, setComposeCloseBlocked] = useState<"" | CloseBlocked>("");
  const [composeSuccess, setComposeSuccess] = useState("");
  const [composeNotice, setComposeNotice] = useState("");
  const [composeAutosaveFailed, setComposeAutosaveFailed] = useState(false);
  const [composeAttachments, setComposeAttachments] = useState<ComposeAttachment[]>([]);
  // Every message still held for the Send delay, each with its own bar.
  const [composeHolds, setComposeHolds] = useState<HeldSend[]>([]);
  // What the last queued send said, shown after compose has closed.
  const [composeQueued, setComposeQueued] = useState({ userId: "", text: "" });
  // Sign-out and another account's sign-in replace this. Whatever waited
  // across that change must not touch compose or send anything: the next user
  // never sees, stores or sends the earlier message.
  const holdSession = useRef<object>({});
  const userIdNow = useRef(userId);
  useEffect(() => {
    userIdNow.current = userId;
  }, [userId]);
  // The account the open message was written under. It outlives a lost sign-in,
  // so the same person signing in again has their text back.
  const composeOwner = useRef(userId);
  // The newest send. Each send keeps the sign-in it started under and hands it
  // to every request it makes, so a later send never speaks for an earlier one.
  const sendOwner = useRef<SendOwner | null>(null);
  const sendOwnerStale = (owner: SendOwner) => owner.session !== holdSession.current || owner.userId !== userIdNow.current;

  function requireSendOwner(owner: SendOwner) {
    if (sendOwnerStale(owner)) throw new SendSessionChanged("The signed-in account changed, so nothing was sent.");
  }

  /**
   * Headers for a send request. Refuses here when this tab's sign-in changed
   * since Send was pressed, and names the account so the server refuses when
   * another tab changed the cookie underneath this one.
   */
  function sendHeaders(owner: SendOwner): Record<string, string> {
    requireSendOwner(owner);
    return { ...mailboxHeaders(composeMailbox), ...(owner.userId ? { "X-KyPost-User": owner.userId } : {}) };
  }
  // On a hosted server mail is encrypted to everyone it can be, so Encrypt is no choice there.
  const [encryptChoice, setComposeEncrypt] = useState(false);
  const composeEncrypt = hosted || encryptChoice;
  const [composeCopies, setComposeCopies] = useState<ComposeCopies | null>(null);
  // People (lower case) whose confirmed key can't be used, and whom the user chose to write to without it.
  const [composeWithoutKey, setComposeWithoutKey] = useState<string[]>([]);
  const [composeSign, setComposeSign] = useState(false);
  const composeSignOverridden = useRef(false);
  const [composeMissingKeyRecipients, setComposeMissingKeyRecipients] = useState<string[]>([]);
  const [composeClassicalRecipients, setComposeClassicalRecipients] = useState<string[]>([]);
  const [composeRecipientTiers, setComposeRecipientTiers] = useState<Record<string, PGPRecipientTier>>({});
  const [pgpDiscoverySettings, setPgpDiscoverySettings] = useState<DiscoverySettings | null>(null);
  const [composeEncryptOverridden, setComposeEncryptOverridden] = useState(false);
  // State, not a ref: the sign-in page replaces the compose window, and the
  // editor is built again when the window comes back.
  const [quillHost, setQuillHost] = useState<HTMLDivElement | null>(null);
  const quillInstanceRef = useRef<Quill | null>(null);
  const [quillCtor, setQuillCtor] = useState<typeof Quill | null>(null);
  const attachmentInputRef = useRef<HTMLInputElement | null>(null);
  const composeNoticeTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // The signature this compose window placed in the body, if it manages one:
  // null for an opened draft or restored snapshot (their body carries its own)
  // and once the user has edited the inserted block. signatureLoad discards a
  // fetch that resolves after the window moved on.
  const signatureRef = useRef<{ kind: ComposeKind; block: string } | null>(null);
  const signatureSettingsRef = useRef<SignatureSettings | null>(null);
  const signatureLoad = useRef(0);
  const composeFromRef = useRef("");
  const noDefaultSignature = useRef(false);
  // Every masked address seen for this account. The list can fail to reload, or lose one
  // paused elsewhere, while a message from it is open.
  const knownMasked = useRef(new Set<string>());
  const drive = useComposeDrive({
    composeOpen, quill: quillInstanceRef, attachments: composeAttachments, setAttachments: setComposeAttachments, setError: setComposeError
  });

  // Enforce the compose autosave's 24-hour bound. The snapshot is unencrypted
  // plaintext of a message that may have been headed for PGP encryption, and
  // expiring it on read is not an expiry: loadDraftSnapshot runs only when a
  // blank compose window is opened, so a user who closes the tab and never
  // composes again would keep it forever. Swept on mount for the ordinary
  // "opened the app" case, and hourly for a PWA tab that stays open for days
  // without ever reloading. Not scoped to the current user — a shared browser
  // is exactly where a previous account's draft outlives its session.
  useEffect(() => {
    purgeExpiredDraftSnapshots();
    const timer = window.setInterval(purgeExpiredDraftSnapshots, 60 * 60 * 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!composeOpen) return;
    return subscribePGPSession((session) => {
      if (session.unlocked && session.bootstrap?.protection === "client" && !composeSignOverridden.current) {
        setComposeSign(true);
      }
      // Locking must leave signing requested: sending then asks for unlock.
    });
  }, [composeOpen]);

  // Fetch the editor the first time compose opens. Landing it in state rather
  // than a ref is what re-runs the effect below, which is otherwise never
  // rendered again in time to build the editor.
  useEffect(() => {
    if (!composeOpen || quillCtor) return;
    // Wrapped in a thunk: a class is a function, and a bare setState(fn)
    // would be taken for an updater and called.
    void loadQuill()
      .then((ctor) => setQuillCtor(() => ctor))
      .catch(() => setComposeError("Could not load the message editor. Reload the page and try again."));
  }, [composeOpen, quillCtor]);

  useEffect(() => {
    if (!composeOpen) return;
    if (!quillHost) return;
    if (!quillCtor) return;

    if (quillInstanceRef.current && quillInstanceRef.current.container !== quillHost) {
      quillInstanceRef.current = null;
    }

    if (!quillInstanceRef.current) {
      const quill = new quillCtor(quillHost, {
        theme: "snow"
      });
      quill.on("text-change", () => {
        setComposeHtmlBody(quill.root.innerHTML);
      });
      // Before Quill's own listeners, which would put the picture into the text.
      const refusePicture = (event: ClipboardEvent | DragEvent) => {
        const blocked = filesBlockedRef.current;
        const data = "clipboardData" in event ? event.clipboardData : (event as DragEvent).dataTransfer;
        if (!blocked || !data || (data.files.length === 0 && filesInText(data.getData("text/html")) === 0)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        setComposeError(blocked);
      };
      quill.root.addEventListener("paste", refusePicture, true);
      quill.root.addEventListener("drop", refusePicture, true);
      quillInstanceRef.current = quill;
    }

    const editor = quillInstanceRef.current;
    if (editor && editor.root.innerHTML !== composeHtmlBody) {
      fillEditor(editor, composeHtmlBody);
    }
  }, [composeOpen, composeHtmlBody, quillCtor, quillHost]);

  function resetComposeForm() {
    closeRun.current += 1;
    autosaveRun.current += 1;
    composeSafe.current = { text: "" };
    setComposeCloseBlocked("");
    stopSignature();
    sendAfterUnlock.current = null;
    awaitedFrom.current = null;
    setComposeFrom("");
    setComposeFromRequired(false);
    setComposeCheckText(false);
    draftUnchecked.current = false;
    setComposeTo({ tokens: [], draft: "" });
    setComposeCc({ tokens: [], draft: "" });
    setComposeBcc({ tokens: [], draft: "" });
    setComposeSubject("");
    setComposeHtmlBody("");
    setComposeSending(false);
    setComposeSavingDraft(false);
    setComposeError("");
    setComposeEncryptBlocked("");
    setComposeBillingURL("");
    setComposeSuccess("");
    if (composeNoticeTimeoutRef.current) {
      clearTimeout(composeNoticeTimeoutRef.current);
      composeNoticeTimeoutRef.current = null;
    }
    setComposeNotice("");
    setComposeAutosaveFailed(false);
    setComposeAttachments([]);
    drive.resetDrive();
    setComposeEncrypt(false);
    setComposeEncryptOverridden(false);
    composeSignOverridden.current = false;
    setComposeSign(isClientProtected() && isUnlocked());
    setComposeSendLinkForKeyless(false);
    setComposeClassicalRecipients([]);
    setComposeMissingKeyRecipients([]);
    setComposeRecipientTiers({});
    setComposeCopies(null);
    setComposeWithoutKey([]);
    if (attachmentInputRef.current) {
      attachmentInputRef.current.value = "";
    }
    if (quillInstanceRef.current) {
      quillInstanceRef.current.setText("");
    }
  }

  async function handleAttachmentPick(event: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.target.files ?? []);
    event.target.value = ""; // allow re-picking the same file
    if (files.length === 0) return;
    if (composeFilesBlocked) {
      setComposeError(composeFilesBlocked);
      return;
    }
    setComposeError("");
    setComposeBillingURL("");
    const total = [...composeAttachments, ...files].reduce((sum, a) => sum + a.size, 0);
    if (total > MAX_ATTACHMENT_BYTES && drive.offerDrive(files)) return;
    const session = holdSession.current;
    try {
      const picked = await Promise.all(files.map(readFileAsAttachment));
      if (session !== holdSession.current) return;
      setComposeAttachments((current) => {
        const next = [...current, ...picked];
        const total = next.reduce((sum, a) => sum + a.size, 0);
        if (total > MAX_ATTACHMENT_BYTES) {
          setComposeError(`Attachments too large (max ${formatBytes(MAX_ATTACHMENT_BYTES)} total).`);
          return current;
        }
        return next;
      });
    } catch (e) {
      if (session !== holdSession.current) return;
      setComposeError(toErrorMessage(e, "failed to read attachment"));
    }
  }

  function removeComposeAttachment(index: number) {
    setComposeAttachments((current) => current.filter((_, i) => i !== index));
  }

  useEffect(() => {
    if (!composeOpen) return;
    let live = true;
    // Any failure sends bare, never blocks compose.
    Promise.resolve().then(getSenderName).then((view) => { if (live) setSenderName(view ?? null); }, () => {});
    return () => { live = false; setSenderName(null); };
  }, [composeOpen, userId]);

  function loadSendAsOptions() {
    const session = holdSession.current;
    listSendAsAliases()
      .catch(() => [])
      .then((aliases) => {
        if (session === holdSession.current) setSendAsOptions(aliases.filter((alias) => alias.status === "verified"));
      });
  }

  // Autosave of the open compose window: 1s after typing stops, which is short
  // enough that almost nothing is lost and long enough that a keystroke is not
  // a storage write. The Encrypt choice is written at once: a reload that lost
  // it could end in a readable draft. autosavePending says a write is still
  // waiting; autosaveNow makes it early, before a draft save or a close.
  const autosavePending = useRef(false);
  const autosaveRun = useRef(0);
  const autosavedEncrypt = useRef(false);
  // The last write was skipped: the PGP state had not loaded, or the key was locked.
  const autosaveSkipped = useRef(false);

  // On a hosted server every recipient has one form, from the moment they are in a field.
  const parseField = (raw: string) => parseRecipientField(hosted ? cleanAddressList(raw) : raw);
  function fieldText(field: RecipientFieldState): string {
    const text = serializeRecipientField(field);
    return hosted ? cleanAddressList(text) : text;
  }

  // The Quill editor's live HTML is read here rather than relying on
  // composeHtmlBody: the editor writes through onChange, so on a hard crash
  // the last keystrokes may not have reached React state yet — which is
  // precisely the moment this exists for.
  async function autosaveNow(): Promise<"saved" | "skipped" | "failed"> {
    autosavePending.current = false;
    if (!composeOpen || !userId || composeSnapshotKept.current) return "skipped";
    const run = ++autosaveRun.current;
    autosaveSkipped.current = !canStoreSnapshot();
    const fields = {
      to: fieldText(composeTo),
      cc: fieldText(composeCc),
      bcc: fieldText(composeBcc),
      subject: composeSubject,
      attachments: composeAttachments
    };
    const body = quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody;
    // A window holding only its inserted signature is still blank: saving it
    // would offer a signature back as an "unsent draft" next time.
    const signature = signatureRef.current?.block;
    const blank = !hasContent({ ...fields, body: signature ? body.replace(signature, "") : body });
    const text = composeText();
    const status = await saveDraftSnapshot(userId, {
      ...fields,
      body: blank ? "" : body,
      mailbox: composeMailbox,
      // One still to be chosen is asked for again after a restore, not lost to the default.
      from: composeFrom || wantedAlias || awaitedFrom.current || "",
      encrypt: composeEncrypt,
      checkText: composeCheckText || draftUnchecked.current
    });
    if (run !== autosaveRun.current) return "skipped";
    if (status !== "skipped") setComposeAutosaveFailed(status === "failed");
    if (status === "saved") {
      composeSafe.current = { text, encrypt: composeEncrypt };
      setComposeCloseBlocked("");
    }
    return status;
  }

  const autosaveEvent = useEffectEvent(autosaveNow);
  useEffect(() => {
    const encryptChanged = autosavedEncrypt.current !== composeEncrypt;
    autosavedEncrypt.current = composeEncrypt;
    if (!composeOpen || !userId || composeSnapshotKept.current) {
      return;
    }
    if (encryptChanged) void autosaveEvent();
    else autosavePending.current = true;
    const timer = setTimeout(() => {
      if (autosavePending.current) void autosaveEvent();
    }, 1000);
    return () => {
      autosavePending.current = false;
      autosaveRun.current += 1;
      clearTimeout(timer);
    };
  }, [composeOpen, userId, composeTo, composeCc, composeBcc, composeSubject, composeHtmlBody, composeAttachments, composeMailbox, composeFrom, composeEncrypt, composeCheckText]);

  // The key state changed. A copy stored before the account had its own key is
  // sealed once that key is open, compose window or not; what was typed before
  // the state had loaded, or while the key was locked, is written once it can be.
  const pgpChanged = useEffectEvent(() => {
    if (!userId) return;
    void sealStoredSnapshot(userId);
    if (needsUnlock()) setComposeCloseBlocked((why) => (why === "loading" ? "locked" : why));
    if (autosaveSkipped.current && canStoreSnapshot() && !composeIsBlank()) void autosaveNow();
  });
  useEffect(() => subscribePGPSession(() => pgpChanged()), [userId]);

  function stopSignature() {
    signatureLoad.current += 1;
    signatureRef.current = null;
  }

  /**
   * Inserts the account's signature for the current From address, fetched
   * fresh so a change saved on another client shows up here. A failed fetch
   * leaves the message without one rather than blocking compose.
   */
  function startSignature(kind: ComposeKind) {
    const load = ++signatureLoad.current;
    signatureRef.current = { kind, block: "" };
    // Until this fetch lands, a From change has nothing to swap: settings left
    // from an earlier window would insert a second copy.
    signatureSettingsRef.current = null;
    Promise.resolve()
      .then(getSignatures)
      .then((settings) => {
        if (load !== signatureLoad.current || !signatureRef.current) return;
        signatureSettingsRef.current = settings;
        const block = signatureBlock(signatureTextFor(settings, composeFromRef.current, kind, !noDefaultSignature.current));
        signatureRef.current = { kind, block };
        if (block) setComposeHtmlBody((body) => insertSignature(body, block));
      })
      .catch(() => undefined);
  }

  /** The body without the signature compose inserted, for "has the user written anything" checks. */
  function withoutInsertedSignature(body: string): string {
    const block = signatureRef.current?.block;
    return block ? body.replace(block, "") : body;
  }

  // Changing From moves to that address's signature, unless the user has
  // edited the inserted one, which then stays exactly as they left it.
  const followFromSignature = useEffectEvent((from: string, noDefault: boolean) => {
    composeFromRef.current = from;
    noDefaultSignature.current = noDefault;
    const current = signatureRef.current;
    const settings = signatureSettingsRef.current;
    if (!composeOpen || !current || !settings) return;
    const block = signatureBlock(signatureTextFor(settings, from, current.kind, !noDefault));
    if (block === current.block) return;
    const body = quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody;
    if (current.block && !body.includes(current.block)) {
      signatureRef.current = null;
      return;
    }
    signatureRef.current = { kind: current.kind, block };
    setComposeHtmlBody(swapSignature(body, current.block, block));
  });
  // discardComposeDraft clears both the form and the autosaved snapshot. Used
  // wherever the work is finished or deliberately abandoned; closing the
  // window is NOT one of those, so it does not call this.
  function discardComposeDraft() {
    // A kept snapshot is someone else's unsent draft, not this window's.
    if (userId && !composeSnapshotKept.current) {
      clearDraftSnapshot(userId);
    }
    resetComposeForm();
  }

  const mailboxOf = (id: string) => mailboxes.find((m) => (id ? m.id === id : m.kind === "primary"));
  // A reply from a plus address of this mailbox joins the choices.
  const boxAddresses = mailboxOf(composeMailbox)?.addresses ?? [];
  const composeFromChoices = composeFrom && !boxAddresses.includes(composeFrom) && boxAddresses.includes(plusBase(composeFrom))
    ? [...boxAddresses, composeFrom]
    : boxAddresses;

  // A signature names the account's key, so mail from a masked address has none.
  // composeSign keeps the user's choice for when they pick another From.
  for (const address of mailboxes.flatMap((m) => m.masked ?? [])) knownMasked.current.add(address);
  const isMasked = (address: string) => knownMasked.current.has(address) || knownMasked.current.has(plusBase(address));
  const composeFromMasked = isMasked(composeFrom);
  const signing = composeSign && !composeFromMasked;

  /** A member of a shared mailbox reads it but writes from their own. */
  const writableMailbox = (id: string) => (mailboxOf(id)?.kind === "shared" ? "" : id);

  // The default signature usually names its author: a masked address, or a From
  // still to be chosen, gets only one set for that address.
  const withoutDefaultSignature = composeFromMasked || (composeFromRequired && !composeFrom);
  useEffect(() => {
    followFromSignature(composeFrom, withoutDefaultSignature);
  }, [composeFrom, withoutDefaultSignature]);

  /** Pins compose to the selected mailbox, sending from its primary address. */
  function pinComposeMailbox(selected = selectedMailboxId()) {
    const id = writableMailbox(selected);
    setComposeMailbox(id);
    setWantedAlias("");
    setComposeFrom(mailboxOf(id)?.addresses[0] ?? "");
  }

  // Sends from its default (From "") or a send-as alias.
  const accountOnly = mailboxesKnown && mailboxes.length === 0;

  /** Whether a body has text above or below its quotes, other than the signature this window can take out: it may name the user. */
  function hasOwnText(body: string): boolean {
    const own = new DOMParser().parseFromString(withoutInsertedSignature(body), "text/html").body;
    own.querySelectorAll("blockquote").forEach((quote) => quote.remove());
    return Boolean(own.textContent?.trim());
  }

  /** The user's own choice of From. */
  function chooseFrom(address: string) {
    setWantedAlias("");
    if (address === "") setComposeFromRequired(false); // the default is an answer too
    setComposeCheckText(isMasked(address) && (composeCheckText || (!composeFromMasked && hasOwnText(quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody))));
    setComposeFrom(address);
  }

  /**
   * Puts back the From a message already has ("" when it is unknown). One this
   * mailbox cannot send from (a masked address since paused or deleted) is
   * chosen again, never replaced by the primary. So is one an account without
   * mailboxes has no verified send-as alias for: the default is another address.
   * A member answering mail in a shared mailbox gets their own primary: its
   * address is not theirs to send from.
   */
  function keepFrom(selected: string, wanted: string) {
    awaitedFrom.current = null;
    const id = writableMailbox(selected);
    const from = wanted.trim().toLowerCase();
    const isAccount = !mailboxesKnown && !id && from !== "" && from === accountAddress().toLowerCase();
    if (isAccount || accountOnly) {
      const other = !isAccount && from !== "" && from !== accountAddress().toLowerCase();
      setComposeFromRequired(other);
      setWantedAlias(other ? from : "");
      return;
    }
    const addresses = mailboxOf(id)?.addresses ?? [];
    const usable = from !== "" && (addresses.includes(from) || addresses.includes(plusBase(from)));
    if (!usable && !mailboxesKnown) awaitedFrom.current = from;
    const member = id !== selected && from !== "";
    setComposeFrom(usable ? from : member ? addresses[0] ?? "" : "");
    setComposeFromRequired(!usable && !member);
    if (usable && draftUnchecked.current && isMasked(from)) setComposeCheckText(true);
  }

  // Compose opened before the list arrived has no From yet. Only the list's arrival fills it.
  const fillMissingFrom = useEffectEvent(() => {
    const id = writableMailbox(composeMailbox);
    if (!composeOpen || (composeFrom && id === composeMailbox)) return;
    setComposeMailbox(id);
    if (awaitedFrom.current !== null) keepFrom(composeMailbox, awaitedFrom.current);
    else if (!composeFromRequired || composeFrom) setComposeFrom(mailboxOf(id)?.addresses[0] ?? "");
  });
  useEffect(() => {
    fillMissingFrom();
  }, [mailboxes, mailboxesKnown]);

  const keepAlias = useEffectEvent(() => {
    const alias = sendAsOptions.find((a) => a.email.toLowerCase() === wantedAlias);
    if (!alias) return;
    setWantedAlias("");
    if (!composeFrom) setComposeFrom(alias.email);
  });
  useEffect(() => {
    if (wantedAlias) keepAlias();
  }, [wantedAlias, sendAsOptions]);

  function openComposeWindow() {
    composeSnapshotKept.current = false;
    resetComposeForm();
    pinComposeMailbox();
    setComposeError("");
    setComposeBillingURL("");
    setComposeSuccess("");
    setComposeNotice("");
    setComposeOpen(true);
    loadSendAsOptions();
    startSignature("new");
    // Recover anything the last session left behind. Only on a blank compose:
    // openDraftInCompose has explicit content and must never be overwritten by
    // a stale snapshot.
    void restoreComposeSnapshot();
  }

  /** The From the browser-encrypted paths put on the wire: the chosen
   *  send-as alias, else the account address the bootstrap reported. */
  function clientSenderAddress(): string {
    // The account address is the primary's; an extra mailbox must name its own.
    if (composeMailbox && !composeFrom) throw new Error("Choose a From address for this mailbox.");
    return composeFrom || accountAddress();
  }

  /**
   * The name a browser-built message may carry: only beside the address the
   * server names (the user's own primary, on the primary mailbox), never a
   * masked, plus or shared one. Unknown means none: a bare From always goes.
   */
  function clientSenderName(): string | undefined {
    if (!senderName?.address || composeMailbox || clientSenderAddress().toLowerCase() !== senderName.address.toLowerCase()) return undefined;
    return senderName.effective || undefined;
  }

  /** What the window holds now, without the signature compose inserted. */
  function composeContent() {
    return {
      to: fieldText(composeTo),
      cc: fieldText(composeCc),
      bcc: fieldText(composeBcc),
      subject: composeSubject,
      body: withoutInsertedSignature(quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody),
      attachments: composeAttachments
    };
  }

  /** True while the compose window holds nothing the user typed. */
  function composeIsBlank(): boolean {
    return !hasContent(composeContent());
  }
  // The same for the newest render, for what waited while the user may have typed.
  const blankNow = useRef(composeIsBlank);
  useEffect(() => { blankNow.current = composeIsBlank; });

  function composeText(): string {
    return contentText(composeContent());
  }

  /** True when closing loses no text: none was typed since the window opened, or what it holds is stored. */
  function composeIsSafe(): boolean {
    const safe = composeSafe.current;
    return composeIsBlank() || (composeText() === safe.text && (safe.encrypt === undefined || safe.encrypt === composeEncrypt));
  }

  /**
   * Restores the autosaved snapshot into a blank compose window. A sealed
   * snapshot behind a locked vault opens the unlock prompt instead; the
   * dialog's onUnlocked calls this again. Nothing is ever restored over
   * typing: if the user dismissed the prompt and started writing, a later
   * unlock leaves the window alone and stores what is in it now, in place of
   * the older snapshot.
   */
  async function restoreComposeSnapshot() {
    if (!userId || composeOwner.current !== userId) return;
    const session = holdSession.current;
    const run = ++restoreRun.current;
    if (!composeIsBlank()) {
      composeSnapshotPending.current = false;
      return;
    }
    const snapshot = await loadDraftSnapshot(userId);
    if (session !== holdSession.current || run !== restoreRun.current) return;
    if (snapshot === "locked" && blankNow.current()) {
      composeSnapshotPending.current = true;
      setComposeNotice("An unsent draft is waiting. Unlock your PGP key to restore it.");
      setComposeUnlockOpen(true);
      return;
    }
    composeSnapshotPending.current = false;
    if (snapshot && snapshot !== "locked" && blankNow.current()) {
      // A draft goes back to the mailbox it was written in, or stays stored until that mailbox is back.
      const box = mailboxOf(snapshot.mailbox);
      if (snapshot.mailbox && !box) {
        composeSnapshotKept.current = true;
        setComposeNotice(`An unsent draft from ${snapshot.from || "another mailbox"} is kept for when that mailbox is available again; this message is not saved automatically.`);
        return;
      }
      // The snapshot's body carries whatever signature it was written with.
      stopSignature();
      pinComposeMailbox(snapshot.mailbox);
      draftUnchecked.current = snapshot.checkText === true;
      keepFrom(snapshot.mailbox, snapshot.from);
      setComposeTo(parseField(snapshot.to));
      setComposeCc(parseField(snapshot.cc));
      setComposeBcc(parseField(snapshot.bcc));
      setComposeSubject(snapshot.subject);
      setComposeHtmlBody(snapshot.body);
      if (snapshot.encrypt) setComposeEncrypt(true);
      composeSafe.current = { text: contentText({ ...snapshot, attachments: [] }), encrypt: snapshot.encrypt === true };
      setComposeNotice(snapshot.mailbox === selectedMailboxId() || !box ? restoreNotice(snapshot) : `${restoreNotice(snapshot)} It was written in ${mailboxName(box)} and sends from there.`);
    }
  }

  function openDraftInCompose(payload: DraftComposePayload) {
    // A draft or reply resolves after its fetches, through the closure its
    // click captured. If a window opened meanwhile, the user is writing in it:
    // replacing it would lose that text (and autosave would bury it).
    // Nor may it open for an account that signed in since.
    if (composeOpenNow.current || composeOwner.current !== userId) return;
    composeOpenNow.current = true;
    composeSnapshotKept.current = payload.keepSnapshot === true;
    composeSignOverridden.current = false;
    setComposeSign(isClientProtected() && isUnlocked());
    pinComposeMailbox(payload.mailbox);
    awaitedFrom.current = null;
    setComposeFromRequired(false);
    setComposeCheckText(false);
    draftUnchecked.current = !payload.intent && Boolean(payload.from) && hasOwnText(payload.body ?? "");
    // "" and none keep the default; null is an address nobody could tell.
    if (payload.from || payload.from === null) keepFrom(payload.mailbox ?? selectedMailboxId(), payload.from ?? "");
    setComposeTo(parseField(payload.sentTo ?? ""));
    setComposeCc(parseField(payload.cc ?? ""));
    setComposeBcc(parseField(payload.bcc ?? ""));
    setComposeSubject(payload.subject ?? "");
    setComposeHtmlBody(payload.body ?? "");
    setComposeAttachments(payload.attachments ?? []);
    setComposeError("");
    setComposeEncryptBlocked("");
    setComposeCloseBlocked("");
    setComposeBillingURL("");
    setComposeSuccess("");
    closeRun.current += 1;
    composeSafe.current = {
      text: contentText({
        to: serializeRecipientField(parseField(payload.sentTo ?? "")),
        cc: serializeRecipientField(parseField(payload.cc ?? "")),
        bcc: serializeRecipientField(parseField(payload.bcc ?? "")),
        subject: payload.subject ?? "",
        body: payload.body ?? "",
        attachments: payload.attachments ?? []
      })
    };
    if (payload.keepSnapshot) setComposeNotice("Your earlier unsent draft is kept; this message is not saved automatically. Use Save Draft to keep it.");
    setComposeOpen(true);
    loadSendAsOptions();
    // A reply or forward gets the signature (if the account wants one there);
    // a saved draft already has whatever its author left in it.
    if (payload.intent) startSignature(payload.intent);
    else stopSignature();
  }

  /**
   * Called at every sign-in, before its first render: another account's open
   * message is dropped without storing it, and so are its stored copies.
   */
  function bindComposeAccount(id: string) {
    clearOtherDraftSnapshots(id);
    if (composeOwner.current === id) return;
    composeOwner.current = id;
    knownMasked.current.clear();
    holdSession.current = {};
    composeSnapshotPending.current = false;
    setSendAsOptions([]);
    setPgpDiscoverySettings(null);
    setComposeUnlockOpen(false);
    setComposeOpen(false);
    resetComposeForm();
  }

  function trashComposeDraft() {
    discardComposeDraft();
    setComposeOpen(false);
  }

  /**
   * The person closes the window, which keeps the text for next time. Text
   * that cannot be stored keeps the window open instead, saying why, until it
   * can be or they choose closeComposeAnyway. Sign-out, another account, Trash
   * and a finished send do not come through here: they never wait or ask.
   */
  async function closeComposeWindow() {
    const run = ++closeRun.current;
    if (composeOpen && !composeIsSafe()) {
      const status = await autosaveNow();
      // Closed otherwise meanwhile, or closed again.
      if (run !== closeRun.current) return;
      if (status === "skipped" && userId && canStoreSnapshot() && !composeSnapshotKept.current) {
        // Overtaken by an edit or another save: close what is there now.
        await closeNow.current();
        return;
      }
      if (status !== "saved") {
        setComposeCloseBlocked(
          composeSnapshotKept.current ? "kept" : status === "failed" ? "failed" : needsUnlock() ? "locked" : "loading"
        );
        return;
      }
    } else if (autosavePending.current) {
      void autosaveNow();
    }
    closeComposeAnyway();
  }
  const closeNow = useRef(closeComposeWindow);
  useEffect(() => { closeNow.current = closeComposeWindow; });

  /** Closes without storing the text. An older stored copy stays as it is. */
  function closeComposeAnyway() {
    setComposeOpen(false);
    resetComposeForm();
  }

  useEffect(() => {
    composeOpenNow.current = composeOpen;
  }, [composeOpen]);

  useEffect(() => {
    if (!composeOpen) return;
    let cancelled = false;
    getPGPDiscoverySettings()
      .then((settings) => {
        if (!cancelled) setPgpDiscoverySettings(settings);
      })
      .catch(() => {
        if (!cancelled) setPgpDiscoverySettings(null);
      });
    return () => {
      cancelled = true;
    };
  }, [composeOpen]);

  // Who the key lookups below ask about, one address a line. A hosted server limits new
  // addresses a day, so there an address counts once it is complete (a chip, which leaving
  // the field makes of it too), never while it is typed. The send asks about all of them.
  const lookedUp = [composeTo, composeCc, composeBcc]
    .flatMap((f) => [...f.tokens.map((t) => t.email), ...(hosted ? [] : [f.draft])])
    .map((a) => (hosted && mailAddress(a)) || a.trim())
    .filter(Boolean)
    .join("\n");

  // Spec §6: when autoEncryptWhenKeyKnown is on, silently flip Encrypt on once
  // every current recipient already has a usable pinned key. Uses only the
  // contact-data-only recipients-check (no network discovery), never
  // auto-disables, and backs off entirely once the user has touched the
  // checkbox themselves this compose.
  useEffect(() => {
    if (!pgpDiscoverySettings?.autoEncryptWhenKeyKnown) return;
    if (composeEncrypt) return;
    if (composeEncryptOverridden) return;
    // A save or send under way uses the choice it started with.
    if (composeSending || composeSavingDraft) return;
    const addresses = lookedUp ? lookedUp.split("\n") : [];
    if (addresses.length === 0) return;
    let cancelled = false;
    const timeoutId = setTimeout(() => {
      checkPGPRecipients(addresses)
        .then(({ results }) => {
          if (cancelled) return;
          const byAddress = new Map(results.map((r) => [r.address.toLowerCase(), r]));
          const allVerified = addresses.every((addr) => byAddress.get(addr.toLowerCase())?.tier === "verified");
          if (allVerified) {
            setComposeEncrypt(true);
          }
        })
        .catch(() => {
          // Non-fatal: leave encryption off, user can still enable manually.
        });
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
    };
  }, [pgpDiscoverySettings, composeEncrypt, composeEncryptOverridden, composeSending, composeSavingDraft, lookedUp]);

  /** The hosted lookup, with the domains that are surely on this server: the hosted service's and those of the person's own addresses. */
  function hostedKeys(addresses: string[], sign: boolean) {
    const own = [accountAddress(), ...mailboxes.flatMap((m) => m.addresses)].filter(Boolean);
    return resolveHostedRecipients(addresses, sign, [...new Set([HOSTED_MAIL_DOMAIN, ...own.map(mailDomain)].filter(Boolean))]);
  }
  const hostedKeysNow = useEffectEvent(hostedKeys);

  function copiesOf(results: ResolvedRecipientKey[]): ComposeCopies {
    const names = (rs: ResolvedRecipientKey[]) => rs.map((r) => r.address);
    const asks = (r: ResolvedRecipientKey) => !r.usable && Boolean(r.brokenKey) && !composeWithoutKey.includes(r.address.toLowerCase());
    const broken = names(results.filter(asks));
    const unreachable = names(results.filter((r) => r.unreachable));
    return {
      encrypted: names(results.filter((r) => r.usable)), readable: names(results.filter((r) => !r.usable && !r.unreachable && !asks(r))),
      ...(broken.length > 0 ? { broken } : {}), ...(unreachable.length > 0 ? { unreachable } : {})
    };
  }
  const copiesNow = useEffectEvent(copiesOf);

  /** The user's answer when a confirmed key can't be used: they get what someone without a key gets. */
  function sendWithoutBrokenKeys() {
    const broken = composeCopies?.broken ?? [];
    setComposeWithoutKey((known) => [...known, ...broken.map((a) => a.toLowerCase())]);
    setComposeCopies((copies) => copies && { ...copies, readable: [...copies.readable, ...broken], broken: undefined });
    setComposeError("");
  }

  useEffect(() => {
    // What was said about other recipients is never left standing for these.
    setComposeCopies(null);
    if (!composeEncrypt) {
      setComposeClassicalRecipients([]);
      setComposeMissingKeyRecipients([]);
      setComposeRecipientTiers({});
      return;
    }
    const addresses = lookedUp ? lookedUp.split("\n") : [];
    if (addresses.length === 0) {
      setComposeClassicalRecipients([]);
      setComposeMissingKeyRecipients([]);
      setComposeRecipientTiers({});
      return;
    }
    let cancelled = false;
    const timeoutId = setTimeout(() => {
      if (hosted) {
        // The same answer the send uses, so what is said here is what happens.
        hostedKeysNow(addresses, signing)
          .then(({ results }) => {
            if (cancelled) return;
            setComposeCopies(copiesNow(results));
            setComposeClassicalRecipients(results.filter((r) => r.usable && r.selectedCapability !== "pq").map((r) => r.address));
            setComposeRecipientTiers(Object.fromEntries(results.map((r) => [r.address.toLowerCase(), r.tier])));
          })
          .catch((e) => {
            if (cancelled) return;
            setComposeCopies({ encrypted: [], readable: [], problem: toErrorMessage(e, "Could not check who can receive encrypted mail.") });
            setComposeClassicalRecipients([]);
            setComposeRecipientTiers({});
          });
        return;
      }
      checkPGPRecipients(addresses, signing)
        .then(({ results }) => {
          if (cancelled) return;
          const missing = results.filter((r) => !r.hasKey).map((r) => r.address);
          setComposeMissingKeyRecipients(missing);
          setComposeClassicalRecipients(
            results.filter(r => r.hasKey && (r.selectedCapability ?? r.capability) !== "pq").map(r => r.address)
          );
          setComposeRecipientTiers(
            Object.fromEntries(results.map((r) => [r.address.toLowerCase(), r.tier ?? "none"]))
          );
        })
        .catch(() => {
          if (!cancelled) {
            setComposeClassicalRecipients([]);
            setComposeMissingKeyRecipients([]);
            setComposeRecipientTiers({});
          }
        });
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
    };
  }, [hosted, composeEncrypt, signing, lookedUp]);

  // Send also says something about text that is still being typed. It goes with that text.
  const typed = [composeTo, composeCc, composeBcc].map((f) => f.draft.trim()).join("\n");
  const keepAboutChips = useEffectEvent(() => {
    const chips = new Set(lookedUp.split("\n").map((a) => a.toLowerCase()));
    const of = (list?: string[]) => list?.filter((a) => chips.has(a.toLowerCase()));
    const some = (list?: string[]) => (of(list)?.length ? of(list) : undefined);
    setComposeCopies((c) => c && { ...c, encrypted: of(c.encrypted) ?? [], readable: of(c.readable) ?? [], broken: some(c.broken), unreachable: some(c.unreachable) });
  });
  useEffect(() => { if (hosted) keepAboutChips(); }, [hosted, typed]);

  // Derived, not stored: the wording depends on composeSendLinkForKeyless, which
  // the user can flip without triggering a fresh recipient-key check, so this
  // has to recompute on every render rather than lag behind the checkbox.
  const composeQuantumWarning = composeClassicalRecipients.length > 0 ? `Not quantum-safe: ${composeClassicalRecipients.join(", ")} will receive classical encryption.` : "";
  const composeRecipientKeyWarning =
    composeMissingKeyRecipients.length === 0
      ? ""
      : composeSendLinkForKeyless
      ? `No PGP key on file for: ${composeMissingKeyRecipients.join(", ")} — they'll receive a one-time pickup link instead.`
      : `No PGP key on file for: ${composeMissingKeyRecipients.join(", ")} — sending will be refused unless you tick "Secure link if no key".`;

  /**
   * Seals the message for one keyless recipient and emails them a one-time
   * link. The key rides in the link's fragment, which the server never
   * receives on the fetch, so what it stores is ciphertext it cannot open.
   */
  async function sendSealedPickupLink(owner: SendOwner, address: string, body: string) {
    const { sealed, fragmentKey } = await sealPickup({
      subject: composeSubject,
      body,
      mode: "html",
      from: composeFrom || ""
    });
    requireSendOwner(owner);
    const created = await createSealedPickup(address, sealed);
    const link = `${created.url}#${fragmentKey}`;
    // The notice itself is ordinary mail: it carries the link, not the
    // message. It goes through the normal send path because there is no key
    // to encrypt it to — that is the whole situation being handled.
    await postJSON<{ ok: boolean }>("/api/mail/send", {
      from: composeFrom,
      to: address,
      subject: OUTER_PLACEHOLDER_SUBJECT,
      body:
        "You've received a message that was sent encrypted.\n\n" +
        "Since there's no PGP key on file for your address, you can read it once at the link below. " +
        "The message is encrypted in your browser using a key contained in the link itself" +
        // On a hosted server the mail with the link passes through that server too.
        (hosted ? ".\n\n" : ", so the server storing it cannot read it.\n\n") +
        link +
        "\n\nThis link expires in 7 days or as soon as it's opened, whichever comes first.",
      mode: "plain",
      encrypt: false,
      sign: false
    }, sendHeaders(owner));
  }

  /**
   * Encrypts and signs in the browser, then posts the ciphertext.
   *
   * Refuses rather than downgrading when a recipient has no usable key. The
   * server-side path falls back to a one-time pickup link for those, but that
   * works by storing the plaintext on the server — exactly what client-side
   * key protection exists to prevent — so it is not available here, and
   * quietly sending in the clear instead would be worse than failing.
   */
  /**
   * Sign without Encrypt: one RFC 3156 multipart/signed delivery to every
   * recipient, built and signed here. Needs no recipient keys, so nothing is
   * resolved and nothing is refused for a missing key. The Sent copy is still
   * encrypted to our own key: the server stores only ciphertext for this
   * account, whatever went out on the wire.
   */
  /** The whole compose state encrypted to the sender's own key, as a draft. */
  function encryptedDraft(to: string, body: string, date?: Date, others = { cc: fieldText(composeCc), bcc: fieldText(composeBcc) }): Promise<string> {
    return buildEncryptedDraft(
      {
        from: clientSenderAddress(),
        to: splitAddressList(to),
        cc: splitAddressList(others.cc),
        bcc: splitAddressList(others.bcc),
        subject: composeSubject,
        date
      },
      "text/html; charset=UTF-8",
      body,
      composeAttachments
    );
  }

  /** What a scheduled or held send adds to its request: the time, or the Send
   *  delay flag (a held message is dated now), and the encrypted draft it
   *  returns to Drafts as when canceled or unsendable. */
  async function scheduleFields(to: string, body: string, sendAt: Date | undefined, encrypted: boolean, hold = false) {
    if (!sendAt && !hold) return {};
    const fields = sendAt ? { sendAt: sendAt.toISOString() } : { sendDelay: true };
    return encrypted ? { ...fields, draftCopy: await encryptedDraft(to, body, sendAt) } : fields;
  }

  async function sendComposeSignedLocally(owner: SendOwner, to: string, body: string, sendAt?: Date, hold = false): Promise<SendResult> {
    if (needsUnlock()) {
      setComposeUnlockOpen(true);
      throw new SendNeedsUnlock();
    }
    const toList = splitAddressList(to);
    const ccList = splitAddressList(fieldText(composeCc));
    const bccList = splitAddressList(fieldText(composeBcc));
    const recipients = [...toList, ...ccList, ...bccList];
    if (recipients.length === 0) {
      throw new Error("Nothing to send: no recipients.");
    }
    // One delivery plus the Sent copy (and a scheduled or held draft) carry the attachments.
    const budget = encryptedAttachmentBudget(sendAt || hold ? 3 : 2);
    const attached = composeAttachments.reduce((sum, a) => sum + a.size, 0);
    if (composeAttachments.length > 0 && attached > budget) {
      throw new Error(`Attachments too large for a signed message: ${formatBytes(attached)} attached, ${formatBytes(budget)} allowed.`);
    }
    const envelope = { from: clientSenderAddress(), fromName: clientSenderName(), to: toList, cc: ccList, subject: composeSubject, date: sendAt };
    const delivery = await buildSignedDelivery(envelope, "text/html; charset=UTF-8", body, recipients, composeAttachments);
    const sentCopy = await buildEncryptedSentCopy(envelope, "text/html; charset=UTF-8", body, true, composeAttachments, recipients);
    const result = await sendClientEncryptedMail({
      from: clientSenderAddress(),
      subject: OUTER_PLACEHOLDER_SUBJECT,
      deliveries: [delivery],
      to: toList,
      cc: ccList,
      bcc: bccList,
      sentCopy,
      sentCopyEncrypted: true,
      mode: "html",
      signed: true,
      materialGeneration: await unlockedMaterialGeneration(),
      ...(await scheduleFields(to, body, sendAt, true, hold))
    }, sendHeaders(owner));
    return result;
  }

  /**
   * An encrypted copy for each recipient with a key. Without one: a secure link where that
   * is ticked; else a hosted server's recipients get a readable signed copy in the same
   * request, so all of it goes out or nothing, and elsewhere the send is refused.
   */
  async function sendComposeEncryptedLocally(owner: SendOwner, to: string, body: string, sendAt?: Date, hold = false): Promise<SendResult> {
    if (needsUnlock()) {
      // Open the prompt and stop. The composed body is deliberately not
      // stashed across the unlock: holding it would mean sending whatever was
      // captured at the moment of the first click, not what is on screen when
      // the user actually confirms.
      setComposeUnlockOpen(true);
      throw new SendNeedsUnlock();
    }

    const ccList = splitAddressList(fieldText(composeCc));
    const bccList = splitAddressList(fieldText(composeBcc));
    const toList = splitAddressList(to);

    const { results } = await (hosted ? hostedKeys : resolveRecipientKeys)([...toList, ...ccList, ...bccList], signing);
    const keyFor = new Map(results.filter((r) => r.usable && r.publicKey).map((r) => [r.address.toLowerCase(), r.publicKey!]));
    const missing = [...toList, ...ccList, ...bccList].filter((addr) => !keyFor.has(addr.toLowerCase()));

    // A BROKEN PIN IS NOT A MISSING KEY, and it must not be reported as one.
    //
    // tier "key_changed" means discovery found a key for this address whose
    // fingerprint does not match the one already pinned to their contact —
    // which is what a key rotation looks like, and also what an interception
    // attempt looks like. It was folded into `missing` and shown with the
    // wording for "never had a key", so the user was told nothing had changed
    // when the one thing worth telling them had. With "send a secure link if no
    // key" ticked they silently got a pickup link instead, and the broken pin
    // was never mentioned at all.
    const changed = results.filter((r) => r.tier === "key_changed").map((r) => r.address);
    if (changed.length > 0) {
      throw new Error(
        `The PGP key for ${changed.join(", ")} has CHANGED since you last saved it. That is what a ` +
          "key rotation looks like, and also what an interception attempt looks like. Verify the new " +
          "fingerprint with them out of band, then update their contact in Contacts. Nothing was sent."
      );
    }

    const copies = hosted ? copiesOf(results) : undefined;
    if (copies?.unreachable) {
      requireSendOwner(owner);
      setComposeCopies(copies);
      throw new Error(`${unreachableText(copies.unreachable)} Nothing was sent.`);
    }
    if (copies?.broken) {
      // A key was there and confirmed. Whether they get anything readable is the user's choice.
      requireSendOwner(owner);
      setComposeCopies(copies);
      throw new Error(`${brokenKeyText(copies.broken)} Nothing was sent.`);
    }
    const readable = hosted && !composeSendLinkForKeyless ? missing : [];
    const linked = readable.length > 0 ? [] : missing;
    if (readable.length > 0) {
      // Said before it happens: someone new in this list stops the send once.
      const said = new Set(composeCopies?.readable.map((a) => a.toLowerCase()));
      if (readable.some((a) => !said.has(a.toLowerCase()))) {
        requireSendOwner(owner);
        setComposeCopies({ encrypted: [...keyFor.keys()], readable });
        throw new Error(`No encryption key is available for ${readable.join(", ")}, so they would get a readable copy. Nothing was sent. Press Send again to send it.`);
      }
      if (!signing) {
        // Only signed or encrypted copies can share a request.
        if (keyFor.size === 0) return sendComposePlain(owner, to, body, sendAt, hold);
        throw new Error(`${cannotMixText(readable, composeFromMasked)} Nothing was sent.`);
      }
    }

    // Recipients with no key get a secure link instead: the message is
    // sealed here under a random key that travels in the link's fragment,
    // so the server stores ciphertext it cannot read. This is weaker than
    // PGP — whoever can read their mail has the key — so it is an explicit
    // choice, never a silent fallback.
    // A secure link is mailed when the message is sent; a frozen job cannot do that.
    if (linked.length > 0 && sendAt) {
      throw new Error(`Scheduled mail cannot use secure links. Add a PGP key for ${missing.join(", ")} in Contacts, or send it now.`);
    }
    if (linked.length > 0 && !composeSendLinkForKeyless) {
      throw new Error(
        `No usable PGP key for: ${missing.join(", ")}. Add their key in Contacts, tick "send a secure link" to send those recipients a one-time encrypted link instead, or turn off encryption.`
      );
    }
    // Secure links are mailed at send time, so a send that needs them is not held.
    const held = hold && linked.length === 0;
    const keyed = [toList, ccList, bccList].map((list) => list.filter((a) => keyFor.has(a.toLowerCase())));
    const [keyedTo, keyedCc, keyedBcc] = keyed;
    const delivered = (list: string[]) => list.filter((a) => keyFor.has(a.toLowerCase()) || readable.includes(a));

    const envelope = {
      from: clientSenderAddress(),
      fromName: clientSenderName(),
      // Every copy on a hosted server names all of To and Cc, and nobody in Bcc.
      to: hosted ? toList : keyedTo,
      cc: hosted ? ccList : keyedCc,
      subject: composeSubject,
      date: sendAt
    };
    // The readable copies: one for To and Cc, one for each Bcc.
    const isReadable = new Set(readable);
    const readableGroups = [[...toList, ...ccList].filter((a) => isReadable.has(a)), ...bccList.filter((a) => isReadable.has(a)).map((a) => [a])]
      .filter((group) => group.length > 0);
    // To/Cc share one ciphertext; each Bcc gets its own so they never appear
    // in one another's encryption headers.
    const groups = await splitEncryptionGroups([
      {
        recipients: [...keyedTo, ...keyedCc],
        publicKeys: [...keyedTo, ...keyedCc].map((a) => keyFor.get(a.toLowerCase())!)
      },
      ...keyedBcc.map((addr) => ({ recipients: [addr], publicKeys: [keyFor.get(addr.toLowerCase())!] }))
    ].filter((g) => g.recipients.length > 0));

    // A secure link seals the body only. Dropping the files without a word is
    // what this path used to do for every encrypted send; it must not survive
    // here for the keyless recipients.
    if (linked.length > 0 && composeAttachments.length > 0) {
      throw new Error(
        `Attachments cannot be sent through a secure link. Add a PGP key for ${missing.join(", ")} in Contacts, or remove the attachments.`
      );
    }

    let sent: SendResult = {};
    if (groups.length + readableGroups.length > 0) {
      // Every group and the Sent copy carries the attachments in full, so the
      // budget shrinks with each Bcc recipient. Checked before any encryption
      // so the refusal names the limit rather than arriving as a 413.
      const budget = encryptedAttachmentBudget(groups.length + readableGroups.length + (sendAt || held ? 2 : 1));
      const attached = composeAttachments.reduce((sum, a) => sum + a.size, 0);
      // Only a send that carries files is measured against the budget.
      if (composeAttachments.length > 0 && attached > budget) {
        throw new Error(
          `Attachments too large for an encrypted message: ${formatBytes(attached)} attached, ${formatBytes(budget)} allowed` +
            (bccList.length > linked.length ? ` with ${bccList.length} Bcc recipient(s).` : ".") +
            (hosted ? ` Share them with ${DRIVE_NAME} instead.` : "")
        );
      }
      const deliveries = groups.length > 0 ? await buildEncryptedDeliveries(envelope, "text/html; charset=UTF-8", body, groups, signing, composeAttachments) : [];
      if (readableGroups.length > 0) {
        const copy = await buildSignedDelivery(envelope, "text/html; charset=UTF-8", body, readableGroups[0], composeAttachments);
        deliveries.push(...readableGroups.map((recipients) => ({ ...copy, recipients })));
      }
      // The Sent copy is encrypted to our own key before it leaves the browser.
      // It used to be the raw composer HTML, which handed the server the
      // cleartext of a message it had just been given only as ciphertext — and
      // the real subject with it. The server refuses an unencrypted copy now,
      // so this is not optional.
      const classicalRecipients = groups.filter(group => group.quantumSafe !== true).flatMap(group => group.recipients);
      requireSendOwner(owner);
      setComposeClassicalRecipients(classicalRecipients);
      const sentCopy = await buildEncryptedSentCopy(envelope, "text/html; charset=UTF-8", body, signing, composeAttachments, [...classicalRecipients, ...readable],
        // The server carries the mail with a one-time link and its key, so that copy counts as readable.
        hosted ? { encrypted: groups.flatMap((g) => g.recipients), readable: [...readable, ...linked] } : undefined);
      sent = await sendClientEncryptedMail({
        from: clientSenderAddress(),
        // The real subject travels inside the ciphertext as a protected
        // header, exactly as it does for the deliveries.
        subject: OUTER_PLACEHOLDER_SUBJECT,
        deliveries,
        to: delivered(toList),
        cc: delivered(ccList),
        bcc: delivered(bccList),
        sentCopy,
        sentCopyEncrypted: true,
        mode: "html",
        signed: signing,
        materialGeneration: await unlockedMaterialGeneration(),
        ...(await scheduleFields(to, body, sendAt, true, held))
      }, sendHeaders(owner));
    }

    if (toList.length + ccList.length + bccList.length === 0) {
      throw new Error("Nothing to send: no recipients.");
    }

    // The keyed ciphertext above is already delivered and cannot be recalled,
    // so a link that fails here must not throw: that would report the whole
    // send as failed, and the retry it invites would deliver the keyed copy
    // twice. Every keyless recipient is attempted and the ones that got nothing
    // are named in the warning, which is the only form of this the user can
    // actually act on.
    //
    // The all-keyless case is the exception: nothing has been delivered, so
    // there is nothing to duplicate and a total failure is a real failure.
    const failedLinks = await deliverSealedPickupLinks(linked, (address) =>
      sendSealedPickupLink(owner, address, body)
    );
    if (groups.length === 0 && linked.length > 0 && failedLinks.length === linked.length) {
      throw new Error(
        `Could not send a secure link to any recipient (${failedLinks.join(", ")}). Nothing was sent.`
      );
    }
    return { ...sent, warning: combineWarnings(sent.warning ?? "", secureLinkWarning(failedLinks, linked.length)) };
  }

  /** The server builds this one, so it can read it. On a hosted server it is for a message nobody has a key for. */
  async function sendComposePlain(owner: SendOwner, to: string, body: string, sendAt: Date | undefined, hold: boolean): Promise<SendResult> {
    const encrypt = composeEncrypt && !hosted;
    // A client-custody account's drafts are encrypted, so a scheduled or
    // held plain send carries its returnable draft encrypted too. The
    // server never holds a secure-link send, so it needs neither.
    const custody = pgpCustody();
    const allowPickupFallback = pickupFallbackFlag(encrypt, composeSendLinkForKeyless);
    const plainHold = hold && !allowPickupFallback;
    const returnable = sendAt !== undefined || plainHold;
    if (returnable && custody === "unknown") {
      throw new Error(`Your PGP state could not be confirmed, so the message was not ${sendAt ? "scheduled" : "sent"}. Reload and try again.`);
    }
    if (returnable && custody === "client" && needsUnlock()) {
      setComposeUnlockOpen(true);
      throw new SendNeedsUnlock();
    }
    const scheduled = await scheduleFields(to, body, sendAt, false, plainHold);
    const pgpDraft = returnable && custody === "client" ? { pgpDraft: await encryptedDraft(to, body) } : {};
    return postJSON<SendResult>("/api/mail/send", {
      from: composeFrom,
      to,
      cc: fieldText(composeCc),
      bcc: fieldText(composeBcc),
      subject: composeSubject,
      body,
      mode: "html",
      attachments: composeAttachments.map(({ name, mimeType, dataBase64 }) => ({ name, mimeType, dataBase64 })),
      encrypt,
      sign: signing,
      allowPickupFallback,
      ...scheduled,
      ...pgpDraft
    }, sendHeaders(owner));
  }

  /**
   * Picks up a key set up in another tab ("Set up a key" opens one) since this
   * tab loaded. A failed check changes nothing here: reloading the session
   * directly would leave custody unknown, and autosave stops on that.
   */
  async function pickUpNewKey() {
    if (pgpCustody() !== "other") return;
    const fresh = await getPGPBootstrap().catch(() => null);
    if (fresh?.protection === "client") await loadPGPSession();
  }

  /** "Turn off Encrypt" on the refusal: the user's own choice, so nothing re-ticks it. */
  function turnOffComposeEncrypt() {
    setComposeEncryptOverridden(true);
    setComposeEncrypt(false);
    setComposeEncryptBlocked("");
    setComposeNotice("Encrypt is off. A draft saved now is stored as readable text.");
  }

  /** Whether From is still to be chosen, or a masked one can't be confirmed yet, saying so. */
  function fromMissing(): boolean {
    const unconfirmed = !mailboxesKnown && composeFromMasked;
    if (!unconfirmed && (!composeFromRequired || composeFrom)) return false;
    setComposeError(mailboxesKnown
      ? `Choose the address to send from: ${APP_NAME} could not tell which of your addresses this message belongs to.`
      : "Your addresses are not loaded yet. Try again in a moment.");
    return true;
  }

  /** Whether the text is still to be checked before a masked address sends it, saying so. */
  function textUnchecked(): boolean {
    if (!composeCheckText) return false;
    setComposeError("Check your text first: the note above says what for.");
    return true;
  }

  /** Sends now, or at sendAt when given. */
  async function sendComposeEmail(sendAt?: Date, driveChecked = false) {
    if (composeSending) return;
    sendAfterUnlock.current = null;
    const to = fieldText(composeTo);
    if (!to) {
      setComposeError("TO is required.");
      return;
    }
    if (fromMissing() || textUnchecked()) return;
    setComposeSending(true);
    setComposeError("");
    setComposeEncryptBlocked("");
    setComposeBillingURL("");
    setComposeSuccess("");
    const body = quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody;
    // Bound before any await: a sign-in change while this send is pending
    // stops it, and nothing that settles afterwards touches compose.
    const owner: SendOwner = { session: holdSession.current, userId: userIdNow.current };
    sendOwner.current = owner;
    const stale = () => sendOwner.current !== owner || sendOwnerStale(owner);
    try {
      const recipients = [to, fieldText(composeCc), fieldText(composeBcc)].flatMap(splitAddressList);
      const filesRefused = outboundFilesRefusal(outboundFiles, recipients, composeAttachments.length + filesInText(body));
      if (filesRefused) throw new Error(filesRefused);
      if (composeEncrypt && composeEncryptBlocked) await pickUpNewKey();
      if (!driveChecked && !(await drive.driveRecipientsOk(body, recipients, sendAt))) return;
      // The account's Send delay decides whether Send asks the server to hold
      // the message. Unreadable means not sent, never sent without the delay.
      const pressedAt = Date.now();
      const delaySeconds = sendAt ? 0 : await getSendDelay();
      requireSendOwner(owner);
      const hold = delaySeconds > 0;
      // A client-protected account's key is not on the server, so the server
      // cannot sign or encrypt on its behalf — the browser does it and posts
      // ciphertext. Falling through to /api/mail/send here would get a 409
      // (the server refuses rather than silently sending in the clear).
      let result: SendResult;
      if (hosted && !isClientProtected()) {
        throw new Error("Your mail key isn't ready, so nothing was sent. Reload and try again.");
      } else if (composeEncrypt && isClientProtected()) {
        const send = () => sendComposeEncryptedLocally(owner, to, body, sendAt, hold);
        try {
          result = await send();
        } catch (e) {
          // Someone set up or changed a key since the lookup. Nothing was sent, so look again, once.
          if (!hosted || !encryptionRequiredFrom409(e)) throw e;
          requireSendOwner(owner);
          result = await send();
        }
      } else if (signing && isClientProtected()) {
        result = await sendComposeSignedLocally(owner, to, body, sendAt, hold);
      } else {
        result = await sendComposePlain(owner, to, body, sendAt, hold);
      }
      if (stale()) return;
      const warning = result.warning ?? "";
      // Held: remember what reopens it if canceled. The countdown ends no later
      // than the server's release, whichever clock is ahead.
      const held: HeldSend | null = result.delayed && result.id && result.sendAt ? {
        id: result.id,
        userId,
        mailbox: composeMailbox,
        endsAt: Math.min(pressedAt + delaySeconds * 1000, Date.parse(result.sendAt)),
        draft: { sentTo: to, cc: fieldText(composeCc), bcc: fieldText(composeBcc), subject: composeSubject, body, attachments: composeAttachments, mailbox: composeMailbox },
        from: composeFrom,
        encrypt: composeEncrypt,
        sign: composeSign
      } : null;
      // A 200 with a warning means the message went out but something after
      // it did not — the Sent copy failed to save, some BCC deliveries
      // failed, or a pickup link could not be delivered. Closing the window
      // on that is how it used to reach nobody. Empty the form first (so the
      // window cannot be used to send the same message twice) and keep it
      // open carrying the warning; a clean send still closes as before.
      discardComposeDraft();
      if (held) {
        setComposeHolds((holds) => [...holds, held]);
        setComposeOpen(false);
      } else if (result.queued) {
        // The server keeps it and sends it by itself. An open window would invite a second send.
        setComposeQueued({ userId: userId ?? "", text: result.message ?? (warning ? `Queued — ${warning}` : "Queued: outside sending capacity is unavailable. Delivery will retry automatically.") });
        setComposeOpen(false);
      } else if (sendAt) {
        setComposeSuccess(`Scheduled for ${sendAt.toLocaleString()}. It is listed under Scheduled until it goes out.`);
      } else if (warning) {
        setComposeNotice(`Sent — ${warning}`);
      } else {
        setComposeOpen(false);
      }
    } catch (e) {
      if (e instanceof SendSessionChanged || stale()) return;
      if (e instanceof SendNeedsUnlock) {
        // The unlock prompt is the whole message; the send goes on once unlocked.
        sendAfterUnlock.current = { sendAt, driveChecked: true };
        return;
      }
      if (needsEncryptedDraft(e)) {
        setComposeEncryptBlocked(`This message can't be ${sendAt ? "scheduled" : "held for your send delay"} encrypted until you set up a key: a copy goes back to Drafts if it isn't sent. Nothing was sent. Your message is still here.`);
        return;
      }
      const current = changedSenderName(e);
      if (current !== undefined) {
        // Changed in another tab or on another device while this was written.
        // Nothing went out; the draft stays, and the next Send uses the new name.
        setSenderName((view) => (view ? { ...view, ...current } : view));
        setComposeError(`Not sent: your sender name or address changed while you were writing. Your name is now ${current.effective ? `“${current.effective}”` : "not shown"}. Check the message and send it again.`);
        return;
      }
      // Checked BEFORE the keyless case: a changed key must never be described
      // as a missing one, or the user is pointed at the pickup fallback in
      // exactly the situation where mailing plaintext is worst.
      const keyChanged = keyChangedRecipientsFrom409(e);
      const keyless = keylessRecipientsFrom409(e);
      const message =
        keyChanged !== null
          ? `The PGP key on file for ${keyChanged.join(", ")} no longer matches the key now published for that address. This can mean the key was rotated — or substituted. Verify the new fingerprint with them directly, then update the contact. This message was NOT sent, and a pickup link is not offered here.`
          : keyless !== null
            ? `No PGP key on file for: ${keyless.join(", ")}. Tick "Secure link if no key" to send those recipients a one-time pickup link instead (stored on this server in plaintext for 7 days), or remove them from the recipients.`
            : mailSendErrorMessage(e);
      setComposeBillingURL(externalSendRefusal(e)?.billingURL ?? "");
      setComposeError(`Send failed: ${message}`);
    } finally {
      // A send another account started since is still running.
      if (sendOwner.current === owner) setComposeSending(false);
    }
  }

  /**
   * Cancels the held send and reopens it to edit. The server also returns it
   * to Drafts, the copy every other client sees. Refused once release started.
   */
  async function cancelHeldSend(id: string) {
    const held = composeHolds.find((h) => h.id === id);
    if (!held || held.canceling) return;
    const session = holdSession.current;
    // Nothing settles into a later session: signed out, or another user.
    const stale = () => session !== holdSession.current || userIdNow.current !== held.userId;
    updateHold(id, { canceling: true, error: "" });
    try {
      const result = await cancelScheduled(held.mailbox, held.id);
      if (stale()) return;
      updateHold(id, null);
      const drafts = result.warning ? "It will be saved to Drafts shortly." : "A copy is in Drafts.";
      if (composeOpenNow.current) {
        setComposeNotice(`Sending canceled. ${drafts}`);
        return;
      }
      openDraftInCompose(held.draft);
      chooseFrom(held.from);
      setComposeEncryptOverridden(true);
      setComposeEncrypt(held.encrypt);
      composeSignOverridden.current = true;
      setComposeSign(held.sign);
      setComposeNotice(`Sending canceled. Edit it and send again. ${drafts}`);
    } catch (e) {
      if (stale()) return;
      if (isSessionChanged(e)) {
        // Not late: this tab's sign-in is another account's now, and only the sender may cancel.
        updateHold(id, { canceling: false, error: "This tab is now signed in as a different account; only the account that sent this message can cancel it." });
      } else if (e instanceof HttpError && e.status === 409) {
        updateHold(id, { canceling: false, late: true });
      } else {
        updateHold(id, { canceling: false, error: toErrorMessage(e, "could not cancel sending") });
      }
    }
  }

  /** Changes one hold, or drops it with null. */
  function updateHold(id: string, change: Partial<HeldSend> | null) {
    setComposeHolds((holds) => (change ? holds.map((h) => (h.id === id ? { ...h, ...change } : h)) : holds.filter((h) => h.id !== id)));
  }

  /** Sign-out: forget every hold and ignore whatever settles later. The server still sends them. */
  function resetHeldSends() {
    holdSession.current = {};
    setComposeHolds([]);
    setComposeQueued({ userId: "", text: "" });
  }

  // An unsigned message to people with keys and people without: it can only go out in two.
  const composeCannotMix = hosted && !signing && !composeSendLinkForKeyless && !composeCopies?.broken
    && composeCopies !== null && composeCopies.encrypted.length > 0 && composeCopies.readable.length > 0;

  /**
   * The open message as two: only is who one of them goes to. Null when one would have
   * nobody in To, except that a single person can simply move there.
   */
  function recipientsSplit(only: string[]) {
    const wanted = new Set(only.map((a) => a.toLowerCase()));
    const part = (inside: boolean) => withSomeoneInTo(recipientsNow().map((list) => list.filter((a) => wanted.has(a.toLowerCase()) === inside)));
    const [theirs, rest] = [part(true), part(false)];
    return theirs && rest && { theirs, rest };
  }
  const composeSplit = composeCannotMix ? recipientsSplit(composeCopies.readable) : null;

  /** To, Cc and Bcc as they are now. */
  function recipientsNow() {
    return [composeTo, composeCc, composeBcc].map((f) => splitAddressList(fieldText(f)));
  }
  const recipientsLater = useRef(recipientsNow);
  useEffect(() => { recipientsLater.current = recipientsNow; });

  /** Saves the message for the people without a key as a draft; this window keeps the others. */
  async function splitCompose() {
    if (!composeSplit) return;
    const { theirs } = composeSplit;
    const list = (addresses: string[]) => addresses.join(", ");
    if (!(await saveComposeDraft({ to: list(theirs.to), cc: list(theirs.cc), bcc: list(theirs.bcc) }))) return;
    // Only they leave, whatever the fields hold by now.
    const gone = new Set([...theirs.to, ...theirs.cc, ...theirs.bcc].map((a) => a.toLowerCase()));
    const left = recipientsLater.current().map((addresses) => addresses.filter((a) => !gone.has(a.toLowerCase())));
    const rest = withSomeoneInTo(left) ?? { to: left[0], cc: left[1], bcc: left[2] };
    const known = [composeTo, composeCc, composeBcc].flatMap((f) => f.tokens);
    const field = (addresses: string[]) => ({ tokens: addresses.map((email) => known.find((t) => t.email === email) ?? { email, isCustom: true }), draft: "" });
    setComposeTo(field(rest.to));
    setComposeCc(field(rest.cc));
    setComposeBcc(field(rest.bcc));
    setComposeSuccess(`The message for ${list([...theirs.to, ...theirs.cc, ...theirs.bcc])} is in Drafts. This window keeps the message for the others. Neither has been sent.`);
  }

  /** Saves the message, or with part a copy of it for those people alone. Reports whether it did. */
  async function saveComposeDraft(part?: { to: string; cc: string; bcc: string }): Promise<boolean> {
    if (composeSavingDraft) return false;
    const to = part?.to ?? fieldText(composeTo);
    if (!to) {
      setComposeError("TO is required.");
      return false;
    }
    // Kept in this browser before anything can refuse the save.
    if (autosavePending.current) void autosaveNow();
    // A stored draft names its From, and would name the account.
    if (fromMissing() || textUnchecked()) return false;
    setComposeSavingDraft(true);
    setComposeError("");
    setComposeEncryptBlocked("");
    setComposeBillingURL("");
    setComposeSuccess("");
    const body = quillInstanceRef.current?.root.innerHTML ?? composeHtmlBody;
    const text = composeText();
    const session = holdSession.current;
    const moved = () => session !== holdSession.current; // another account signed in meanwhile
    try {
      const cc = part?.cc ?? fieldText(composeCc);
      const bcc = part?.bcc ?? fieldText(composeBcc);
      if (composeEncrypt) await pickUpNewKey();
      if (moved()) return false;
      // Tri-state on purpose: an unloaded or failed bootstrap must not read
      // as "not client custody" and send the draft in the clear.
      const custody = pgpCustody();
      if (custody === "unknown") {
        throw new Error("Your PGP state could not be confirmed, so the draft was not saved. Reload and try again.");
      }
      if (custody === "client") {
        // A client-custody draft is encrypted to the user's own key before it
        // leaves the browser: the Drafts folder sits on the same IMAP server
        // as the Sent copy, and a plaintext draft there gave that server the
        // text of a message the user was about to encrypt.
        if (needsUnlock()) {
          setComposeUnlockOpen(true);
          throw new Error("Your PGP key is locked — unlock it, then save again.");
        }
        const budget = encryptedAttachmentBudget(2);
        const attached = composeAttachments.reduce((sum, a) => sum + a.size, 0);
        if (composeAttachments.length > 0 && attached > budget) {
          throw new Error(`Attachments too large for an encrypted draft: ${formatBytes(attached)} attached, ${formatBytes(budget)} allowed.`);
        }
        const pgpDraft = await encryptedDraft(to, body, undefined, { cc, bcc });
        if (moved()) return false;
        // The plaintext fields carry the placeholder and nothing else; the
        // server ignores them for an encrypted draft but must not be handed
        // the real text anyway. To is already in the wrapper's outer headers;
        // Cc and Bcc travel only inside the ciphertext, so they stay here.
        await postJSON<{ ok: boolean }>("/api/mail/draft", {
          to,
          subject: OUTER_PLACEHOLDER_SUBJECT,
          body: "",
          mode: "html",
          attachments: [],
          pgpDraft
        }, mailboxHeaders(composeMailbox));
      } else if (composeEncrypt) {
        // Nothing here can encrypt it, and saving it readable is what Encrypt
        // rules out. The text stays in this window and in the autosave.
        setComposeEncryptBlocked("This draft can't be saved encrypted until you set up a key, so nothing was saved to Drafts. Your message is still here.");
        return false;
      } else {
        await postJSON<{ ok: boolean }>("/api/mail/draft", {
          to,
          cc,
          bcc,
          subject: composeSubject,
          body,
          mode: "html",
          attachments: composeAttachments.map(({ name, mimeType, dataBase64 }) => ({ name, mimeType, dataBase64 })),
          encrypt: composeEncrypt,
          ...(composeFrom ? { from: composeFrom } : {})
        }, mailboxHeaders(composeMailbox));
      }
      if (moved()) return false;
      if (part) return true; // the open message itself isn't stored yet
      // The work is now a real IMAP draft, so the local safety net has
      // nothing left to protect. Clear it rather than leave a stale copy to
      // resurrect over the saved one on next open.
      if (userId && !composeSnapshotKept.current) {
        clearDraftSnapshot(userId);
      }
      composeSafe.current = { text, encrypt: composeEncrypt };
      setComposeCloseBlocked("");
      setComposeSuccess("Draft saved.");
      return true;
    } catch (e) {
      if (!moved()) setComposeError(`Draft not saved: ${toErrorMessage(e, "failed to save draft")}`);
      return false;
    } finally {
      if (!moved()) setComposeSavingDraft(false);
    }
  }

  function addTokenToField(field: "to" | "cc" | "bcc", token: RecipientToken) {
    const setters: Record<"to" | "cc" | "bcc", typeof setComposeTo> = {
      to: setComposeTo,
      cc: setComposeCc,
      bcc: setComposeBcc
    };
    if (composeSending || composeSavingDraft) return; // the fields are locked
    const setField = setters[field];
    if (hosted) token = { ...token, email: mailAddress(token.email) || token.email };
    setField((prev) => {
      if (isDuplicateInField(prev.tokens, token.email)) {
        if (composeNoticeTimeoutRef.current) {
          clearTimeout(composeNoticeTimeoutRef.current);
        }
        setComposeNotice(`${token.name ?? token.email} is already in ${field.toUpperCase()}.`);
        composeNoticeTimeoutRef.current = setTimeout(() => {
          setComposeNotice("");
          composeNoticeTimeoutRef.current = null;
        }, 3000);
        return prev;
      }
      return { tokens: [...prev.tokens, token], draft: "" };
    });
  }

  // The newest render's send: an unlock that settles later must send what
  // compose holds now, never the state from when the prompt opened.
  const sendNow = useRef(sendComposeEmail);
  useEffect(() => { sendNow.current = sendComposeEmail; });

  /** The unlock prompt closed: continue the send that opened it, or drop it. */
  function settleSendAfterUnlock(unlocked: boolean) {
    const pending = sendAfterUnlock.current;
    sendAfterUnlock.current = null;
    if (!pending) return;
    if (unlocked) void sendNow.current(pending.sendAt, pending.driveChecked);
    else setComposeError("Not sent: your PGP key is still locked.");
  }

  return {
    composeOpen, composeSending, composeSavingDraft, composeError, composeEncryptBlocked: composeEncrypt ? composeEncryptBlocked : "", turnOffComposeEncrypt, composeBillingURL, composeCloseBlocked, composeSuccess, composeNotice, setComposeNotice, composeAutosaveFailed,
    composeFrom, setComposeFrom: chooseFrom, composeFromChoices, composeFromRequired, composeCheckText, textChecked: () => { draftUnchecked.current = false; setComposeCheckText(false); setComposeError(""); }, composeAccountOnly: accountOnly, sendAsOptions,
    composeTo, setComposeTo, composeCc, setComposeCc, composeBcc, setComposeBcc, addTokenToField,
    composeSubject, setComposeSubject, composeAttachments, removeComposeAttachment, handleAttachmentPick, composeFilesBlocked,
    composeEncrypt, setComposeEncrypt, setComposeEncryptOverridden, composeSign: signing, composeFromMasked, setComposeSign, composeSignOverridden,
    composeSendLinkForKeyless, setComposeSendLinkForKeyless, composeRecipientTiers, composeRecipientKeyWarning, composeQuantumWarning,
    composeHosted: hosted, composeCopies, composeCannotMix, composeCanSplit: composeSplit !== null, splitCompose, sendWithoutBrokenKeys,
    composeUnlockOpen, setComposeUnlockOpen, composeSnapshotPending, restoreComposeSnapshot, settleSendAfterUnlock,
    quillEditorRef: setQuillHost, attachmentInputRef,
    openComposeWindow, openDraftInCompose, bindComposeAccount, closeComposeWindow, closeComposeAnyway, trashComposeDraft, sendComposeEmail, saveComposeDraft,
    composeHolds: composeHolds.filter((h) => h.userId === userId),
    composeQueued: composeQueued.userId === (userId ?? "") ? composeQueued.text : "", dismissComposeQueued: () => setComposeQueued({ userId: "", text: "" }),
    cancelHeldSend, dismissHeldSend: (id: string) => updateHold(id, null), resetHeldSends,
    drive
  };
}
