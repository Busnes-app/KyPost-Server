import { useEffect, useEffectEvent, useId, useLayoutEffect, useMemo, useRef, useState, type TouchEvent } from "react";
import { SpamDialog, useCanWithdrawOwnIntent } from "./read/SpamDialog";
import { OutOfOfficeBar } from "../components/OutOfOfficeBar";
import { Link, useSearchParams } from "react-router";
import { escapeHtmlText, processEmailHtml, processFramedEmailHtml, resolveBodyMode } from "../lib/emailHtml";
import { FRAME_SANDBOX, frameCsp, PRINT_MAIL_RULES } from "./read/EmailBodyFrame";
import { MailBody } from "./read/MailBody";
import { DecryptedAttachments, inlineImageMap } from "./read/DecryptedAttachments";
import { EncryptionCell } from "./read/EncryptionCell";
import { MessageProtectionDetails } from "./read/MessageProtectionDetails";
import { SignatureBadge } from "./read/SignatureBadge";
import { OtpCard } from "./read/OtpCard";
import { InviteCard } from "./read/InviteCard";
import { inviteAttachment } from "./read/invite";
import { displayBody, displaySubject } from "./read/body";
import { firstAddressFromText, listAddressesFromText, plusBase } from "../lib/addressText";
import { openNewMeeting } from "../lib/meetingLink";
import { ChatButton } from "../components/ChatButton";
import { isFlaggedPhishing } from "../lib/phishing";
import { decryptMessage, verifySignedMessage } from "../lib/pgpClient";
import { MoreAddressKeysError } from "../lib/addressKeys";
import { NoMessageKeyError } from "../lib/pgpEngine";
import { getPGPMessagePayload } from "../api/pgp";
import { listContacts } from "../api/contacts";
import { privateContacts } from "../lib/contactBook";
import { listGeneration, listHeaders, listKey, listSenderName, protectedSenderName, rememberDecrypted, useListHeaders } from "./read/listHeaders";
import { accountAddress, isClientProtected, needsUnlock, pgpCustody, subscribePGPSession, type PGPSessionState } from "../lib/pgpSession";
import { PgpUnlockDialog } from "../components/PgpUnlockDialog";
import { apiURL, downloadFile, getBytes, getJSON, mailboxHeaders, postJSON, selectedMailboxId, toErrorMessage } from "../api/client";
import { usePagination } from "../hooks/usePagination";
import { isOwnMailbox, mailboxName, useMailboxes } from "../app/mailboxes";
import { standardMailboxKind, standardMailboxPath } from "../app/mailboxKind";
import type { DraftComposePayload } from "../app/types";
import { PageTabs } from "../components/PageTabs";
import { ArchiveIcon, ArrowLeftIcon, CheckIcon, ClockIcon, FlagIcon, CloseIcon, ImageIcon, PaperclipIcon, PlusIcon, PrintIcon, RefreshIcon, SearchIcon, TrashIcon, WarningIcon } from "./read/icons";
import { ListSplitter } from "./read/ListSplitter";
import { useReadingPane } from "./read/readingPane";
import { SnoozeDialog } from "./read/SnoozeDialog";
import { FlagDialog } from "./read/FlagDialog";
import { ReaderMoreActions } from "./read/ReaderMoreActions";
import { listMailBlocks, mailUserHeaders } from "../api/mailBlocks";
import { useAuth } from "../auth";
import { sortTime } from "../lib/snooze";
import { isStorageSlow, STORAGE_SLOW, whileStorageSlow } from "../lib/slowStorage";
import { ConversationCards } from "./read/ConversationCards";
import { conversationOf, groupRows, openTarget, rowCount, rowIds, rowNewest, rowSenders, type Conversation, type ListRow, type SentMember } from "./read/conversations";

import type {
  InboxEmail,
  MessageBody,
  DecryptedView,
  AttachmentInfo,
  ReadPageProps,
  InboxAction,
  InboxActionResponse,
  KeywordActionResponse,
  SortKey,
  SortDirection,
  SwipeTone,
  SwipeRowState
} from "./read/types";
import {
  EMAILS_PER_PAGE,
  SWIPE_HINT_THRESHOLD,
  SWIPE_ACTIVATE_THRESHOLD,
  SWIPE_DISMISS_RATIO,
  SWIPE_MAX_OFFSET_RATIO,
  SWIPE_HAPTICS_STORAGE_KEY,
  READING_PANE_QUERY
} from "./read/types";
import type { InboxDeltaResponse } from "./read/inboxDelta";
import { encryptionState, MORE_KEYS, NO_ACCESS } from "./read/encryption";
import { SaveToDrive } from "./read/SaveToDrive";
import { OfficeActions } from "./read/OfficeActions";
import { loadDriveStatus, officeViewable, type DriveStatus } from "../api/kydrive";
import { applyInboxDelta, messageIDsIn, withRestored, withoutMessages } from "./read/inboxDelta";
import { displayName, displayText, formatBytes, formatTimestamp, formatInboxListTime, formatReaderTime, formatUpdatedLabel } from "./read/format";
import {
  ensureSubjectPrefix,
  escapeHtml,
  buildReplyBody,
  buildForwardBody,
  buildReplyAllRecipients,
  replyFromAddress
} from "./read/compose";
import { APP_NAME, CALENDAR_NAME } from "../brand";

// Visible-tab inbox refresh; the cursor makes each one a cheap delta.
const INBOX_REFRESH_MS = 30_000;

const SEARCH_FIELDS = [
  ["all", "All"],
  ["sender", "Sender"],
  ["subject", "Subject"],
  ["body", "Body"]
] as const;
type SearchField = (typeof SEARCH_FIELDS)[number][0];

/** Base64 of decoded bytes, chunked so a large attachment does not blow the call stack. */
function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

/** How much of a sender-written name and subject a row shows. */
const NAME_SHOWN = 80;
const SUBJECT_SHOWN = 200;

/** The reader's sender: a capped, cleaned name (the protected one first, as in the list) and the full address, or the cleaned value. */
function readerSender(sender: string, protectedFrom?: string): string {
  const name = displayText(protectedSenderName(sender, protectedFrom) || displayName(sender), NAME_SHOWN);
  const address = displayText(firstAddressFromText(sender), 320);
  return (name && address ? `${name} <${address}>` : displayText(sender, 400)) || "-";
}

export function ReadPage({ onOpenDraft, onCompose, folders = [], calendarOrigin = "", chatOrigin = "" }: ReadPageProps) {
  const auth = useAuth();
  const blockUserId = auth.authenticated && (auth.ssoSession || auth.hasPassword !== false) ? auth.userId : undefined;
  const [blocksAvailableFor, setBlocksAvailableFor] = useState("");
  useEffect(() => {
    if (!blockUserId) return;
    let live = true;
    void listMailBlocks(blockUserId).then((data) => {
      if (live) setBlocksAvailableFor(data ? blockUserId : "");
    }, () => {
      if (live) setBlocksAvailableFor("");
    });
    return () => { live = false; };
  }, [blockUserId]);
  const blockSession = blockUserId && blocksAvailableFor === blockUserId
    ? { userId: blockUserId, kySignOn: auth.ssoSession === true, hasPassword: auth.hasPassword !== false }
    : null;
  const searchScopeName = useId();
  const searchInputRef = useRef<HTMLInputElement>(null);
  const readingPane = useReadingPane();
  const readerMenuOpenRef = useRef(false);
  const [searchParams, setSearchParams] = useSearchParams();
  // App remounts this page on a switch, so the mailbox read here is fixed for its life.
  const [box] = useState(selectedMailboxId);
  const { mailboxes, known: mailboxesKnown = true } = useMailboxes();
  const boxName = mailboxes.length > 1 ? mailboxes.find((m) => (box ? m.id === box : m.kind === "primary")) : undefined;
  const ownBox = isOwnMailbox(mailboxes, box);
  // A folder URL names its mailbox (box=, absent for the primary); one from another
  // mailbox, as Back can replay after a switch, falls back to that mailbox's Inbox.
  const folder = (searchParams.get("mailbox") || "").trim();
  const staleFolder = folder !== "" && (searchParams.get("box") ?? "") !== box;
  const mailbox = staleFolder ? "" : folder;
  // Invalidate pending actions at the folder commit, even if we return to
  // the same folder before the server answers. IMAP UIDs are folder-local.
  const folderGeneration = useRef(0);
  useLayoutEffect(() => {
    const next = folderGeneration.current + 1;
    return () => { folderGeneration.current = next; };
  }, [mailbox]);
  useEffect(() => {
    if (!staleFolder) return;
    setSearchParams((current) => {
      const next = new URLSearchParams(current);
      next.delete("mailbox");
      next.delete("box");
      return next;
    }, { replace: true });
  }, [staleFolder, setSearchParams]);
  const openDraft = (payload: DraftComposePayload) => onOpenDraft?.({ ...payload, mailbox: box });
  const isInboxMailbox = mailbox.length === 0;
  const [tabs, setTabs] = useState<string[]>([]);
  const [byTab, setByTabState] = useState<Record<string, InboxEmail[]>>({});
  // byTabRef mirrors byTab synchronously, because loadInbox has to fold a delta
  // into the CURRENT window and it runs from an interval closure that captured
  // some earlier render's byTab. Reading the state variable there merges the
  // delta into a stale window and resurrects deleted mail.
  const byTabRef = useRef<Record<string, InboxEmail[]>>({});
  // The server's version of the list held here, "" once anything here changed it: an answer
  // of "unchanged" is about the list the server sent, not about one edited since.
  const versionRef = useRef("");
  function setByTab(
    next:
      | Record<string, InboxEmail[]>
      | ((current: Record<string, InboxEmail[]>) => Record<string, InboxEmail[]>)
  ) {
    const value = typeof next === "function" ? next(byTabRef.current) : next;
    byTabRef.current = value;
    versionRef.current = "";
    setByTabState(value);
  }
  const [activeTab, setActiveTab] = useState<string>("");
  const [spamTarget, setSpamTarget] = useState<InboxEmail | null>(null);
  const reportActor = auth.userId;
  const canCreateReport = !box || Boolean(boxName && (boxName.kind !== "shared" || boxName.canReport));
  const folderKind = standardMailboxKind(folders.find((f) => f.path === mailbox) ?? { path: mailbox, deletable: false });
  const inJunk = folderKind === "junk";
  const [selected, setSelected] = useState<InboxEmail | null>(null);
  // Locally decrypted bodies for client-protected accounts, keyed by message
  // id. The server hands over ciphertext only (see /api/mail/pgp-payload);
  // nothing decrypted here is ever sent back to it.
  const [decrypted, setDecrypted] = useState<Record<string, DecryptedView>>({});
  // Set by "Try more addresses": where the next try of that one message starts.
  const [keySearch, setKeySearch] = useState<{ key: string; from: number } | null>(null);
  const [decryptingId, setDecryptingId] = useState("");
  const [verifyingId, setVerifyingId] = useState("");
  const [pgpUnlockOpen, setPgpUnlockOpen] = useState(false);
  const [pgpSession, setPgpSession] = useState<PGPSessionState | null>(null);
  // "" once a body has arrived (or none was expected), "loading" while the
  // fetch is in flight, otherwise the failure to show in the body's place —
  // an empty pane must not read as "this message has no text" when the fetch
  // is what failed.
  const [bodyStatus, setBodyStatus] = useState("");
  // The failure shown is one another try can clear.
  const [bodyRetry, setBodyRetry] = useState(false);
  // Storage is slow: the open message's body or ciphertext is being asked for again, or the
  // ciphertext was given up. slowSince is when that began for this message, 0 for not yet.
  const [bodySlow, setBodySlow] = useState(false);
  const [payloadSlow, setPayloadSlow] = useState<"" | "trying" | "stopped">("");
  const [signatureSlow, setSignatureSlow] = useState(false); // the check of a signature was given up
  const slowSince = useRef(0);
  const opened = useRef(new AbortController()); // ends the open message's requests when it is left
  const [askedAgain, setAskedAgain] = useState(0); // presses of "Try again"
  const preloading = useRef(new AbortController()); // ends the preload's request when the folder is left
  const bodyCacheRef = useRef(new Map<string, Promise<MessageBody>>());
  const [attachments, setAttachments] = useState<AttachmentInfo[]>([]);
  const [attachmentsLoading, setAttachmentsLoading] = useState(false);
  const [attachmentsError, setAttachmentsError] = useState("");
  const [drive, setDrive] = useState<DriveStatus>({ available: false });
  const driveOn = drive.available;
  useEffect(() => {
    let live = true;
    void loadDriveStatus().then((s) => { if (live) setDrive(s); });
    return () => { live = false; };
  }, []);
  // Bumped per opened message, so a late list cannot land on another message.
  const attachmentsLoadRef = useRef(0);
  const [keywordDraft, setKeywordDraft] = useState("");
  const [availableKeywords, setAvailableKeywords] = useState<string[]>([]);
  const emailReaderDialogRef = useRef<HTMLDialogElement | null>(null);
  const readerTitleRef = useRef<HTMLHeadingElement | null>(null);
  const [selectedMessageIds, setSelectedMessageIds] = useState<string[]>([]);
  // run-4 finding M7: this used to be a bare boolean, cleared by
  // openEmailDetails. That made the opt-in correct only for messages opened
  // through that one function — and the search-results table called
  // setSelected directly, so a user who unblocked a newsletter's images and
  // then opened an attacker's message from search rendered it through the
  // permissive branch having never opted in for it, firing every tracking
  // pixel in it.
  //
  // Storing the message the grant was made for, rather than a bare "granted",
  // makes that drift impossible: any future route to a selected message fails
  // closed, because a grant for some other message simply doesn't match.
  const [showImagesFor, setShowImagesFor] = useState<string | null>(null);
  const showImages = selected !== null && showImagesFor === selected.messageId;
  const [showRawEmail, setShowRawEmail] = useState(false);
  const [loading, setLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("time");
  const [sortDirection, setSortDirection] = useState<SortDirection>("desc");
  const [lastLoadedAt, setLastLoadedAt] = useState<Date | null>(null);
  // The folder the listed mail was loaded from; null before the first load.
  const [loadedFolder, setLoadedFolder] = useState<string | null>(null);
  // Re-renders every 30s so relative times (row times, the refresh tooltip) stay current.
  const [, setClockTick] = useState(0);
  const [swipeRows, setSwipeRows] = useState<Record<string, SwipeRowState>>({});
  const [searchMode, setSearchMode] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchField, setSearchField] = useState<SearchField>("all");
  const [searchResults, setSearchResults] = useState<InboxEmail[]>([]);
  const [searching, setSearching] = useState(false);
  const [swipeRemovedIds, setSwipeRemovedIds] = useState<string[]>([]);
  const [swipeHapticsEnabled, setSwipeHapticsEnabled] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SWIPE_HAPTICS_STORAGE_KEY) !== "false";
    } catch {
      return true;
    }
  });
  const [refillAnimationTick, setRefillAnimationTick] = useState(0);
  // By the folder's \Drafts role, else its name: "Brouillons" is Drafts and
  // "Old drafts correspondence" is not.
  const isDraftMailbox =
    mailbox !== "" && folderKind === "drafts";
  // The server's fixed snooze folder (adapters/imap/snooze.go).
  const isSnoozedMailbox = mailbox === "Snoozed";
  const [snoozeTarget, setSnoozeTarget] = useState<{ ids: string[]; fromReader: boolean } | null>(null);
  // Messages flagged here (folder and ID), which KyCalendar may follow as tasks (docs/KYCALENDAR.md).
  const [flagged, setFlagged] = useState<Set<string>>(() => new Set());
  const [flagTarget, setFlagTarget] = useState<string[] | null>(null);
  // KyCalendar follows this user's flags as tasks, so the Flag dialog says so.
  const [flagTasks, setFlagTasks] = useState(false);
  const flagKey = (folder: string, id: string) => `${folder}\n${id}`;
  // Wake time per row of the Snoozed folder, for its "until" label.
  const [snoozeUntil, setSnoozeUntil] = useState<Record<string, string>>({});
  // Settings → Mail → Conversations, stored per user; off until the answer arrives.
  const [conversationsOn, setConversationsOn] = useState(false);
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const grouping = ownBox && conversationsOn && !isDraftMailbox;
  // The mailbox the inbox listing actually used. loadInbox omits the parameter
  // entirely when this is empty and lets the server resolve the account's
  // configured folder, so anything that must describe the SAME message has to
  // send the same value. Substituting a literal "INBOX" made
  // /api/mail/pgp-payload read INBOX's UID N while the pane showed the
  // configured folder's UID N — a different message.
  const listedMailbox = mailbox;


  // An IMAP UID is unique within ONE mailbox, and `messageId` is a bare UID
  // (adapters/imap/client.go:657). Keying the local-verdict map on it alone let
  // a verdict computed for one mailbox's UID 7 be served for a DIFFERENT
  // message at UID 7 in another — including its green "signature verified"
  // badge. Qualify with `mailbox` as listed: "" and "INBOX" select different
  // folders when the account's default is another folder. A folder that was
  // rebuilt numbers its mail anew, so time and sender count too (listKey).
  const decryptedKey = (item: Pick<InboxEmail, "messageId" | "atUtc" | "sender">) => listKey(box, mailbox, item);
  const withdrawalTarget = inJunk && boxName?.kind === "shared" && !canCreateReport ? selected : null;
  const canWithdrawOwnIntent = useCanWithdrawOwnIntent(box, reportActor, withdrawalTarget?.messageId,
    withdrawalTarget ? decrypted[decryptedKey(withdrawalTarget)]?.receipt ?? withdrawalTarget.receipt : undefined);
  const selectedAttachments = selected ? decrypted[decryptedKey(selected)]?.attachments : undefined;
  // cid: images a decrypted body references, built once per decrypted message.
  const inlineImages = useMemo(() => inlineImageMap(selectedAttachments ?? []), [selectedAttachments]);

  useEffect(() => subscribePGPSession(setPgpSession), []);

  // Another message, or none, is open: before the effects below, which start over with it.
  useEffect(() => {
    const requests = new AbortController();
    opened.current = requests;
    slowSince.current = 0;
    setBodySlow(false);
    setPayloadSlow("");
    setSignatureSlow(false);
    return () => requests.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected && decryptedKey(selected)]);

  // Fetch and decrypt a client-protected message when it is opened.
  //
  // The server no longer decrypts for these accounts — it cannot — so an
  // encrypted message arrives with pgpEncrypted set, no body, and no
  // decryptError. That combination is the signal to fetch the ciphertext and
  // do the work here.
  useEffect(() => {
    const message = selected;
    if (!message || !message.pgpEncrypted || message.pgpDecryptError) {
      return;
    }
    if (!isClientProtected() || decrypted[decryptedKey(message)]) {
      return;
    }
    if (needsUnlock()) {
      setPayloadSlow("");
      setPgpUnlockOpen(true);
      return;
    }

    let cancelled = false;
    setDecryptingId(message.messageId);
    const listGen = listGeneration();
    (async () => {
      try {
        const payload = await whileStorageSlow(() => getPGPMessagePayload(listedMailbox, message.messageId, opened.current.signal),
          slowSince, () => cancelled, () => setPayloadSlow("trying"));
        if (cancelled) return;
        setPayloadSlow("");
        const result = await decryptMessage(
          payload.encryptedPayload,
          payload.signerKeys ?? [],
          firstAddressFromText(message.sender || ""),
          {
            addresses: listAddressesFromText([message.sentTo, message.cc].filter(Boolean).join(", ")),
            from: keySearch?.key === decryptedKey(message) ? keySearch.from : 0
          }
        );
        if (cancelled) return;
        rememberDecrypted(listKey(box, listedMailbox, message), listGen, result.protectedHeaders, result.body, result.bodyMode);
        setDecrypted((prev) => ({
          ...prev,
          [decryptedKey(message)]: {
            receipt: result.receipt,
            body: result.body,
            // Read off the decrypted entity's own Content-Type by pgpClient.
            // The server's bodyMode describes the outer envelope and must not
            // be used for this body — see read/body.ts.
            bodyMode: result.bodyMode,
            signed: result.signed,
            verified: result.verified,
            signerFingerprint: result.signerFingerprint,
            error: "",
            // This body came out of the ciphertext this browser opened.
            bodyFromVerifiedPart: true,
            signerConflict: result.signerConflict,
            signerUnconfirmed: result.signerUnconfirmed,
            attachments: result.attachments,
            attachmentsOmitted: result.attachmentsOmitted,
            subject: result.protectedHeaders.subject,
            protection: result.protection,
            protectedHeaders: result.protectedHeaders
          }
        }));
      } catch (e) {
        if (cancelled) return;
        // Not a failed decryption: nothing is noted, so that "Try again" runs this once more.
        setPayloadSlow(isStorageSlow(e) ? "stopped" : "");
        if (isStorageSlow(e)) return;
        setDecrypted((prev) => ({
          ...prev,
          [decryptedKey(message)]: {
            body: "",
            signed: false,
            verified: false,
            signerFingerprint: "",
            ...(e instanceof MoreAddressKeysError ? { error: "", moreKeysFrom: e.next }
              // A mailbox beside the primary can have had another owner before.
              : boxName && boxName.kind !== "primary" && e instanceof NoMessageKeyError
              ? { error: "", noAccess: true }
              : { error: toErrorMessage(e, "could not decrypt this message") }),
            bodyFromVerifiedPart: false,
            signerConflict: false
          }
        }));
      } finally {
        if (!cancelled) setDecryptingId("");
      }
    })();
    return () => {
      cancelled = true;
    };
    // decrypted is intentionally not a dependency: including it would re-run
    // this effect on every successful decrypt, and the guard above already
    // reads the latest value through the closure on each selection change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, listedMailbox, pgpUnlockOpen, keySearch]);

  // Verify a signed-but-not-encrypted message when it is opened.
  //
  // The sibling of the decrypt effect above, and deliberately separate: this
  // one runs under BOTH protection modes, needs no unlocked vault (a signature
  // check uses public keys only), and fetches the signed part rather than
  // ciphertext. The server no longer verifies these at all — it cannot, since a
  // detached signature covers the part's transmitted bytes and every
  // server-side path holds a decoded copy — so this is the only thing standing
  // between a signed message and no verdict.
  useEffect(() => {
    const message = selected;
    if (!message || !message.pgpSigned || message.pgpEncrypted) {
      return;
    }
    if (decrypted[decryptedKey(message)]) {
      return;
    }

    let cancelled = false;
    setVerifyingId(message.messageId);
    // Survives into the catch below. A conflicted contact is knowable the
    // moment the key list arrives, even when there is nothing to verify against
    // it — and "this sender's key has changed" is a better thing to tell the
    // reader than the generic shrug.
    let conflictHint = false;
    (async () => {
      try {
        const payload = await whileStorageSlow(() => getPGPMessagePayload(listedMailbox, message.messageId, opened.current.signal),
          slowSince, () => cancelled, () => undefined);
        if (cancelled) return;
        setSignatureSlow(false);
        conflictHint = (payload.signerKeys ?? []).some((k) => k?.conflict === true);
        if (!payload.signedPartBase64 || !payload.signaturePayload) {
          // Nothing usable came back: the raw fetch failed, or the message is
          // not the RFC 3156 shape the extractor handles. Signed with no
          // verdict — which the badge reads as "could not be checked", never as
          // a failure.
          throw new Error("no signed content available");
        }
        const result = await verifySignedMessage(
          payload.signedPartBase64,
          payload.signaturePayload,
          payload.signerKeys ?? [],
          firstAddressFromText(message.sender || "")
        );
        if (cancelled) return;
        setDecrypted((prev) => ({
          ...prev,
          [decryptedKey(message)]: {
            body: result.body,
            bodyMode: result.bodyMode,
            signed: result.signed,
            verified: result.verified,
            signerFingerprint: result.signerFingerprint,
            error: "",
            // This body was parsed out of the bytes openpgp.js just checked, so
            // it is the body the badge above it describes — even when it is
            // empty, which is what an attachment-only signed part yields.
            bodyFromVerifiedPart: true,
            signerConflict: result.signerConflict,
            signerUnconfirmed: result.signerUnconfirmed,
            attachments: result.attachments,
            attachmentsOmitted: result.attachmentsOmitted
          }
        }));
      } catch (e) {
        if (cancelled) return;
        // Slow storage is no verdict: the next opening or "Try again" checks.
        setSignatureSlow(isStorageSlow(e));
        if (isStorageSlow(e)) return;
        // No body here on purpose: an unverifiable signature must not cost the
        // reader the message. bodyFromVerifiedPart:false is what lets
        // displayBody fall through to the server's copy, which is what the pane
        // was already showing — and it is why that fallback cannot be keyed on
        // the body being empty, since a SUCCESSFUL check can produce an empty
        // body too.
        setDecrypted((prev) => ({
          ...prev,
          [decryptedKey(message)]: {
            body: "",
            signed: true,
            verified: false,
            signerFingerprint: "",
            error: "",
            bodyFromVerifiedPart: false,
            signerConflict: conflictHint
          }
        }));
      } finally {
        if (!cancelled) setVerifyingId("");
      }
    })();
    return () => {
      cancelled = true;
    };
    // decrypted is intentionally not a dependency, for the same reason as the
    // decrypt effect above: including it would re-run on every success, and the
    // guard reads the latest value through the closure on each selection change.
    // The two flags are: a row from search learns them only with its body.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected && decryptedKey(selected), selected?.pgpSigned === true, selected?.pgpEncrypted === true, listedMailbox, askedAgain]);

  const swipeSessionRef = useRef<{
    messageId: string;
    // Everything the row stands for: a conversation row swipes all of it.
    ids: string[];
    startX: number;
    startY: number;
    width: number;
    shouldSwipe: boolean;
    didSwipe: boolean;
    tone: SwipeTone;
    hintBuzzed: boolean;
    armedBuzzed: boolean;
  } | null>(null);
  const swipeLiveRef = useRef<Record<string, Omit<SwipeRowState, "phase">>>({});
  const swipeClickSuppressRef = useRef<Set<string>>(new Set());
  const isTouchSwipeEnabled =
    window.matchMedia("(pointer: coarse)").matches &&
    ownBox && !isDraftMailbox;
  const hapticsSupported =
    typeof navigator !== "undefined" &&
    typeof (navigator as Navigator & { vibrate?: (pulse: number | number[]) => boolean }).vibrate === "function";

  useEffect(() => {
    try {
      window.localStorage.setItem(SWIPE_HAPTICS_STORAGE_KEY, swipeHapticsEnabled ? "true" : "false");
    } catch {
      // Ignore storage failures.
    }
  }, [swipeHapticsEnabled]);

  function triggerHaptic(pattern: number | number[]) {
    if (!isTouchSwipeEnabled || !swipeHapticsEnabled || typeof navigator === "undefined") {
      return;
    }
    const target = navigator as Navigator & {
      vibrate?: (pulse: number | number[]) => boolean;
    };
    if (typeof target.vibrate !== "function") {
      return;
    }
    try {
      target.vibrate(pattern);
    } catch {
      // Ignore unsupported vibration API failures.
    }
  }

  function computeSwipeOffset(deltaX: number, width: number): number {
    const direction = Math.sign(deltaX) || 1;
    const absolute = Math.abs(deltaX);
    const activatePx = width * SWIPE_ACTIVATE_THRESHOLD;

    if (absolute <= activatePx) {
      return deltaX * 1.14;
    }

    const beyond = absolute - activatePx;
    const base = activatePx * 1.14;
    const resisted = base + beyond * 0.4;
    const maxOffset = width * SWIPE_MAX_OFFSET_RATIO;
    return direction * Math.min(resisted, maxOffset);
  }

  const loadIdRef = useRef(0);
  const loadingRef = useRef(false);
  // The cursor from the last inbox response, per mailbox — reset alongside the
  // rest of the window when the mailbox changes.
  const cursorRef = useRef(0);
  function showList(data: InboxDeltaResponse) {
    const nextTabs = data.tabs ?? [];
    setTabs(nextTabs);
    setActiveTab((current) => {
      if (current && nextTabs.includes(current)) return current;
      return nextTabs[0] ?? "";
    });

    // A delta describes changes; a snapshot IS the window. Only the snapshot
    // may clear swipe state, because a delta can land mid-dismiss and
    // un-hide a row whose action is still in flight.
    const nextByTab = data.delta ? applyInboxDelta(byTabRef.current, data) : data.byTab ?? {};
    // A number that now names another message: every action sends only the number,
    // so nothing chosen or opened under it before may stay.
    const before = new Map(Object.values(byTabRef.current).flat().map((row) => [row.messageId, decryptedKey(row)]));
    const now = new Map(Object.values(nextByTab).flat().map((row) => [row.messageId, decryptedKey(row)]));
    setSelected((current) => current && (now.get(current.messageId) ?? decryptedKey(current)) !== decryptedKey(current) ? null : current);
    setByTab(nextByTab);
    versionRef.current = data.version ?? "";
    const surviving = messageIDsIn(nextByTab);
    before.forEach((key, id) => { if (now.get(id) !== key) surviving.delete(id); });
    if (!data.delta) {
      setSwipeRows({});
      setSwipeRemovedIds([]);
    } else {
      setSwipeRemovedIds((current) => current.filter((id) => surviving.has(id)));
    }
    setSelectedMessageIds((current) => {
      if (current.length === 0) return current;
      return current.filter((id) => surviving.has(id));
    });
  }
  async function loadInbox() {
    const loadId = ++loadIdRef.current;
    loadingRef.current = true;
    setLoading(true);
    setError("");
    try {
      const mailboxQuery = mailbox ? `&mailbox=${encodeURIComponent(mailbox)}` : "";
      // bodies=0: the rows below render sender, subject, date and badges and
      // never the body, so shipping 500 bodies to display one measured 13.3 MiB
      // against 184 KiB for the same window. The opened message fetches its own
      // body from /api/mail/body.
      //
      // since= selects the cursor protocol, which is the difference between a
      // reload that costs a cheap overview fetch and one that costs a full
      // FETCH of every body in the mailbox. Without it the server takes its
      // cache-first path, and that path only counts a window warm when it holds
      // at least `limit` entries — so at limit=500 every mailbox under 500
      // messages missed the cache on every single load, including the one this
      // page fires after each delete and every 15 seconds besides.
      //
      // version= names the list already held; an unchanged mailbox answers just that.
      //
      // preview=1: a short plain-text snippet per row, only for bodies the
      // server already holds and never for encrypted mail (server_inbox.go).
      // Alongside the list; failing costs only the "until" labels.
      const snoozes = ownBox && isSnoozedMailbox
        ? getJSON<{ snoozes: Array<{ messageId: string; wakeAt: string }> }>("/api/snoozes").catch(() => null)
        : null;
      const data = await getJSON<InboxDeltaResponse>(
        `/api/inbox?limit=500&bodies=0&preview=1&since=${cursorRef.current}&version=${encodeURIComponent(versionRef.current)}${mailboxQuery}`
      );
      if (loadId !== loadIdRef.current) return;
      setLastLoadedAt(new Date());
      setLoadedFolder(mailbox);
      cursorRef.current = data.cursor ?? cursorRef.current;
      if (data.unchanged) {
        setSwipeRows({});
        setSwipeRemovedIds([]);
      } else showList(data);
      if (snoozes) {
        const listed = await snoozes;
        if (loadId !== loadIdRef.current) return;
        setSnoozeUntil(Object.fromEntries((listed?.snoozes ?? []).map((z) => [z.messageId, z.wakeAt])));
      }
    } catch (e) {
      if (loadId !== loadIdRef.current) return;
      const message = toErrorMessage(e, "failed to load inbox");
      setError(message);
      // 503: no answer just now, and nothing was stored. The list shown stays, and so does
      // its cursor; the timer asks again.
      if (loadedFolder === mailbox && (e as { status?: unknown } | null)?.status === 503) return;
      setTabs([]);
      setByTab({});
      setActiveTab("");
      setSelectedMessageIds([]);
      // The window is gone, so the cursor that described it is meaningless —
      // the next load must ask for a full snapshot rather than a delta against
      // state this client no longer holds.
      cursorRef.current = 0;
    } finally {
      if (loadId === loadIdRef.current) {
        loadingRef.current = false;
        setLoading(false);
      }
    }
  }
  // Timers and listeners load with the current render's state, not the one they were set up in.
  const reloadInbox = useEffectEvent(loadInbox);
  const resetFolderSearch = useEffectEvent(clearSearch);

  useEffect(() => {
    // ponytail: clear stale mailbox data synchronously so switching between
    // Inbox and Trash does not show the previous mailbox for several seconds
    // while the new fetch is in flight. Generation guard also drops late
    // arrivals from a slow previous-mailbox request.
    setSelected(null);
    setSelectedMessageIds([]);
    setTabs([]);
    setByTab({});
    setActiveTab("");
    setSwipeRows({});
    setSwipeRemovedIds([]);
    setSnoozeUntil({});
    setError("");
    // Results, and any search still in flight, belong to the folder we left.
    resetFolderSearch();
    // A cursor describes one mailbox's window. Carrying it across a mailbox
    // switch would ask the server to diff the new folder against the old
    // folder's state, so the first load in any mailbox is a full snapshot.
    cursorRef.current = 0;
    // Belt alongside the mailbox-qualified key: nothing cached for the folder
    // we are leaving can describe a message in the one we are entering. The
    // composite key is the load-bearing fix — this keeps the map from growing
    // for the whole life of the component as well.
    // Belt alongside the mailbox-qualified key: nothing cached for the folder
    // we are leaving can describe a message in the one we are entering.
    setDecrypted({});
    setKeySearch(null);
    bodyCacheRef.current.clear();
    void reloadInbox();
    // Hidden tabs skip the timer and refresh as soon as they are shown again;
    // push notifications announce new mail meanwhile.
    const refreshIfVisible = () => {
      if (document.visibilityState === "visible") void reloadInbox();
    };
    const timer = setInterval(refreshIfVisible, INBOX_REFRESH_MS);
    document.addEventListener("visibilitychange", refreshIfVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshIfVisible);
    };
  }, [mailbox]);

  // Wide screens read in a pane (a non-modal dialog the layout places beside or
  // below the list, or over it when the pane is off); narrower ones keep the modal reader.
  const readerModalRef = useRef(false);
  // With the pane off the reader covers the list, so Escape goes back to it, unless
  // the reader's menu or another dialog is the one being dismissed.
  const backOnEscape = useEffectEvent((event: KeyboardEvent) => {
    if (event.key !== "Escape" || event.defaultPrevented || !selected || readerModalRef.current || readerMenuOpenRef.current) return;
    if (event.target instanceof Element && event.target.closest("dialog:not(.email-reader-backdrop)")) return;
    setSelected(null);
  });
  useEffect(() => {
    if (readingPane !== "off") return;
    const listener = (event: KeyboardEvent) => backOnEscape(event);
    document.addEventListener("keydown", listener);
    return () => document.removeEventListener("keydown", listener);
  }, [readingPane]);
  useEffect(() => {
    const dialog = emailReaderDialogRef.current;
    if (!dialog) return;
    if (selected && !dialog.open) {
      readerModalRef.current = !window.matchMedia?.(READING_PANE_QUERY).matches;
      if (readerModalRef.current) dialog.showModal();
      else dialog.show();
    } else if (!selected && dialog.open) {
      dialog.close();
    }
  }, [selected]);

  const openLinkedEmail = useEffectEvent(openEmailDetails);

  // Opens Drafts, and there the message a notice is about. If it is gone, Drafts stays open.
  function openReturnedDraft(messageId: string) {
    setSearchParams({
      mailbox: standardMailboxPath(folders, "drafts", "Drafts"),
      ...(box ? { box } : {}),
      message: messageId
    });
  }

  // Deep-link support: a push notification click lands here with
  // ?message=<id>&tab=<label> (see maybeSendPushNotification on the
  // backend). Find that email once its tab has loaded and open it, instead
  // of always leaving the user on the generic inbox view.
  useEffect(() => {
    const targetMessageId = searchParams.get("message");
    if (!targetMessageId) return;
    const targetTab = searchParams.get("tab") || "";
    // This folder's first load has not landed yet: keep the target until it does.
    if (loadedFolder !== mailbox && !error) return;

    const candidateTabs = targetTab && byTab[targetTab] ? [targetTab] : tabs;
    let match: InboxEmail | undefined;
    let matchTab = "";
    for (const tab of candidateTabs) {
      match = (byTab[tab] ?? []).find((item) => item.messageId === targetMessageId);
      if (match) {
        matchTab = tab;
        break;
      }
    }

    if (match) {
      if (isInboxMailbox && matchTab) {
        setActiveTab(matchTab);
      }
      void openLinkedEmail(match);
    }

    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        next.delete("message");
        next.delete("tab");
        return next;
      },
      { replace: true }
    );
  }, [byTab, tabs, searchParams, isInboxMailbox, setSearchParams, loadedFolder, mailbox, error]);

  useEffect(() => {
    const timer = setInterval(() => {
      setClockTick((current) => current + 1);
    }, 30_000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const handleMailboxMove = () => {
      void reloadInbox();
    };
    window.addEventListener("mailbox-move-complete", handleMailboxMove as EventListener);
    return () => {
      window.removeEventListener("mailbox-move-complete", handleMailboxMove as EventListener);
    };
  }, [mailbox]);

  // Re-read per opened message, not on every update to its record.
  useEffect(() => {
    if (selected?.messageId === undefined) return;
    let cancelled = false;
    getJSON<{ configured: string[]; imap: string[] }>("/api/labels")
      .then((data) => {
        if (cancelled) return;
        const merged = new Set([...(data.configured ?? []), ...(data.imap ?? [])]);
        setAvailableKeywords(Array.from(merged).sort());
      })
      .catch(() => {
        if (!cancelled) setAvailableKeywords([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selected?.messageId]);

  const rows = useMemo(() => {
    if (isInboxMailbox) {
      if (!activeTab) return [];
      return byTab[activeTab] ?? [];
    }
    return tabs.flatMap((tab) => byTab[tab] ?? []);
  }, [isInboxMailbox, activeTab, byTab, tabs]);

  const sortedRows = useMemo(() => {
    const next = [...rows];
    const compareText = (left: string | undefined, right: string | undefined) =>
      (left ?? "").localeCompare(right ?? "", undefined, { sensitivity: "base" });
    const compareTime = (left: string, right: string) => {
      const leftTime = Date.parse(left);
      const rightTime = Date.parse(right);
      const safeLeft = Number.isNaN(leftTime) ? 0 : leftTime;
      const safeRight = Number.isNaN(rightTime) ? 0 : rightTime;
      return safeLeft - safeRight;
    };

    next.sort((left, right) => {
      const base =
        sortKey === "subject"
          ? compareText(left.subject, right.subject)
          : sortKey === "sender"
            ? compareText(left.sender, right.sender)
            : compareTime(sortTime(left), sortTime(right));
      return sortDirection === "asc" ? base : -base;
    });

    return next;
  }, [rows, sortDirection, sortKey]);

  const visibleRows = useMemo(() => {
    if (swipeRemovedIds.length === 0) {
      return sortedRows;
    }
    const removed = new Set(swipeRemovedIds);
    return sortedRows.filter((row) => !removed.has(row.messageId));
  }, [sortedRows, swipeRemovedIds]);

  const selectedInTab = useMemo(
    () => visibleRows.filter((row) => selectedMessageIds.includes(row.messageId)),
    [visibleRows, selectedMessageIds]
  );

  const loadedById = useMemo(() => new Map(Object.values(byTab).flat().map((m) => [m.messageId, m])), [byTab]);
  // Grouping only changes when the listed messages do, not on every refresh.
  const loadedKey = useMemo(() => [...loadedById.keys()].sort().join("\n"), [loadedById]);
  useEffect(() => {
    let live = true;
    getJSON<{ conversations: boolean }>("/api/settings/mail").then(
      (s) => { if (live) setConversationsOn(s.conversations === true); },
      () => {}
    );
    return () => { live = false; };
  }, []);
  useEffect(() => {
    if (!grouping || !loadedKey) {
      setConversations([]);
      return;
    }
    let live = true;
    getJSON<{ conversations: Conversation[] }>(`/api/inbox/conversations?limit=500${mailbox ? `&mailbox=${encodeURIComponent(mailbox)}` : ""}`).then(
      (r) => { if (live) setConversations(r.conversations ?? []); },
      // A failed grouping leaves the list ungrouped, never wrong.
      () => { if (live) setConversations([]); }
    );
    return () => { live = false; };
  }, [grouping, loadedKey, mailbox]);
  const listRows = useMemo<ListRow[]>(
    () => (grouping ? groupRows(visibleRows, conversations, loadedById) : visibleRows.map((lead) => ({ lead, members: [lead] }))),
    [grouping, visibleRows, conversations, loadedById]
  );

  const { currentPage, setCurrentPage, totalPages, pageItems: pageRows } = usePagination(
    listRows,
    EMAILS_PER_PAGE
  );

  // Encrypted rows on screen get their real Subject, From and snippet from this
  // browser (read/listHeaders.ts); the server only has the outer placeholder.
  const visibleItems = useMemo(() => (searchMode ? searchResults : pageRows.map((row) => row.lead)), [searchMode, searchResults, pageRows]);
  const vaultOpen = pgpSession?.unlocked === true;
  useListHeaders(auth.userId ?? "", box, listedMailbox, visibleItems, vaultOpen);
  // The user's own names for bare sender addresses, from the hosted address book
  // this browser decrypts (never a server lookup). Read on each unlock, dropped
  // on lock like the decrypted rows; a failed read leaves bare addresses.
  const [contactNames, setContactNames] = useState<Map<string, string>>(() => new Map());
  useEffect(() => {
    if (!vaultOpen) {
      setContactNames(new Map());
      return;
    }
    if (!privateContacts()) return;
    let live = true;
    listContacts().then(
      (contacts) => {
        if (!live) return;
        const names = new Map<string, string>();
        for (const c of contacts) {
          if (c.deleted || !c.fn?.trim()) continue;
          for (const e of c.emails ?? []) {
            const address = e.value.trim().toLowerCase();
            if (address && !names.has(address)) names.set(address, c.fn.trim());
          }
        }
        setContactNames(names);
      },
      () => {}
    );
    return () => { live = false; };
  }, [vaultOpen]);

  const allRowsSelected = pageRows.length > 0 && pageRows.every((row) => rowIds(row).every((id) => selectedMessageIds.includes(id)));
  const updatedLabel = formatUpdatedLabel(lastLoadedAt, Date.now());

  const allFlagged = selectedMessageIds.length > 0 && selectedMessageIds.every((id) => flagged.has(flagKey(mailbox, id)));
  const batchActions = [
    {
      key: "delete",
      label: "Delete",
      icon: <TrashIcon />,
      onClick: () => applyInboxAction("delete", selectedMessageIds),
      disabled: selectedMessageIds.length === 0 || actionLoading
    },
    {
      key: "archive",
      label: "Archive",
      icon: <ArchiveIcon />,
      onClick: () => applyInboxAction("archive", selectedMessageIds),
      disabled: selectedMessageIds.length === 0 || actionLoading
    },
    ...(canCreateReport ? [{
      key: "spam",
      label: "Spam",
      icon: <WarningIcon />,
      onClick: () => applyInboxAction("spam", selectedMessageIds),
      disabled: selectedMessageIds.length === 0 || actionLoading
    }] : []),
    {
      key: "snooze",
      label: "Snooze",
      icon: <ClockIcon />,
      onClick: () => setSnoozeTarget({ ids: selectedMessageIds, fromReader: false }),
      disabled: selectedMessageIds.length === 0 || actionLoading
    },
    {
      key: "read",
      label: "Mark read",
      icon: <CheckIcon />,
      onClick: () => applyInboxAction("read", selectedMessageIds),
      disabled: selectedMessageIds.length === 0 || actionLoading
    },
    {
      key: "flag",
      label: allFlagged ? "Clear flag" : "Flag",
      icon: <FlagIcon />,
      onClick: () => (allFlagged ? void applyInboxAction("unflag", selectedMessageIds) : setFlagTarget(selectedMessageIds)),
      disabled: selectedMessageIds.length === 0 || actionLoading
    },
    {
      key: "print",
      label: "Print",
      icon: <PrintIcon />,
      onClick: () => void printListed(selectedInTab),
      disabled: selectedInTab.length === 0 || actionLoading
    }
  ].filter((action) => ownBox || action.key === "spam" || action.key === "print");

  useEffect(() => {
    setCurrentPage(1);
  }, [mailbox, activeTab, sortKey, sortDirection, setCurrentPage]);

  // Sender name (address on hover), subject and snippet, then the time: one line,
  // or two beside the reading pane and on phones. Unread rows mark the sender and
  // bold the subject.
  // A conversation row rolls up its senders, count, newest time and unread,
  // attachment and flag state from all its messages.
  // An encrypted row shows what this browser decrypted, the outer envelope until then.
  function rowInner(item: InboxEmail) {
    return item.pgpEncrypted ? listHeaders(listKey(box, listedMailbox, item)) : undefined;
  }

  // Sender-written text is capped, stripped of controls and direction-isolated
  // (dir="auto"), so a long or right-to-left name cannot push out or reorder the
  // rest of the row. The address is spoken after the name; on touch, opening the
  // message shows it in the reader.
  function messageUnit(item: InboxEmail, open: () => void, row?: ListRow) {
    const count = row ? rowCount(row) : 1;
    const group = row && count > 1 ? row : undefined;
    const at = group ? rowNewest(group) : item.atUtc;
    const inner = rowInner(item);
    const subject = displayText(inner?.subject || item.subject, SUBJECT_SHOWN);
    const snippet = displayText(inner?.snippet || item.preview || "", SUBJECT_SHOWN);
    const name = displayText(group ? rowSenders(group) : listSenderName(item.sender, inner?.from, (address) => contactNames.get(address)), NAME_SHOWN);
    const address = group ? "" : displayText(firstAddressFromText(item.sender), NAME_SHOWN);
    return (
      <button type="button" className="inbox-unit" onClick={open}>
        {group ? <span className="visually-hidden">Conversation, {count} messages.</span> : null}
        <span className="inbox-from" title={group ? undefined : address || undefined}>
          <bdi>{name}</bdi>
          {address && address !== name ? <span className="visually-hidden">, {address}</span> : null}
          {group ? <span className="inbox-thread-count" aria-hidden="true">{count}</span> : null}
        </span>
        <span className="inbox-line">
          {(group ? group.members.some((m) => m.hasAttachments) : item.hasAttachments) ? <span className="inbox-attachment-icon" title="Has attachments" role="img" aria-label="Has attachments"><PaperclipIcon /></span> : null}
          <span className="inbox-subject" dir="auto">{subject || "(no subject)"}</span>
          {(item.keywords ?? []).map((kw) => (
            <span key={kw} className="inbox-keyword-chip">{kw}</span>
          ))}
          {snippet ? <span className="inbox-snippet" dir="auto">{snippet}</span> : null}
        </span>
        <time className="inbox-time" dateTime={at} title={formatTimestamp(at)}>
          {formatInboxListTime(at)}{snoozeBadge(item)}{flagBadge(row ? rowIds(row) : [item.messageId])}
        </time>
      </button>
    );
  }

  // Woken mail is marked; the Snoozed folder shows when each row wakes.
  function snoozeBadge(item: InboxEmail) {
    const until = snoozeUntil[item.messageId];
    const text = item.wokenAt
      ? "Snoozed"
      : until
        ? `until ${new Date(until).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}`
        : "";
    return text ? <span className="inbox-keyword-chip" style={{ marginLeft: 6 }}>{text}</span> : null;
  }

  // A failed flag list leaves the marks off; flagging still works.
  const loadFlags = useEffectEvent(() => {
    getJSON<{ flags: Array<{ folder: string; messageId: string }>; tasks?: boolean }>("/api/mail/flags").then(
      (r) => {
        setFlagged(new Set((r.flags ?? []).map((f) => flagKey(f.folder, f.messageId))));
        setFlagTasks(r.tasks === true);
      },
      () => {}
    );
  });
  useEffect(() => { if (ownBox) loadFlags(); }, [ownBox]);

  function flagBadge(ids: string[]) {
    return ids.some((id) => flagged.has(flagKey(mailbox, id))) ? <span className="inbox-flag-mark"><FlagIcon />Flagged</span> : null;
  }

  function snooze(wakeAt: string) {
    if (!snoozeTarget) return;
    setSnoozeTarget(null);
    void applyInboxAction("snooze", snoozeTarget.ids, { closeModal: snoozeTarget.fromReader, wakeAt });
  }

  function updateSort(nextKey: SortKey) {
    if (sortKey === nextKey) {
      setSortDirection((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(nextKey);
    setSortDirection(nextKey === "time" ? "desc" : "asc");
  }

  function sortLabel(column: SortKey, label: string): string {
    if (sortKey !== column) return label;
    return `${label} ${sortDirection === "asc" ? "↑" : "↓"}`;
  }

  function dragMessagePayload(ids: string[]): string {
    const dragged = ids.every((id) => selectedMessageIds.includes(id)) ? selectedMessageIds : ids;
    // The folder exactly as listed: "" is the account's default folder, which
    // the server resolves. A literal "INBOX" there moved INBOX's same UID.
    return JSON.stringify({
      messageIds: dragged,
      mailbox: listedMailbox
    });
  }

  // Delete in Trash expunges, while the same control is reversible everywhere
  // else. Trash is the folder with that RFC 6154 role, else by its name.
  function confirmPermanentDelete(count: number): boolean {
    const what = count === 1 ? "this message" : `${count} messages`;
    const folder = folders.find((f) => f.path === mailbox);
    const kind = standardMailboxKind(folder ?? { path: mailbox, deletable: false });
    if (kind === "trash") return window.confirm(`Permanently delete ${what}? This cannot be undone.`);
    // Folder roles not loaded (or failed): a Trash named otherwise cannot be
    // told apart, so ask for any named folder that is not a known kind.
    if (!folder && mailbox && kind === "custom") return window.confirm(`Delete ${what}? If this folder is your Trash, this cannot be undone.`);
    return true;
  }

  async function applyInboxAction(action: InboxAction, messageIds: string[], options?: { closeModal?: boolean; wakeAt?: string; due?: string; confirmed?: boolean }): Promise<boolean> {
    if (messageIds.length === 0 || actionLoading) return false;
    if (action === "delete" && !options?.confirmed && !confirmPermanentDelete(messageIds.length)) return false;
    setActionLoading(true);
    setActionError("");
    // Actions that take mail out of this list drop the rows at the click, not
    // when the server answers, and put back whatever it refused.
    const removes = !["flag", "unflag", "read", "unread"].includes(action) && !(action === "snooze" && isSnoozedMailbox);
    const startedIn = folderGeneration.current;
    const searchView = searchViewRef.current;
    const prior = { byTab: byTabRef.current, search: searchResults };
    if (removes) {
      // A poll already in flight predates the action and would bring the rows back.
      loadIdRef.current += 1;
      setSelectedMessageIds((current) => current.filter((id) => !messageIds.includes(id)));
      setByTab((current) => withoutMessages(current, messageIds));
      setSearchResults((current) => current.filter((item) => !messageIds.includes(item.messageId)));
      if (options?.closeModal) setSelected(null);
    }
    let failed: string[] = [];
    try {
      const response = await postJSON<InboxActionResponse>("/api/inbox/actions", {
        action,
        messageIds,
        mailbox,
        wakeAt: options?.wakeAt,
        due: options?.due || undefined
      });
      if (startedIn !== folderGeneration.current) return false;
      failed = response.failed.map((f) => f.messageId);
      if (removes) {
        // A poll or search may have listed these rows while the move was pending.
        const refused = new Set(failed);
        const moved = messageIds.filter((id) => !refused.has(id));
        const gone = new Set(moved);
        for (const id of moved) searchMovesRef.current?.add(id);
        setByTab((current) => withoutMessages(current, moved));
        setSearchResults((current) => current.filter((item) => !gone.has(item.messageId)));
        setSelectedMessageIds((current) => current.filter((id) => !gone.has(id)));
        setSelected((current) => current && gone.has(current.messageId) ? null : current);
      }
      if (failed.length > 0) {
        const first = response.failed[0];
        throw new Error(first?.error || "some messages could not be updated");
      }
      if (action === "flag" || action === "unflag") {
        setFlagged((current) => {
          const next = new Set(current);
          messageIds.forEach((id) => (action === "flag" ? next.add(flagKey(mailbox, id)) : next.delete(flagKey(mailbox, id))));
          return next;
        });
        if (Object.values(response.tasks ?? {}).includes("failed")) {
          setActionError(action === "flag" ? `Flagged, but ${CALENDAR_NAME} could not make the task. Flag it again later.` : `Flag cleared, but ${CALENDAR_NAME} could not finish the task.`);
        }
      } else if (action === "snooze" && isSnoozedMailbox) {
        // Re-snoozed in place: the rows stay, only their wake times moved.
        void loadInbox();
      } else if (action === "read" || action === "unread") {
        const updated = new Set(messageIds);
        setByTab((current) => {
          const next: Record<string, InboxEmail[]> = {};
          Object.entries(current).forEach(([tab, items]) => {
            next[tab] = items.map((item) =>
              updated.has(item.messageId) ? { ...item, status: action } : item
            );
          });
          return next;
        });
        setSelected((current) => {
          if (!current || !updated.has(current.messageId)) return current;
          return { ...current, status: action };
        });
        // A list already on its way may predate the change and would undo it here.
        if (loadingRef.current) void loadInbox();
      }
      if (options?.closeModal && !removes) {
        setSelected(null);
      }
      return true;
    } catch (e) {
      if (startedIn !== folderGeneration.current) return false;
      const message = toErrorMessage(e, "failed to apply inbox action");
      if (removes) {
        // A refused request moved nothing; a partial one names what it kept.
        // Into the list as it is now, so rows loaded meanwhile survive.
        const back = new Set(failed.length > 0 ? failed : messageIds);
        setByTab((current) =>
          Object.fromEntries(
            [...new Set([...Object.keys(prior.byTab), ...Object.keys(current)])].map((tab) => [tab, withRestored(current[tab] ?? [], prior.byTab[tab] ?? [], back)])
          )
        );
        if (searchView === searchViewRef.current) {
          const still = new Set([...back].filter((id) => !searchTakenRef.current.has(id)));
          setSearchResults((current) => withRestored(current, prior.search, still));
        }
        const count = back.size === 1 ? "1 message" : `${back.size} messages`;
        const verb = action === "delete" ? "deleted" : action === "archive" ? "archived" : action === "spam" ? "moved to Spam" : "snoozed";
        setActionError(`${count} could not be ${verb}: ${message}`);
      } else {
        setActionError(message);
      }
      return false;
    } finally {
      setActionLoading(false);
      if (removes && startedIn === folderGeneration.current) void loadInbox();
    }
  }

  // updateSelectedKeywords patches the keywords for one specific message
  // (messageId, captured by the caller when its in-flight request started)
  // into both selected and byTab. It takes messageId explicitly — rather
  // than trusting whatever `selected` happens to be when this runs — so
  // that if the user opens a different email while an add/remove request
  // for the first one is still in flight, the late-arriving response can't
  // stamp its keyword update onto the now-selected message.
  // `update` runs against current state, so two quick edits both survive.
  function updateSelectedKeywords(messageId: string, update: (keywords: string[]) => string[]) {
    setSelected((current) =>
      current && current.messageId === messageId ? { ...current, keywords: update(current.keywords ?? []) } : current
    );
    setByTab((current) => {
      const updated: Record<string, InboxEmail[]> = {};
      Object.entries(current).forEach(([tab, items]) => {
        updated[tab] = items.map((item) =>
          item.messageId === messageId ? { ...item, keywords: update(item.keywords ?? []) } : item
        );
      });
      return updated;
    });
  }

  async function addKeywordToSelected(rawKeyword: string) {
    const keyword = rawKeyword.trim();
    if (!selected || !keyword) return;
    if ((selected.keywords ?? []).some((k) => k.toLowerCase() === keyword.toLowerCase())) {
      setKeywordDraft("");
      return;
    }
    const messageId = selected.messageId;
    const sameKeyword = (k: string) => k.toLowerCase() === keyword.toLowerCase();
    try {
      const response = await postJSON<KeywordActionResponse>("/api/inbox/actions", {
        action: "label",
        messageIds: [messageId],
        keyword,
        mailbox
      });
      if (response.failed.length > 0) {
        const first = response.failed[0];
        throw new Error(first?.error || "failed to add keyword");
      }
      setKeywordDraft("");
      updateSelectedKeywords(messageId, (current) => (current.some(sameKeyword) ? current : [...current, keyword]));
    } catch (e) {
      setActionError(toErrorMessage(e, "failed to add keyword"));
    }
  }

  async function removeKeywordFromSelected(keyword: string) {
    if (!selected) return;
    const messageId = selected.messageId;
    try {
      const response = await postJSON<KeywordActionResponse>("/api/inbox/actions", {
        action: "unlabel",
        messageIds: [messageId],
        keyword,
        mailbox
      });
      if (response.failed.length > 0) {
        const first = response.failed[0];
        throw new Error(first?.error || "failed to remove keyword");
      }
      updateSelectedKeywords(messageId, (current) => current.filter((k) => k !== keyword));
    } catch (e) {
      setActionError(toErrorMessage(e, "failed to remove keyword"));
    }
  }

  // Only the newest search (or clear) may write results.
  const searchIdRef = useRef(0);
  // Ends the request of a search that nobody waits for any more: the server runs only a few at once.
  const searchAbortRef = useRef<AbortController | null>(null);
  // Exclude rows moved after the active search request began. A later search
  // starts with a clean set, so messages moved back can appear again.
  const searchMovesRef = useRef<Set<string> | null>(null);
  // A new query may be fetching while the previous results still show. A
  // rollback belongs to the displayed results, not to the in-flight query.
  const searchViewRef = useRef(0);
  // What a run that went on took out of the results shown: a rollback does not bring it back.
  const searchTakenRef = useRef(new Set<string>());
  function replaceSearchResults(results: InboxEmail[]) {
    searchViewRef.current++;
    searchTakenRef.current.clear();
    setSearchResults(results);
  }
  const [searchIncomplete, setSearchIncomplete] = useState(false);
  // Messages whose text no search reads, by ID: a later run can name one again.
  const [searchLost, setSearchLost] = useState<string[]>([]);
  const [searchTooLarge, setSearchTooLarge] = useState<string[]>([]);
  // Why the latest search has no answer: never shown as one that found nothing.
  const [searchFailed, setSearchFailed] = useState("");
  const searchKey = searchQuery.trim() ? `${searchField}\n${searchQuery}` : "";
  const lastSearchKeyRef = useRef("");
  // Where the server stopped, for a search that goes on from there.
  const searchPointRef = useRef("");
  async function performSearch(goOn = false) {
    const searchId = ++searchIdRef.current;
    searchAbortRef.current?.abort();
    const point = goOn && searchKey === lastSearchKeyRef.current ? searchPointRef.current : "";
    lastSearchKeyRef.current = searchKey;
    searchPointRef.current = point;
    if (!searchQuery.trim()) {
      searchMovesRef.current = null;
      setSearching(false);
      setSearchMode(false);
      replaceSearchResults([]);
      return;
    }
    const movedDuringSearch = new Set<string>();
    searchMovesRef.current = movedDuringSearch;
    const abort = searchAbortRef.current = new AbortController();
    setSearching(true);
    setActionError("");
    try {
      const response = await getJSON<{ results: InboxEmail[]; incomplete?: boolean; lost?: string[]; tooLarge?: string[]; continue?: string; continued?: boolean; gone?: string[] }>(
        `/api/mail/search?q=${encodeURIComponent(searchQuery)}&field=${encodeURIComponent(searchField)}${mailbox ? `&mailbox=${encodeURIComponent(mailbox)}` : ""}&limit=100${point ? `&continue=${encodeURIComponent(point)}` : ""}`,
        undefined,
        abort.signal
      );
      if (searchId !== searchIdRef.current) return;
      const found = (response.results ?? []).filter((item) => !movedDuringSearch.has(item.messageId));
      const lost = response.lost ?? [];
      const tooLarge = response.tooLarge ?? [];
      if (response.continued) {
        // What this run says of a message replaces what an earlier one said.
        const replaced = new Set([...(response.gone ?? []), ...lost, ...tooLarge, ...(response.results ?? []).map((item) => item.messageId)]);
        for (const id of replaced) searchTakenRef.current.add(id);
        for (const item of response.results ?? []) searchTakenRef.current.delete(item.messageId);
        const kept = (ids: string[]) => ids.filter((id) => !replaced.has(id));
        setSearchResults((current) => [...current.filter((item) => !replaced.has(item.messageId)), ...found].sort((a, b) => b.atUtc.localeCompare(a.atUtc)));
        setSearchLost((current) => [...kept(current), ...lost]);
        setSearchTooLarge((current) => [...kept(current), ...tooLarge]);
      } else {
        replaceSearchResults(found);
        setSearchLost(lost);
        setSearchTooLarge(tooLarge);
      }
      searchPointRef.current = response.continue ?? "";
      setSearchIncomplete(response.incomplete === true || Boolean(response.continue));
      setSearchFailed("");
      setSearchMode(true);
    } catch (e) {
      if (searchId !== searchIdRef.current) return;
      if (!point) replaceSearchResults([]);
      setSearchFailed(toErrorMessage(e, "search failed"));
      setSearchMode(true);
    } finally {
      if (searchId === searchIdRef.current) {
        searchMovesRef.current = null;
        setSearching(false);
      }
    }
  }

  // Search as you type: a query runs once typing pauses; Enter runs it at once.
  const runSearch = useEffectEvent(() => void performSearch());
  useEffect(() => {
    if (searchKey === lastSearchKeyRef.current) return;
    const timer = setTimeout(() => {
      // Enter may have searched for exactly this since the timer began.
      if (searchKey !== lastSearchKeyRef.current) runSearch();
    }, 300);
    return () => clearTimeout(timer);
  }, [searchKey]);

  function clearSearch() {
    searchIdRef.current++;
    searchAbortRef.current?.abort();
    searchMovesRef.current = null;
    lastSearchKeyRef.current = "";
    setSearching(false);
    setSearchMode(false);
    setSearchQuery("");
    replaceSearchResults([]);
  }

  function updateSwipeState(messageId: string, offset: number, width: number, ratioOverride?: number) {
    const tone: SwipeTone = offset < 0 ? "archive" : "delete";
    const ratio = ratioOverride ?? Math.abs(offset) / Math.max(width, 1);
    const showHint = ratio >= SWIPE_HINT_THRESHOLD;
    const armed = ratio >= SWIPE_ACTIVATE_THRESHOLD;
    swipeLiveRef.current[messageId] = { offset, tone, showHint, armed };
    setSwipeRows((current) => ({
      ...current,
      [messageId]: {
        offset,
        phase: "dragging",
        tone,
        showHint,
        armed
      }
    }));
  }

  function clearSwipeRow(messageId: string) {
    setSwipeRows((current) => {
      if (!current[messageId]) {
        return current;
      }
      const next = { ...current };
      delete next[messageId];
      return next;
    });
    delete swipeLiveRef.current[messageId];
  }

  function markSwipeRemoved(ids: string[], removed: boolean) {
    setSwipeRemovedIds((current) => {
      const rest = current.filter((id) => !ids.includes(id));
      return removed ? [...rest, ...ids] : rest;
    });
  }

  function handleSwipeStart(messageId: string, ids: string[], event: TouchEvent<HTMLTableRowElement>) {
    if (!isTouchSwipeEnabled || actionLoading) {
      return;
    }
    const touch = event.touches[0];
    swipeSessionRef.current = {
      messageId,
      ids,
      startX: touch.clientX,
      startY: touch.clientY,
      width: Math.max(event.currentTarget.clientWidth, 1),
      shouldSwipe: false,
      didSwipe: false,
      tone: "delete",
      hintBuzzed: false,
      armedBuzzed: false
    };
  }

  function handleSwipeMove(event: TouchEvent<HTMLTableRowElement>) {
    const session = swipeSessionRef.current;
    if (!isTouchSwipeEnabled || !session || event.touches.length !== 1) {
      return;
    }
    const touch = event.touches[0];
    const deltaX = touch.clientX - session.startX;
    const deltaY = touch.clientY - session.startY;

    if (!session.shouldSwipe) {
      if (Math.abs(deltaX) < 10) {
        return;
      }
      if (Math.abs(deltaX) <= Math.abs(deltaY)) {
        swipeSessionRef.current = null;
        return;
      }
      session.shouldSwipe = true;
    }

    event.preventDefault();
    session.didSwipe = true;
    const swipeRatio = Math.abs(deltaX) / Math.max(session.width, 1);
    const tone: SwipeTone = deltaX < 0 ? "archive" : "delete";
    if (tone !== session.tone) {
      session.tone = tone;
      session.hintBuzzed = false;
      session.armedBuzzed = false;
    }

    if (swipeRatio >= SWIPE_HINT_THRESHOLD && !session.hintBuzzed) {
      triggerHaptic(9);
      session.hintBuzzed = true;
    }
    if (swipeRatio < SWIPE_HINT_THRESHOLD) {
      session.hintBuzzed = false;
    }

    if (swipeRatio >= SWIPE_ACTIVATE_THRESHOLD && !session.armedBuzzed) {
      triggerHaptic([12, 18, 16]);
      session.armedBuzzed = true;
    }
    if (swipeRatio < SWIPE_ACTIVATE_THRESHOLD) {
      session.armedBuzzed = false;
    }

    const resisted = computeSwipeOffset(deltaX, session.width);
    updateSwipeState(session.messageId, resisted, session.width, swipeRatio);
  }

  async function handleSwipeEnd() {
    const startedIn = folderGeneration.current;
    const session = swipeSessionRef.current;
    swipeSessionRef.current = null;
    if (!isTouchSwipeEnabled || !session) {
      return;
    }

    const state = swipeLiveRef.current[session.messageId];

    if (!state || !session.shouldSwipe) {
      return;
    }

    if (session.didSwipe) {
      swipeClickSuppressRef.current.add(session.messageId);
      window.setTimeout(() => {
        swipeClickSuppressRef.current.delete(session.messageId);
      }, 280);
    }

    // Ask before the row animates away: a declined Trash delete must snap back.
    if (!state.armed || (state.tone === "delete" && !confirmPermanentDelete(session.ids.length))) {
      setSwipeRows((current) => ({
        ...current,
        [session.messageId]: {
          ...state,
          offset: 0,
          phase: "snapback"
        }
      }));
      window.setTimeout(() => {
        if (startedIn === folderGeneration.current) clearSwipeRow(session.messageId);
      }, 320);
      return;
    }

    const dismissOffset = state.tone === "delete" ? session.width * SWIPE_DISMISS_RATIO : -session.width * SWIPE_DISMISS_RATIO;
    triggerHaptic([16, 14, 20]);
    setSwipeRows((current) => ({
      ...current,
      [session.messageId]: {
        ...state,
        offset: dismissOffset,
        phase: "dismiss"
      }
    }));

    const hideTimer = window.setTimeout(() => {
      if (startedIn !== folderGeneration.current) return;
      markSwipeRemoved(session.ids, true);
      setRefillAnimationTick((tick) => tick + 1);
    }, 170);

    const action: InboxAction = state.tone === "delete" ? "delete" : "archive";
    const ok = await applyInboxAction(action, session.ids, { confirmed: true });
    if (startedIn !== folderGeneration.current) return;
    if (!ok) {
      window.clearTimeout(hideTimer);
      markSwipeRemoved(session.ids, false);
      setSwipeRows((current) => ({
        ...current,
        [session.messageId]: {
          ...state,
          offset: 0,
          phase: "snapback"
        }
      }));
      window.setTimeout(() => {
        if (startedIn === folderGeneration.current) clearSwipeRow(session.messageId);
      }, 320);
      return;
    }

    window.setTimeout(() => {
      if (startedIn === folderGeneration.current) clearSwipeRow(session.messageId);
    }, 260);
  }

  const emptyBodyText = bodySlow || payloadSlow === "trying" ? `${STORAGE_SLOW} Trying again…`
    : payloadSlow ? STORAGE_SLOW
    : bodyStatus === "loading" ? "Loading message…" : bodyStatus || "No message body available.";

  // fetchMessageBody pulls one message's body, which the list no longer
  // carries. Shares attachmentQuery with the attachment endpoints because
  // /api/mail/body takes the identical messageId+mailbox pair.
  // signal ends a request made for it, not one shared with another caller.
  async function fetchMessageBody(item: InboxEmail, signal?: AbortSignal): Promise<MessageBody> {
    const key = decryptedKey(item);
    const cached = bodyCacheRef.current.get(key);
    // One that its own caller ended says nothing: ask anew.
    if (cached) return cached.catch((e: unknown) => {
      if ((e as Error | null)?.name === "AbortError" && !signal?.aborted) return fetchMessageBody(item, signal);
      throw e;
    });

    const request = getJSON<Partial<Omit<MessageBody, "deliveredTo">> & { deliveredTo?: unknown }>(
      `/api/mail/body?${attachmentQuery(item)}`, undefined, signal
    )
      .then((data) => ({
        body: data.body ?? "",
        receipt: data.receipt,
        bodyMode: data.bodyMode || undefined,
        pgpEncrypted: data.pgpEncrypted ?? item.pgpEncrypted,
        pgpSigned: data.pgpSigned ?? item.pgpSigned,
        pgpDecryptError: data.pgpDecryptError ?? item.pgpDecryptError,
        hasAttachments: data.hasAttachments ?? item.hasAttachments,
        deliveredTo: Array.isArray(data.deliveredTo) && data.deliveredTo.every((a) => typeof a === "string") ? data.deliveredTo : undefined
      }))
      .catch((error: unknown) => {
        bodyCacheRef.current.delete(key);
        throw error;
      });
    bodyCacheRef.current.set(key, request);
    return request;
  }

  // Warm the bodies a user can open from the current page after its metadata
  // has rendered. Keep this serial: the backend shares one locked IMAP client,
  // so a 20-request fan-out only builds a queue that an immediate click cannot
  // jump. A click still calls fetchMessageBody directly and either shares the
  // current request or starts its own behind that one.
  useEffect(() => {
    let cancelled = false;
    const { signal } = preloading.current;
    void (async () => {
      for (const message of pageRows.map(openTarget)) {
        if (cancelled || signal.aborted) return;
        // Encrypted rows have no server-side body; the payload is fetched on open.
        if (message.body === undefined && !message.pgpEncrypted) {
          // Storage that is slow is not asked for the rest of the page too.
          // One the reader asked for is waited for, and not asked for again if the reader ends it.
          await (bodyCacheRef.current.get(decryptedKey(message)) ?? fetchMessageBody(message, signal))
            .catch((e: unknown) => { cancelled ||= isStorageSlow(e); });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // fetchMessageBody is a component-local cache wrapper whose inputs are
    // fully represented by the page rows and mailbox.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pageRows, listedMailbox]);

  // Below the preload, which still has the old folder's rows when the folder changes and must
  // find its requests ended then.
  useEffect(() => {
    const requests = new AbortController();
    preloading.current = requests;
    return () => requests.abort();
  }, [mailbox]);

  // Fetch the opened message's body.
  //
  // Runs for PGP mail too, and must. A signed message whose verification fails
  // deliberately falls through to the server's copy rather than costing the
  // reader the message (see read/body.ts), so that copy has to be here. For a
  // client-protected encrypted message the server has no plaintext and returns
  // an empty body — exactly what the inbox list used to carry — and the sibling
  // decrypt effect above supplies the real one.
  useEffect(() => {
    const message = selected;
    if (!message || message.body !== undefined) {
      return;
    }

    let cancelled = false;
    setBodyStatus("loading");
    setBodyRetry(false);
    (async () => {
      try {
        const fetched = await whileStorageSlow(() => fetchMessageBody(message, opened.current.signal),
          slowSince, () => cancelled, () => setBodySlow(true));
        if (cancelled) return;
        setBodySlow(false);
        setBodyStatus("");
        setSelected((current) =>
          current && current.messageId === message.messageId ? { ...current, ...fetched } : current
        );
        if (fetched.hasAttachments && !message.hasAttachments) void loadAttachments(message, attachmentsLoadRef.current);
      } catch (e) {
        if (cancelled) return;
        // 410: gone for good. Other refusals say why; the rest may work next time.
        const code = (e as { status?: number } | null)?.status ?? 500;
        setBodySlow(false);
        setBodyRetry(code >= 500);
        setBodyStatus(
          code === 410 ? "The content of this message was lost. Only its sender, subject and date are left."
            : isStorageSlow(e) ? STORAGE_SLOW
            : code >= 500 ? "This message couldn't be loaded."
              : toErrorMessage(e, "could not load this message")
        );
        // Settle body so this does not re-run. Reopening retries anyway: the
        // list item it selects from carries no body of its own.
        setSelected((current) =>
          current && current.messageId === message.messageId ? { ...current, body: "", deliveredTo: [] } : current
        );
      }
    })();
    return () => {
      cancelled = true;
    };
    // Depends on `selected` itself rather than on selected?.messageId: the
    // guard above already makes a re-run on this effect's own result a no-op,
    // so keying on the object costs nothing and stays correct if a future path
    // ever re-selects the same id with a bodyless record.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, listedMailbox]);

  async function openEmailDetails(item: InboxEmail) {
    if (isDraftMailbox && ownBox && onOpenDraft) {
      // This path never calls setSelected, so the body effect above does not
      // cover it — a draft opened straight into the composer fetches its own.
      // Every caller is a bare `void openEmailDetails(item)`, so a rejection
      // here would surface as an unhandled one and nothing else.
      let withBody = item;
      // First of all the body: only it says for certain whether the draft is encrypted.
      if (item.body === undefined) {
        try {
          withBody = { ...item, ...(await fetchMessageBody(item)) };
        } catch (e) {
          setActionError(toErrorMessage(e, "could not load this draft"));
          return;
        }
      }
      if (withBody.pgpEncrypted) {
        // Never open what this browser cannot decrypt: the composer would show an
        // empty text, and saving that would replace the draft.
        if (!isClientProtected()) {
          setActionError(withBody.pgpDecryptError || "Your mail key is not loaded, so this encrypted draft can't be opened. Reload the page and try again.");
          return;
        }
        // An encrypted draft is opened the way an encrypted message is read:
        // decrypted here, never by the server. Its recipients and subject are
        // the protected headers inside the ciphertext; the outer To/Cc are a
        // fallback for a draft another client wrote without them.
        if (needsUnlock()) {
          setPgpUnlockOpen(true);
          return;
        }
        try {
          const payload = await getPGPMessagePayload(listedMailbox, item.messageId);
          const result = await decryptMessage(payload.encryptedPayload, payload.signerKeys ?? [], "");
          // Like an ordinary draft: never open one that would send without some of its attachments.
          if (result.attachmentsOmitted > 0) throw new Error("this draft has attachments that cannot be reopened here");
          const h = result.protectedHeaders;
          openDraft({
            from: firstAddressFromText(item.sender),
            sentTo: h.to ?? item.sentTo,
            cc: h.cc ?? item.cc,
            bcc: h.bcc ?? item.bcc,
            subject: h.subject ?? item.subject,
            body: resolveBodyMode(result.body, result.bodyMode) === "html" ? processEmailHtml(result.body, false) : escapeHtmlText(result.body),
            attachments: result.attachments.map((a) => ({
              name: a.name,
              mimeType: a.mimeType,
              dataBase64: bytesToBase64(a.bytes),
              size: a.bytes.length
            }))
          });
        } catch (e) {
          setActionError(toErrorMessage(e, "could not decrypt this draft"));
        }
        return;
      }
      const draft = displayBody(withBody, decrypted[decryptedKey(item)]);
      // The attachments are parts of the stored draft. Reopen them too, or Send
      // goes out without them; refuse to open a partial draft. Pinned to this
      // page's mailbox: the user may have switched mailboxes since the click.
      let attachments: NonNullable<DraftComposePayload["attachments"]>;
      try {
        const pinned = mailboxHeaders(box);
        const listed = await getJSON<{ attachments?: AttachmentInfo[] }>(`/api/mail/attachments?${attachmentQuery(item)}`, pinned);
        attachments = await Promise.all((listed.attachments ?? []).map(async (a) => {
          const bytes = await getBytes(`/api/mail/attachment?${attachmentQuery(item)}&index=${a.index}`, pinned);
          return { name: a.name, mimeType: a.mimeType, dataBase64: bytesToBase64(bytes), size: bytes.length };
        }));
      } catch (e) {
        setActionError(toErrorMessage(e, "could not load this draft's attachments"));
        return;
      }
      openDraft({
        from: firstAddressFromText(item.sender),
        attachments,
        sentTo: item.sentTo,
        cc: item.cc,
        bcc: item.bcc,
        subject: item.subject,
        // Same sink as buildReplyBody/buildForwardBody (composeHtmlBody ->
        // editor.root.innerHTML): a draft's stored body is HTML and must be
        // sanitized before it can become live markup, same as any other
        // untrusted HTML entering the compose editor. Same pipeline too, so a
        // draft quoting a hostile message doesn't fetch remote content that the
        // read view refused to fetch.
        //
        // BOTH branches, not just the html one. A plain-mode body reaches the
        // same innerHTML assignment, so handing it over raw made "<img src=x
        // onerror=...>" live script in the app document — the one place the
        // sandboxed read frame does not cover. Plain text becomes markup by
        // being escaped, not by being sanitized: escaping is what preserves it
        // verbatim, and running a plain body through the HTML sanitizer would
        // silently eat anything that looked like a tag.
        body: draft.mode === "html" ? processEmailHtml(draft.body, false) : escapeHtmlText(draft.body)
      });
      return;
    }
    setSelected(item);
    // Keying the grant to a message ID already stops it leaking to a different
    // message. Clearing it here additionally keeps the older, stronger property
    // that rendering anything unblocked always costs a deliberate click in this
    // viewing session — reopening a message you unblocked earlier starts blocked
    // again.
    setShowImagesFor(null);
    setShowRawEmail(false);
    setActionError("");
    setBodyStatus("");
    setBodyRetry(false);
    setAttachments([]);
    setAttachmentsError("");
    setAttachmentsLoading(false);
    const attachmentsLoad = ++attachmentsLoadRef.current;
    if (item.hasAttachments) {
      void loadAttachments(item, attachmentsLoad);
    }
    if (ownBox && item.status !== "read") {
      await applyInboxAction("read", [item.messageId]);
    }
  }

  function attachmentQuery(item: InboxEmail): string {
    const mailboxParam = mailbox ? `&mailbox=${encodeURIComponent(mailbox)}` : "";
    return `messageId=${encodeURIComponent(item.messageId)}${mailboxParam}`;
  }

  async function loadAttachments(item: InboxEmail, loadId: number) {
    setAttachmentsLoading(true);
    setAttachmentsError("");
    try {
      const data = await getJSON<{ ok: boolean; attachments: AttachmentInfo[] }>(
        `/api/mail/attachments?${attachmentQuery(item)}`
      );
      if (loadId !== attachmentsLoadRef.current) return;
      setAttachments(data.attachments ?? []);
    } catch (e) {
      if (loadId !== attachmentsLoadRef.current) return;
      setAttachmentsError(toErrorMessage(e, "failed to load attachments"));
    } finally {
      if (loadId === attachmentsLoadRef.current) setAttachmentsLoading(false);
    }
  }

  const ownMailbox = mailboxes.find((m) => (box ? m.id === box : m.kind === "primary"));
  const ownAddresses = () => ownMailbox?.addresses ?? [];
  const decryptedView = (item: InboxEmail) => decrypted[decryptedKey(item)];

  // The receipt's recipients come with the body; a failed fetch leaves From
  // for the user to choose rather than the primary. So does a missing mailbox list.
  async function replyFrom(item: InboxEmail): Promise<{ from: string | null; delivered?: string[] }> {
    const delivered = await fetchMessageBody(item).then((b) => b.deliveredTo, () => null);
    if (delivered === null || !mailboxesKnown) return { from: null };
    return { from: ownAddressOf(item, delivered), delivered };
  }

  // Masked addresses since paused or deleted are not listed any more. Mail in Sent was still written
  // from one of the user's own addresses, and a receipt still names one.
  const sentFromUnlisted = (item: InboxEmail) => folderKind === "sent" && mailboxes.length > 0
    && !isListed(firstAddressFromText(item.sender ?? ""));

  function isListed(address: string): boolean {
    const own = [...mailboxes.flatMap((m) => m.addresses), accountAddress()].map((a) => a.toLowerCase());
    return own.includes(address.toLowerCase()) || own.includes(plusBase(address).toLowerCase());
  }

  function ownAddressOf(item: InboxEmail, delivered?: string[]): string | null {
    return !delivered && sentFromUnlisted(item) ? null : replyFromAddress(item, ownAddresses(), delivered, ownMailbox?.masked, folderKind === "sent");
  }

  /** Every address known as the user's own, and those only this message shows to be. */
  function allOwn(item: InboxEmail, delivered: string[] = []): string[] {
    const own = [...mailboxes.flatMap((m) => m.addresses), accountAddress(), ...delivered];
    return sentFromUnlisted(item) ? [...own, firstAddressFromText(item.sender ?? "")] : own;
  }

  /** The addresses a reply or forward leaves out of the header it quotes; undefined when it quotes it as it is. */
  function hiddenInQuote(item: InboxEmail, delivered: string[] = []): string[] | undefined {
    // Without the list any address in the header may be the user's own.
    if (!mailboxesKnown) return [item.sender, item.sentTo].flatMap((a) => listAddressesFromText(a ?? ""));
    if (delivered.every(isListed) && !sentFromUnlisted(item) && !mailboxes.some((m) => m.masked?.length)) return undefined;
    return allOwn(item, delivered);
  }

  async function replyToSelectedEmail() {
    if (!selected || !onOpenDraft) return;
    const { from, delivered } = await replyFrom(selected);
    openDraft({
      from,
      sentTo: firstAddressFromText(selected.sender || ""),
      subject: ensureSubjectPrefix(displaySubject(selected, decryptedView(selected)), "Re:"),
      intent: "reply",
      body: buildReplyBody(selected, decrypted[decryptedKey(selected)], hiddenInQuote(selected, delivered))
    });
    setSelected(null);
  }

  async function forwardSelectedEmail() {
    if (!selected || !onOpenDraft) return;
    const { from, delivered } = await replyFrom(selected);
    openDraft({
      from,
      sentTo: "",
      subject: ensureSubjectPrefix(displaySubject(selected, decryptedView(selected)), "Fwd:"),
      intent: "forward",
      body: buildForwardBody(selected, decrypted[decryptedKey(selected)], hiddenInQuote(selected, delivered))
    });
    setSelected(null);
  }

  // A meeting goes out from the calendar account's address: not offered for mail to a masked one (also
  // one no longer listed), or when nobody can tell which address it came to.
  function mayMeet(item: InboxEmail): boolean {
    if (!mailboxesKnown) return false;
    if (item.body === undefined) return false; // the receipt comes with it
    const masked = (ownMailbox?.masked ?? []).map((a) => a.toLowerCase());
    const from = ownAddressOf(item, item.deliveredTo);
    return from !== null && !masked.includes(from) && !masked.includes(plusBase(from));
  }

  // Title from the subject; attendees From, To and Cc minus the user's own addresses.
  function replyWithMeeting() {
    if (!selected) return;
    const own = new Set([...ownAddresses(), ...(box ? [] : [accountAddress()])]
      .map((a) => a.toLowerCase()));
    const { to, cc } = buildReplyAllRecipients(selected);
    openNewMeeting(calendarOrigin, {
      title: displaySubject(selected, decryptedView(selected)),
      attendees: [to, ...listAddressesFromText(cc)].filter((a) => a && !own.has(a.toLowerCase()) && !own.has(plusBase(a).toLowerCase()))
    });
  }

  async function replyAllToSelectedEmail() {
    if (!selected || !onOpenDraft) return;
    const { from, delivered } = await replyFrom(selected);
    const recipients = buildReplyAllRecipients(selected, allOwn(selected, delivered));
    openDraft({
      from,
      sentTo: recipients.to,
      cc: recipients.cc,
      subject: ensureSubjectPrefix(displaySubject(selected, decryptedView(selected)), "Re:"),
      intent: "reply",
      body: buildReplyBody(selected, decrypted[decryptedKey(selected)], hiddenInQuote(selected, delivered))
    });
    setSelected(null);
  }

  // List rows are loaded without bodies (bodies=0): fetch each one first, or
  // every page prints "No message body available". The answer also says for
  // certain what is encrypted; that prints from what the reader decrypted.
  async function printListed(items: InboxEmail[]) {
    try {
      printEmails(await Promise.all(items.map(async (item) =>
        item.body !== undefined ? item : { ...item, ...(await fetchMessageBody(item)) }
      )));
    } catch (e) {
      setActionError(toErrorMessage(e, "could not load the messages to print"));
    }
  }

  // Encrypted mail nobody opened, or that did not open: only a placeholder could be printed or forwarded.
  const notOpen = (item: InboxEmail) => item.pgpEncrypted === true
    && encryptionState(item, decryptedView(item), pgpCustody() !== "other") !== "encrypted";
  // The open message while its text is still on its way. One that failed can still be answered.
  const opening = selected !== null && (selected.body === undefined || decryptingId === selected.messageId);
  // Nor may an answer quote nothing because storage is slow: the text is there and comes later.
  const heldUp = opening || (selected !== null && !decryptedView(selected)?.bodyFromVerifiedPart
    && (payloadSlow !== "" || bodyStatus === STORAGE_SLOW));
  const nothingToPassOn = selected !== null && !decryptedView(selected)?.bodyFromVerifiedPart
    && (opening || bodyStatus !== "" || payloadSlow !== "" || notOpen(selected));

  function printEmails(items: InboxEmail[]) {
    if (items.length === 0) return;
    const closed = items.filter(notOpen).length;
    if (closed > 0) {
      setActionError(`${closed} of ${items.length} messages are encrypted and not open, so nothing was printed. Open them first, or leave them out.`);
      return;
    }
    const sections = items
      .map((item, index) => {
        // displayBody, so printing a client-protected account's mail prints the
        // decrypted text at its own render mode rather than the envelope's.
        const resolved = displayBody(item, decrypted[decryptedKey(item)]);
        const body = resolved.body || "No message body available.";
        const isHtml = resolved.mode === "html" && Boolean(resolved.body);
        // Sender-controlled HTML must pass through the sanitizer here just like
        // every other render path (see emailHtml.ts); the sandboxed print
        // frame and its CSP are further boundaries, not a substitute.
        //
        // Remote content is blocked unconditionally rather than following the
        // reader's per-message "Show Images" opt-in: printing acts on a whole
        // selection, so honoring that opt-in would mean firing the tracking
        // pixels of every other message in the batch — messages the user may
        // never have opened — on the strength of a choice made about one.
        const renderedBody = isHtml
          ? processFramedEmailHtml(body, false, undefined, index).html
          : `<pre style="white-space: pre-wrap; margin: 0;">${escapeHtml(body)}</pre>`;
        return `
          <article style="page-break-inside: avoid; border: 1px solid #bbb; border-radius: 8px; padding: 12px; margin-bottom: 14px;">
            <h2 style="margin: 0 0 8px; font-size: 18px;">${escapeHtml(decryptedView(item)?.subject || rowInner(item)?.subject || item.subject || "(no subject)")}</h2>
            <p style="margin: 0 0 6px;"><strong>Sender:</strong> ${escapeHtml(item.sender || "-")}</p>
            <p style="margin: 0 0 10px;"><strong>Time:</strong> ${escapeHtml(formatTimestamp(item.atUtc))}</p>
            <div class="mail">${renderedBody}</div>
          </article>
        `;
      })
      .join("\n");

    // The reader's sandbox (no scripts); allow-modals only lets our own print() through.
    document.querySelector("iframe.print-frame")?.remove();
    const frame = document.createElement("iframe");
    frame.className = "print-frame";
    frame.title = "Print";
    frame.setAttribute("aria-hidden", "true");
    frame.setAttribute("sandbox", `${FRAME_SANDBOX} allow-modals`);
    frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
    frame.srcdoc = `<!doctype html><html><head>${frameCsp(false)}<meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Inbox Print</title><style>body { font-family: Arial, sans-serif; color: #111; background: #fff; margin: 24px; } ${PRINT_MAIL_RULES}</style></head><body>${sections}</body></html>`;
    frame.addEventListener(
      "load",
      () => {
        const win = frame.contentWindow;
        win?.addEventListener("afterprint", () => frame.remove(), { once: true });
        win?.print();
      },
      { once: true }
    );
    document.body.appendChild(frame);
  }

  // The open message's conversation, oldest first with replies from Sent, split
  // around the open message: read ones stay collapsed, one is open at a time.
  const openConversation = grouping && selected ? conversationOf(selected.messageId, conversations) : undefined;
  const threadAll: Array<InboxEmail | SentMember> = openConversation
    ? [...openConversation.messageIds.flatMap((id) => loadedById.get(id) ?? []), ...(openConversation.sent ?? [])].sort(
        (a, b) => Date.parse(a.atUtc) - Date.parse(b.atUtc)
      )
    : [];
  const threadOpenAt = threadAll.findIndex((m) => !("mailbox" in m) && m.messageId === selected?.messageId);
  const thread = threadOpenAt < 0 ? [] : threadAll;
  // The card clicked becomes the open message, so focus moves to its title.
  function openFromThread(message: InboxEmail) {
    void openEmailDetails(message);
    readerTitleRef.current?.focus();
  }

  return (
    <section className="panel read-page-panel">
      {spamTarget && reportActor && <SpamDialog userId={reportActor} key={spamTarget.messageId} messageRef={spamTarget.messageId} box={box}
        shared={boxName?.shared === true} undo={inJunk}
        receipt={decrypted[decryptedKey(spamTarget)]?.receipt ?? spamTarget.receipt}
        dismiss={() => setSpamTarget(null)}
        saved={() => { setSpamTarget(null); setSelected(null); void loadInbox(); }}
        moveOnly={async () => {
          const result = await postJSON<InboxActionResponse>("/api/inbox/actions",
            { action: inJunk ? "move" : "spam", messageIds: [spamTarget.messageId], mailbox, targetMailbox: inJunk ? "INBOX" : undefined }, { ...mailboxHeaders(box), ...mailUserHeaders(reportActor) });
          if (result.failed.length) throw new Error("Move failed");
          setSpamTarget(null);
          setSelected(null);
          void loadInbox();
        }} />}
      <header className="ky-page-head">
        <div>
          <h1 className="ky-page-title">{mailbox ? mailbox : "Inbox"}</h1>
          {isInboxMailbox ? <p className="ky-page-lede">New mail lands here, newest first.</p> : null}
          {boxName ? <p className="read-mailbox-name">{mailboxName(boxName)}</p> : null}
        </div>
        <div className="inbox-action-bar">
          {isTouchSwipeEnabled ? (
            <label className="inbox-haptics-toggle" title={hapticsSupported ? "Enable or disable swipe haptics on this browser profile" : "Haptics are not supported by this browser"}>
              <input
                type="checkbox"
                checked={swipeHapticsEnabled}
                onChange={(event) => setSwipeHapticsEnabled(event.target.checked)}
                disabled={!hapticsSupported}
              />
              <span>Haptics</span>
            </label>
          ) : null}
          {onCompose ? (
            <button type="button" className="ky-page-action" onClick={onCompose}>
              <PlusIcon />
              New email
            </button>
          ) : null}
        </div>
      </header>

      {isInboxMailbox ? <OutOfOfficeBar /> : null}
      {error ? <p className="notice notice-error">Failed to load inbox: {error}</p> : null}
      {actionError ? <p className="notice notice-error" role="alert">Inbox action failed: {actionError}</p> : null}

      <div className="read-layout" data-pane={readingPane}>
      <div className="read-list">
      <div className="inbox-search">
        {ownBox ? <div className="inbox-search-field" role="search" aria-busy={searching || undefined}>
          <SearchIcon />
          <input
            ref={searchInputRef}
            type="search"
            enterKeyHint="search"
            placeholder="Search mail"
            aria-label="Search mail"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                void performSearch();
              }
            }}
          />
          {searchQuery ? (
            <button
              type="button"
              className="btn-ghost icon-button inbox-search-clear"
              aria-label="Clear search"
              title="Clear search"
              onClick={() => {
                clearSearch();
                searchInputRef.current?.focus();
              }}
            >
              <CloseIcon />
            </button>
          ) : null}
          <div className="inbox-search-scope" role="radiogroup" aria-label="Search in">
            {SEARCH_FIELDS.map(([value, label]) => (
              <label key={value} className="inbox-scope">
                <input
                  type="radio"
                  name={searchScopeName}
                  value={value}
                  checked={searchField === value}
                  onChange={() => setSearchField(value)}
                />
                {label}
              </label>
            ))}
          </div>
        </div> : null}
          {/* The list refreshes itself every 15 seconds; this is the manual nudge. */}
          <button
            type="button"
            onClick={loadInbox}
            disabled={loading || actionLoading}
            className="btn-ghost icon-button inbox-refresh"
            aria-label="Refresh inbox"
            title={`${updatedLabel}. Refresh`}
          >
            <RefreshIcon />
          </button>
      </div>

      {searchMode && searchFailed ? (
        <div className="inbox-list-region">
          <p className="notice notice-error" role="alert">
            Search didn't finish: {searchFailed}{" "}
            <button type="button" className="link-button" disabled={searching} onClick={() => void performSearch(true)}>Search again</button>
          </p>
        </div>
      ) : null}
      {searchMode && searchFailed && searchResults.length === 0 ? null : searchMode ? (
        <div className="inbox-list-region">
          <div style={{ marginBottom: 8 }}>
            <p style={{ fontSize: "0.9rem", color: "var(--ink-weaker)" }}>
              Found {searchResults.length} result{searchResults.length === 1 ? "" : "s"}
            </p>
            {searchIncomplete && !searchFailed ? (
              <p className="notice" role="status">
                Some messages haven't been searched yet, so there may be more matches.{" "}
                <button type="button" className="link-button" disabled={searching} onClick={() => void performSearch(true)}>Search again</button>
              </p>
            ) : null}
            {searchLost.length > 0 ? (
              <p className="notice" role="status">
                The text of {searchLost.length} message{searchLost.length === 1 ? "" : "s"} was lost in storage and couldn't be searched.
              </p>
            ) : null}
            {searchTooLarge.length > 0 ? (
              <p className="notice" role="status">
                The text of {searchTooLarge.length} message{searchTooLarge.length === 1 ? " is" : "s is"} too large to be searched.
              </p>
            ) : null}
          </div>
          {searchResults.length === 0 ? (
            <div className="inbox-empty-state">
              <p>No emails match your search.</p>
            </div>
          ) : (
            <div className="inbox-table-wrap">
              <div className="inbox-table-scroll">
                <table className="inbox-table">
                  <thead>
                    <tr>
                      <th className="inbox-col-heading inbox-col-lock" aria-label="Encrypted" />
                      <th className="inbox-col-heading"><span className="visually-hidden">Message</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {searchResults.map((item) => (
                      <tr
                        key={item.messageId}
                        className={`inbox-row ${item.status === "read" ? "" : "inbox-row-unread"}`.trim()}
                        data-open={selected?.messageId === item.messageId || undefined}
                      >
                        <EncryptionCell email={item} local={decrypted[decryptedKey(item)]} clientProtected={isClientProtected()} />
                        <td className="inbox-cell">
                          {/* Not setSelected: opening a message is more than
                              assigning it. openEmailDetails also clears the
                              previous message's attachment list — otherwise a
                              link labelled invoice.pdf downloads attachment #N
                              of whatever was open before — and marks it read. */}
                          {messageUnit(item, () => void openEmailDetails(item))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : isInboxMailbox ? (
        <div className="inbox-tabs">
          {tabs.map((tab) => {
            const unreadCount = (byTab[tab] ?? []).filter((item) => item.status !== "read").length;
            const isActive = activeTab === tab;
            return (
              <button
                key={tab}
                type="button"
                className="inbox-tab"
                aria-pressed={isActive}
                onClick={() => {
                  // Batch actions act on the whole selection, so a selection
                  // must not follow the user into a tab where it is hidden.
                  setActiveTab(tab);
                  setSelectedMessageIds([]);
                }}
              >
                <span>{tab}</span>
                <span className="inbox-tab-count">{unreadCount}</span>
              </button>
            );
          })}
        </div>
      ) : null}

      {/* Results replace the list while a search is open. */}
      {searchMode ? null : visibleRows.length === 0 && !loading ? (
        <div className="inbox-list-region">
          <div className="inbox-empty-state">
            <img src="/apple-touch-icon.png" alt="" width="96" height="96" />
            <p>{isInboxMailbox ? "Nothing here yet. New mail lands in this tab as it arrives." : "No emails yet."}</p>
            {onCompose ? (
              <button type="button" onClick={onCompose}>
                Write an email
              </button>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="inbox-list-region">
          <PageTabs
            totalPages={totalPages}
            currentPage={currentPage}
            onSelect={setCurrentPage}
            classPrefix="inbox"
            ariaLabel="Email pages"
          />
          <div className="inbox-table-wrap">
            <div className="inbox-table-scroll">
              <table className="inbox-table">
                <thead>
                  <tr>
                    <th className="inbox-col-select inbox-col-heading">
                      {/* The label is the hit target, not decoration: it grows to
                          fill the cell so a near miss still toggles. A bare
                          <label> forwards the click natively — no handler. */}
                      <label className="inbox-select-hit">
                        <input
                          type="checkbox"
                          className="inbox-checkbox"
                          checked={allRowsSelected}
                          ref={(element) => {
                            if (element) element.indeterminate = !allRowsSelected && pageRows.some((row) => rowIds(row).some((id) => selectedMessageIds.includes(id)));
                          }}
                          onChange={(e) => {
                            if (e.target.checked) {
                              const ids = pageRows.flatMap(rowIds);
                              setSelectedMessageIds((current) => {
                                const merged = new Set(current);
                                ids.forEach((id) => merged.add(id));
                                return Array.from(merged);
                              });
                              return;
                            }
                            const pageIDs = new Set(pageRows.flatMap(rowIds));
                            setSelectedMessageIds((current) => current.filter((id) => !pageIDs.has(id)));
                          }}
                          aria-label="Select all emails in page"
                        />
                      </label>
                    </th>
                    <th className="inbox-col-heading inbox-col-lock" aria-label="Encrypted" />
                    {/* One cell, laid out on the row's own columns: sender, subject, time. Every bulk
                        action needs a selection, so the bar takes the cell only while one exists. */}
                    <th className={`inbox-col-heading${selectedMessageIds.length > 0 ? " inbox-bulk-head" : ""}`}>
                      {selectedMessageIds.length > 0 ? (
                        <div className="inbox-bulk-bar" role="toolbar" aria-label="Selected messages">
                          <span className="inbox-selected-count" role="status">{selectedMessageIds.length} selected</span>
                          {batchActions.map((action) => (
                            <button
                              key={action.key}
                              type="button"
                              onClick={action.onClick}
                              disabled={action.disabled}
                              className="inbox-action-button btn-ghost"
                              data-action={action.key}
                              aria-label={action.label}
                              title={action.label}
                            >
                              <span className="inbox-action-icon" aria-hidden="true">{action.icon}</span>
                              <span className="inbox-action-text">{action.label}</span>
                            </button>
                          ))}
                          <button
                            type="button"
                            className="btn-ghost icon-button inbox-bulk-clear"
                            aria-label="Clear selection"
                            title="Clear selection"
                            onClick={() => setSelectedMessageIds([])}
                          >
                            <CloseIcon />
                          </button>
                        </div>
                      ) : (
                        <div className="inbox-unit inbox-unit-head">
                          <button type="button" onClick={() => updateSort("sender")} className="inbox-sort-button inbox-from">
                            {sortLabel("sender", "Sender")}
                          </button>
                          <button type="button" onClick={() => updateSort("subject")} className="inbox-sort-button inbox-line">
                            {sortLabel("subject", "Subject")}
                          </button>
                          <button type="button" onClick={() => updateSort("time")} className="inbox-sort-button inbox-time">
                            {sortLabel("time", "Time")}
                          </button>
                        </div>
                      )}
                    </th>
                  </tr>
                </thead>
                <tbody className={`inbox-body-refill-${refillAnimationTick % 2}`}>
                  {pageRows.map((row) => {
                    const item = row.lead;
                    const ids = rowIds(row);
                    const count = rowCount(row);
                    const isRead = row.members.every((m) => m.status === "read");
                    const swipeState = swipeRows[item.messageId];
                    const swipeClass = swipeState
                      ? [
                          swipeState.phase === "dragging" ? "inbox-row-swipe-dragging" : "",
                          swipeState.phase === "snapback" ? "inbox-row-swipe-snapback" : "",
                          swipeState.phase === "dismiss" ? "inbox-row-swipe-dismiss" : "",
                          swipeState.showHint ? (swipeState.tone === "delete" ? "inbox-row-swipe-delete-hint" : "inbox-row-swipe-archive-hint") : "",
                          swipeState.armed ? "inbox-row-swipe-armed" : ""
                        ]
                          .filter(Boolean)
                          .join(" ")
                      : "";
                    return (
                    <tr
                      key={row.conversation?.id ?? `${item.messageId}-${item.atUtc}`}
                      draggable={ownBox && !isTouchSwipeEnabled}
                      onDragStart={(event) => {
                        event.dataTransfer.setData("application/x-kypost-mailbox", dragMessagePayload(ids));
                        event.dataTransfer.effectAllowed = "move";
                      }}
                      onTouchStart={(event) => handleSwipeStart(item.messageId, ids, event)}
                      onTouchMove={handleSwipeMove}
                      onTouchEnd={() => void handleSwipeEnd()}
                      onTouchCancel={() => void handleSwipeEnd()}
                      className={`inbox-row ${isRead ? "" : "inbox-row-unread"} ${swipeClass}`.trim()}
                      data-open={(selected !== null && ids.includes(selected.messageId)) || undefined}
                      style={swipeState ? { transform: `translateX(${swipeState.offset}px)` } : undefined}
                    >
                      <td className="inbox-cell inbox-col-select">
                        <label className="inbox-select-hit">
                          <input
                            type="checkbox"
                            className="inbox-checkbox"
                            checked={ids.every((id) => selectedMessageIds.includes(id))}
                            onChange={(e) => {
                              // A conversation row selects all of it, so list actions act on the whole conversation.
                              setSelectedMessageIds((current) => {
                                const rest = current.filter((id) => !ids.includes(id));
                                return e.target.checked ? [...rest, ...ids] : rest;
                              });
                            }}
                            aria-label={count > 1 ? `Select conversation ${rowInner(item)?.subject || item.subject || item.messageId}, ${count} messages` : `Select email ${rowInner(item)?.subject || item.subject || item.messageId}`}
                          />
                        </label>
                      </td>
                      <EncryptionCell email={item} local={decrypted[decryptedKey(item)]} clientProtected={isClientProtected()} />
                      <td className="inbox-cell">
                        {swipeState?.showHint ? (
                          <span
                            className={`inbox-row-swipe-label ${swipeState.tone === "delete" ? "delete" : "archive"} ${swipeState.armed ? "armed" : ""}`}
                            aria-live="polite"
                          >
                            {swipeState.tone === "delete" ? "Delete" : "Archive"}
                          </span>
                        ) : null}
                        {messageUnit(item, () => {
                          if (swipeClickSuppressRef.current.has(item.messageId)) {
                            return;
                          }
                          void openEmailDetails(openTarget(row));
                        }, row)}
                      </td>
                    </tr>
                  )})}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      </div>
      {readingPane === "off" ? null : <ListSplitter key={readingPane} pane={readingPane} />}
      <dialog
        ref={emailReaderDialogRef}
        className="email-reader-backdrop"
        aria-labelledby="email-reader-title"
        onCancel={(event) => {
          event.preventDefault();
          setSelected(null);
        }}
        onClick={(event) => {
          if (readerModalRef.current && event.target === emailReaderDialogRef.current) {
            setSelected(null);
          }
        }}
      >
        {selected ? (
          <div
            className="email-reader-window"
            onClick={(e) => e.stopPropagation()}
          >
            {readingPane === "off" ? (
              <button type="button" className="btn-ghost email-reader-back" onClick={() => setSelected(null)}>
                <ArrowLeftIcon />
                Back
              </button>
            ) : null}
            <div className="email-reader-head">
              <h2 id="email-reader-title" className="email-reader-title" ref={readerTitleRef} tabIndex={-1}>
                {decrypted[decryptedKey(selected)]?.subject ?? selected.subject ?? "(no subject)"}
              </h2>
              <button type="button" className="btn-ghost icon-button email-reader-close" aria-label="Close" title="Close" onClick={() => setSelected(null)}>
                <CloseIcon />
              </button>
            </div>
            <div className="email-reader-actions">
              <div className="email-reader-reply">
                <button type="button" onClick={() => void replyToSelectedEmail()} disabled={actionLoading || heldUp}>Reply</button>
                <button type="button" onClick={() => void replyAllToSelectedEmail()} disabled={actionLoading || heldUp}>Reply All</button>
                <button type="button" onClick={() => void forwardSelectedEmail()} disabled={actionLoading || nothingToPassOn}>Forward</button>
                {calendarOrigin && mayMeet(selected) ? <button type="button" onClick={replyWithMeeting}>Reply with meeting</button> : null}
              </div>
              {ownBox ? <button type="button" className="btn-danger email-reader-delete" onClick={() => applyInboxAction("delete", [selected.messageId], { closeModal: true })} disabled={actionLoading}>
                <TrashIcon />
                Delete
              </button> : null}
              <ReaderMoreActions key={JSON.stringify([selected.messageId, blockUserId, auth.ssoSession])}
                sender={selected.sender || ""} session={blockSession} menuOpen={readerMenuOpenRef}>
                {[
                  ...(ownBox ? [{ id: "archive", label: "Archive", icon: <ArchiveIcon />, onClick: () => applyInboxAction("archive", [selected.messageId], { closeModal: true }) },
                  { id: "snooze", label: "Snooze", icon: <ClockIcon />, onClick: () => setSnoozeTarget({ ids: [selected.messageId], fromReader: true }) },
                  flagged.has(flagKey(mailbox, selected.messageId))
                    ? { id: "flag", label: "Clear flag", icon: <FlagIcon />, onClick: () => applyInboxAction("unflag", [selected.messageId]) }
                    : { id: "flag", label: "Flag…", icon: <FlagIcon />, onClick: () => setFlagTarget([selected.messageId]) },
                  { id: "read", label: selected.status === "read" ? "Mark as unread" : "Mark as Read", icon: <CheckIcon />, onClick: () => applyInboxAction(selected.status === "read" ? "unread" : "read", [selected.messageId]) }] : []),
                  ...((canCreateReport || (inJunk && canWithdrawOwnIntent)) && bodyStatus !== "loading" && decryptingId !== selected.messageId ? [{ id: "spam", label: inJunk ? "Not Spam" : "Mark as Spam", icon: <WarningIcon />, onClick: () => setSpamTarget(selected) }] : []),
                  { id: "print", label: "Print", icon: <PrintIcon />, onClick: () => printEmails([selected]), off: nothingToPassOn },
                  {
                    // Keyed by id, not label: this label flips, and a new key would remount the focused button.
                    id: "remote-content",
                    label: showImages ? "Hide Remote Content" : "Show Remote Content",
                    icon: <ImageIcon />,
                    onClick: () => setShowImagesFor((current) => (current === selected.messageId ? null : selected.messageId)),
                    always: true
                  }
                ].map(({ id, label, icon, onClick, always, off }) => (
                  <button
                    key={id}
                    type="button"
                    data-keep-open={always || undefined}
                    className="inbox-action-button btn-ghost"
                    aria-label={label}
                    title={label}
                    onClick={onClick}
                    disabled={off || (!always && actionLoading)}
                  >
                    <span className="inbox-action-icon" aria-hidden="true">{icon}</span>
                    <span className="inbox-action-text">{label}</span>
                  </button>
                ))}
              </ReaderMoreActions>
            </div>

            <div className="email-reader-content">
              {thread.length > 1 ? <p className="conversation-count">{thread.length} messages in this conversation</p> : null}
              <ConversationCards items={thread.slice(0, threadOpenAt)} onOpen={openFromThread} />
              {/*
                Sits above the PGP badge because it is the more urgent thing to
                read: PGP describes how a message was protected, this says the
                message is trying to take over the user's device.

                Advisory only, and no confirm-modal friction, because the
                dangerous capability is already gone -- the sanitizer has
                replaced every non-allowlisted link with a visible
                "[Blocked link:]" marker before this renders. Friction here
                would protect nothing and train the user to click through
                warnings.
              */}
              {isFlaggedPhishing(selected) ? (
                <p className="notice notice-error" style={{ margin: "0 0 12px" }}>
                  {/*
                    run-4 M17: this used to assert "Links to KyPost app
                    addresses have been blocked." That is only true for a
                    kypost:// deep link, which the scheme allowlist refuses. The
                    other two rules fire on ordinary https links and on subject
                    lines, and an allowlisted https link renders live and
                    untouched — so the sentence was telling the user something
                    protective had happened when nothing had. A warning that
                    overstates itself is worse than a quieter accurate one,
                    because the first time a user checks and finds the link
                    working, the banner stops meaning anything.
                  */}
                  <strong>This message looks like it is impersonating {APP_NAME}.</strong> Treat anything it asks you to
                  open or confirm as untrusted, and check the sender before acting. {APP_NAME} will never ask you to confirm
                  a pairing request by email — never approve one you did not start yourself, on this device.
                </p>
              ) : null}
              {selected.returnedDraft && onOpenDraft ? (
                <p style={{ margin: "0 0 12px" }}>
                  <button type="button" onClick={() => openReturnedDraft(selected.returnedDraft ?? "")}>
                    Open the draft
                  </button>
                </p>
              ) : null}
              {(() => {
                // For client-protected accounts the verdict comes from the
                // local decrypt or the local signature check, not from the
                // server. Fall back to the server's fields for legacy accounts'
                // encrypted mail — the one case where the server still has one.
                const local = decrypted[decryptedKey(selected)];
                // Anybody can write these headers into a message of theirs; they count only in Sent.
                const copies = folderKind === "sent" ? local?.protectedHeaders : undefined;
                const explained = Boolean(local?.protection || copies?.readableRecipients);
                const decryptFailed = Boolean(selected.pgpDecryptError || local?.error);
                const decryptingNow = decryptingId === selected.messageId;
                const verifyingNow = verifyingId === selected.messageId;
                if (!selected.pgpEncrypted && !selected.pgpSigned) {
                  return null;
                }
                return (
                  <div>
                    {selected.pgpEncrypted && !decryptFailed && explained ? (
                      <MessageProtectionDetails key={selected.messageId} protection={local?.protection} headers={copies} />
                    ) : null}
                    {selected.pgpEncrypted && (!explained || decryptFailed) ? (
                      <span className="ky-status" data-ky-status={decryptingNow || local?.noAccess || local?.moreKeysFrom !== undefined ? undefined : decryptFailed ? "danger" : "success"}>
                        {decryptingNow
                          ? "PGP: decrypting…"
                          : decryptFailed
                            ? "PGP: could not decrypt"
                            : local?.noAccess
                            ? NO_ACCESS
                            : local?.moreKeysFrom !== undefined
                            ? MORE_KEYS
                            : "PGP: encrypted"}
                      </span>
                    ) : null}
                    {/*
                      Suppressed while an encrypted message is still closed:
                      until it decrypts there is no signature to describe, and a
                      badge next to "could not decrypt" would be describing
                      nothing. A signed-only message has no such gate — its
                      content was readable all along.
                    */}
                    {selected.pgpEncrypted && (decryptFailed || decryptingNow || local?.noAccess || local?.moreKeysFrom !== undefined) ? null : (
                      <SignatureBadge email={selected} local={local} checking={verifyingNow} />
                    )}
                    {local?.error ? (
                      <span className="contacts-muted" style={{ marginLeft: 6 }}>{local.error}</span>
                    ) : null}
                    {local?.moreKeysFrom !== undefined && !decryptingNow ? (
                      <button type="button" className="contacts-action" style={{ marginLeft: 6 }}
                        onClick={() => {
                          const key = decryptedKey(selected);
                          setDecrypted(({ [key]: _tried, ...rest }) => rest);
                          setKeySearch({ key, from: local.moreKeysFrom! });
                        }}>
                        Try more addresses
                      </button>
                    ) : null}
                    {/*
                      The server's own reason for refusing, rendered rather than
                      swallowed. For a legacy server-custody account this is the
                      migration instruction, and it is the difference between
                      "my mail is gone" and "click here to get your key back" —
                      it previously existed only as a tooltip on the padlock,
                      where nobody reads it.
                    */}
                    {decryptFailed && selected.pgpDecryptError ? (
                      <span className="contacts-muted" style={{ marginLeft: 6, display: "block" }}>
                        {selected.pgpDecryptError}{" "}
                        <Link to="/security">Open Mail Keys</Link>
                      </span>
                    ) : null}
                    {selected.pgpEncrypted &&
                    !local &&
                    !decryptingNow &&
                    !selected.pgpDecryptError &&
                    needsUnlock() ? (
                      <button
                        type="button"
                        className="contacts-action"
                        style={{ marginLeft: 6 }}
                        onClick={() => setPgpUnlockOpen(true)}
                      >
                        Unlock to read
                      </button>
                    ) : null}
                  </div>
                );
              })()}
              <div className="email-reader-facts email-reader-from">
                <p><strong>Sender</strong><span className="email-reader-sender" dir="auto">{readerSender(selected.sender || "", decryptedView(selected)?.protectedHeaders?.from)}</span>
                  <ChatButton className="email-reader-chat" address={firstAddressFromText(selected.sender || "")} origin={chatOrigin} /></p>
                <time dateTime={selected.atUtc}>{formatReaderTime(selected.atUtc)}</time>
              </div>
              <details className="email-reader-details">
                <summary>{ownBox ? "Message details and keywords" : "Message details"}</summary>
                <div className="email-reader-facts">
                <p><strong>Sent To:</strong> {selected.sentTo || "-"}</p>
                <p><strong>Time:</strong> {formatTimestamp(selected.atUtc)}</p>
                <p><strong>Status:</strong> {selected.status || "-"}</p>
                {selected.detail ? <p><strong>Detail:</strong> {selected.detail}</p> : null}
              </div>
              {ownBox ? <div className="email-keyword-editor">
                <strong>Keywords:</strong>
                <div className="compose-token-field-wrap">
                  <div className="compose-token-field">
                    {(selected.keywords ?? []).map((kw) => (
                      <span key={kw} className="compose-token-pill">
                        <span className="compose-token-pill-label">{kw}</span>
                        <button
                          type="button"
                          className="compose-token-pill-remove"
                          aria-label={`Remove keyword ${kw}`}
                          onClick={() => removeKeywordFromSelected(kw)}
                        >
                          &times;
                        </button>
                      </span>
                    ))}
                    <input
                      type="text"
                      className="compose-token-input"
                      list="inbox-keyword-options"
                      value={keywordDraft}
                      placeholder="Add keyword"
                      onChange={(e) => setKeywordDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void addKeywordToSelected(keywordDraft);
                        }
                      }}
                      onBlur={() => {
                        if (keywordDraft.trim()) void addKeywordToSelected(keywordDraft);
                      }}
                    />
                  </div>
                </div>
                <datalist id="inbox-keyword-options">
                  {availableKeywords.map((kw) => (
                    <option key={kw} value={kw} />
                  ))}
                </datalist>
              </div> : null}
              </details>
              {(() => {
                // Once a verified view exists, its attachment list replaces
                // the server's: it covers only the parts inside the signature
                // or ciphertext, where the server's outer list could include an
                // unsigned part appended in transit. See displayBody for the
                // same rule applied to the body.
                const view = decrypted[decryptedKey(selected)];
                if (view?.bodyFromVerifiedPart && !view.error) {
                  return <DecryptedAttachments attachments={view.attachments ?? []} omitted={view.attachmentsOmitted ?? 0} />;
                }
                return null;
              })()}
              {selected.hasAttachments && !decrypted[decryptedKey(selected)]?.bodyFromVerifiedPart ? (
                <div className="email-attachments">
                  <strong>Attachments:</strong>
                  {attachmentsLoading ? <span className="email-attachments-status"> loading…</span> : null}
                  {attachmentsError ? <span className="email-attachments-status email-attachments-error"> {attachmentsError}</span> : null}
                  {!attachmentsLoading && !attachmentsError && attachments.length === 0 ? (
                    <span className="email-attachments-status"> none</span>
                  ) : null}
                  <div className="email-attachment-list">
                    {attachments.map((attachment) => (
                      <span key={attachment.index} className="email-attachment-item">
                      {box ? (
                        // A link cannot carry the mailbox header; opened or saved directly it would fetch the primary's file.
                        <button
                          key={attachment.index}
                          type="button"
                          className="email-attachment-link"
                          onClick={() => {
                            downloadFile(`/api/mail/attachment?${attachmentQuery(selected)}&index=${attachment.index}`, attachment.name)
                              .catch((e: unknown) => setAttachmentsError(toErrorMessage(e, "failed to download attachment")));
                          }}
                        >
                          📎 {attachment.name} <span className="email-attachment-size">({formatBytes(attachment.size)})</span>
                        </button>
                      ) : (
                        <a
                          key={attachment.index}
                          className="email-attachment-link"
                          href={apiURL(`/api/mail/attachment?${attachmentQuery(selected)}&index=${attachment.index}`)}
                          download={attachment.name}
                        >
                          📎 {attachment.name} <span className="email-attachment-size">({formatBytes(attachment.size)})</span>
                        </a>
                      )}
                      {driveOn ? <SaveToDrive messageId={selected.messageId} folder={mailbox} index={attachment.index} name={attachment.name} /> : null}
                      {/* Never for encrypted mail: its plaintext stays inside the end-to-end boundary. */}
                      {driveOn && drive.viewer && drive.origin && !selected.pgpEncrypted && officeViewable(attachment.name, attachment.mimeType) ? (
                        <OfficeActions messageId={selected.messageId} folder={mailbox} index={attachment.index} name={attachment.name} origin={drive.origin} />
                      ) : null}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}
              {(() => {
                const invitePart = decrypted[decryptedKey(selected)]?.bodyFromVerifiedPart ? undefined : inviteAttachment(attachments);
                // The body brings the receipt that says which address may answer, the list which are masked.
                if (!invitePart || selected.body === undefined || !mailboxesKnown) return null;
                // The primary's own address list may be empty on an IMAP account; the bootstrap knows it.
                const own = ownAddresses();
                return (
                  <InviteCard
                    key={`${decryptedKey(selected)}:${invitePart.index}`}
                    attachment={invitePart}
                    query={attachmentQuery(selected)}
                    messageId={selected.messageId}
                    folder={mailbox}
                    sender={firstAddressFromText(selected.sender || "")}
                    phishing={isFlaggedPhishing(selected)}
                    ownAddresses={box ? own : [...own, accountAddress()]}
                    masked={ownMailbox?.masked}
                    deliveredTo={selected.deliveredTo}
                  />
                );
              })()}
              {(() => {
                // Inbox only and never on flagged mail: no copy shortcut for
                // a message already judged suspicious.
                if (isFlaggedPhishing(selected) || (mailbox && mailbox.toUpperCase() !== "INBOX")) return null;
                const { body, mode } = displayBody(selected, decrypted[decryptedKey(selected)]);
                return (
                  <OtpCard
                    key={decryptedKey(selected)}
                    subject={selected.subject}
                    body={body}
                    mode={mode}
                    atUtc={selected.atUtc}
                  />
                );
              })()}
              <div className="email-reader-body-wrap">
                {/* What stands in for an absent body. "No message body
                    available." is only right when the server answered and had
                    nothing; a fetch still running or a fetch that failed are
                    different facts and must not read as an empty message. */}
                {showRawEmail ? (
                  <pre
                    key="raw"
                    className="email-reader-body-block email-reader-raw"
                  >
                    {displayBody(selected, decrypted[decryptedKey(selected)]).body || emptyBodyText}
                  </pre>
                ) : null}
                {!showRawEmail ? (() => {
                  // Body and mode come from one place, together. See
                  // read/body.ts for why picking them separately is the bug.
                  const { body, mode } = displayBody(selected, decrypted[decryptedKey(selected)]);
                  const shown = body || emptyBodyText;

                  if (mode === "html" && body) {
                    return (
                      <MailBody
                        key="html"
                        body={body}
                        showImages={showImages}
                        inlineImages={inlineImages}
                        onShowImages={() => {
                          setShowImagesFor(selected.messageId);
                          // The bar goes away with its button, so the focus needs a place to be.
                          readerTitleRef.current?.focus({ preventScroll: true });
                        }}
                      />
                    );
                  } else {
                    return (
                      <pre
                        key="text"
                        className="email-reader-body-block"
                      >
                        {shown}
                      </pre>
                    );
                  }
                })() : null}
                {signatureSlow && !bodyRetry ? (
                  <p className="contacts-muted">The signature couldn&apos;t be checked. {STORAGE_SLOW}</p>
                ) : null}
                {bodyRetry || payloadSlow === "stopped" || signatureSlow ? (
                  <button type="button" onClick={() => {
                    slowSince.current = 0;
                    setPayloadSlow("");
                    setSignatureSlow(false);
                    setAskedAgain((n) => n + 1);
                    setSelected((current) => current && { ...current, body: undefined });
                  }}>
                    Try again
                  </button>
                ) : null}
                <div className="email-reader-foot">
                  <button type="button" className="link-button" onClick={() => setShowRawEmail(!showRawEmail)}>
                    {showRawEmail ? "Hide raw email" : "View raw email"}
                  </button>
                </div>
              </div>
              <ConversationCards items={thread.slice(threadOpenAt + 1)} onOpen={openFromThread} />
            </div>
          </div>
        ) : null}
      </dialog>
      {selected ? null : <p className="reading-pane-empty">Select a message to read it here.</p>}
      </div>
      <FlagDialog
        open={flagTarget !== null}
        busy={actionLoading}
        tasks={flagTasks}
        onFlag={(due) => {
          const ids = flagTarget ?? [];
          setFlagTarget(null);
          void applyInboxAction("flag", ids, { due });
        }}
        onCancel={() => setFlagTarget(null)}
      />
      <SnoozeDialog
        open={snoozeTarget !== null}
        busy={actionLoading}
        onSnooze={snooze}
        onCancel={() => setSnoozeTarget(null)}
      />
      {/* Outside the detail pane: an encrypted draft asks for an unlock
          without ever selecting a message, so the prompt must not depend on
          one being open. */}
      <PgpUnlockDialog
        open={pgpUnlockOpen}
        reason="to read this encrypted message"
        onUnlocked={() => setPgpUnlockOpen(false)}
        onCancel={() => setPgpUnlockOpen(false)}
      />
    </section>
  );
}
