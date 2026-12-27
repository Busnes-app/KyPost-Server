// Autosave for the compose window.
//
// This saves to sessionStorage, NOT to the server, and the "not to the server"
// half is forced by what the server's draft endpoint is. POST /api/mail/draft is a bare IMAP APPEND
// (see imap.APIClient.SaveDraft): it returns no UID and has no replace, so
// autosaving there would append a brand-new message on every tick — dozens of
// copies of one half-written email in the Drafts folder. It also rejects a
// draft with no recipient, which is exactly the state a compose window is in
// for its first minute.
//
// Browser-side storage also covers strictly more failure modes than a server
// draft would: a crashed tab, a closed window and a reload all lose the compose
// buffer, and none of them involve the server at all.
//
// SESSION storage, not local. What is stored is the PLAINTEXT of a message the
// user may be about to PGP-encrypt — body, recipients, subject and attachment
// names — and localStorage keeps that on disk until something deletes it, which
// on a shared workstation, a profile backup, or a machine that is simply not
// re-opened is "indefinitely". sessionStorage is scoped to the tab: it survives
// the cases this feature actually exists for (a reload, a crash restore, a
// reopened-closed-tab) and dies with the tab in the cases it was never worth
// keeping plaintext for. The one case it gives up is a deliberate browser quit
// and restart; that is the trade, and it is the direction the product's
// end-to-end claim has to lean.
//
// Explicit "Save Draft" still writes a real IMAP draft. This is the safety
// net underneath it, not a replacement.
//
// On a client-custody account the snapshot is SEALED to the user's own PGP key
// before it is stored, so what sits in sessionStorage is ciphertext. Same-origin
// XSS with the vault unlocked can still open it, exactly as it can read the
// compose window itself; what changed is that storage on its own no longer
// holds plaintext. The trade is that a reload locks the vault, so the snapshot
// is restored only once the user unlocks again — loadDraftSnapshot says
// "locked" for that case. While the vault is locked nothing is written, since
// there is no key to seal to; the accounts with no PGP identity keep the
// plaintext snapshot, because there is nothing to encrypt to and nothing the
// message itself would be encrypted with.

import type { ComposeAttachment } from "./types";
import { needsUnlock, pgpCustody } from "../lib/pgpSession";
import { openSealedToSelf, sealToSelf } from "../lib/pgpClient";
import { keySession } from "../lib/keyVault";

/** Bump when the stored shape changes; a mismatch discards rather than guesses. */
const SNAPSHOT_VERSION = 2;

/**
 * How long a snapshot stays restorable before it is discarded on sight.
 *
 * The tab bounds the plaintext's lifetime; this bounds it inside a long-lived
 * tab, which a PWA left open for days is. clearDraftSnapshot on logout does not
 * cover that: a user who neither logs out nor closes the tab skips it, and
 * those are precisely the cases this feature exists to survive.
 *
 * The bound is enforced from two places, and it needs both:
 * purgeExpiredDraftSnapshots at startup and hourly, and a check on read.
 * Reading alone is not an expiry — loadDraftSnapshot is called only when a
 * blank compose window is opened, so a user who never composes again would
 * never trigger it.
 */
const MAX_SNAPSHOT_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * Keyed per user. A shared browser must not hand one account's unsent draft to
 * whoever logs in next — clearDraftSnapshot on logout is the primary defence,
 * but the key means a missed clear still cannot cross accounts.
 */
const KEY_PREFIX = "kypost-compose-draft:";

function storageKey(userId: string): string {
  return `${KEY_PREFIX}${userId}`;
}

/** The single place that names which Storage holds draft plaintext. */
function draftStorage(): Storage {
  return window.sessionStorage;
}

/** isExpired centralises the age rule for both the read path and the sweep. */
function isExpired(savedAt: unknown, now: number): boolean {
  const savedAtMs = Date.parse(typeof savedAt === "string" ? savedAt : "");
  // An unparseable or absent savedAt is treated as expired rather than as
  // "fresh": a snapshot whose age cannot be established is exactly the one that
  // has been sitting there since before this check existed, and it is plaintext.
  return !Number.isFinite(savedAtMs) || now - savedAtMs > MAX_SNAPSHOT_AGE_MS;
}

/**
 * purgeExpiredDraftSnapshots deletes every expired snapshot in this origin,
 * for every user, and is what makes MAX_SNAPSHOT_AGE_MS an actual bound inside
 * a tab that stays open.
 *
 * Expiring on read alone bounds nothing. loadDraftSnapshot runs in one place —
 * opening a BLANK compose window — so the plaintext of a message the user may
 * have been about to PGP-encrypt is deleted only if they come back and start
 * another one. Sweeping at startup and hourly means the age limit holds while
 * the app is open at all, and sweeping ALL keys rather than the current user's
 * covers the shared browser where the previous account never signs in again.
 *
 * It also deletes every draft key in localStorage OUTRIGHT, regardless of age.
 * Nothing writes them any more; what is there was written by a version that
 * stored draft plaintext persistently, and leaving it would mean the switch to
 * sessionStorage protected only drafts written after the upgrade.
 */
export function purgeExpiredDraftSnapshots(now: number = Date.now()): void {
  try {
    const storage = draftStorage();
    // Collect first: removeItem reindexes the store, so deleting while walking
    // it by index skips entries.
    const expired: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (!key?.startsWith(KEY_PREFIX)) continue;
      let savedAt: unknown = null;
      try {
        savedAt = (JSON.parse(storage.getItem(key) ?? "") as Partial<StoredSnapshot>)?.savedAt;
      } catch {
        // Unparseable is unreadable is unrestorable — and it is still
        // plaintext, so it goes.
      }
      if (isExpired(savedAt, now)) {
        expired.push(key);
      }
    }
    for (const key of expired) {
      storage.removeItem(key);
    }
  } catch {
    // Storage disabled or unavailable. See saveDraftSnapshot.
  }
  purgeLegacyPersistentDrafts();
}

/** purgeLegacyPersistentDrafts removes draft plaintext left in localStorage by
 *  versions that stored it there. Age is not consulted: no age makes persistent
 *  plaintext of an unsent encrypted message worth keeping. */
function purgeLegacyPersistentDrafts(): void {
  try {
    const storage = window.localStorage;
    const stale: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (key?.startsWith(KEY_PREFIX)) stale.push(key);
    }
    for (const key of stale) {
      storage.removeItem(key);
    }
  } catch {
    // Storage disabled or unavailable. See saveDraftSnapshot.
  }
}

/** The stored record: either the fields in the clear, or the same JSON sealed. */
type StoredSnapshot = {
  version: number;
  savedAt: string;
  sealed?: string;
  fields?: Omit<DraftSnapshot, "version" | "savedAt">;
};

export type DraftSnapshot = {
  version: number;
  to: string;
  cc: string;
  bcc: string;
  subject: string;
  body: string;
  /**
   * Names only — attachment BYTES are deliberately not stored. Web storage
   * caps around 5 MB per origin and one attachment may be 25 MB
   * (MAX_ATTACHMENT_BYTES), so storing them would blow the quota and take the
   * whole snapshot with it. Keeping the names lets the restore notice say what
   * has to be re-attached instead of silently dropping them.
   */
  attachmentNames: string[];
  /** The mailbox compose was pinned to ("" is the primary, and what older snapshots read as) and its From. */
  mailbox: string;
  from: string;
  /** Encrypt was ticked: restored, so a reload cannot turn it into a draft saved as readable text. */
  encrypt?: boolean;
  /** The text is still to be checked for a signature before a masked address sends it. */
  checkText?: boolean;
  savedAt: string;
};

export type DraftInput = {
  to: string;
  cc: string;
  bcc: string;
  subject: string;
  body: string;
  attachments: ComposeAttachment[];
  mailbox: string;
  from: string;
  encrypt?: boolean;
  checkText?: boolean;
};

/**
 * hasContent reports whether a draft is worth saving or restoring.
 *
 * Quill leaves an empty editor as "<p><br></p>", so a body check has to strip
 * markup before deciding — otherwise every freshly opened compose window looks
 * like unsaved work and stomps a real snapshot with an empty one.
 */
export function hasContent(draft: Omit<DraftInput, "mailbox" | "from" | "encrypt" | "checkText">): boolean {
  const bodyText = new DOMParser().parseFromString(draft.body, "text/html").body.textContent?.trim() ?? "";
  return Boolean(
    draft.to.trim() ||
      draft.cc.trim() ||
      draft.bcc.trim() ||
      draft.subject.trim() ||
      bodyText ||
      draft.attachments.length
  );
}

/** Whether a snapshot can be written now: the PGP state has loaded, and a key to seal to is open if the account has one. */
export function canStoreSnapshot(): boolean {
  return pgpCustody() !== "unknown" && !needsUnlock();
}

/**
 * saveDraftSnapshot persists a draft, or clears the stored one when the draft
 * is empty. Reports a failed seal/write so compose can warn without throwing
 * an exception in the middle of typing. Skipped work preserves that warning.
 *
 * On a client-custody account the fields are sealed to the user's key first.
 * With the vault locked, autosave touches nothing: it can neither seal new
 * text nor tell whether the stored ciphertext is superseded, and the blank
 * window behind the unlock prompt must not clear the snapshot the prompt is
 * offering to restore. Explicit clears and the age sweep still run. While
 * the PGP state is still unknown nothing is written either: a plaintext
 * snapshot for what may be a client-custody account is the wrong default.
 */
export async function saveDraftSnapshot(userId: string, draft: DraftInput): Promise<"saved" | "skipped" | "failed"> {
  if (!userId || !canStoreSnapshot()) return "skipped";
  const custody = pgpCustody();
  // Sealing is asynchronous. A clear or a newer save that lands while this
  // seal is in flight must win, or the write below resurrects what was just
  // discarded, or puts back an older Encrypt choice.
  const generation = bumpGeneration(userId);
  try {
    if (!hasContent(draft)) {
      draftStorage().removeItem(storageKey(userId));
      return "saved";
    }
    const fields: StoredSnapshot["fields"] = {
      to: draft.to,
      cc: draft.cc,
      bcc: draft.bcc,
      subject: draft.subject,
      body: draft.body,
      attachmentNames: draft.attachments.map((a) => a.name),
      mailbox: draft.mailbox,
      from: draft.from,
      encrypt: draft.encrypt === true,
      checkText: draft.checkText === true
    };
    const savedAt = new Date().toISOString();
    let stored: StoredSnapshot;
    if (custody === "client") {
      const sealed = await sealToSelf(JSON.stringify(fields));
      if (snapshotGeneration.get(userId) !== generation) return "skipped";
      stored = { version: SNAPSHOT_VERSION, savedAt, sealed };
    } else {
      stored = { version: SNAPSHOT_VERSION, savedAt, fields };
    }
    draftStorage().setItem(storageKey(userId), JSON.stringify(stored));
    return "saved";
  } catch {
    // Storage full, disabled, or unavailable (private mode). Autosave is a
    // best-effort safety net; losing it must not cost the user their typing.
    return "failed";
  }
}

/**
 * Seals a snapshot stored in the clear before the account had a key of its
 * own. Called whenever the PGP session changes; does nothing until the vault
 * is open, because the key to seal to comes from the unlocked keyring.
 *
 * ponytail: until that unlock the text stays readable in this tab's storage.
 * Sealing it while locked would need a public key checked without the vault.
 */
export async function sealStoredSnapshot(userId: string): Promise<void> {
  if (!userId || pgpCustody() !== "client" || needsUnlock()) return;
  try {
    const raw = draftStorage().getItem(storageKey(userId));
    if (!raw) return;
    const { fields, ...rest } = JSON.parse(raw) as StoredSnapshot;
    if (!fields) return;
    const sealed = await sealToSelf(JSON.stringify(fields));
    // Whatever was written or cleared meanwhile is newer.
    if (draftStorage().getItem(storageKey(userId)) !== raw) return;
    draftStorage().setItem(storageKey(userId), JSON.stringify({ ...rest, sealed }));
  } catch {
    // Left as it was: it may be the only copy, and it still expires.
  }
}

/**
 * Whether a snapshot is stored for userId, without reading, decrypting,
 * expiring or deleting it (loadDraftSnapshot deletes what it cannot open,
 * which a locked or still-loading vault cannot).
 */
export function hasDraftSnapshot(userId: string): boolean {
  try {
    return !!userId && draftStorage().getItem(storageKey(userId)) !== null;
  } catch {
    return false;
  }
}

/**
 * loadDraftSnapshot returns the stored draft; "locked" when the account's own
 * key is not open, so the caller can ask for an unlock and try again (also for
 * one stored before that key existed, or when it locks while the copy is being
 * opened); null if there is none, it is unreadable, or another version wrote
 * it. What cannot be restored is deleted, but only the copy that was read: a
 * newer one may have been stored while the old one was being opened.
 */
export async function loadDraftSnapshot(userId: string): Promise<DraftSnapshot | "locked" | null> {
  if (!userId) return null;
  const stillOpen = keySession();
  let raw: string | null = null;
  const dropRead = () => {
    if (draftStorage().getItem(storageKey(userId)) === raw) draftStorage().removeItem(storageKey(userId));
  };
  try {
    raw = draftStorage().getItem(storageKey(userId));
    if (!raw) return null;
    const stored = JSON.parse(raw) as Partial<StoredSnapshot>;
    if (stored?.version !== SNAPSHOT_VERSION) {
      dropRead();
      return null;
    }
    // Expire on read as well as on the startup sweep: this is the path that
    // must never hand back a stale draft, whatever the sweep did or didn't
    // catch (storage written by another tab since startup, a clock change).
    if (isExpired(stored.savedAt, Date.now())) {
      dropRead();
      return null;
    }
    // A sealed copy is also locked before the PGP state has loaded, or it
    // would be taken for unreadable below and deleted.
    if (needsUnlock() || (typeof stored.sealed === "string" && !canStoreSnapshot())) return "locked";
    let fields: Partial<NonNullable<StoredSnapshot["fields"]>> | undefined = stored.fields;
    if (typeof stored.sealed === "string") {
      fields = JSON.parse(await openSealedToSelf(stored.sealed)) as typeof fields;
    }
    if (!fields || typeof fields !== "object") {
      dropRead();
      return null;
    }
    return {
      version: SNAPSHOT_VERSION,
      to: fields.to ?? "",
      cc: fields.cc ?? "",
      bcc: fields.bcc ?? "",
      subject: fields.subject ?? "",
      body: fields.body ?? "",
      attachmentNames: Array.isArray(fields.attachmentNames)
        ? fields.attachmentNames.filter((n): n is string => typeof n === "string")
        : [],
      mailbox: typeof fields.mailbox === "string" ? fields.mailbox : "",
      from: typeof fields.from === "string" ? fields.from : "",
      encrypt: fields.encrypt === true,
      checkText: fields.checkText === true,
      savedAt: stored.savedAt ?? ""
    };
  } catch {
    // The key locked meanwhile: that says nothing about the copy.
    if (!canStoreSnapshot()) return "locked";
    try {
      stillOpen();
    } catch {
      return loadDraftSnapshot(userId); // and is open again
    }
    // Unreadable, or sealed under a key this vault no longer holds. Either
    // way it cannot be restored, and it must not linger.
    try {
      dropRead();
    } catch {
      // See saveDraftSnapshot.
    }
    return null;
  }
}

/**
 * clearDraftSnapshot drops the stored draft. Called when the work is safe
 * (sent, or written to a real IMAP draft) or deliberately abandoned (trashed),
 * and on logout so the next person at this browser cannot read it.
 */
/** Bumped by every save and clear so an in-flight save can tell it has been overtaken. */
const snapshotGeneration = new Map<string, number>();

function bumpGeneration(userId: string): number {
  const next = (snapshotGeneration.get(userId) ?? 0) + 1;
  snapshotGeneration.set(userId, next);
  return next;
}

export function clearDraftSnapshot(userId: string): void {
  if (!userId) return;
  bumpGeneration(userId);
  try {
    draftStorage().removeItem(storageKey(userId));
  } catch {
    // See saveDraftSnapshot.
  }
}

/** Drops every other account's draft in this tab, one still being sealed included. Called when userId signs in. */
export function clearOtherDraftSnapshots(userId: string): void {
  let stored: string[] = [];
  try {
    stored = Object.keys(draftStorage()).filter((k) => k.startsWith(KEY_PREFIX)).map((k) => k.slice(KEY_PREFIX.length));
  } catch {
    // See saveDraftSnapshot.
  }
  for (const id of new Set([...stored, ...snapshotGeneration.keys()])) {
    if (id !== userId) clearDraftSnapshot(id);
  }
}

/** restoreNotice describes what was recovered, naming any attachments that
 *  could not be, so the user re-attaches them rather than sending without. */
export function restoreNotice(snapshot: DraftSnapshot): string {
  const base = "Restored your unsent draft.";
  if (snapshot.attachmentNames.length === 0) {
    return base;
  }
  return `${base} Attachments were not saved — re-attach: ${snapshot.attachmentNames.join(", ")}`;
}
