// Shapes App.tsx passes between the shell, the folder sidebar and the
// compose window.

export type BeforeInstallPromptEvent = Event & {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
};

export type InboxFolder = {
  path: string;
  deletable: boolean;
  /** The server-published RFC 6154 role ("sent", "drafts", "trash", "junk", "archive"), if any. */
  special?: string;
};

export type InboxFoldersResponse = {
  parent: string;
  folders: InboxFolder[];
};

export type CreateFolderResponse = {
  ok: boolean;
  parent: string;
  name: string;
  folder: string;
};

export type DeleteFolderResponse = {
  ok: boolean;
  parent: string;
  folder: string;
};

export type RenameFolderResponse = {
  ok: boolean;
  folder: string;
  renamed: string;
  parent: string;
};

export type MoveInboxActionResponse = {
  ok: boolean;
  action: "move";
  processed: number;
  failed: Array<{ messageId: string; error: string }>;
  targetMailbox: string;
};

export type DragMessagePayload = {
  messageIds: string[];
  mailbox: string;
};

export type DraftComposePayload = {
  sentTo?: string;
  cc?: string;
  bcc?: string;
  subject?: string;
  body?: string;
  /** The saved draft's attachments: decoded in the browser from an encrypted draft, fetched for an ordinary one. */
  attachments?: ComposeAttachment[];
  /** The mailbox the draft was opened from ("" is the primary). */
  mailbox?: string;
  /** The own (possibly plus-tagged or masked) address a reply or forward was delivered to, or a saved draft was written from; null when unknown, so the user must choose. */
  from?: string | null;
  /** Set for a new message (the compose deep link), reply or forward, which may get a signature; absent for a saved draft. */
  intent?: "new" | "reply" | "forward";
  /** An earlier unsent draft is stored: keep it, and do not autosave this one over it. */
  keepSnapshot?: boolean;
};

// ComposeAttachment mirrors the backend's attachment wire shape
// ({name, mimeType, dataBase64}) accepted by /api/mail/send and /api/mail/draft.
// size is kept client-side only, for the chip label and the 25 MB total cap.
export type ComposeAttachment = {
  name: string;
  mimeType: string;
  dataBase64: string;
  size: number;
};

