import { createContext, useContext } from "react";
import type { OutboundFiles } from "./app/compose";

export type Role = "admin" | "user";

/** First sign-in encryption setup, as GET /api/auth/me reports it. */
export type EncryptionSetup = {
  /** Mail is refused until setup is complete; no "Not now". */
  required: boolean;
  /** The step is offered once, with "Not now". */
  offered: boolean;
  hasKey: boolean;
  hasRecovery: boolean;
  incomingEnabled: boolean;
  keyPolicy: "required" | "optional";
  incomingPolicy: "required" | "on" | "off";
};

export type AuthState = {
  authenticated: boolean;
  userId?: string;
  // Names this sign-in (not a credential): a sign-out sends it so it can only
  // end this session. Absent on older servers.
  sessionMark?: string;
  username?: string;
  role?: Role;
  mustChangePassword?: boolean;
  // False for an SSO-only account. Its PGP key is sealed under a separate
  // encryption passphrase, and key changes are confirmed with KySignOn.
  // Absent (older server) means a password account.
  hasPassword?: boolean;
  // True for a session signed in through KySignOn. It has no password to
  // re-enter, so sensitive actions are confirmed with KySignOn instead.
  ssoSession?: boolean;
  ssoSub?: string;
  ssoUsername?: string;
  ssoEmail?: string;
  ssoLinkedAt?: number;
  // The subject outlives the credential: revocation keeps ssoSub so directory
  // sync can still address the account. Read this, not ssoSub, to decide
  // whether the link can sign anyone in.
  ssoLinkRevoked?: boolean;
  // Absent on older servers: no setup step.
  encryptionSetup?: EncryptionSetup;
  // Hosted multi-tenant mode: only managed native mailboxes exist; external IMAP/SMTP
  // setup UI and APIs are disabled.
  nativeOnly?: boolean;
  // A hosted member: the mail key comes from the suite keyring (lib/hostedKeyring.ts).
  // Absent for admin, staff, export-only and every self-hosted session.
  keyring?: { issuer: string; orgId: string; userId: string; clientId: string };
  // Hosted mode only: a session that may only export its mail while the account's
  // organisation is scheduled for deletion. The app treats it as signed out except
  // for the export page.
  exportOnly?: boolean;
  // With authenticated false: this request ended an export-only session because the
  // organisation is active again.
  exportOver?: boolean;
  orgSenderBlocks?: boolean;
  // Present while outbound scanning is on: which domains are local, and whether files are allowed.
  outboundFiles?: OutboundFiles;
};

export const AuthContext = createContext<AuthState>({ authenticated: false });

export function useAuth(): AuthState {
  return useContext(AuthContext);
}
