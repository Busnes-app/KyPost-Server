import { AuthContext, type AuthState } from "../auth";
import { useState } from "react";
import { requestSignOut } from "../app/signOut";
import { SignOutPending } from "../components/SignOutPending";
import { SessionMovedNotice } from "../components/SessionMovedNotice";
import { clearDraftSnapshot } from "../app/draftAutosave";
import { forgetHostedKeyring, wipeSeedByScan } from "../lib/hostedKeyring";
import { AppMark } from "./read/icons";
import { APP_NAME } from "../brand";
import { LegalFooter } from "../components/LegalFooter";
import { MailExport } from "../settings/sections/MailExport";

/**
 * The whole app for an export-only session (hosted mode, while the account's organisation is
 * scheduled for deletion): the server answers only the export routes, so nothing else is shown.
 */
export function ExportOnlyPage({ auth }: { auth: AuthState }) {
  const [notYet, setNotYet] = useState(false);
  // Signed out only once the server confirms it (app/signOut.ts).
  async function signOut() {
    const result = await requestSignOut(auth.sessionMark ?? "");
    // Refused: another tab signed this browser in as someone else, or again.
    // Their session, key and sign-in seed stay; SessionMovedNotice offers Reload.
    if (result === "refused") return;
    // Not confirmed: the session may be live, so nothing shared is wiped.
    if (result === "notYet") {
      setNotYet(true);
      return;
    }
    // The hosted key, any held sign-in seed and the autosaved draft go with the
    // session, as on the main sign-out.
    if (auth.userId) clearDraftSnapshot(auth.userId);
    await Promise.all([forgetHostedKeyring(), wipeSeedByScan()]).catch(() => {});
    window.location.assign("/login");
  }
  if (notYet) return <SignOutPending onRetry={signOut} />;
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme" />
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{APP_NAME}</h1>
        </div>
        <div className="ky-auth-card">
          <SessionMovedNotice />
          <div role="status">
            <h2>This account is being deleted</h2>
            <p>Download a copy of your mail now. When the deletion completes, it cannot be recovered. Nothing else in {APP_NAME} is available.</p>
          </div>
          {/* MailExport reads the session as signed in; the server admits only the export. */}
          <AuthContext.Provider value={{ ...auth, authenticated: true }}>
            <MailExport />
          </AuthContext.Provider>
          <button type="button" className="button secondary" onClick={() => void signOut()}>Sign out</button>
        </div>
      </div>
      <LegalFooter />
    </main>
  );
}
