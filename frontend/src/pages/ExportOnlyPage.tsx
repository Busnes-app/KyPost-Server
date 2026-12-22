import { AuthContext, type AuthState } from "../auth";
import { postJSON } from "../api/client";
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
  async function signOut() {
    try {
      await postJSON<{ ok: boolean }>("/api/auth/logout", {});
    } finally {
      // The hosted key and any held sign-in seed go with the session, as on the main sign-out.
      await Promise.all([forgetHostedKeyring(), wipeSeedByScan()]).catch(() => {});
      window.location.assign("/login");
    }
  }
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme" />
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{APP_NAME}</h1>
        </div>
        <div className="ky-auth-card">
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
