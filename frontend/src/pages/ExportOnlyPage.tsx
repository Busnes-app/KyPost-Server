import { AuthContext, type AuthState } from "../auth";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { getJSON } from "../api/client";
import { requestSignOut } from "../app/signOut";
import { SignOutPending, type SignOutScreen } from "../components/SignOutPending";
import { SessionMovedNotice } from "../components/SessionMovedNotice";
import { clearDraftSnapshot } from "../app/draftAutosave";
import { bringUpExportKey, dropExportKey, wipeForSignOut } from "../lib/hostedKeyring";
import { onSignOutElsewhere } from "../lib/exportProgress";
import { holdReload, reloadHolds } from "../lib/reloadHold";
import { AppMark } from "./read/icons";
import { APP_NAME } from "../brand";
import { LegalFooter } from "../components/LegalFooter";
import { ContactsExport } from "../settings/sections/ContactsExport";
import { MailExport } from "../settings/sections/MailExport";

/** How often the page asks whether its session still stands. */
const CHECK_MS = 15_000;

/**
 * The whole app for an export-only session (hosted mode, while the account's organisation is
 * suspended or scheduled for deletion and KyIdentity allows the export): the server answers only the export routes, so nothing else is shown.
 */
export function ExportOnlyPage({ auth }: { auth: AuthState }) {
  const [screen, setScreen] = useState<SignOutScreen | "">("");
  const [ended, setEnded] = useState(false);
  const [ready, setReady] = useState(!auth.keyring);
  useEffect(() => {
    let live = true;
    if (auth.keyring) void bringUpExportKey(auth.keyring).finally(() => { if (live) setReady(true); });
    return () => { live = false; };
    // One key per page load: the scope is the session's.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // A request that finds the session gone reloads the app elsewhere. Here that would take away
  // what the page says about the download it stopped.
  useEffect(() => holdReload(() => { dropExportKey(); setEnded(true); }), []);
  // Signed out in another tab. MailExport drops the keys.
  useEffect(() => onSignOutElsewhere(() => setEnded(true)), []);
  // Somebody who has just paid comes back to this page: once the organisation is active, the
  // server ends this session, and the way into the app is an ordinary sign-in, which /read starts
  // by itself. Not while a file is being made (reloadHolds: this page holds one itself), nor
  // over what the page says about a stopped one.
  const asking = useRef(false);
  const over = useRef(false); // the server says so only once
  const check = useEffectEvent(async (): Promise<void> => {
    if (screen || ended || asking.current || reloadHolds() !== 1 || document.visibilityState === "hidden") return;
    if (over.current) return window.location.replace("/read");
    asking.current = true;
    const now = await getJSON<AuthState>("/api/auth/me").catch(() => null);
    asking.current = false;
    if (!now || now.exportOnly) return;
    over.current = Boolean(now.exportOver || now.authenticated);
    // Asked again, because a download, a sign-out or a hidden tab may have come meanwhile: then it goes later.
    if (over.current) return check();
    dropExportKey();
    setEnded(true);
  });
  useEffect(() => {
    const ask = () => void check();
    const timer = window.setInterval(ask, CHECK_MS);
    document.addEventListener("visibilitychange", ask);
    window.addEventListener("focus", ask);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", ask);
      window.removeEventListener("focus", ask);
    };
  }, []);
  // Signed out only once the server confirms it (app/signOut.ts). The export
  // closes at once: in an outage the answer can take a while.
  async function signOut() {
    setScreen("signing");
    const result = await requestSignOut(auth.sessionMark ?? "");
    // Refused: another tab signed this browser in as someone else, or again.
    // Their session, key and sign-in seed stay; nothing is signed out.
    if (result === "refused") {
      setScreen("moved");
      return;
    }
    // Not confirmed: the session may be live, so nothing shared is wiped.
    if (result === "notYet") {
      setScreen("notYet");
      return;
    }
    // The hosted key, any held sign-in seed and the autosaved draft go with the
    // session, as on the main sign-out.
    if (auth.userId) clearDraftSnapshot(auth.userId);
    await wipeForSignOut();
    window.location.assign("/login");
  }
  if (screen) return <SignOutPending screen={screen} onRetry={signOut} />;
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
            <h2>Download your data</h2>
            <p>Your organisation is not active, so nothing else in {APP_NAME} is available. If it is being deleted, download a copy of your mail and contacts now: when the deletion completes, it cannot be recovered.</p>
          </div>
          {ended && <div role="alert">
            <p className="notice notice-error">Your access has ended, so this page can't read anything more.</p>
            <button type="button" className="button secondary" onClick={() => window.location.reload()}>Sign in again</button>
          </div>}
          {/* MailExport reads the session as signed in; the server admits only the export. */}
          <AuthContext.Provider value={{ ...auth, authenticated: true }}>
            <MailExport ready={ready} />
          </AuthContext.Provider>
          {auth.keyring ? <ContactsExport scope={auth.keyring} ready={ready} /> : null}
          <button type="button" className="button secondary" onClick={() => void signOut()}>Sign out</button>
        </div>
      </div>
      <LegalFooter />
    </main>
  );
}
