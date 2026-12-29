import { LoginLoader } from "./LoginLoader";
import { type DragEvent, type MouseEvent as ReactMouseEvent, type ReactElement, lazy, Suspense, useEffect, useEffectEvent, useRef, useState } from "react";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router";
import { bindSessionUser, deleteJSON, getJSON, HttpError, onMailboxGone, postJSON, putJSON, selectedMailboxId, selectMailbox, sessionMovedNow, toErrorMessage } from "./api/client";
import { AuthContext, type AuthState } from "./auth";
import { ExportOnlyPage } from "./pages/ExportOnlyPage";
import { AppRail, loadSuiteApps, type SuiteApp } from "./components/AppRail";
import { calendarOrigin } from "./lib/meetingLink";
import { chatOrigin } from "./api/kymessage";
import { ComposeWindow } from "./components/ComposeWindow";
import { AddressKeyNotice } from "./components/AddressKeyNotice";
import { SessionMovedNotice } from "./components/SessionMovedNotice";
import { SignOutPending, type SignOutScreen } from "./components/SignOutPending";
import { clearSignOutFlag, requestSignOut, setSignOutFlag, signOutFlags } from "./app/signOut";
import { useCompose } from "./hooks/useCompose";
import { useDialogOpen } from "./hooks/useDialogOpen";
import { clearPGPSession, loadPGPSession, lockPGPSession } from "./lib/pgpSession";
import { onSignOutElsewhere } from "./lib/exportProgress";
import { setContactSession } from "./lib/contactBook";
import { KeyringLockedPage, KeyringRetryPage, MailboxWaitPage, forgetKeyring, useHostedKeyring } from "./components/HostedKeyring";
import { dropPushSubscription, renewPushSubscription } from "./lib/browserPush";
import { dropExportKey, EXPORT_PAGE, finishSignOutWipe, startHostedSignIn, stopHostedSetup, wipeForSignOut } from "./lib/hostedKeyring";
import { attachArchiveReencryptWatcher } from "./lib/pgpArchiveReencrypt";
import { LoginPage } from "./pages/LoginPage";
import { ReauthGate, clearReauth } from "./components/ReauthGate";
import { SettingsMenu } from "./components/SettingsMenu";
import mitLicenseText from "./mit.txt?raw";

import { SETTINGS_LANDING, visibleSettingsTabs } from "./app/navigation";
import { isOwnMailbox, loadMailboxSelection, MailboxContext, mailboxName, readMailboxes, saveMailboxSelection, type UserMailbox } from "./app/mailboxes";
import { LEGACY_SETTINGS_PATHS, legacySettingsRedirect } from "./app/routes";
import { useFolderList } from "./hooks/useFolderList";
import { subscribeSecretHold } from "./lib/secretHold";
import type {
  BeforeInstallPromptEvent,
  InboxFolder,
  CreateFolderResponse,
  DeleteFolderResponse,
  RenameFolderResponse,
  MoveInboxActionResponse,
  DragMessagePayload
} from "./app/types";
import { setupDismissed } from "./lib/setupDismissal";
import { bodyHtml, holdComposeLink, parseComposeLink, takeComposeLink } from "./lib/composeLink";
import { APP_NAME, profile, TECHNOLOGY_LINE } from "./brand";
import { LegalFooter } from "./components/LegalFooter";
import { clearDraftSnapshot, hasDraftSnapshot } from "./app/draftAutosave";
import { mailboxLabel, standardMailboxKind, standardMailboxPath, type StandardMailboxKind } from "./app/mailboxKind";
import {
  AppMark, ArchiveIcon, ChevronIcon, ClockIcon, ContactsIcon, DraftIcon, FolderIcon, InboxIcon, LogoutIcon, PlusIcon, SendIcon, SettingsIcon, TrashIcon, WarningIcon
} from "./pages/read/icons";

const FOLDER_ICONS: Record<StandardMailboxKind | "custom", () => ReactElement> = {
  inbox: InboxIcon, drafts: DraftIcon, junk: WarningIcon, sent: SendIcon, trash: TrashIcon, custom: FolderIcon
};

// Every page below is a separate chunk. Only LoginPage is eager: it is what an
// unauthenticated visitor lands on, so putting it behind a second round trip
// would slow down the one route that has to be fast.
const ScheduledPage = lazy(() => import("./pages/ScheduledPage").then((m) => ({ default: m.ScheduledPage })));
const AppsPage = lazy(() => import("./pages/AppsPage").then((m) => ({ default: m.AppsPage })));
const ContactsPage = lazy(() => import("./pages/ContactsPage").then((m) => ({ default: m.ContactsPage })));
const ReadPage = lazy(() => import("./pages/ReadPage").then((m) => ({ default: m.ReadPage })));
const SecurityPage = lazy(() => import("./pages/SecurityPage").then((m) => ({ default: m.SecurityPage })));
const EncryptionSetupPage = lazy(() => import("./pages/EncryptionSetupPage").then((m) => ({ default: m.EncryptionSetupPage })));
const AppearancePanel = lazy(() => import("./pages/settings/AppearancePanel").then((m) => ({ default: m.AppearancePanel })));
const MailPanel = lazy(() => import("./pages/settings/MailPanel").then((m) => ({ default: m.MailPanel })));
const NotificationsPanel = lazy(() => import("./pages/settings/NotificationsPanel").then((m) => ({ default: m.NotificationsPanel })));
const StatusPanel = lazy(() => import("./pages/settings/StatusPanel").then((m) => ({ default: m.StatusPanel })));
const AutomationPanel = lazy(() => import("./pages/settings/AutomationPanel").then((m) => ({ default: m.AutomationPanel })));
const ServerPanel = lazy(() => import("./pages/admin/ServerPanel").then((m) => ({ default: m.ServerPanel })));
const DiagnosticsPanel = lazy(() => import("./pages/admin/DiagnosticsPanel").then((m) => ({ default: m.DiagnosticsPanel })));

/** /compose?to=&subject=&body=: keeps the link for the signed-in app, then reads. */
function composeLinkRoute(search: string) {
  holdComposeLink(parseComposeLink(search));
  return <Navigate to="/read" replace />;
}

// Hosted native SSO accounts whose IdP username cannot serve as a local login
// name receive a synthetic "native-<uuid>" internal username; prefer the
// member's SSO identity or primary mailbox address in the sidebar footer.
const SYNTHETIC_NATIVE_USERNAME = /^native-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function accountDisplayName(auth: AuthState, mailboxes: UserMailbox[]): string {
  const username = auth.username?.trim() ?? "";
  if (username && !SYNTHETIC_NATIVE_USERNAME.test(username)) return username;
  const ssoUsername = auth.ssoUsername?.trim();
  if (ssoUsername) return ssoUsername;
  const ssoEmail = auth.ssoEmail?.trim();
  if (ssoEmail) return ssoEmail;
  // readMailboxes (src/app/mailboxes.ts) normalizes /api/mailboxes wire entries
  // ({ address, kind }) into UserMailbox.addresses: string[], primary first.
  const primaryAddress = mailboxes.find((m) => m.kind === "primary")?.addresses[0] ?? mailboxes[0]?.addresses[0];
  if (primaryAddress) return primaryAddress;
  return username;
}

const MAILBOXES_RETRY_MS = 10_000;

export function App() {
  const location = useLocation();
  const navigate = useNavigate();
  const [auth, setAuth] = useState<(AuthState & { locallySignedOut?: boolean }) | null>(null);
  // The session lookup got no answer, a 5xx or a 429: not signed out, unavailable.
  // "off": this app is turned off or the person's organisation is not active; nothing of theirs has ended.
  const [unavailable, setUnavailable] = useState<"" | "down" | "off">("");
  // Whether KyIdentity lets the organisation's people take their data out meanwhile.
  const [offExport, setOffExport] = useState(false);
  const [exportError, setExportError] = useState("");
  // While it is off: the session /api/auth/me named, for signing out; none without a session.
  const [offSession, setOffSession] = useState<{ userId: string; mark: string } | null>(null);
  // A sign-out under way or not confirmed (app/signOut.ts), or refused because
  // this browser signed in again since: each replaces the whole app.
  const [signOutState, setSignOutState] = useState<"" | SignOutScreen>("");
  const [retrying, setRetrying] = useState(false);
  const [stillUnavailable, setStillUnavailable] = useState(false);
  // The caller's mailboxes and the selected one ("" is the primary); see app/mailboxes.ts.
  const [mailboxes, setMailboxes] = useState<UserMailbox[]>([]);
  // False until the list was read: an empty one then means an external account.
  const [mailboxesKnown, setMailboxesKnown] = useState(false);
  const [selectedMailbox, setSelectedMailbox] = useState("");
  const [mailboxesVersion, setMailboxesVersion] = useState(0);
  const [mailboxNotice, setMailboxNotice] = useState("");
  const [suiteApps, setSuiteApps] = useState<SuiteApp[]>([]);
  const meetingOrigin = calendarOrigin(suiteApps);
  const elementOrigin = chatOrigin(suiteApps);
  const compose = useCompose({ userId: auth?.userId, mailboxes, mailboxesKnown, outboundFiles: auth?.outboundFiles, hosted: Boolean(auth?.nativeOnly) });
  // The compose deep link (lib/composeLink.ts): /compose holds it, and the first
  // signed-in page opens it as a new draft.
  // A link never autosaves over the tab's earlier unsent draft (it opens with autosave off instead).
  const openHeldComposeLink = useEffectEvent(() => {
    const link = takeComposeLink();
    if (!link) return;
    const keepSnapshot = hasDraftSnapshot(auth?.userId ?? "");
    compose.openDraftInCompose({ sentTo: link.to.join(", "), subject: link.subject, body: bodyHtml(link.body), intent: "new", keepSnapshot });
  });
  useEffect(() => {
    if (auth?.authenticated && !auth.mustChangePassword && location.pathname !== "/compose") openHeldComposeLink();
  }, [auth?.authenticated, auth?.mustChangePassword, location.pathname]);
  // Folder URLs name their mailbox, so one replayed after a switch is recognised (ReadPage).
  const boxQuery = selectedMailbox ? `&box=${selectedMailbox}` : "";
  const mailboxFolderList = useFolderList("/api/inbox/folders");
  const { folders: mailboxFolders, loading: mailboxFoldersLoading } = mailboxFolderList;
  const [inboxCreateOpen, setInboxCreateOpen] = useState(false);
  const [createFolderName, setCreateFolderName] = useState("");
  const [createFolderLoading, setCreateFolderLoading] = useState(false);
  const [createFolderError, setCreateFolderError] = useState("");
  const [archiveOpen, setArchiveOpen] = useState(false);
  const archiveFolderList = useFolderList("/api/inbox/folders?parent=Archive");
  const { folders: archiveFolders, loading: archiveFoldersLoading } = archiveFolderList;
  const [folderMenuPath, setFolderMenuPath] = useState("");
  const [deleteFolderLoading, setDeleteFolderLoading] = useState("");
  const [renameFolderLoading, setRenameFolderLoading] = useState("");
  const [deleteFolderError, setDeleteFolderError] = useState("");
  const [dragOverFolder, setDragOverFolder] = useState("");
  // On a phone the nav is one sideways-scrolling strip; keep the current page's link in view.
  const navRef = useRef<HTMLElement | null>(null);
  useEffect(() => {
    navRef.current
      ?.querySelectorAll(".sidebar-link-active")
      .forEach((link) => link.scrollIntoView({ block: "nearest", inline: "nearest" }));
  }, [location.pathname, location.search, auth?.authenticated, mailboxFolders]);
  const [pwaInstallPrompt, setPwaInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [pwaInstalled, setPwaInstalled] = useState(false);
  const [licenseOpen, setLicenseOpen] = useState(false);
  const licenseDialogRef = useRef<HTMLDialogElement | null>(null);
  const [appVersion, setAppVersion] = useState("");
  const currentMailbox = new URLSearchParams(location.search).get("mailbox")?.trim() ?? "";
  const onReadPage = location.pathname === "/read";
  // Every settings and admin panel is a tab of the one Settings page.
  const onSettings = ["/settings", "/admin"].some((prefix) => location.pathname.startsWith(prefix));

  // Navigation hold. A section showing a value the server issues once and
  // cannot reissue (a newly issued agent token) registers a hold; any
  // sidebar link would unmount it and destroy the only copy. The tabbed pages
  // guard their own tab strips, but a link is a route change and never reaches
  // that guard — this is the other half of the same protection.
  const [secretHold, setSecretHold] = useState("");
  const [navBlockedNotice, setNavBlockedNotice] = useState("");
  useEffect(() => subscribeSecretHold(setSecretHold), []);
  useEffect(() => {
    if (!secretHold) {
      setNavBlockedNotice("");
    }
  }, [secretHold]);

  function guardNavigation(event: ReactMouseEvent<HTMLElement>) {
    if (!secretHold) {
      return;
    }
    // Links only. The buttons inside this nav (folder and Archive disclosures,
    // Sign out) either do not navigate or are a deliberate exit, and
    // trapping someone signing out would be worse than the loss it prevents.
    if (!(event.target as HTMLElement).closest("a")) {
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    setNavBlockedNotice(secretHold);
  }

  async function refreshAuth() {
    await loadAuth();
  }

  // Each /api/auth/me call, and each sign-out, gets a number; an answer to a
  // call since superseded is ignored, so a late answer about the account
  // signed out cannot bind, or mark moved, a tab now signed in as another.
  const authCall = useRef(0);

  const lastUser = useRef("");
  // At every sign-in, before its first render: another account's mail key,
  // contacts key, open message and stored drafts go, unseen and unsaved.
  function enterAccount(id: string) {
    if (lastUser.current && lastUser.current !== id) {
      clearPGPSession();
      setContactSession();
    }
    lastUser.current = id;
    compose.bindComposeAccount(id);
  }

  // Reports whether KyPost is still unavailable.
  async function loadAuth(): Promise<boolean> {
    const call = ++authCall.current;
    try {
      const next = await getJSON<AuthState>("/api/auth/me");
      if (call !== authCall.current) return false;
      // A signed-in answer must name its account: without one, this tab's
      // requests would name none and nothing could refuse them.
      if (next.authenticated && !next.userId) throw new Error("the sign-in answer names no account");
      // An unfinished sign-out (signOutFlags) is finished for the session it
      // names, and only that one. The marks of other sessions, which this
      // browser no longer holds, are dropped: those read here, not one another
      // tab adds meanwhile. A signed-in answer without a mark cannot tell, so
      // it stays unfinished.
      const pending = signOutFlags();
      if (pending.length && next.authenticated && !next.sessionMark) throw new Error("the sign-in answer names no session");
      setUnavailable("");
      if (next.authenticated && next.sessionMark && pending.includes(next.sessionMark)) {
        if (!bindSessionUser(next.userId ?? "")) return false;
        enterAccount(next.userId ?? "");
        setAuth(next.exportOnly ? { ...next, authenticated: false } : next);
        await signOutNow(next.userId ?? "", next.sessionMark);
        return false;
      }
      if (pending.length) {
        pending.forEach(clearSignOutFlag);
        if (!next.authenticated) void forgetKeyring(); // signed out meanwhile: its key goes too
      }
      // Signed out: what a sign-out here left unwiped goes now (finishSignOutWipe).
      if (!next.authenticated) void finishSignOutWipe();
      setSignOutState("");
      // Another account in this tab's cookie leaves the tab as it is, refused
      // and showing SessionMovedNotice, until it is reloaded.
      if (!bindSessionUser(next.authenticated ? (next.userId ?? "") : "")) {
        return false;
      }
      if (next.authenticated && next.userId) enterAccount(next.userId);
      else clearPGPSession(); // the session is gone, and its unlocked key with it
      // Before the first render of a mail page, so its first request already follows the selection.
      const restored = next.authenticated && next.userId ? loadMailboxSelection(next.userId) : "";
      selectMailbox(restored);
      setSelectedMailbox(restored);
      // An export-only session reaches nothing but the export: signed out everywhere else.
      setAuth(next.exportOnly ? { ...next, authenticated: false } : next);
      return false;
    } catch (e) {
      if (call !== authCall.current) return false;
      // A moved tab stays as it is, notice and Reload included, whatever /me
      // says now: a sign-in form here could never sign in (every request but
      // /me is refused until a reload), and it would hide the text on screen.
      if (sessionMovedNow()) return false;
      const refusal = e instanceof HttpError && e.status === 403 ? (e.body as { code?: string; userId?: string; sessionMark?: string; export?: boolean } | null) : null;
      const off = refusal?.code === "org_not_active";
      const offMark = (off && refusal?.sessionMark) || "";
      // The app is off, and the session it names is the one being signed out: finish that.
      if (offMark && signOutFlags().includes(offMark)) {
        await signOutNow(refusal?.userId ?? "", offMark);
        return false;
      }
      // With a sign-out unfinished, only a definite "signed out" (a 200 saying
      // so, above) ends it: KyPost answers /me with no error status of its own,
      // so a 401, 403 or 404 here comes from something in front of it.
      if (signOutFlags().length) {
        setSignOutState("notYet");
        return false;
      }
      if (off) {
        setOffSession(offMark ? { userId: refusal?.userId ?? "", mark: offMark } : null);
        setOffExport(refusal?.export === true);
        setUnavailable("off");
        return true;
      }
      // No answer, a 5xx or a 429 says nothing about the session: the server (or its
      // database) is down, and showing the sign-in form would read as "signed out".
      // Only a real refusal is signed out.
      if (!(e instanceof HttpError) || e.status >= 500 || e.status === 429) {
        setUnavailable("down");
        return true;
      }
      setUnavailable("");
      void forgetKeyring(); // a refused session (back-channel logout, revocation) takes its key with it
      clearPGPSession();
      bindSessionUser("");
      setAuth({ authenticated: false });
      return false;
    }
  }

  // The sign-in KyIdentity then answers admits the export and nothing else (pages/ExportOnlyPage).
  async function startExport() {
    setExportError("");
    try {
      // With this browser's key request, so that the page can open the encrypted contacts too.
      const { issuerUrl } = await getJSON<{ issuerUrl?: string }>("/api/auth/sso-config?browser=1");
      return await startHostedSignIn(EXPORT_PAGE, issuerUrl ?? "");
    } catch { /* no site storage or no engine: the mail can still be downloaded */ }
    try {
      const { authorizeUrl } = await postJSON<{ authorizeUrl: string }>("/api/auth/oidc/login", { returnTo: EXPORT_PAGE });
      const url = new URL(authorizeUrl);
      if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("not a web address");
      window.location.assign(url.href);
    } catch {
      setExportError("Could not open single sign-on. Try again.");
    }
  }

  async function retryAuth() {
    if (retrying) return;
    setRetrying(true);
    setStillUnavailable(false);
    try {
      setStillUnavailable(await loadAuth());
    } finally {
      setRetrying(false);
    }
  }

  const keyring = useHostedKeyring(auth);
  // Maybe not set up yet: what is asked now would only be refused, and nothing asks again later.
  const openingMailbox = keyring?.status === "checking";
  // The server clears KeySetupGate once the pair is written; re-read it so mail opens.
  const keyringReady = keyring?.status === "ready" && Boolean(auth?.encryptionSetup?.required);
  // Best effort: a failure leaves the subscription as it was until the next visit.
  const signedInAs = auth?.authenticated ? (auth.userId ?? "") : "";
  useEffect(() => { if (signedInAs) renewPushSubscription().catch(() => {}); }, [signedInAs]);
  const reloadAuth = useEffectEvent(() => { void refreshAuth(); });
  useEffect(() => { if (keyringReady) reloadAuth(); }, [keyringReady]);
  const initializeAuth = useEffectEvent(() => { void refreshAuth(); });
  useEffect(() => {
    initializeAuth();
  }, []);

  // A KyCalendar task's link, /read?flag=<ref> (docs/KYCALENDAR.md, Tasks): open the flagged
  // message in its mailbox, or say it is gone.
  const flagRef = onReadPage ? new URLSearchParams(location.search).get("flag") ?? "" : "";
  const openFlagLink = useEffectEvent(async (ref: string) => {
    try {
      const f = await getJSON<{ mailbox: string; folder: string; messageId: string }>(`/api/mail/flags/${encodeURIComponent(ref)}`);
      if (f.mailbox !== selectedMailbox) chooseMailbox(f.mailbox);
      const folder = f.folder ? `mailbox=${encodeURIComponent(f.folder)}&` : "";
      navigate(`/read?${folder}message=${encodeURIComponent(f.messageId)}`, { replace: true });
    } catch {
      setMailboxNotice("This message is no longer available.");
      navigate("/read", { replace: true });
    }
  });
  useEffect(() => {
    if (flagRef && auth?.authenticated && !openingMailbox) void openFlagLink(flagRef);
  }, [flagRef, auth?.authenticated, openingMailbox]);

  function chooseMailbox(id: string) {
    selectMailbox(id);
    setSelectedMailbox(id);
    if (auth?.userId) saveMailboxSelection(auth.userId, id);
    // Folder lists belong to the mailbox they were read from; ReadPage remounts on the key below.
    mailboxFolderList.reset();
    archiveFolderList.reset();
  }

  // Called from async answers, so it must see the current sign-in and folder lists.
  const fallBackToPrimary = useEffectEvent((notice: string) => {
    chooseMailbox("");
    setMailboxNotice(notice);
  });

  // A non-native account gets an empty list, and no header is ever sent for it.
  useEffect(() => {
    const userId = auth?.authenticated ? auth.userId : undefined;
    if (!userId) {
      setMailboxes([]);
      setMailboxesKnown(false);
      return;
    }
    if (openingMailbox) return;
    let live = true;
    let retry = 0;
    getJSON<unknown>("/api/mailboxes")
      .then((data) => readMailboxes(data, userId))
      .then(
        (list) => {
          if (!live) return;
          setMailboxes(list);
          setMailboxesKnown(true);
          if (selectedMailboxId() && !list.some((m) => m.id === selectedMailboxId())) {
            fallBackToPrimary("This mailbox is no longer available. Showing your primary mailbox.");
          }
        },
        () => {
          if (!live) return;
          setMailboxes([]);
          setMailboxesKnown(false);
          if (selectedMailboxId()) {
            fallBackToPrimary("Your mailboxes could not be loaded. Showing your primary mailbox.");
          }
          // A message waiting for its From has no address to offer until the list is here.
          retry = window.setTimeout(() => setMailboxesVersion((v) => v + 1), MAILBOXES_RETRY_MS);
        }
      );
    return () => {
      live = false;
      window.clearTimeout(retry);
    };
  }, [auth?.authenticated, auth?.userId, mailboxesVersion, openingMailbox]);

  // The app rail's list, once per sign-in; empty hides the rail.
  useEffect(() => {
    setSuiteApps([]);
    if (!auth?.authenticated) return;
    let live = true;
    void loadSuiteApps().then((apps) => {
      if (live) setSuiteApps(apps);
    });
    return () => {
      live = false;
    };
  }, [auth?.authenticated, auth?.userId]);

  // Any mail request refused with 404 "mailbox not found" lands here.
  useEffect(() => {
    onMailboxGone((id) => {
      if (id !== selectedMailboxId()) return;
      fallBackToPrimary("This mailbox is no longer available. Showing your primary mailbox.");
      setMailboxesVersion((v) => v + 1);
    });
  }, [auth?.userId]);


  // Cold start: the unwrapped PGP key cannot survive a reload, so every
  // authenticated page load re-fetches the snapshot that says whether this
  // account has a key, which mode it is under, and whether an unlock is
  // needed. Nothing is unlocked here — that waits until something needs it.
  useEffect(() => {
    if (auth?.authenticated) {
      void loadPGPSession();
    }
  }, [auth?.authenticated]);

  // Spec A P6: once a client-protected v6-ready account is unlocked,
  // re-encrypt stored v4 archive mail to v6 in the background.
  useEffect(() => {
    if (!auth?.authenticated) return;
    return attachArchiveReencryptWatcher(() => auth.userId);
  }, [auth?.authenticated, auth?.userId]);


  // ponytail: single backend source for the displayed version (serverVersion)
  // — both the About overlay and Admin > Server read the same const via API.
  useEffect(() => {
    if (!auth?.authenticated) {
      setAppVersion("");
      return;
    }
    if (openingMailbox) return;
    let cancelled = false;
    getJSON<{ version: string }>("/api/status")
      .then((data) => {
        if (!cancelled && data.version) setAppVersion(data.version);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [auth?.authenticated, openingMailbox]);

  useEffect(() => {
    const standalone = window.matchMedia("(display-mode: standalone)").matches ||
      (window.navigator as Navigator & { standalone?: boolean }).standalone === true;
    setPwaInstalled(standalone);

    function onBeforeInstallPrompt(event: Event) {
      event.preventDefault();
      setPwaInstallPrompt(event as BeforeInstallPromptEvent);
    }

    function onAppInstalled() {
      setPwaInstallPrompt(null);
      setPwaInstalled(true);
    }

    window.addEventListener("beforeinstallprompt", onBeforeInstallPrompt);
    window.addEventListener("appinstalled", onAppInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", onBeforeInstallPrompt);
      window.removeEventListener("appinstalled", onAppInstalled);
    };
  }, []);

  // unsubscribeThisDevice removes the browser's push registration, server-side
  // then locally. Best-effort: a failure here must never block signing out.
  async function unsubscribeThisDevice() {
    try {
      if (!("serviceWorker" in navigator)) return;
      const reg = await navigator.serviceWorker.getRegistration();
      const subscription = await reg?.pushManager.getSubscription();
      if (!subscription) return;
      await deleteJSON<{ ok: boolean }>("/api/notifications/subscriptions", {
        endpoint: subscription.endpoint
      });
      await dropPushSubscription(subscription);
    } catch {
      // Ignored on purpose: logout must proceed regardless.
    }
  }

  async function logout() {
    // The cookie is another account's now: signing out would sign that one out.
    if (sessionMovedNow()) {
      window.location.reload();
      return;
    }
    await signOutNow(auth?.userId ?? "", auth?.sessionMark ?? "");
  }

  // signOutNow ends the session named by mark and wipes this browser's copy of
  // the account only once the server confirms it (app/signOut.ts).
  async function signOutNow(userId: string, mark: string) {
    setSignOutFlag(mark); // first: a reload from here on finishes this sign-out
    closeForSignOut("signing"); // at once: in an outage the answer can take a while
    // Drop this browser's push subscription BEFORE the session goes away.
    // The DELETE route requires a live session, so doing it afterwards would
    // 401 and leave the row in place — and a web-push subscription is not
    // tied to the session, so the previous user's mail notifications would
    // keep arriving on a shared browser indefinitely. Bounded: in an outage
    // it must not hold back the sign-out itself.
    await Promise.race([unsubscribeThisDevice(), new Promise((resolve) => setTimeout(resolve, 3000))]);
    const result = await requestSignOut(mark);
    if (result === "refused") {
      // Refused (409): this browser is signed in as someone else, or signed in
      // again, since. Nothing is signed out or wiped, since that session and
      // any sign-in seed it holds are not this tab's; the tab is marked moved
      // and says so with Reload. The mail stays closed; compose text is in the
      // tab's draft snapshot, offered again after a reload as this account.
      setSignOutState("moved");
      return;
    }
    if (result === "notYet") {
      // Not confirmed: the session may be live. What other tabs share (the
      // cached hosted key, sign-in seeds, the draft snapshot) and the tab's
      // binding stay until it is confirmed.
      setSignOutState("notYet");
      return;
    }
    setSignOutState("");
    setUnavailable("");
    authCall.current++; // a /me answer still on its way is about the account signed out
    chooseMailbox("");
    setMailboxNotice("");
    // Drop the unwrapped private key with the session. Leaving it in memory
    // after logout would let the next person at this browser read mail.
    clearPGPSession();
    // Same reasoning for the security page's re-auth: it is keyed to the
    // username, so a second sign-in as someone else could not inherit it, but
    // signing back in as the SAME user within the window would have walked
    // straight past a gate whose whole subject is who is sitting here.
    clearReauth();
    // A held send's copy for reopening is the same kind of buffer. The
    // server still holds and sends it.
    compose.resetHeldSends();
    // An open compose window and its attachments close before the binding
    // goes, so nothing can show or autosave them under the next account.
    // Dropped, not closed: closing would wait for text it cannot store.
    compose.trashComposeDraft();
    // Drop the autosaved compose buffer with the session: the next person at
    // this browser must not read it.
    if (userId) clearDraftSnapshot(userId);
    bindSessionUser("");
    setAuth({ authenticated: false, locallySignedOut: true });
    // The cached hosted key, and any sign-in seed still held here (an
    // abandoned or unfinished hosted sign-in), go with the session, before the
    // page navigates away (wipeForSignOut: at most 3 s; the next page retries
    // what did not finish). Seeds only on this explicit sign-out: a refused
    // session can also be another tab mid sign-in, whose seed must last.
    await wipeForSignOut();
    // Then a fresh page, so nothing else of the account signed out stays in
    // memory (an open message, a search, contacts, any screen's state) for
    // whoever signs in next in this tab. signedOut keeps a hosted sign-in
    // from starting again by itself.
    window.location.assign("/login?signedOut=1");
  }

  // This tab's mail and decrypted key close; the screen replaces the app.
  function closeForSignOut(screen: SignOutScreen) {
    stopHostedSetup();
    clearPGPSession();
    chooseMailbox("");
    setSignOutState(screen);
  }

  // A sign-out in another tab wipes what the tabs share, but not the keys in this tab's memory.
  // Here and not on a page: the unlocked key outlives every page.
  useEffect(() => onSignOutElsewhere(() => {
    dropExportKey();
    lockPGPSession();
  }), []);

  // When the tab is shown or focused again: a signed-out page must not stay up
  // over a live session (another tab may have signed in meanwhile), so it asks
  // once more and, if the browser is signed in, reloads: a fresh page, with
  // nothing in memory from the account signed out here; an open mailbox
  // whose session another tab is signing out (the flag holds its mark) closes.
  const signedOutPage = auth !== null && !auth.authenticated && !auth.exportOnly && !signOutState;
  const openMark = auth?.authenticated && !signOutState ? (auth.sessionMark ?? "") : "";
  const recheckOnShow = useEffectEvent(() => {
    if (openMark && signOutFlags().includes(openMark)) closeForSignOut("notYet");
    if (!signedOutPage) return;
    getJSON<AuthState>("/api/auth/me").then((next) => {
      if (next.authenticated) window.location.reload();
    }, () => {});
  });
  const watchOnShow = signedOutPage || openMark !== "";
  useEffect(() => {
    if (!watchOnShow) return;
    const onShow = () => {
      if (document.visibilityState !== "hidden") recheckOnShow();
    };
    document.addEventListener("visibilitychange", onShow);
    window.addEventListener("focus", onShow);
    return () => {
      document.removeEventListener("visibilitychange", onShow);
      window.removeEventListener("focus", onShow);
    };
  }, [watchOnShow]);

  async function installPwa() {
    const prompt = pwaInstallPrompt;
    if (!prompt) {
      return;
    }
    // Consume first: the event's prompt() may be called once, and a second
    // click while the dialog is up would throw.
    setPwaInstallPrompt(null);
    await prompt.prompt();
    const choice = await prompt.userChoice;
    if (choice.outcome === "accepted") {
      setPwaInstalled(true);
    }
  }

  async function loadMailboxFolders() {
    if (!auth?.authenticated) {
      mailboxFolderList.reset();
      return;
    }
    await mailboxFolderList.load();
  }

  async function createInboxFolder() {
    const name = createFolderName.trim();
    if (!name) {
      setCreateFolderError("Folder name is required.");
      return;
    }
    setCreateFolderLoading(true);
    setCreateFolderError("");
    setDeleteFolderError("");
    try {
      await postJSON<CreateFolderResponse>("/api/inbox/folders", {
        parent: "INBOX",
        name
      });
      setCreateFolderName("");
      setInboxCreateOpen(false);
      await loadMailboxFolders();
    } catch (e) {
      const message = toErrorMessage(e, "failed to create folder");
      setCreateFolderError(message);
    } finally {
      setCreateFolderLoading(false);
    }
  }

  async function loadArchiveFolders() {
    if (!auth?.authenticated) {
      archiveFolderList.reset();
      return;
    }
    await archiveFolderList.load();
  }

  async function deleteInboxFolder(folder: InboxFolder) {
    if (!folder.deletable || deleteFolderLoading || renameFolderLoading) return;
    const confirmed = window.confirm(`Delete ${mailboxLabel(folder.path)} and move its emails to ${mailboxLabel(folder.path.slice(0, Math.max(folder.path.lastIndexOf("/"), folder.path.lastIndexOf(".")))) || "the parent folder"}?`);
    if (!confirmed) return;

    setDeleteFolderLoading(folder.path);
    setFolderMenuPath("");
    setDeleteFolderError("");
    setCreateFolderError("");
    try {
      await deleteJSON<DeleteFolderResponse>(`/api/inbox/folders?folder=${encodeURIComponent(folder.path)}`);
      const params = new URLSearchParams(location.search);
      if (location.pathname === "/read" && params.get("mailbox") === folder.path) {
        navigate("/read", { replace: true });
      }
      await loadMailboxFolders();
    } catch (e) {
      const message = toErrorMessage(e, "failed to delete folder");
      setDeleteFolderError(message);
    } finally {
      setDeleteFolderLoading("");
    }
  }

  async function renameInboxFolder(folder: InboxFolder) {
    if (!folder.deletable || renameFolderLoading || deleteFolderLoading) return;
    const current = mailboxLabel(folder.path);
    const nextName = window.prompt("Rename folder", current) ?? "";
    const name = nextName.trim();
    if (!name || name === current) {
      setFolderMenuPath("");
      return;
    }

    setRenameFolderLoading(folder.path);
    setFolderMenuPath("");
    setDeleteFolderError("");
    setCreateFolderError("");
    try {
      const response = await putJSON<RenameFolderResponse>("/api/inbox/folders", {
        folder: folder.path,
        name
      });
      const params = new URLSearchParams(location.search);
      if (location.pathname === "/read" && params.get("mailbox") === folder.path) {
        navigate(`/read?mailbox=${encodeURIComponent(response.renamed)}${boxQuery}`, { replace: true });
      }
      await loadMailboxFolders();
    } catch (e) {
      const message = toErrorMessage(e, "failed to rename folder");
      setDeleteFolderError(message);
    } finally {
      setRenameFolderLoading("");
    }
  }

  function parseDragPayload(raw: string): DragMessagePayload | null {
    try {
      const parsed = JSON.parse(raw) as DragMessagePayload;
      if (!Array.isArray(parsed.messageIds) || parsed.messageIds.length === 0) return null;
      const messageIds = parsed.messageIds.map((value) => String(value).trim()).filter(Boolean);
      // "" is the account's default folder, resolved by the server.
      if (typeof parsed.mailbox !== "string") return null;
      const mailbox = parsed.mailbox.trim();
      if (messageIds.length === 0) return null;
      return { messageIds, mailbox };
    } catch {
      return null;
    }
  }

  async function moveDraggedMessages(targetMailbox: string, event: DragEvent<HTMLElement>) {
    event.preventDefault();
    setDragOverFolder("");
    const payload = parseDragPayload(event.dataTransfer.getData("application/x-kypost-mailbox"));
    if (!payload) return;
    // Only the guard reads "" as INBOX: dropping a default-folder message on
    // INBOX is refused even when the default is another folder, never misfiled.
    if ((payload.mailbox || "INBOX").toLowerCase() === targetMailbox.toLowerCase()) return;

    setDeleteFolderError("");
    setCreateFolderError("");
    try {
      const response = await postJSON<MoveInboxActionResponse>("/api/inbox/actions", {
        action: "move",
        mailbox: payload.mailbox,
        targetMailbox,
        messageIds: payload.messageIds
      });
      if (response.failed.length > 0) {
        throw new Error(response.failed[0]?.error || "some emails could not be moved");
      }
      window.dispatchEvent(new CustomEvent("mailbox-move-complete", {
        detail: {
          sourceMailbox: payload.mailbox,
          targetMailbox
        }
      }));
    } catch (e) {
      const message = toErrorMessage(e, "failed to move email");
      setDeleteFolderError(message);
    }
  }

  // Re-read on sign-in and on every mailbox switch; signing out clears the sidebar.
  const syncMailboxFolders = useEffectEvent(() => {
    if (!auth?.authenticated) {
      mailboxFolderList.reset();
      setInboxCreateOpen(false);
      setCreateFolderError("");
      setCreateFolderName("");
      setFolderMenuPath("");
      setDeleteFolderError("");
      setDragOverFolder("");
      return;
    }
    if (!openingMailbox) void loadMailboxFolders();
  });
  useEffect(() => {
    syncMailboxFolders();
  }, [auth?.authenticated, selectedMailbox, openingMailbox]);

  const reloadArchiveFolders = useEffectEvent(loadArchiveFolders);
  useEffect(() => {
    if (!archiveOpen || openingMailbox) return;
    void reloadArchiveFolders();
  }, [archiveOpen, auth?.authenticated, selectedMailbox, openingMailbox]);


  useDialogOpen(licenseDialogRef, licenseOpen);




  if (signOutState) {
    // A tab that knows its session tries the sign-out again; one reloaded
    // while the server was unreachable first asks which session it holds.
    const retry = auth?.sessionMark ? () => signOutNow(auth.userId ?? "", auth.sessionMark ?? "") : loadAuth;
    return <SignOutPending screen={signOutState} onRetry={retry} />;
  }

  if (unavailable) {
    return (
      <main className="ky-auth">
        <div className="ky-auth-theme" />
        <div className="ky-auth-body">
          <div className="ky-auth-brand">
            <AppMark size={56} />
            <h1>{APP_NAME}</h1>
          </div>
          <div className="ky-auth-card ky-unavailable">
            <div role="alert">
              <h2>{unavailable === "off" ? `${APP_NAME} is turned off for your organisation` : `${APP_NAME} is temporarily unavailable`}</h2>
              <p>
                {unavailable === "off"
                  ? "Nothing was deleted, and you have not been signed out. It works again once your organisation is active and has it turned on."
                  : "You have not been signed out. Try again in a moment."}
              </p>
            </div>
            {/* aria-disabled, not disabled: focus stays on the button while it retries. */}
            <button type="button" className="ky-auth-submit" aria-disabled={retrying} onClick={() => void retryAuth()}>
              {retrying ? "Trying…" : "Try again"}
            </button>
            {unavailable === "off" && offExport && (
              <>
                <button type="button" className="button secondary" aria-describedby="off-export-note" onClick={() => void startExport()}>
                  Download your data
                </button>
                <p id="off-export-note">This signs you in for the download only. You will have to sign in again once {APP_NAME} works again.</p>
                <p role="alert">{exportError}</p>
              </>
            )}
            {unavailable === "off" && offSession && (
              <button type="button" className="button secondary" onClick={() => void signOutNow(offSession.userId, offSession.mark)}>
                Sign out
              </button>
            )}
            <p role="status">{stillUnavailable ? (unavailable === "off" ? "Still turned off." : "Still unavailable.") : ""}</p>
          </div>
        </div>
        <LegalFooter />
      </main>
    );
  }

  if (auth === null) {
    if (profile !== "ky") return <LoginLoader />;
    // Same field as the sign-in page, so resolving the session does not flash a
    // differently-coloured screen on the way to it.
    return (
      <main className="ky-auth">
        <div className="ky-auth-theme" />
        <div className="ky-auth-body">
          <p className="ky-auth-help">Checking your session…</p>
        </div>
        <LegalFooter />
      </main>
    );
  }

  if (auth.exportOnly) {
    return <ExportOnlyPage auth={auth} />;
  }

  const isAdmin = auth.role === "admin";
  const hosted = Boolean(auth.nativeOnly);

  // Sign-in gets its own full-page layout rather than the app shell. Everything
  // in that shell — the mailbox list, the folder tree — is mail
  // chrome a signed-out visitor cannot use, and wrapping the one thing they CAN
  // do inside it made the front door read as a broken mail client. /password is
  // deliberately NOT here: that route is reached from inside the app and stays
  // an ordinary in-app panel.
  if (location.pathname.replace(/\/+$/, "").toLowerCase() === "/login") {
    return <LoginPage auth={auth} onAuthChanged={refreshAuth} />;
  }
  if (!auth.authenticated) {
    if (location.pathname === "/compose") holdComposeLink(parseComposeLink(location.search));
    const returnTo = location.pathname + location.search + location.hash;
    const entry = auth.locallySignedOut ? "/login?signedOut=1" : "/login";
    return <Navigate to={entry} replace state={{ returnTo }} />;
  }
  // A hosted member without the mail key sees only this: no mail, no plaintext writes.
  if (auth.keyring && keyring && (keyring.status === "checking" || keyring.status === "locked")) {
    const waiting = keyring.status === "checking" && keyring.waiting;
    if (profile !== "ky" && keyring.status === "checking" && !waiting) return <LoginLoader />;
    return (
      <main className="ky-auth">
        <div className="ky-auth-theme" />
        {waiting ? <MailboxWaitPage onSignOut={() => void logout()} /> : keyring.status === "checking"
          ? <p className="ky-auth-body" role="status">Opening your mailbox…</p>
          : <KeyringLockedPage code={keyring.code} scope={auth.keyring} onSignOut={() => void logout()} />}
      </main>
    );
  }

  // ReactElement, not the global JSX.Element: @types/react 19 stopped
  // declaring a global JSX namespace, so the old spelling only resolved while
  // the types lagged a major behind the react 19 runtime we actually ship.
  function protect(element: ReactElement, adminOnly = false) {
    if (adminOnly && !isAdmin) {
      return <Navigate to="/read" replace />;
    }
    return element;
  }

  // Mail pages wait for first sign-in encryption setup: always while the
  // server requires it (it refuses the mail anyway), once while it is offered.
  function mailPage(element: ReactElement) {
    if (keyring?.status === "retry") {
      return <Navigate to="/setup/encryption" replace />;
    }
    const setup = auth?.encryptionSetup;
    if (auth?.authenticated && !auth.mustChangePassword && setup && (setup.required || (setup.offered && !setupDismissed(auth.userId ?? "")))) {
      return <Navigate to="/setup/encryption" replace />;
    }
    return protect(element);
  }

  // Settings is one page: the shared page head, then its sections as one row of
  // tabs above the open panel, so the sidebar stays the only side column.
  function settingsPage(panel: ReactElement) {
    return (
      <>
        <header className="ky-page-head">
          <div>
            <h1 className="ky-page-title">Settings</h1>
            <p className="ky-page-lede">
              {isAdmin
                ? "Your account, apps, appearance, mail and notifications, and this server."
                : "Your account, apps, appearance, mail, notifications and labels."}
            </p>
          </div>
        </header>
        <nav className="ky-settings-tabs" aria-label="Settings sections" onClickCapture={guardNavigation}>
          {visibleSettingsTabs(isAdmin, hosted).map(({ to, label }) => (
            <Link
              key={to}
              to={to}
              className="ky-nav-item"
              aria-current={to === location.pathname ? "page" : undefined}
              // On phones the row scrolls: keep the open tab in view.
              ref={to === location.pathname ? (el) => el?.scrollIntoView?.({ block: "nearest", inline: "nearest" }) : undefined}
            >
              {label}
            </Link>
          ))}
        </nav>
        {panel}
      </>
    );
  }

  // Personal settings and sign out: the account footer, and the phone header in its place.
  // Each placement has its own menu id; the gear opens a menu of the Settings tabs.
  const accountActions = (menuId: string) => (
    <>
      <SettingsMenu id={menuId} tabs={visibleSettingsTabs(isAdmin, hosted)} pathname={location.pathname} onSettings={onSettings} icon={<SettingsIcon />} />
      <button type="button" className="ky-icon-button" aria-label="Sign out" title="Sign out" onClick={logout}>
        <LogoutIcon />
      </button>
    </>
  );

  return (
    <AuthContext.Provider value={auth}>
    <MailboxContext.Provider value={{ mailboxes, selected: selectedMailbox, known: mailboxesKnown }}>
    <div className="ky-app">
      <header className="ky-sidebar">
        <div className="ky-mobile-head">
          <div className="ky-brand">
            <AppMark size={28} />
            <span>{APP_NAME}</span>
          </div>
          {auth.authenticated ? (
            <div className="ky-mobile-actions" onClickCapture={guardNavigation}>
              {accountActions("settings-menu-header")}
            </div>
          ) : null}
        </div>
        {navBlockedNotice ? (
          <p className="notice notice-error" role="alert">
            {navBlockedNotice}
          </p>
        ) : null}
        {mailboxes.length > 1 ? (
          <label className="mailbox-switcher">
            <span className="mailbox-switcher-label">Your mailboxes</span>
            <select
              value={selectedMailbox}
              onChange={(event) => {
                // Same hold as the links: switching opens /read and would
                // unmount a once-only secret.
                if (secretHold) {
                  setNavBlockedNotice(secretHold);
                  return;
                }
                chooseMailbox(event.target.value);
                setMailboxNotice("");
                navigate("/read");
              }}
            >
              {mailboxes.map((m) => (
                <option key={m.id} value={m.kind === "primary" ? "" : m.id}>
                  {mailboxName(m)}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        {/* Browsers leave a partly visible item clipped when it takes focus, which the phone strip makes common. */}
        <nav
          ref={navRef}
          className="ky-nav"
          aria-label="Primary"
          onClickCapture={guardNavigation}
          onFocus={(event) => event.target.scrollIntoView({ block: "nearest", inline: "nearest" })}
        >
          <p className="ky-nav-section">Mailboxes</p>
          <div className="mobile-quick-nav" aria-label="Mobile mailboxes">
            <Link className={onReadPage && currentMailbox === "" ? "ky-nav-item sidebar-link-active" : "ky-nav-item"} to="/read">
              <InboxIcon />
              Inbox
            </Link>
            {/* Stand-ins for the folder rows the phone CSS hides by data-folder-kind,
                so each points at the account's real folder ("Sent Items" too). */}
            {([["drafts", "Drafts"], ["junk", "Junk"], ["sent", "Sent"], ["trash", "Trash"]] as const).map(([kind, label]) => {
              const path = standardMailboxPath(mailboxFolders, kind, label);
              const KindIcon = FOLDER_ICONS[kind];
              return (
                <Link
                  key={kind}
                  className={onReadPage && currentMailbox.toLowerCase() === path.toLowerCase() ? "ky-nav-item sidebar-link-active" : "ky-nav-item"}
                  to={`/read?mailbox=${encodeURIComponent(path)}${boxQuery}`}
                >
                  <KindIcon />
                  {label}
                </Link>
              );
            })}
            <Link className={location.pathname === "/scheduled" ? "ky-nav-item sidebar-link-active" : "ky-nav-item"} to="/scheduled">
              <ClockIcon />
              Scheduled
            </Link>
          </div>
          <div className="inbox-nav-row">
            <Link
              to="/read"
              className={[dragOverFolder === "INBOX" ? "drop-target-active" : "", onReadPage && currentMailbox === "" ? "ky-nav-item sidebar-link-active" : "ky-nav-item"].filter(Boolean).join(" ")}
              onDragOver={(event) => {
                event.preventDefault();
                setDragOverFolder("INBOX");
              }}
              onDragLeave={() => setDragOverFolder("")}
              onDrop={(event) => {
                void moveDraggedMessages("INBOX", event);
              }}
            >
              <InboxIcon />
              Inbox
            </Link>
            {isOwnMailbox(mailboxes, selectedMailbox) ? <button
              type="button"
              className="inbox-expand-button"
              aria-expanded={inboxCreateOpen}
              aria-label="New folder under Inbox"
              title="New folder under Inbox"
              onClick={() => {
                setInboxCreateOpen((open) => !open);
                setCreateFolderError("");
              }}
            >
              <PlusIcon />
            </button> : null}
          </div>
          <div className="nav-group">
            {inboxCreateOpen && isOwnMailbox(mailboxes, selectedMailbox) ? (
              <form
                className="sidebar-folder-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void createInboxFolder();
                }}
              >
                <input
                  type="text"
                  value={createFolderName}
                  onChange={(event) => setCreateFolderName(event.target.value)}
                  placeholder="New folder under Inbox"
                  disabled={createFolderLoading}
                />
                <button type="submit" disabled={createFolderLoading}>
                  {createFolderLoading ? "Creating..." : "Create Folder"}
                </button>
              </form>
            ) : null}
            {createFolderError ? <span className="sidebar-folder-error">{createFolderError}</span> : null}
            {deleteFolderError ? <span className="sidebar-folder-error">{deleteFolderError}</span> : null}
            {mailboxFoldersLoading ? <span>Loading folders...</span> : null}
            {!mailboxFoldersLoading
              ? mailboxFolders.map((folder) => {
                  const kind = standardMailboxKind(folder);
                  const KindIcon = FOLDER_ICONS[kind];
                  return (
                  <div key={folder.path} className="sidebar-folder-row" data-folder-kind={kind}>
                    <Link
                      to={`/read?mailbox=${encodeURIComponent(folder.path)}${boxQuery}`}
                      className={[
                        dragOverFolder === folder.path ? "drop-target-active" : "",
                        onReadPage && currentMailbox.toLowerCase() === folder.path.toLowerCase() ? "ky-nav-item sidebar-link-active" : "ky-nav-item"
                      ].filter(Boolean).join(" ")}
                      onDragOver={(event) => {
                        event.preventDefault();
                        setDragOverFolder(folder.path);
                      }}
                      onDragLeave={() => setDragOverFolder("")}
                      onDrop={(event) => {
                        void moveDraggedMessages(folder.path, event);
                      }}
                    >
                      <KindIcon />
                      {mailboxLabel(folder.path)}
                    </Link>
                    {folder.deletable ? (
                      <div className="sidebar-folder-menu-wrap">
                        <button
                          type="button"
                          className="sidebar-folder-menu-button"
                          aria-label={`Folder options for ${mailboxLabel(folder.path)}`}
                          onClick={() => setFolderMenuPath((current) => (current === folder.path ? "" : folder.path))}
                          disabled={deleteFolderLoading === folder.path || renameFolderLoading === folder.path}
                        >
                          ...
                        </button>
                        {folderMenuPath === folder.path ? (
                          <div className="sidebar-folder-menu">
                            <button
                              type="button"
                              onClick={() => void renameInboxFolder(folder)}
                              disabled={renameFolderLoading === folder.path}
                            >
                              {renameFolderLoading === folder.path ? "Renaming..." : "Rename"}
                            </button>
                            <button
                              type="button"
                              onClick={() => void deleteInboxFolder(folder)}
                              disabled={deleteFolderLoading === folder.path}
                            >
                              {deleteFolderLoading === folder.path ? "Deleting..." : "Delete"}
                            </button>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                  );
                })
              : null}
          </div>

          <button
            type="button"
            className="ky-nav-item archive-toggle"
            aria-expanded={archiveOpen}
            onClick={() => setArchiveOpen((open) => !open)}
          >
            <ArchiveIcon />
            Archive
            <ChevronIcon />
          </button>

          {archiveOpen ? (
            <div className="nav-group archive-group">
              {archiveFoldersLoading ? <span>Loading folders...</span> : null}
              {!archiveFoldersLoading && archiveFolders.length === 0 ? <span>No archive folders</span> : null}
              {!archiveFoldersLoading
                ? archiveFolders.map((folder) => (
                    <Link
                      key={folder.path}
                      to={`/read?mailbox=${encodeURIComponent(folder.path)}${boxQuery}`}
                      className={[
                        dragOverFolder === folder.path ? "drop-target-active" : "",
                        onReadPage && currentMailbox.toLowerCase() === folder.path.toLowerCase() ? "ky-nav-item sidebar-link-active" : "ky-nav-item"
                      ].filter(Boolean).join(" ")}
                      onDragOver={(event) => {
                        event.preventDefault();
                        setDragOverFolder(folder.path);
                      }}
                      onDragLeave={() => setDragOverFolder("")}
                      onDrop={(event) => {
                        void moveDraggedMessages(folder.path, event);
                      }}
                    >
                      <FolderIcon />
                      {mailboxLabel(folder.path)}
                    </Link>
                  ))
                : null}
            </div>
          ) : null}

          <Link
            to="/scheduled"
            className={location.pathname === "/scheduled" ? "ky-nav-item scheduled-heading sidebar-link-active" : "ky-nav-item scheduled-heading"}
          >
            <ClockIcon />
            Scheduled
          </Link>
          <Link to="/contacts" className={location.pathname === "/contacts" ? "ky-nav-item sidebar-link-active" : "ky-nav-item"}>
            <ContactsIcon />
            Contacts
          </Link>
        </nav>
        <div className="ky-sidebar-foot">
          <AppRail apps={suiteApps} />
          {auth.authenticated ? (
            <div className="ky-user">
              <div className="ky-user-copy">
                {(() => {
                  const label = accountDisplayName(auth, mailboxes);
                  return <p className="ky-user-name" title={label}>{label}</p>;
                })()}
                {isAdmin || profile !== "krotri" ? (
                  <p className="ky-user-role">{isAdmin ? "Administrator" : "Everyday account"}</p>
                ) : null}
              </div>
              <div className="ky-user-actions" onClickCapture={guardNavigation}>
                {accountActions("settings-menu-footer")}
              </div>
            </div>
          ) : null}
          <footer>
            <button type="button" className="ky-license-link" onClick={() => setLicenseOpen(true)}>
              &copy; {new Date().getFullYear()} &middot; MIT License
            </button>
          </footer>
        </div>
      </header>
      <main className="ky-content">
        {/* One boundary for every lazy page. The fallback is deliberately
            quiet: the chunks are same-origin and small, and a spinner that
            flashes for 30 ms is worse than nothing. */}
        <SessionMovedNotice />
        <AddressKeyNotice />
        {mailboxNotice && onReadPage ? (
          <p className="notice notice-warning" role="alert">
            {mailboxNotice}{" "}
            <button type="button" className="nav-link-button" onClick={() => setMailboxNotice("")}>Dismiss</button>
          </p>
        ) : null}
        <Suspense fallback={<p>Loading&hellip;</p>}>
        <Routes>
          <Route path="/" element={<Navigate to="/read" replace />} />
          <Route path="/compose" element={composeLinkRoute(location.search)} />
          <Route path="/password" element={protect(<LoginPage auth={auth} onAuthChanged={refreshAuth} mode="password" />)} />
              <Route path="/read" element={mailPage(<ReadPage key={JSON.stringify([auth.userId, selectedMailbox])} onOpenDraft={compose.openDraftInCompose} onCompose={compose.openComposeWindow} folders={mailboxFolders} calendarOrigin={meetingOrigin} chatOrigin={elementOrigin} />)} />
          {/* Retired settings paths. They redirect rather than 404: they appear
              in docs and bookmarks, and in service workers cached inside
              installed PWAs, which can send a notification tap here long after
              the deploy. Sub-paths redirect too. A target without its own ?tab=
              keeps the old query (Security's ?tab=, mail export's &export=),
              which Navigate would drop. */}
          {LEGACY_SETTINGS_PATHS.map((path) => {
            const target = legacySettingsRedirect(path, isAdmin, hosted) ?? "/read";
            return (
              <Route
                key={path}
                path={`${path}/*`}
                element={<Navigate to={target.includes("?") ? target : `${target}${location.search}`} replace />}
              />
            );
          })}
          {/* The Settings tabs, in visibleSettingsTabs order. */}
          <Route
            path="/settings/apps"
            element={protect(settingsPage(
              <AppsPage pwa={{ installed: pwaInstalled, canInstall: pwaInstallPrompt !== null, install: () => void installPwa() }} />
            ))}
          />
          <Route path="/settings/appearance" element={protect(settingsPage(<AppearancePanel />))} />
          {/* A bare /settings (old links, bookmarks) skips Account's password check. */}
          <Route path="/settings" element={<Navigate to={SETTINGS_LANDING} replace />} />
          <Route path="/settings/mail" element={protect(settingsPage(<MailPanel />))} />
          <Route path="/settings/status" element={hosted && !isAdmin ? <Navigate to="/settings/mail" replace /> : protect(settingsPage(<StatusPanel />))} />
          <Route path="/settings/automation" element={protect(settingsPage(<AutomationPanel />))} />
          <Route path="/settings/notifications" element={protect(settingsPage(<NotificationsPanel />))} />
          <Route
            path="/settings/account"
            element={protect(settingsPage(
              <ReauthGate what="your security settings">
                <SecurityPage />
              </ReauthGate>
            ))}
          />
          <Route path="/contacts" element={protect(<ContactsPage calendarOrigin={meetingOrigin} chatOrigin={elementOrigin} />)} />
          <Route path="/scheduled" element={mailPage(<ScheduledPage key={selectedMailbox} />)} />
          <Route path="/setup/encryption" element={protect(auth.keyring && keyring ? <KeyringRetryPage status={keyring} scope={auth.keyring} owed={Boolean(auth.encryptionSetup?.required)} onRefresh={refreshAuth} /> : <EncryptionSetupPage onRefresh={refreshAuth} />)} />
          {/* The admin panels. protect(..., true) redirects non-admins to
              /read; the server enforces every one of these regardless. */}
          <Route path="/admin/server" element={protect(settingsPage(<ServerPanel />), true)} />
          <Route path="/admin/diagnostics" element={protect(settingsPage(<DiagnosticsPanel />), true)} />
        </Routes>
        </Suspense>
        <footer className="ky-content-foot">
          <AppRail apps={suiteApps} />
          <button type="button" className="ky-license-link" onClick={() => setLicenseOpen(true)}>
            &copy; {new Date().getFullYear()} &middot; MIT License
          </button>
        </footer>
        <LegalFooter />
      </main>
      <dialog
        ref={licenseDialogRef}
        className="ky-about"
        aria-label={`About ${APP_NAME}`}
        onClose={() => setLicenseOpen(false)}
        onClick={(event) => {
          if (event.target === licenseDialogRef.current) {
            setLicenseOpen(false);
          }
        }}
      >
        <div className="ky-about-head">
          <div>
            <h2 className="ky-about-name">{APP_NAME} {appVersion ? <span className="ky-about-version">v{appVersion}</span> : null}</h2>
            <p className="ky-about-meta">{TECHNOLOGY_LINE}</p>
            <p className="ky-about-meta">&copy; {new Date().getFullYear()} &middot; Licensed under the MIT License</p>
          </div>
          <button type="button" className="ky-about-close" onClick={() => setLicenseOpen(false)}>
            Close
          </button>
        </div>
        <textarea className="ky-about-license" readOnly aria-label="MIT License" value={mitLicenseText} />
      </dialog>
      <ComposeWindow compose={compose} mailboxes={mailboxes} calendarOrigin={meetingOrigin} />
    </div>
    </MailboxContext.Provider>
    </AuthContext.Provider>
  );
}
