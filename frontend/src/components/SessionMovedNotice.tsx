import { useSyncExternalStore } from "react";
import { sessionMovedNow, subscribeSessionMoved } from "../api/client";

/**
 * Says this tab's sign-in now belongs to another account (another tab signed
 * this browser in as someone else). The tab keeps what it shows, so text can
 * be copied, but sends, saves and loads nothing more; Reload starts it afresh
 * as the account now signed in. It never signs that account out.
 */
export function SessionMovedNotice() {
  const moved = useSyncExternalStore(subscribeSessionMoved, sessionMovedNow);
  if (!moved) return null;
  return (
    <p className="notice notice-error" role="alert">
      This tab is now signed in as a different account, so nothing more is sent or saved from it. Copy anything you need, then reload to continue as that account.{" "}
      <button type="button" className="nav-link-button" onClick={() => window.location.reload()}>Reload</button>
    </p>
  );
}
