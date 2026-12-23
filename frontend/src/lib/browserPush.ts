import { postJSON, sessionUserId } from "../api/client";

// The account this browser's push subscription was made for. A browser holds one
// subscription, whoever is signed in, and it outlives the session.
const OWNER = "kypost-push-owner";

function owner(): string {
  try {
    return window.localStorage.getItem(OWNER) ?? "";
  } catch {
    return "";
  }
}

/** Stores subscription for the signed-in account, under its present sign-in. */
export async function storePushSubscription(subscription: PushSubscription): Promise<void> {
  const user = sessionUserId();
  await postJSON("/api/notifications/subscriptions", subscription.toJSON());
  try {
    window.localStorage.setItem(OWNER, user);
  } catch {
    // Without it the next visit asks the server instead.
  }
}

/** Ends this browser's subscription here, which also ends it for whoever made it. */
export async function dropPushSubscription(subscription: PushSubscription): Promise<void> {
  await subscription.unsubscribe();
  try {
    window.localStorage.removeItem(OWNER);
  } catch {
    // Nothing kept, nothing to forget.
  }
}

/**
 * Run at each visit. The server ends a subscription some time after its sign-in, so the
 * present one is stored with it. One that is not this account's is dropped: the person who
 * made it must not go on getting notifications on a browser somebody else now uses.
 */
export async function renewPushSubscription(): Promise<void> {
  if (!("serviceWorker" in navigator)) return;
  const registration = await navigator.serviceWorker.getRegistration();
  const subscription = await registration?.pushManager?.getSubscription();
  if (!subscription) return;
  if (owner() === sessionUserId()) {
    await storePushSubscription(subscription);
    return;
  }
  const { known } = await postJSON<{ known?: boolean }>("/api/notifications/subscriptions", { ...subscription.toJSON(), refresh: true });
  if (known) await storePushSubscription(subscription);
  else if (known === false) await dropPushSubscription(subscription);
}
