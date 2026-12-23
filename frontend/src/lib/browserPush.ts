import { HttpError, postJSON, sessionUserId } from "../api/client";

// Which account this browser's push subscription was stored for, and which one it was: a
// browser holds one subscription whoever is signed in, it outlives the session, and the
// browser can replace it by itself. "<account> <endpoint>".
const OWNER = "kypost-push-owner";
const path = "/api/notifications/subscriptions";

type Owner = "mine" | "others" | "unknown";

function owner(subscription: PushSubscription): Owner {
  try {
    const [user, endpoint] = (window.localStorage.getItem(OWNER) ?? "").split(" ");
    if (!user || endpoint !== subscription.endpoint) return "unknown";
    return user === sessionUserId() ? "mine" : "others";
  } catch {
    return "unknown";
  }
}

function forgetOwner() {
  try {
    window.localStorage.removeItem(OWNER);
  } catch {
    // Nothing kept, nothing to forget.
  }
}

/** Stores subscription for the signed-in account, under its present sign-in. */
export async function storePushSubscription(subscription: PushSubscription): Promise<void> {
  const user = sessionUserId();
  forgetOwner(); // so a failure below never leaves an earlier account recorded
  await postJSON(path, subscription.toJSON());
  try {
    window.localStorage.setItem(OWNER, `${user} ${subscription.endpoint}`);
  } catch {
    // Without it the next visit asks the server instead.
  }
}

/** Ends this browser's subscription here, which also ends it for whoever made it. */
export async function dropPushSubscription(subscription: PushSubscription): Promise<void> {
  if (!(await subscription.unsubscribe())) throw new Error("the browser kept its push subscription");
  forgetOwner();
}

// Whether the server has subscription for the signed-in account. It stores nothing new. An
// earlier version has no such route: undefined.
async function knownToServer(subscription: PushSubscription): Promise<boolean | undefined> {
  try {
    return (await postJSON<{ known?: boolean }>(`${path}/renew`, subscription.toJSON())).known;
  } catch (e) {
    if (e instanceof HttpError && e.status === 404) return undefined;
    throw e;
  }
}

/**
 * This browser's subscription if it is the signed-in account's, for a person who turns
 * notifications on. Any other is dropped, so the caller makes a new one: storing somebody
 * else's would send both accounts' mail here.
 */
export async function ownPushSubscription(push: PushManager): Promise<PushSubscription | null> {
  const subscription = await push.getSubscription();
  if (!subscription) return null;
  const whose = owner(subscription);
  if (whose === "mine" || (whose === "unknown" && (await knownToServer(subscription)))) return subscription;
  await dropPushSubscription(subscription);
  return null;
}

/**
 * Run at each visit. The server ends a subscription some time after its sign-in, so the
 * present one is stored with it. One that is not this account's is dropped: the person who
 * made it must not go on getting notifications on a browser somebody else now uses. When
 * neither this browser nor the server can say, nothing changes until the next visit.
 */
export async function renewPushSubscription(): Promise<void> {
  if (!("serviceWorker" in navigator)) return;
  const registration = await navigator.serviceWorker.getRegistration();
  const subscription = await registration?.pushManager?.getSubscription();
  if (!subscription) return;
  const whose = owner(subscription);
  const known = whose === "unknown" ? await knownToServer(subscription) : whose === "mine";
  if (known) await storePushSubscription(subscription);
  else if (known === false) await dropPushSubscription(subscription);
}
