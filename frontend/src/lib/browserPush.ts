import { deleteJSON, getJSON, postJSON, sessionUserId } from "../api/client";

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

// Stores subscription for the signed-in account, under its present sign-in.
async function store(subscription: PushSubscription): Promise<void> {
  const user = sessionUserId();
  if (owner(subscription) !== "mine") forgetOwner(); // so a failure below never leaves an earlier account recorded
  await postJSON(path, subscription.toJSON());
  try {
    window.localStorage.setItem(OWNER, `${user} ${subscription.endpoint}`);
  } catch {
    // Without it the next visit makes a new one.
  }
}

/** Ends this browser's subscription here, which also ends it for every account that stored it. */
export async function dropPushSubscription(subscription: PushSubscription): Promise<void> {
  if (!(await subscription.unsubscribe())) throw new Error("the browser kept its push subscription");
  forgetOwner();
}

function base64URLToUint8Array(base64URL: string): Uint8Array<ArrayBuffer> {
  const normalized = base64URL.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  return Uint8Array.from(window.atob(padded), (c) => c.charCodeAt(0));
}

// A new subscription, stored for the signed-in account. One the server didn't take is ended.
async function subscribe(push: PushManager): Promise<void> {
  const { publicKey } = await getJSON<{ publicKey: string }>("/api/notifications/vapid-public-key");
  const subscription = await push.subscribe({ userVisibleOnly: true, applicationServerKey: base64URLToUint8Array(publicKey) });
  try {
    await store(subscription);
  } catch (e) {
    await dropPushSubscription(subscription).catch(() => {});
    throw e;
  }
}

// Two tabs opened together would otherwise replace each other's.
const oneTabAtATime = <T>(work: () => Promise<T>): Promise<T> =>
  navigator.locks ? navigator.locks.request("kypost-push", work) as Promise<T> : work();

let visit: Promise<void> = Promise.resolve();

async function currentPush(): Promise<PushManager | undefined> {
  if (!("serviceWorker" in navigator)) return undefined;
  return (await navigator.serviceWorker.getRegistration())?.pushManager;
}

/** For a person who turns notifications on: keeps only a subscription recorded as theirs. */
export function enablePushSubscription(push: PushManager): Promise<void> {
  return oneTabAtATime(async () => {
    const subscription = await push.getSubscription();
    if (subscription && owner(subscription) === "mine") return store(subscription);
    if (subscription) await dropPushSubscription(subscription);
    await subscribe(push);
  });
}

/**
 * Run at each visit. The server ends a subscription some time after its sign-in, so the
 * present one is stored with it. One recorded for another account is dropped: the person who
 * made it must not go on getting notifications on a browser somebody else now uses. One
 * without a record may be stored for several accounts, whatever the server says about this
 * one. It is dropped too, and replaced if this account had notifications on here.
 */
export function renewPushSubscription(): Promise<void> {
  visit = oneTabAtATime(async () => {
    const push = await currentPush();
    const subscription = await push?.getSubscription();
    if (!push || !subscription) return;
    const whose = owner(subscription);
    if (whose === "mine") return store(subscription);
    const wasOn = whose === "unknown" && (await deleteJSON<{ removed: boolean }>(path, { endpoint: subscription.endpoint })).removed;
    await dropPushSubscription(subscription);
    if (wasOn && Notification.permission === "granted") await subscribe(push);
  });
  return visit;
}

/** Whether the signed-in account gets notifications in this browser, once this visit's renewal is done. */
export async function pushIsOn(): Promise<boolean> {
  await visit.catch(() => {});
  const subscription = await (await currentPush())?.getSubscription();
  return Boolean(subscription && owner(subscription) === "mine");
}
