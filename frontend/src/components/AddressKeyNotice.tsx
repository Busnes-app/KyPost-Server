import { useEffect, useSyncExternalStore } from "react";
import { MASKED } from "../brand";
import { addressKeyState, checkAddressKeys, dismissChangedAddressKeys, subscribeAddressKeys } from "../lib/addressKeyPublisher";
import { subscribePGPSession } from "../lib/pgpSession";

/** After an unlock the mailbox comes first. */
const START_AFTER_MS = 5000;

/**
 * Has the keys of the account's hidden addresses compared with what senders are given, some
 * seconds after each unlock, and says so when one was not this account's.
 */
export function AddressKeyNotice() {
  const { changed } = useSyncExternalStore(subscribeAddressKeys, addressKeyState);
  useEffect(() => {
    let timer: number | undefined;
    const stop = subscribePGPSession(({ unlocked, bootstrap }) => {
      window.clearTimeout(timer);
      if (unlocked && bootstrap?.keyring?.addressSecret) timer = window.setTimeout(() => void checkAddressKeys(), START_AFTER_MS);
    });
    return () => {
      window.clearTimeout(timer);
      stop();
    };
  }, []);
  if (changed.length === 0) return null;
  const all = changed.every((c) => c.restored);
  return (
    <p className="notice notice-error" role="alert">
      People who wrote to {changed.map((c) => c.address).join(", ")} were given an encryption key that is not yours. {all
        ? "Your own key is back in place now."
        : "Your own key could not be put back yet; this is tried again."}{" "}
      Mail sent to {changed.length > 1 ? `these ${MASKED.many}` : `this ${MASKED.one}`} until now may be unreadable to you, and readable to someone else. If you don&apos;t know why, tell whoever runs your mail.{" "}
      <button type="button" className="nav-link-button" onClick={dismissChangedAddressKeys}>Dismiss</button>
    </p>
  );
}
