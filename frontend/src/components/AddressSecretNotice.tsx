import { useEffect, useState } from "react";
import { useAuth } from "../auth";
import { toErrorMessage } from "../api/client";
import { addHostedAddressSecret } from "../lib/hostedKeyring";
import { loadPGPSession, pgpSessionState, subscribePGPSession } from "../lib/pgpSession";

/**
 * For a hosted account whose keys were made before each hidden address got its own. Mail works
 * without this, so it only offers the step: the keys grow, and every paired phone needs a new
 * code afterwards, which nobody should run into unasked.
 */
export function AddressSecretNotice() {
  const scope = useAuth().keyring;
  const [session, setSession] = useState(pgpSessionState);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  useEffect(() => subscribePGPSession(setSession), []);

  const boot = session.bootstrap;
  if (done) return <p className="notice" role="status">Your account is prepared. Open the Devices page to give each paired phone a new code.</p>;
  if (!scope || !boot?.publicKeyV6 || boot.keyring?.addressSecret) return null;

  const prepare = async () => {
    setBusy(true);
    setError("");
    try {
      await addHostedAddressSecret(scope);
      setDone(true);
    } catch (e) {
      setError(toErrorMessage(e, "Your account could not be prepared. Try again."));
      // Another tab may have done it: read what is stored now.
      await loadPGPSession().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  };
  return <div className="notice" role="note">
    <p>Your account can be prepared for encrypted mail to your private addresses. Your mail keeps working if you wait. Afterwards each paired phone needs a new code from the Devices page before it can send again.</p>
    {error && <p role="alert">{error}</p>}
    <button type="button" className="btn" disabled={busy} onClick={() => void prepare()}>{busy ? "Preparing…" : "Prepare my account"}</button>
  </div>;
}
