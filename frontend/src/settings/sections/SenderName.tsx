import { useEffect, useState } from "react";
import { toErrorMessage } from "../../api/client";
import { getSenderName, MAX_SENDER_NAME, putSenderName, type SenderName as SenderNameView } from "../../api/senderName";
import { ACCOUNT_NAME, MASKED } from "../../brand";
import { useAuth } from "../../auth";

type Choice = "identity" | "custom" | "none";

function choiceOf(view: SenderNameView): Choice {
  return view.name === null ? "identity" : view.name === "" ? "none" : "custom";
}

/**
 * The name recipients see beside your own address: the one from your
 * sign-in, one you choose, or none. Masked, plus and shared addresses never
 * carry it.
 */
export function SenderName() {
  const [view, setView] = useState<SenderNameView | null>(null);
  const [choice, setChoice] = useState<Choice>("identity");
  const [custom, setCustom] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const ssoSession = useAuth().ssoSession === true;
  const [password, setPassword] = useState("");

  function load(next: SenderNameView) {
    setView(next);
    setChoice(choiceOf(next));
    setCustom(next.name ?? "");
  }

  useEffect(() => {
    let live = true;
    getSenderName()
      .then((loaded) => { if (live) load(loaded); })
      .catch((error: unknown) => { if (live) setMessage(`Could not load your sender name: ${toErrorMessage(error, "unknown error")}`); });
    return () => { live = false; };
  }, []);

  if (!view) {
    return <div className="config-card"><h3>Sender name</h3><p className="config-muted" role="status">{message || "Loading…"}</p></div>;
  }

  async function save() {
    const name = choice === "identity" ? null : choice === "none" ? "" : custom;
    if (choice === "custom" && !custom.trim()) {
      setMessage("Enter a name, or choose another option.");
      return;
    }
    setBusy(true);
    setMessage("");
    const accountPassword = password;
    setPassword("");
    try {
      load(await putSenderName(name, { ssoSession, accountPassword }));
      setMessage("Sender name saved.");
    } catch (error: unknown) {
      setMessage(`Could not save your sender name: ${toErrorMessage(error, "unknown error")}`);
    } finally {
      setBusy(false);
    }
  }

  const identityLabel = view.identityName ? `Your ${ACCOUNT_NAME} name: ${view.identityName}` : `Your ${ACCOUNT_NAME} name (none yet)`;
  return (
    <div className="config-card sender-name-settings">
      <h3>Sender name</h3>
      <p className="config-muted">
        The name people see beside {view.address ? <strong>{view.address}</strong> : "your own address"} when you write to them. {MASKED.kind},
        plus and shared addresses never show it. Encrypted mail carries it only inside the encryption.
      </p>
      {view.nameRefused ? <p className="notice notice-warning" role="note">“{view.name}” can't be used as a sender name, so your mail shows only your address. Choose another one.</p> : null}
      <div role="radiogroup" aria-label="Sender name">
        <label className="config-checkbox"><input type="radio" name="kypost-sender-name" checked={choice === "identity"} onChange={() => setChoice("identity")} /><span>{identityLabel}</span></label>
        <label className="config-checkbox"><input type="radio" name="kypost-sender-name" checked={choice === "none"} onChange={() => setChoice("none")} /><span>No name, the address only</span></label>
        <label className="config-checkbox"><input type="radio" name="kypost-sender-name" checked={choice === "custom"} onChange={() => setChoice("custom")} /><span>A name of your own</span></label>
        {choice === "custom" ? (
          <label>
            Name
            <input type="text" value={custom} maxLength={MAX_SENDER_NAME} autoComplete="name" onChange={(event) => setCustom(event.target.value)} />
          </label>
        ) : null}
      </div>
      {ssoSession ? <p className="config-muted">You will confirm with {ACCOUNT_NAME}.</p> : <label>Account password<input type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} /></label>}
      <div className="config-actions">
        <button type="button" className="btn-primary" onClick={() => void save()} disabled={busy || (!ssoSession && !password)}>
          {busy ? "Saving..." : "Save sender name"}
        </button>
      </div>
      <p className="config-muted" role="status">{message}</p>
    </div>
  );
}
