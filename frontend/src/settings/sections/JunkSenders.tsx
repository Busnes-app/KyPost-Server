import { useEffect, useState } from "react";
import { HttpError, deleteJSON, getJSON } from "../../api/client";
import { mailUserHeaders } from "../../api/mailBlocks";
import { visible } from "../../lib/visibleText";

type List = { senders: { id: string; sender: string }[] };
const path = "/api/mail/junk-senders";

export function JunkSenders({ userId }: { userId: string }) {
  const [list, setList] = useState<List>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    void getJSON<List>(path, mailUserHeaders(userId)).then((data) => {
      if (live && Array.isArray(data?.senders)) setList(data);
    }, (e) => { if (live && !(e instanceof HttpError && e.status === 404)) setError("Your Junk list could not be loaded."); });
    return () => { live = false; };
  }, [userId]);
  async function remove(id: string) {
    setBusy(true);
    setError("");
    try { setList(await deleteJSON<List>(path, { id }, mailUserHeaders(userId))); }
    catch { setError("The sender could not be removed. Please try again."); }
    finally { setBusy(false); }
  }
  if (!list && !error) return null;
  return <section className="config-section" aria-label="Junk senders">
    <h3>Junk senders</h3>
    <p>Mail from these authenticated addresses goes to Junk in your personal mailboxes. Removing an address leaves existing mail in place.</p>
    {error && <p role="alert">{error}</p>}
    {list && <p>{list.senders.length} of 500 addresses</p>}
    {list?.senders.map(({ id, sender }) => <div key={id} className="config-actions">
      <bdi>{visible(sender)}</bdi>
      <button type="button" disabled={busy} onClick={() => void remove(id)}>Remove from Junk list</button>
    </div>)}
  </section>;
}
