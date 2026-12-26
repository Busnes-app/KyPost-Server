import { useEffect, useRef, useState } from "react";
import { HttpError, SessionExpiredError, toErrorMessage } from "../../api/client";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";
import { KeyringError } from "../../ky-ui/keyring.js";
import { readBookOnly } from "../../lib/contactBook";
import { downloadBook } from "../../lib/contactFiles";
import { holdReload } from "../../lib/reloadHold";
import { dropExportKey, EXPORT_PAGE, hasPresentExportKey, signInFailure, startHostedSignIn, type KeyringScope } from "../../lib/hostedKeyring";

/** How long the page stays after a download, so the browser can take the file. */
const FILE_MS = 10_000;

/** Download of the member's own address book in an export-only session. Changes nothing on the server. ready: the page looked for the key (bringUpExportKey). */
export function ContactsExport({ scope, ready }: { scope: KeyringScope; ready: boolean }) {
  const [locked, setLocked] = useState<"" | "no-key" | "other-key">("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const letGo = useRef<(() => void) | null>(null);
  useEffect(() => () => letGo.current?.(), []);

  async function download(format: "vcard" | "csv") {
    setBusy(true); setError(""); setNotice(""); setLocked("");
    letGo.current?.();
    const release = letGo.current = holdReload();
    try {
      const book = await readBookOnly();
      if (!book) return setLocked("no-key");
      if (!book.rows.length) return setNotice("Your address book is empty.");
      let missing = 0;
      await downloadBook(book.rows, format, book.groups, async row => {
        const photo = await book.photo(row);
        if (!photo) missing++;
        return photo;
      });
      const count = book.rows.length;
      setNotice(`${count} ${count === 1 ? "contact" : "contacts"} saved to your browser's downloads.`
        + (missing ? ` ${missing} ${missing === 1 ? "photo" : "photos"} could not be read and ${missing === 1 ? "is" : "are"} not in the file.` : ""));
    } catch (e: unknown) {
      if (e instanceof KeyringError) setLocked(hasPresentExportKey() ? "other-key" : "no-key");
      else if (e instanceof SessionExpiredError || e instanceof HttpError && (e.status === 401 || e.status === 403)) {
        dropExportKey();
        setError("Your access has ended. No file was saved. If you can sign in again, download your contacts then.");
      }
      else setError(toErrorMessage(e, "Your contacts could not be downloaded. Try again."));
    } finally {
      setBusy(false);
      window.setTimeout(release, FILE_MS);
    }
  }

  async function unlock() {
    setError("");
    try {
      await startHostedSignIn(EXPORT_PAGE, scope.issuer);
    } catch (e: unknown) {
      setError(signInFailure(e));
    }
  }

  return <div className="config-section">
    <h3>Export contacts</h3>
    {error && <p className="notice notice-error" role="alert">{error}</p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    <p>Download your address book. vCard keeps everything, photos and groups included. CSV opens in a spreadsheet and leaves out photos, addresses and keys.</p>
    <p className="notice notice-warning">The file is not encrypted. Anyone who opens it can read your contacts, so store it somewhere safe.</p>
    <div className="actions">
      <button type="button" className="button" disabled={!ready || busy} onClick={() => void download("vcard")}>Download contacts (vCard)</button>
      <button type="button" className="button secondary" disabled={!ready || busy} onClick={() => void download("csv")}>Download contacts (CSV)</button>
    </div>
    {locked === "other-key" && <p role="status">Your {ACCOUNT_NAME} account's present key doesn't open your address book. It was probably encrypted with an earlier key, so unlocking again won't help. A browser in which you used {APP_NAME} before may still have that key, so try this page there.</p>}
    {locked === "no-key" && <>
      <p role="status">Your contacts are encrypted, and this browser doesn't have the key that opens them. Unlock them with your {ACCOUNT_NAME} account, then download them again.</p>
      <button type="button" className="button secondary" onClick={() => void unlock()}>Unlock with {ACCOUNT_NAME} Account</button>
    </>}
  </div>;
}
