import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { useAuth } from "../../auth";
import { credentialFields, deriveCredential } from "../../api/auth";
import { apiURL, deleteJSON, getJSON, getStream, HttpError, postJSON, toErrorMessage } from "../../api/client";
import { withSSOStepUp } from "../../api/stepup";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";
import { PgpUnlockDialog } from "../../components/PgpUnlockDialog";
import { dropExportKey, EXPORT_PAGE, hasPresentExportKey, openExportRing, signInFailure, startHostedSignIn } from "../../lib/hostedKeyring";
import { openRing } from "../../lib/pgpClient";
import type { ParsedKeyring } from "../../lib/pgpKeyring";
import { loadPGPSession } from "../../lib/pgpSession";
import { loadProgress, onSignOutElsewhere, storeProgress, type Progress } from "../../lib/exportProgress";
import { exportSigners } from "../../lib/exportSigners";
import { FILE_BYTES, opener, runReadableExport, STOP_AND_SAVE, WHY, type KeptMessage } from "../../lib/readableExport";
import type { Kept } from "../../lib/readableMail";
import { holdReload, reloadPage } from "../../lib/reloadHold";

type Mailbox = { id: string; kind?: string; addresses: { address: string }[] };
type Format = "readable" | "mbox" | "eml-zip";
/** A readable copy under way or ended. */
type Run = { messages: number; total: number; files: number; waiting: "" | "organization" | "server"; kept: Progress["kept"]; end?: string; failed?: boolean; inMailbox?: number; folder?: string };
/** Kept messages named on the page; the text file in each zip names all of them. */
const SHOWN = 200;
/** How long after its end a run keeps the page from reloading, so the browser can take the last file. */
const LAST_FILE_MS = 30_000;

// The only URL the server mints; anything else is not followed.
const exportURL = /^\/api\/export\/[0-9a-f]{64}$/;

// A refused download comes back here as ?export=<code>.
const refusals: Record<string, string> = {
  expired: "That download link expired or was already used. Start the export again.",
  busy: "Another export is still running. Retry in a moment.",
  proxy: `The mbox download was refused: the reverse proxy in front of ${APP_NAME} uses HTTP/1.0, where a cut-off download looks complete. Ask your administrator to set proxy_http_version 1.1 (nginx), or choose the EML zip format.`,
  unavailable: "The export could not start: the mailbox or folder is no longer available. Start the export again.",
};

/** Self-service download of the user's own native mailbox. ready: an export-only page has looked for the member's key. */
export function MailExport({ ready = true }: { ready?: boolean }) {
  const auth = useAuth();
  const ssoSession = auth.ssoSession === true;
  const userId = auth.userId ?? "";
  const [params] = useSearchParams();
  const refusal = params.get("export") ?? "";
  const retry = params.get("retry") ?? "";
  const retryURL = refusal === "busy" && /^[0-9a-f]{64}$/.test(retry) ? `/api/export/${retry}` : "";
  const [mailboxes, setMailboxes] = useState<Mailbox[] | null>(null);
  const [mailbox, setMailbox] = useState("");
  const [folders, setFolders] = useState<string[]>([]);
  const [folder, setFolder] = useState("");
  const [format, setFormat] = useState<Format>("readable");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [earlier, setEarlier] = useState<Progress | null>(null);
  const [run, setRun] = useState<Run | null>(null);
  const [kept, setKept] = useState<KeptMessage[]>([]);
  const [locked, setLocked] = useState<"" | "no-key" | "other-key">("");
  // What to do once the key is unlocked, and the dialog that asks for it.
  const [unlock, setUnlock] = useState<(() => void) | null>(null);
  const running = useRef<AbortController | null>(null);
  const letReload = useRef<(() => void) | null>(null);
  const lastFile = useRef<{ file: Blob; name: string } | null>(null);
  const active = run !== null && run.end === undefined;

  // Leaving the page ends the run, and nothing readable is saved after a sign-out.
  useEffect(() => () => { running.current?.abort(); letReload.current?.(); }, []);
  useEffect(() => onSignOutElsewhere(() => running.current?.abort()), []);
  useEffect(() => {
    if (!active) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [active]);

  useEffect(() => {
    let live = true;
    getJSON<{ mailboxes: Mailbox[] }>("/api/mailboxes")
      .then(r => {
        if (!live) return;
        // Only its owner exports a mailbox; one shared with this person is somebody else's.
        const mine = r.mailboxes.filter(m => m.kind !== "shared");
        const unfinished = mine.find(m => { const p = loadProgress(userId, m.id); return p && !p.done; });
        setMailboxes(mine);
        setMailbox((unfinished ?? mine[0])?.id ?? "");
      })
      .catch((e: unknown) => { if (live) { setMailboxes([]); setError(toErrorMessage(e, "Could not read your mailboxes.")); } });
    return () => { live = false; };
  }, [userId]);

  useEffect(() => {
    if (!mailbox) return;
    let live = true;
    setEarlier(loadProgress(userId, mailbox));
    setFolders([]);
    setFolder("");
    getJSON<{ folders: string[] }>("/api/export/folders", { "X-KyPost-Mailbox": mailbox })
      .then(r => { if (live) setFolders(r.folders); })
      .catch((e: unknown) => { if (live) setError(toErrorMessage(e, "Could not read your folders.")); });
    return () => { live = false; };
  }, [userId, mailbox]);

  function saveFile(file: Blob, name: string) {
    lastFile.current = { file, name };
    const link = document.createElement("a");
    link.href = URL.createObjectURL(file);
    link.download = name;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  }

  /** The ring to read mail with: null when the person has none, undefined when they must do something first. */
  async function mailRing(): Promise<ParsedKeyring | null | undefined> {
    const { bootstrap, unlocked, error: failure } = await loadPGPSession();
    if (!bootstrap) throw new Error(failure || "Could not read your encryption key. Try again.");
    if (!bootstrap.hasIdentity) return null;
    if (bootstrap.protection !== "client") throw new Error("Your encryption key isn't in this browser yet. Move it here under Settings → Security → Mail keys, or choose a copy exactly as stored.");
    if (unlocked) return openRing();
    return undefined;
  }

  async function startReadable(from: Progress | null) {
    setBusy(true); setError(""); setNotice(""); setLocked("");
    try {
      let ring = auth.exportOnly ? null : await mailRing();
      if (ring === undefined) {
        setUnlock(() => () => void startReadable(from));
        return;
      }
      const accountPassword = password;
      setPassword("");
      const credential = ssoSession ? {} : credentialFields(await deriveCredential("", accountPassword));
      const only = from ? from.only : folder;
      const at = from ?? { mailbox, only, after: 0, files: 0, messages: 0, kept: {} };
      const answer = await withSSOStepUp(headers => postJSON<{ url: string; messages: number; wrappedKey?: string }>("/api/export", { mailbox: at.mailbox, folder: only, format: "messages", ...credential }, headers));
      if (!exportURL.test(answer.url) || !Number.isSafeInteger(answer.messages)) throw new Error("The server answered with an unexpected download link.");
      if (auth.exportOnly && answer.wrappedKey) {
        ring = auth.keyring ? await openExportRing(auth.keyring, answer.wrappedKey) : null;
        if (!ring) return setLocked(hasPresentExportKey() ? "other-key" : "no-key");
      }
      await read(answer.url, answer.messages, at, ring);
    } catch (e: unknown) {
      if (auth.exportOnly && e instanceof HttpError && (e.body as { code?: unknown } | null)?.code === "org_not_active") dropExportKey();
      setError(toErrorMessage(e, "Export failed."));
    } finally {
      setBusy(false);
    }
  }

  /** The export's answers go past the API client's 401, so an export-only page hears here that access ended. */
  async function getPart(path: string, signal?: AbortSignal) {
    const answer = await getStream(path, signal);
    if (auth.exportOnly && answer.status === 401) reloadPage();
    if (auth.exportOnly && answer.status === 403) dropExportKey();
    return answer;
  }

  async function read(url: string, total: number, from: Progress, ring: ParsedKeyring | null) {
    const control = running.current = new AbortController();
    // The settings page reloads some minutes after its password, and any request does when the session ends.
    letReload.current?.();
    const release = letReload.current = holdReload();
    // Phones stop a page whose screen goes dark.
    const awake = await navigator.wakeLock?.request("screen").catch(() => null);
    setKept([]);
    setEarlier(null);
    lastFile.current = null;
    let now: Run = { messages: from.messages, total, files: from.files, waiting: "", kept: from.kept, folder: from.only };
    const mine = (mailboxes ?? []).flatMap(m => m.addresses.map(a => a.address));
    setRun(now);
    let shown = 0;
    try {
      const result = await runReadableExport({
        url, from, open: ring && opener(ring, exportSigners(ring.keys.map(k => k.armored), mine, auth.exportOnly === true)), fileBytes: FILE_BYTES(), get: getPart, save: saveFile, signal: control.signal,
        saved: p => {
          storeProgress(userId, from.mailbox, p);
          now = { ...now, files: p.files, kept: p.kept };
          setRun(now);
        },
        progress: (messages, waiting) => {
          now = { ...now, messages, waiting };
          if (Date.now() - shown < 300 && !waiting) return;
          shown = Date.now();
          setRun(now);
        },
        kept: m => setKept(list => list.length < SHOWN ? [...list, m] : list),
      });
      if (control.signal.aborted && control.signal.reason !== STOP_AND_SAVE) return;
      const stored = loadProgress(userId, from.mailbox);
      if (result.why === "done" && stored) storeProgress(userId, from.mailbox, { ...stored, done: { inMailbox: result.inMailbox } });
      // The mark stays, should access come back, but this answer offers nothing to go on with.
      else if (result.why !== "closed") setEarlier(stored);
      setRun({
        ...now, waiting: "", failed: result.why === "failed", inMailbox: result.why === "done" ? result.inMailbox : undefined,
        end: result.why === "done" ? "Your copy is complete."
          : result.why === "ended" ? "Your sign-in or its confirmation ran out, so this copy is not complete yet. What was read is saved in a file marked to-be-continued. Sign in again if you are asked to, come back here and choose Continue."
          : result.why === "closed" ? "Your access has ended, so this copy is not complete and nothing can be added to it. What was read is saved in a file marked incomplete, with a list of what is missing."
          : result.why === "failed" ? `The export stopped: ${result.message}` : "Stopped. What was read is saved.",
      });
    } finally {
      window.setTimeout(release, LAST_FILE_MS);
      // The confirmation was for this run. One that can't be ended here ends within the hour.
      void deleteJSON(url).catch(() => {});
      void awake?.release().catch(() => {});
      if (running.current === control) running.current = null;
    }
  }

  async function signInForKey() {
    try {
      if (auth.keyring) await startHostedSignIn(EXPORT_PAGE, auth.keyring.issuer);
    } catch (e: unknown) {
      setError(signInFailure(e));
    }
  }

  async function start() {
    if (format === "readable") return startReadable(null);
    setBusy(true); setError(""); setNotice("");
    const accountPassword = password;
    setPassword("");
    try {
      const credential = ssoSession ? {} : credentialFields(await deriveCredential("", accountPassword));
      const body = { mailbox, folder, format, ...credential };
      const { url, messages } = await withSSOStepUp(headers => postJSON<{ url: string; messages: number }>("/api/export", body, headers));
      if (!exportURL.test(url) || !Number.isSafeInteger(messages) || messages < 0) throw new Error("The server answered with an unexpected download link.");
      setNotice(`Starting download of ${messages} ${messages === 1 ? "message" : "messages"}…`);
      window.location.assign(apiURL(url));
    } catch (e: unknown) {
      setError(toErrorMessage(e, "Export failed."));
    } finally {
      setBusy(false);
    }
  }

  if (mailboxes === null) return <div className="config-section"><h3>Export mail</h3><p>Loading…</p></div>;
  return <div className="config-section">
    <h3>Export mail</h3>
    {error && <p className="notice notice-error" role="alert">{error}</p>}
    {refusal && !notice && <p className="notice notice-error" role="alert">
      {refusals[refusal] ?? refusals.unavailable}
      {retryURL && <> <button className="button secondary" onClick={() => window.location.assign(apiURL(retryURL))}>Retry</button></>}
    </p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {mailboxes.length === 0 ? <p>Export is available for mailboxes {APP_NAME} hosts. If your mail is with another provider, use that provider's export.</p> : <>
      <p>Download a copy of your mail, to keep or to move to another mail app. Flags and labels are not included.</p>
      <p className="notice notice-warning">{format === "readable"
        ? "A readable copy is not encrypted. It is saved to your browser's downloads, and anyone who opens it there can read your mail. Store it somewhere safe and delete copies you no longer need."
        : "The file holds your private mail. Store it somewhere safe and delete copies you no longer need."}</p>
      {run && <ReadableRun run={run} kept={kept} onStop={() => running.current?.abort(STOP_AND_SAVE)} onSaveAgain={lastFile.current ? () => saveFile(lastFile.current!.file, lastFile.current!.name) : undefined} />}
      {locked === "other-key" && <p role="status">Your {ACCOUNT_NAME} account's present key doesn't open your mail. It was probably encrypted with an earlier key, so unlocking again won't help. A browser in which you used {APP_NAME} before may still have that key, so try this page there. A copy exactly as stored needs no key.</p>}
      {locked === "no-key" && <>
        <p role="status">Your mail is encrypted, and this browser doesn't have the key that opens it. Unlock it with your {ACCOUNT_NAME} account, then start the export again. A copy exactly as stored needs no key.</p>
        <button type="button" className="button secondary" onClick={() => void signInForKey()}>Unlock with {ACCOUNT_NAME} Account</button>
      </>}
      {earlier?.done && !active && <div className="config-card">
        <p>Your last readable copy is complete: {count(earlier.messages, "message")} in {count(earlier.files, "file")}. The {earlier.only ? "folder" : "mailbox"} held {count(earlier.done.inMailbox, "message")} when it ended.{Object.keys(earlier.kept).length > 0 && " Messages that could not be opened are listed in messages-still-encrypted.txt in each file."}</p>
        <button type="button" className="button secondary" onClick={() => { storeProgress(userId, mailbox, null); setEarlier(null); }}>OK</button>
      </div>}
      {earlier && !earlier.done && !active && <div className="config-card">
        <p>An earlier readable copy is not complete: {count(earlier.messages, "message")} in {count(earlier.files, "file")} so far. Continue goes on after them.</p>
        {!ssoSession && <p>Enter your account password below first.</p>}
        <div className="actions">
          <button type="button" className="button" disabled={busy || !ready || (!ssoSession && !password)} onClick={() => void startReadable(earlier)}>Continue</button>
          <button type="button" className="button secondary" disabled={busy} onClick={() => { storeProgress(userId, mailbox, null); setEarlier(null); }}>Forget it</button>
        </div>
      </div>}
      <fieldset className="config-card config-grid" disabled={busy}>
        <legend>What to export</legend>
        {mailboxes.length > 1 && <label>Mailbox
          <select aria-label="Mailbox" value={mailbox} onChange={e => setMailbox(e.target.value)}>
            {mailboxes.map(m => <option key={m.id} value={m.id}>{m.addresses[0]?.address ?? m.id}</option>)}
          </select>
        </label>}
        <label>Folder
          <select aria-label="Folder" value={folder} onChange={e => setFolder(e.target.value)}>
            <option value="">All folders</option>
            {folders.map(f => <option key={f} value={f}>{f}</option>)}
          </select>
        </label>
        <label className="config-checkbox"><input type="radio" name="export-format" checked={format === "readable"} onChange={() => setFormat("readable")} /><span>Readable copy: your browser opens encrypted messages and saves zip files with an mbox for each folder (Thunderbird and most mail apps)</span></label>
        <label className="config-checkbox"><input type="radio" name="export-format" checked={format === "mbox"} onChange={() => setFormat("mbox")} /><span>Exactly as stored, one mbox file. Encrypted messages stay encrypted: you need your own key to read them</span></label>
        <label className="config-checkbox"><input type="radio" name="export-format" checked={format === "eml-zip"} onChange={() => setFormat("eml-zip")} /><span>Exactly as stored, a zip of .eml files, one per message. Encrypted messages stay encrypted</span></label>
        {format === "readable" && <p>A large mailbox comes in several files. If your browser asks whether this page may save more than one file, allow it. Keep this page open until the copy is complete.</p>}
        {ssoSession ? <p>You will confirm with {ACCOUNT_NAME}.</p> : <label>Account password<input type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} /></label>}
        <button className="button" disabled={!mailbox || !ready || (!ssoSession && !password)} onClick={() => void start()}>Export mail</button>
      </fieldset>
      {unlock && <PgpUnlockDialog
        open
        reason="to read your encrypted messages for the export"
        onUnlocked={() => { setUnlock(null); unlock(); }}
        onCancel={() => setUnlock(null)}
      />}
    </>}
  </div>;
}

const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

function ReadableRun({ run, kept, onStop, onSaveAgain }: { run: Run; kept: KeptMessage[]; onStop: () => void; onSaveAgain?: () => void }) {
  const reasons = Object.entries(run.kept) as [Kept, number][];
  const closed = reasons.reduce((n, [, m]) => n + m, 0);
  return <div className="config-card">
    <p className={run.failed ? "notice notice-error" : "notice"} role={run.failed ? "alert" : "status"}>{
      run.end ?? (run.waiting === "organization" ? "Another member of your plan is exporting or importing. This export goes on by itself when it is its turn."
        : run.waiting ? "Another export is running. This one goes on by itself when it is its turn." : "Reading and opening your mail…")
    }</p>
    <p>{count(run.messages, "message")}{run.end ? "" : ` of about ${run.total}`}, {count(run.files, "file")} saved to your browser's downloads.</p>
    {run.inMailbox !== undefined && <>
      <ul>
        <li>In the {run.folder ? "folder" : "mailbox"} now: {run.inMailbox}</li>
        <li>Written to the files: {run.messages}</li>
        <li>Not opened: {closed}</li>
      </ul>
      {run.inMailbox !== run.messages && <p>The numbers differ because messages were {run.folder ? "moved to or from this folder, deleted or replaced" : "deleted or replaced"} since this copy began. Make a new copy if you need it to be exact.</p>}
    </>}
    {run.end !== undefined && closed > 0 && <>
      <p>{closed === 1 ? "1 message could not be opened. It is" : `${closed} messages could not be opened. They are`} in the files as stored:</p>
      <ul>{reasons.map(([why, n]) => <li key={why}>{n}: {WHY[why]}</li>)}</ul>
      {kept.length > 0 && <details>
        <summary>Show them</summary>
        <ul>{kept.map((m, i) => <li key={i}>{m.folder}, {m.at.toLocaleString()}, {m.sender || "unknown sender"}</li>)}</ul>
        <p>Each zip holds the full list of its own in messages-still-encrypted.txt.</p>
      </details>}
    </>}
    <div className="actions">
      {run.end === undefined && <button type="button" className="button secondary" onClick={onStop}>Stop and save</button>}
      {onSaveAgain && <button type="button" className="button secondary" onClick={onSaveAgain}>Save the last file again</button>}
    </div>
  </div>;
}
