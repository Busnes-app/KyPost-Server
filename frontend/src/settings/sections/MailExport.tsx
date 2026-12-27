import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { useAuth } from "../../auth";
import { credentialFields, deriveCredential } from "../../api/auth";
import { apiURL, deleteJSON, getJSON, getStream, isAccessOver, postJSON, toErrorMessage } from "../../api/client";
import { withSSOStepUp } from "../../api/stepup";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";
import { PgpUnlockDialog } from "../../components/PgpUnlockDialog";
import { dropExportKey, EXPORT_PAGE, hasPresentExportKey, openExportRing, signInFailure, startHostedSignIn } from "../../lib/hostedKeyring";
import { openRing } from "../../lib/pgpClient";
import type { ParsedKeyring } from "../../lib/pgpKeyring";
import { loadPGPSession, lockPGPSession } from "../../lib/pgpSession";
import { goOn, loadProgress, onSignOutElsewhere, storeProgress, type Progress } from "../../lib/exportProgress";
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
const COMPLETE = "Your copy is complete.";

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
  // Set until the page is loaded again, which an unlock does: the key that didn't fit is gone by the next try.
  const otherKey = useRef(false);
  const [lastFile, setLastFile] = useState<{ file: Blob; name: string } | null>(null);
  const active = run !== null && run.end === undefined;

  // Leaving the page ends the run, and nothing readable is saved after a sign-out.
  useEffect(() => () => { running.current?.abort(); letReload.current?.(); }, []);
  // App forgets the keys then, and this page the readable file it could save again.
  useEffect(() => onSignOutElsewhere(() => { running.current?.abort(); setLastFile(null); }), []);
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
    setLastFile({ file, name });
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
      const at = from ?? { mailbox, only, after: 0, files: 0, messages: 0, kept: {}, unconfirmed: [] };
      const answer = await withSSOStepUp(headers => postJSON<{ url: string; messages: number; wrappedKey?: string }>("/api/export", { mailbox: at.mailbox, folder: only, format: "messages", ...credential }, headers));
      if (!exportURL.test(answer.url) || !Number.isSafeInteger(answer.messages)) throw new Error("The server answered with an unexpected download link.");
      if (auth.exportOnly && answer.wrappedKey) {
        ring = auth.keyring ? await openExportRing(auth.keyring, answer.wrappedKey) : null;
        if (!ring) {
          otherKey.current ||= hasPresentExportKey();
          return setLocked(otherKey.current ? "other-key" : "no-key");
        }
      }
      await read(answer.url, answer.messages, at, ring);
    } catch (e: unknown) {
      forgetIfOver(e);
      setError(toErrorMessage(e, "Export failed."));
    } finally {
      // An export-only page needs its keys for one copy alone, also for one that never began, and
      // nobody signs out of a page left open.
      if (auth.exportOnly) dropExportKey();
      setBusy(false);
    }
  }

  /** Access ended, so nothing here may open mail any more. */
  function dropKeys() {
    dropExportKey();
    lockPGPSession();
  }

  /** After a start that failed. A 403 alone can be a wrong password, which ends nothing. */
  function forgetIfOver(e: unknown) {
    if (isAccessOver(e)) dropKeys();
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
    setLastFile(null);
    let now: Run = { messages: from.messages, total, files: from.files, waiting: "", kept: from.kept, folder: from.only };
    const mine = (mailboxes ?? []).flatMap(m => m.addresses.map(a => a.address));
    setRun(now);
    let shown = 0;
    let last = from;
    // What the person said about the files so far counts from here on, however this run ends.
    if (from.after) storeProgress(userId, from.mailbox, from);
    try {
      const result = await runReadableExport({
        url, from, open: ring && opener(ring, exportSigners(ring.keys.map(k => k.armored), mine, auth.exportOnly === true)), fileBytes: FILE_BYTES(), get: getStream, save: saveFile, signal: control.signal,
        saved: p => {
          storeProgress(userId, from.mailbox, last = p);
          now = { ...now, files: p.files, kept: p.kept };
          setRun(now);
        },
        progress: (messages, waiting) => {
          now = { ...now, messages, waiting };
          if (Date.now() - shown < 300 && !waiting) return;
          shown = Date.now();
          setRun(now);
        },
        refused: status => {
          dropKeys();
          // Long enough to save the file marked incomplete once more, should the browser have lost it.
          window.setTimeout(() => setLastFile(null), LAST_FILE_MS);
          // An export-only page says so in full once it hears that the session is gone (ExportOnlyPage).
          if (auth.exportOnly && status === 401) reloadPage();
        },
        kept: m => setKept(list => list.length < SHOWN ? [...list, m] : list),
      });
      // A sign-out in another tab; or the page was left, and nobody sees this.
      if (control.signal.aborted && control.signal.reason !== STOP_AND_SAVE) {
        return setRun({ ...now, waiting: "", failed: true, end: "The export stopped, because you signed out in another tab. Only the files already saved are there. To export again, sign in and start a new copy." });
      }
      const unsure = last.unconfirmed.length > 0;
      if (result.why === "done" && last.files) {
        if (unsure) last = { ...last, done: { inMailbox: result.inMailbox } };
        storeProgress(userId, from.mailbox, unsure ? last : null);
      }
      // The mark stays, should access come back, but this answer offers nothing to go on with.
      if (result.why !== "closed") setEarlier(loadProgress(userId, from.mailbox));
      setRun({
        ...now, waiting: "", failed: result.why === "failed", inMailbox: result.why === "done" ? result.inMailbox : undefined,
        end: result.why === "done" ? unsure ? "The whole mailbox or folder was read. Check below that every file arrived." : COMPLETE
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
      forgetIfOver(e);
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
      {run && <ReadableRun run={run} kept={kept} onStop={() => running.current?.abort(STOP_AND_SAVE)} onSaveAgain={lastFile ? () => saveFile(lastFile.file, lastFile.name) : undefined} />}
      {locked === "other-key" && <p role="status">Your {ACCOUNT_NAME} account's present key doesn't open your mail. It was probably encrypted with an earlier key, so unlocking again won't help. A browser in which you used {APP_NAME} before may still have that key, so try this page there. A copy exactly as stored needs no key.</p>}
      {locked === "no-key" && <>
        <p role="status">Your mail is encrypted, and this page doesn't have the key that opens it. It forgets the key after each copy. Unlock it with your {ACCOUNT_NAME} account, then start the export again. A copy exactly as stored needs no key.</p>
        <button type="button" className="button secondary" onClick={() => void signInForKey()}>Unlock with {ACCOUNT_NAME} Account</button>
      </>}
      {earlier && !active && <EarlierCopy
        // Its answer belongs to these files only.
        key={[earlier.mailbox, ...earlier.unconfirmed.map(u => u.name)].join()}
        mayDiffer={run?.inMailbox === undefined}
        earlier={earlier} busy={busy} ready={ready && (ssoSession || password !== "")} needsPassword={!ssoSession}
        onContinue={from => void startReadable(from)}
        onForget={complete => {
          storeProgress(userId, mailbox, null);
          setEarlier(null);
          if (!complete) return;
          if (run) setRun({ ...run, end: COMPLETE });
          else setNotice(COMPLETE);
        }}
      />}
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

/** A copy that ended here or in an earlier visit. No browser tells a page whether a download arrived, so the person has to look before it goes on or counts as complete. */
function EarlierCopy({ earlier, mayDiffer, busy, ready, needsPassword, onContinue, onForget }: { earlier: Progress; mayDiffer: boolean; busy: boolean; ready: boolean; needsPassword: boolean; onContinue: (from: Progress) => void; onForget: (complete: boolean) => void }) {
  const files = earlier.unconfirmed.map(u => u.name);
  const [missing, setMissing] = useState(files.length ? "" : "none");
  const goesOn = !earlier.done || missing !== "" && missing !== "none";
  return <div className="config-card">
    <p>{earlier.done
      ? `Your last readable copy was read to the end: ${count(earlier.messages, "message")} in ${count(earlier.files, "file")}. The ${earlier.only ? "folder" : "mailbox"} held ${count(earlier.done.inMailbox, "message")} when it ended.`
      : `An earlier readable copy is not complete: ${count(earlier.messages, "message")} in ${count(earlier.files, "file")} so far.`}
    {Object.keys(earlier.kept).length > 0 && " Messages that could not be opened are listed in messages-still-encrypted.txt in each file."}</p>
    {earlier.done && mayDiffer && <MayDiffer folder={earlier.only} />}
    {files.length > 0 && <>
      <p>This page can't see whether your browser really saved a file. Check that these are in its downloads, where a number may have been added to a name, and that each one opens:</p>
      <ul>{files.map(f => <li key={f}>{f}</li>)}</ul>
      <label>First missing file
        <select value={missing} disabled={busy} onChange={e => setMissing(e.target.value)}>
          <option value="">Choose…</option>
          <option value="none">None, all of them are there</option>
          {files.map(f => <option key={f} value={f}>{f}</option>)}
        </select>
      </label>
      {missing && missing !== "none" && <p>Continue makes this file and all after it again. Delete the later ones you already have, so that no message is there twice.</p>}
    </>}
    {goesOn && needsPassword && <p>Enter your account password below first.</p>}
    <div className="actions">
      {goesOn
        ? <button type="button" className="button" disabled={busy || !ready || !missing} onClick={() => onContinue(goOn(earlier, missing))}>Continue</button>
        : <button type="button" className="button" disabled={busy || !missing} onClick={() => onForget(true)}>OK</button>}
      <button type="button" className="button secondary" disabled={busy} onClick={() => onForget(false)}>Forget it</button>
    </div>
  </div>;
}

/** What equal numbers don't show. */
const MayDiffer = ({ folder }: { folder?: string }) => <p>{folder && "Messages that were moved into or out of this folder while it was read can be missing or extra, even if the numbers are the same. A copy of all folders avoids that. "}
  A message that was deleted while the copy was made can be missing from it, even if the numbers are the same.</p>;

function ReadableRun({ run, kept, onStop, onSaveAgain }: { run: Run; kept: KeptMessage[]; onStop: () => void; onSaveAgain?: () => void }) {
  const reasons = Object.entries(run.kept) as [Kept, number][];
  const closed = reasons.reduce((n, [, m]) => n + m, 0);
  return <div className="config-card">
    <p className={run.failed ? "notice notice-error" : "notice"} role={run.failed ? "alert" : "status"}>{
      run.end ?? (run.waiting === "organization" ? "Another member of your plan is exporting or importing. This export goes on by itself when it is its turn."
        : run.waiting ? "Another export is running. This one goes on by itself when it is its turn." : "Reading and opening your mail…")
    }</p>
    <p>{count(run.messages, "message")}{run.end ? "" : ` of about ${run.total}`}, {count(run.files, "file")} sent to your browser's downloads.</p>
    {run.inMailbox !== undefined && <>
      <ul>
        <li>In the {run.folder ? "folder" : "mailbox"} now: {run.inMailbox}</li>
        <li>Written to the files: {run.messages}</li>
        <li>Not opened: {closed}</li>
      </ul>
      {run.inMailbox !== run.messages && <p>The numbers differ because messages were {run.folder ? "moved to or from this folder, deleted or replaced" : "deleted or replaced"} since this copy began. Make a new copy if you need it to be exact.</p>}
      <MayDiffer folder={run.folder} />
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
