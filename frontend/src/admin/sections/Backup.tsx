import { useEffect, useRef, useState } from "react";
import { credentialFields, deriveCredential } from "../../api/auth";
import { withSSOStepUp } from "../../api/stepup";
import { useAuth } from "../../auth";
import {
  deleteJSON,
  getJSON,
  HttpError,
  postBlob,
  postJSON,
  putJSON,
  toErrorMessage,
} from "../../api/client";

type Status = {
  /** Why this server makes no capsules (a multi-tenant server). */
  off?: string;
  keyId?: string;
  threshold?: number;
  totalShares?: number;
  keyProblem?: string;
  paired: boolean;
  kyrecoveryUrl?: string;
  localDir?: string;
  intervalSec: number;
  nextRun?: string;
  excluded: string;
  allowPrivateRecovery: boolean;
  bulkRepository?: string;
  lastBulk?: { snapshot: string; at: string; sizeBytes: number };
  lastReceipt?: { capsule_id: string; digest: string; deposited_at: string };
  localCopies: { name: string; size_bytes: number }[] | null;
  recent: {
    id: number;
    at: string;
    action: string;
    outcome: string;
    target: string;
    details?: string;
  }[];
};
const base = "/api/admin/backup/";

function activityError(raw: string | undefined): string | null {
  try {
    const details: unknown = JSON.parse(raw || "{}");
    return typeof details === "object" &&
      details !== null &&
      "error" in details &&
      typeof details.error === "string"
      ? details.error
      : null;
  } catch {
    return null;
  }
}

export function Backup() {
  // A KySignOn session confirms each action there instead of with a
  // password it does not have; see api/stepup.ts.
  const ssoSession = useAuth().ssoSession === true;
  const [status, setStatus] = useState<Status | null>(null);
  // A status read that failed: what is configured is unknown, so no fact or action shows.
  const [loadError, setLoadError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  // A Refresh that loaded the page moves focus to its heading, not to <body>.
  const heading = useRef<HTMLHeadingElement>(null);
  const [focusHeading, setFocusHeading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState("");
  const [url, setURL] = useState("");
  const [code, setCode] = useState("");
  const [key, setKey] = useState("");
  const [threshold, setThreshold] = useState(2);
  const [total, setTotal] = useState(3);
  const [minutes, setMinutes] = useState(1440);
  const unlocked = ssoSession || password.length > 0;
  async function refresh() {
    try {
      const value = await getJSON<Status>(base + "status");
      setStatus(value);
      setLoadError("");
      setMinutes(value.intervalSec / 60);
      return value;
    } catch (e) {
      setStatus(null);
      const unreadable = e instanceof HttpError && (e.body as { code?: string } | null)?.code === "unavailable";
      setLoadError(unreadable
        ? "Could not load backup status. The server could not read it; try Refresh in a moment."
        : "Could not load backup status: " + toErrorMessage(e, "the server did not answer"));
      throw e;
    }
  }
  async function retryLoad() {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await refresh();
      setFocusHeading(true);
    } catch {
      // The error view stays, with focus on Refresh.
    } finally {
      setRefreshing(false);
    }
  }
  useEffect(() => {
    void refresh().catch(() => {});
  }, []);
  useEffect(() => {
    if (focusHeading && status !== null) {
      heading.current?.focus();
      setFocusHeading(false);
    }
  }, [focusHeading, status]);
  async function act(
    action:
      | "run"
      | "export-capsule"
      | "drill"
      | "pair-remote"
      | "pairing"
      | "pin-key"
      | "schedule",
  ) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const credential = ssoSession ? {} : credentialFields(await deriveCredential("", password));
      setPassword("");
      const body =
        action === "pair-remote"
          ? { ...credential, url, code }
          : action === "pin-key"
            ? { ...credential, publicKey: key, threshold, totalShares: total }
            : action === "schedule"
              ? { ...credential, intervalSec: minutes * 60 }
              : credential;
      if (action === "export-capsule") {
        const blob = await withSSOStepUp((h) => postBlob(base + action, credential, h));
        const href = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = href;
        a.download = "KyPost.kycap";
        a.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
        setNotice("Sealed capsule downloaded.");
      } else if (action === "drill") {
        const result = await withSSOStepUp((h) =>
          postJSON<{
            passed: boolean;
            checks: { name: string; passed: boolean }[];
          }>(base + action, credential, h),
        );
        setNotice(
          result.passed
            ? "Restore drill passed."
            : "Restore drill failed: " +
                result.checks
                  .filter((c) => !c.passed)
                  .map((c) => c.name)
                  .join(", "),
        );
      } else if (action === "pairing") {
        const result = await withSSOStepUp((h) =>
          deleteJSON<{ message: string }>(base + action, credential, h),
        );
        setNotice(result.message);
      } else if (action === "schedule") {
        await withSSOStepUp((h) => putJSON(base + action, body, h));
        setNotice("Backup schedule saved.");
      } else {
        const result = await withSSOStepUp((h) =>
          postJSON<{
            warning?: string;
            result?: { local_error?: string; local_path?: string };
          }>(base + action, body, h),
        );
        setNotice(
          result.warning ||
            result.result?.local_error ||
            (action === "run"
              ? "Backup completed."
              : "Recovery key pinned. Compare its fingerprint with the ceremony page."),
        );
        setCode("");
      }
      const updated = await refresh().catch(() => null);
      if (updated && (action === "pair-remote" || action === "pin-key")) {
        setNotice(
          (previous) =>
            `${previous} Fingerprint: ${updated.keyId || "Unavailable — reload to verify the key"}`,
        );
      }
    } catch (e) {
      setError(toErrorMessage(e, "Backup action failed"));
    } finally {
      setPassword("");
      setBusy(false);
    }
  }
  if (status === null) {
    return (
      <div className="config-section backup-section">
        <h3>Sealed backups</h3>
        <p>Encrypted server backups, recoverable only by your custodians.</p>
        {notice && <p className="notice" role="status">{notice}</p>}
        {loadError ? (
          <>
            <p className="notice notice-error" role="alert">{loadError}</p>
            {/* aria-disabled, not disabled: focus stays on the button while it loads. */}
            <button className="button secondary" type="button" aria-disabled={refreshing} onClick={() => void retryLoad()}>
              {refreshing ? "Refreshing…" : "Refresh"}
            </button>
          </>
        ) : (
          <p role="status">Loading backup status…</p>
        )}
      </div>
    );
  }
  const activity = (
    <details className="backup-details">
      <summary>Recent backup activity</summary>
      <ul>
        {status.recent.map((row) => (
          <li key={row.id}>
            {row.at} — {row.action}: {row.outcome} {row.target}
            {activityError(row.details) && (
              <p>{activityError(row.details)}</p>
            )}
          </li>
        ))}
      </ul>
    </details>
  );
  if (status.off) {
    return (
      <div className="config-section backup-section">
        <h3 ref={heading} tabIndex={-1}>Sealed backups</h3>
        <p>{status.off}</p>
        {activity}
      </div>
    );
  }
  return (
    <div className="config-section backup-section">
      <h3 ref={heading} tabIndex={-1}>Sealed backups</h3>
      <p>Encrypted server backups, recoverable only by your custodians.</p>
      <p>{status.excluded}</p>
      {error && (
        <p className="notice notice-error" role="alert">
          {error}
        </p>
      )}
      {notice && (
        <p className="notice" role="status">
          {notice}
        </p>
      )}
      <div className="backup-overview" aria-label="Backup status">
        <p>
          <strong>Destination</strong>
          <br />
          {status.paired
            ? status.kyrecoveryUrl
            : status.localDir || "Not configured"}
        </p>
        <p>
          <strong>Last deposit</strong>
          <br />
          {status.lastReceipt?.deposited_at || "None yet"}
        </p>
        <p>
          <strong>Schedule</strong>
          <br />
          {status.intervalSec
            ? `Every ${status.intervalSec / 60} minutes`
            : "Off"}
        </p>
        <p>
          <strong>Mail databases</strong>
          <br />
          {!status.bulkRepository
            ? "Inside the capsule (64 MiB per file, 256 MiB total)"
            : status.lastBulk
              ? `Restic snapshot ${status.lastBulk.snapshot.slice(0, 12)}, ${status.lastBulk.at}, ${status.lastBulk.sizeBytes} bytes`
              : `Restic at ${status.bulkRepository}; no snapshot yet`}
        </p>
      </div>
      {status.keyProblem && <p role="alert">{status.keyProblem}</p>}
      {!status.keyId && (
        <p>
          Pair with KyRecovery or paste your suite recovery public key before
          backing up.
        </p>
      )}
      {status.keyId && !status.paired && !status.localDir && (
        <p>
          No destination: pair with KyRecovery or configure KYPOST_BACKUP_DIR.
        </p>
      )}
      <fieldset className="config-card config-grid" disabled={busy}>
        <legend>Confirm each action</legend>
        {ssoSession ? (
          <p>
            Each action asks you to sign in again with KySignOn before it
            runs. Never enter recovery shares here.
          </p>
        ) : (
          <>
            <label>
              Account password{" "}
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <p>
              Enter your account password to enable actions. It is cleared after
              each action. Never enter recovery shares here.
            </p>
          </>
        )}
        <div className="config-actions">
          <button
            className="button secondary"
            disabled={
              !unlocked ||
              !status.keyId ||
              (!status.paired && !status.localDir)
            }
            onClick={() => void act("run")}
          >
            Back up now
          </button>
          <button
            className="button secondary"
            disabled={!unlocked || !status.keyId}
            onClick={() => void act("export-capsule")}
          >
            Download capsule
          </button>
        </div>
        <details className="backup-details">
          <summary>Capsule contents and restore check</summary>
          <div className="config-grid">
            <p>
              Includes configuration, deployment keys, accounts and metadata
              databases.
            </p>
            <p>
              A drill uses a disposable key. Test your real custodian cards
              separately with an offline restore.
            </p>
            <button
              className="button secondary"
              disabled={!unlocked}
              onClick={() => void act("drill")}
            >
              Run restore drill
            </button>
          </div>
        </details>
        <details className="backup-details">
          <summary>Schedule</summary>
          <div className="config-grid">
            {status.intervalSec ? (
              <p>
                {!status.keyId
                  ? "Waiting for recovery key"
                  : !status.paired && !status.localDir
                    ? "Waiting for a destination"
                    : `Next run: ${status.nextRun || "Pending"}`}
              </p>
            ) : (
              <p>Automatic backups are off.</p>
            )}
            <label>
              Interval in minutes (0 turns it off; 15–527040 otherwise)
              <input
                type="number"
                min={0}
                max={527040}
                value={minutes}
                onChange={(e) => setMinutes(Number(e.target.value))}
              />
            </label>
            <button
              className="button secondary"
              disabled={
                !unlocked ||
                !Number.isInteger(minutes) ||
                (minutes !== 0 && minutes < 15) ||
                minutes > 527040
              }
              onClick={() => void act("schedule")}
            >
              Save schedule
            </button>
          </div>
        </details>
        <details
          className="backup-details"
          key={String(status.paired)}
          open={!status.paired && !status.keyId}
        >
          <summary>Recovery setup and key</summary>
          <div className="config-grid">
            <p style={{ overflowWrap: "anywhere" }}>
              Recovery key: {status.keyId || "No key pinned"}
            </p>
            {status.keyId && (
              <p>
                {status.threshold} of {status.totalShares} custodians
              </p>
            )}
            <p>
              Local copies: {status.localCopies?.length ?? 0} ·{" "}
              {status.localDir || "Not configured"}
            </p>
            <h4>Pair with KyRecovery</h4>
            <p>
              Use HTTPS and compare the pinned fingerprint out of band, or pin
              the key below before pairing. HTTPS protects the pairing key,
              token and receipts.
            </p>
            {status.allowPrivateRecovery && (
              <p>Private network destinations are enabled by the operator.</p>
            )}
            <label>
              KyRecovery URL{" "}
              <input
                type="url"
                value={url}
                onChange={(e) => setURL(e.target.value)}
                placeholder="https://recovery.example.com"
              />
            </label>
            <label>
              Six-digit pairing code{" "}
              <input
                inputMode="numeric"
                autoComplete="off"
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </label>
            <button
              className="button secondary"
              disabled={!unlocked || !url || !/^\d{6}$/.test(code)}
              onClick={() => void act("pair-remote")}
            >
              Pair
            </button>
            <button
              className="button secondary"
              disabled={!unlocked}
              onClick={() => void act("pairing")}
            >
              Unpair
            </button>
            <p>
              Unpair keeps the key pin, receipts and local copies. A KyRecovery
              admin must separately revoke the token.
            </p>
            <details className="backup-details">
              <summary>Pin the suite key by hand</summary>
              <div className="config-grid">
                <label>
                  Recovery public key (base64)
                  <textarea
                    value={key}
                    onChange={(e) => setKey(e.target.value)}
                  />
                </label>
                <label>
                  Required custodians
                  <input
                    type="number"
                    min={2}
                    max={255}
                    value={threshold}
                    onChange={(e) => setThreshold(Number(e.target.value))}
                  />
                </label>
                <label>
                  Total custodians
                  <input
                    type="number"
                    min={threshold}
                    max={255}
                    value={total}
                    onChange={(e) => setTotal(Number(e.target.value))}
                  />
                </label>
                <button
                  className="button secondary"
                  disabled={!unlocked || !key}
                  onClick={() => void act("pin-key")}
                >
                  Pin key
                </button>
              </div>
            </details>
          </div>
        </details>
      </fieldset>
      {busy && (
        <p role="status">Working. A backup upload can take up to 16 minutes.</p>
      )}
      {activity}
    </div>
  );
}
