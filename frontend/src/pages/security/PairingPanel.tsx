import { useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { HttpError, toErrorMessage } from "../../api/client";
import { decidePendingDevice, listPendingDevices, mintPairing, type PendingDevice } from "../../api/devices";
import { useAuth } from "../../auth";
import {
  DEFAULT_PAIRING_TTL_SECONDS,
  QR_CODE_WIDTH_PX,
  clamp,
  pairingBarColor
} from "./format";
import { buildNativePairingLink } from "./pairingLink";
import { ACCOUNT_NAME, APP_NAME } from "../../brand";

/**
 * "Pair a new device" — the QR code, its expiry bar, and the desktop deep link.
 *
 * A REAL CHILD COMPONENT, mounted only while the panel is open, and that is the
 * point rather than tidiness. `POST /api/notifications/pairing` mints a live
 * 90-second pairing token, and only after the account credential (or a KySignOn
 * confirmation) is re-proved: the device it pairs outlives the session. The
 * Security page's own step-up counts while the page is unlocked, so the panel
 * asks again only if the server refuses it. A code that runs out is not
 * replaced on its own.
 *
 * A device that redeems the code waits for approval here (#516): while a code
 * is open, and for the five minutes a pending device lives after it, the panel
 * polls the pending list and shows each request with Approve / Deny. The code
 * on the phone must match the one shown, which is how the user tells their own
 * device from another app that redeemed the same link.
 *
 * (React tracks hook order per component instance, so a conditionally *rendered*
 * child is fine — see the hook rule in frontend/AGENTS.md.)
 */

type NativeDeliveryMode = "push" | "pull";

/** Pending devices live five minutes after registering; the code itself lives 90 s. */
const PENDING_WINDOW_MS = 5 * 60_000;
const PENDING_POLL_MS = 3_000;

type PairingStatusResponse = {
  subscriberId: string;
  serverBaseUrl?: string;
  registerEndpoint?: string;
  pullEndpoint?: string;
  deliveryMode?: NativeDeliveryMode;
  subscriberHash?: string;
  pairingToken?: string;
  pairingExpiresAt?: string;
  pairingTtlSeconds?: number;
  /** Leaf SPKI pin of the serving certificate; absent when the server does not terminate TLS. */
  tlsPin?: string;
  configurationError?: string;
  configured: boolean;
};

function isStaleStepUp(error: unknown): boolean {
  return error instanceof HttpError && error.status === 403
    && (error.body as { error?: unknown } | null)?.error === "step_up_required";
}

export type PairingPanelProps = {
  /** Called after a pairing attempt, so the device list can pick up a new one. */
  onDevicesMayHaveChanged: () => void;
  /** Surfaces a message on the page's shared status line. */
  onStatus: (message: string) => void;
};

export function PairingPanel({ onDevicesMayHaveChanged, onStatus }: PairingPanelProps) {
  const { ssoSession = false } = useAuth();
  const [password, setPassword] = useState("");
  // The page's step-up is tried first; a refusal means it went stale. A confirmation can lapse
  // too, when the sign-in changes while it is checked: it is asked for again.
  const [needConfirm, setNeedConfirm] = useState(false);
  const [approvePassword, setApprovePassword] = useState("");
  const [needApproveConfirm, setNeedApproveConfirm] = useState(false);
  const [pairingStatus, setPairingStatus] = useState<PairingStatusResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [expiresAtMs, setExpiresAtMs] = useState<number | null>(null);
  const [ttlMs, setTtlMs] = useState(DEFAULT_PAIRING_TTL_SECONDS * 1000);
  const [clockMs, setClockMs] = useState<number>(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [pollUntilMs, setPollUntilMs] = useState(0);
  const [pending, setPending] = useState<PendingDevice[]>([]);
  const [deciding, setDeciding] = useState("");

  function applyPairingStatus(next: PairingStatusResponse | null) {
    setPairingStatus(next);
    if (!next) {
      setExpiresAtMs(null);
      return;
    }

    const ttlSeconds = typeof next.pairingTtlSeconds === "number" && next.pairingTtlSeconds > 0
      ? next.pairingTtlSeconds
      : DEFAULT_PAIRING_TTL_SECONDS;
    setTtlMs(ttlSeconds * 1000);

    // Local clock, not pairingExpiresAt: a fast browser clock would drop the code at once.
    setExpiresAtMs(next.pairingToken ? Date.now() + ttlSeconds * 1000 : null);
    setClockMs(Date.now());
  }

  async function showCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    const confirm = needConfirm ? { ssoSession, accountPassword: password } : undefined;
    setPassword("");
    try {
      const minted = await mintPairing<PairingStatusResponse>(confirm);
      applyPairingStatus(minted);
      if (confirm) setNeedApproveConfirm(true);
      const ttlSeconds = minted.pairingTtlSeconds ?? DEFAULT_PAIRING_TTL_SECONDS;
      if (minted.pairingToken) setPollUntilMs(Date.now() + ttlSeconds * 1000 + PENDING_WINDOW_MS);
    } catch (error: unknown) {
      if (isStaleStepUp(error)) {
        setNeedConfirm(true);
        onStatus("Your confirmation has expired. Confirm it is you to show a pairing code.");
      } else {
        onStatus(`Could not show a pairing code: ${toErrorMessage(error, "unknown error")}`);
      }
    } finally {
      setBusy(false);
    }
    onDevicesMayHaveChanged();
  }

  // Ticks the bar; an expired code is dropped, never silently replaced.
  useEffect(() => {
    if (!expiresAtMs) {
      return;
    }
    const tick = () => {
      const now = Date.now();
      setClockMs(now);
      if (now >= expiresAtMs) {
        applyPairingStatus(null);
      }
    };
    tick();
    const timer = window.setInterval(tick, 250);
    return () => window.clearInterval(timer);
  }, [expiresAtMs]);

  useEffect(() => {
    let cancelled = false;
    if (!pairingStatus?.configured || !pairingStatus.subscriberId) {
      setQrDataUrl("");
      return;
    }
    QRCode.toDataURL(buildNativePairingLink(pairingStatus), {
      errorCorrectionLevel: "M",
      margin: 2,
      width: QR_CODE_WIDTH_PX
    })
      .then((dataUrl) => {
        if (!cancelled) setQrDataUrl(dataUrl);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl("");
      });
    return () => {
      cancelled = true;
    };
  }, [pairingStatus]);

  useEffect(() => {
    if (!pollUntilMs) return;
    let cancelled = false;
    const poll = () => {
      if (Date.now() >= pollUntilMs) {
        setPollUntilMs(0);
        setPending([]);
        return;
      }
      listPendingDevices()
        .then((next) => {
          if (!cancelled) setPending(next);
        })
        .catch(() => {
          // A missed poll is retried on the next tick; the device is still pending.
        });
    };
    poll();
    const timer = window.setInterval(poll, PENDING_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pollUntilMs]);

  async function decide(device: PendingDevice, decision: "approve" | "deny") {
    setDeciding(device.deviceId);
    const name = device.deviceName || "The device";
    const confirm = decision === "approve" && needApproveConfirm
      ? { ssoSession, accountPassword: approvePassword }
      : undefined;
    if (confirm) setApprovePassword("");
    let drop = false;
    try {
      await (confirm ? decidePendingDevice(device.deviceId, decision, confirm) : decidePendingDevice(device.deviceId, decision));
      drop = true;
      onStatus(decision === "approve" ? `${name} is paired.` : `${name} was denied and removed.`);
      if (decision === "approve") applyPairingStatus(null);
    } catch (error: unknown) {
      if (decision === "approve" && isStaleStepUp(error)) {
        setNeedApproveConfirm(true);
        setNeedConfirm(true);
        onStatus("Your confirmation has expired. Confirm it is you to approve the device.");
      } else {
        if (error instanceof HttpError && (error.status === 404 || error.status === 409 || error.status === 410)) {
          drop = true;
        }
        onStatus(`Could not ${decision} ${name}: ${toErrorMessage(error, "unknown error")}`);
      }
    } finally {
      if (drop) setPending((list) => list.filter((d) => d.deviceId !== device.deviceId));
      setDeciding("");
    }
    onDevicesMayHaveChanged();
  }

  const approvals = pending.length ? (
    <ul className="sec-pending" aria-label="Devices waiting for approval">
      {pending.map((device) => (
        <li key={device.deviceId} className="sec-pending-item">
          <strong>{device.deviceName || "A device"} wants to pair</strong>
          <span className="sec-muted">
            {[device.osVersion || device.platform, device.appVersion].filter(Boolean).join(" · ")}
          </span>
          <span className="sec-muted">From {device.requestIp || "an unknown address"}</span>
          <span>
            Code on the device: <strong className="sec-pending-code">{device.approvalCode}</strong>
          </span>
          <p className="sec-muted">
            Approve only if this is your device and it shows the same code. If you did not just
            scan the code, deny it.
          </p>
          {!needApproveConfirm ? null : ssoSession ? (
            <p className="sec-muted">You will confirm with {ACCOUNT_NAME}.</p>
          ) : (
            <label className="sec-label">
              <span>Confirm password to approve</span>
              <input
                className="sec-input"
                type="password"
                autoComplete="current-password"
                value={approvePassword}
                disabled={deciding !== ""}
                onChange={(event) => setApprovePassword(event.target.value)}
                required
              />
            </label>
          )}
          <div className="sec-actions">
            <button
              type="button"
              className="sec-action-quiet"
              disabled={deciding !== ""}
              onClick={() => void decide(device, "deny")}
            >
              Deny
            </button>
            <button
              type="button"
              disabled={deciding !== "" || (needApproveConfirm && !ssoSession && !approvePassword)}
              onClick={() => void decide(device, "approve")}
            >
              Approve
            </button>
          </div>
        </li>
      ))}
    </ul>
  ) : null;

  function pairThisDevice(next: PairingStatusResponse) {
    // Desktop apps pair over the same native flow as mobile (sub/hash relay
    // auth): one pairing contract for every client, and the desktop app needs
    // no web session. The link carries the code on screen, which is single-use.
    const deepLink = buildNativePairingLink(next);
    try {
      window.location.href = deepLink;
      onStatus(`Launching desktop app with pairing link (valid for ${Math.round(ttlMs / 1000)} seconds)...`);

      // Fallback: if the desktop app didn't take focus, offer the link for
      // manual pasting into the app's pairing screen.
      setTimeout(() => {
        if (document.hasFocus()) {
          onStatus(`Desktop app not detected. Paste this link into the app's pairing screen: ${deepLink}`);
        }
      }, 2000);
    } catch {
      onStatus(`Desktop app not installed. Pairing link: ${deepLink}`);
    }
  }

  const remainingMs = expiresAtMs ? Math.max(0, expiresAtMs - clockMs) : 0;
  const barWidth = Math.round(QR_CODE_WIDTH_PX * clamp(remainingMs / Math.max(ttlMs, 1), 0, 1));
  const showBar = remainingMs > 0 && pairingStatus?.configured;

  if (!pairingStatus) {
    return (
      <>
        {approvals}
        <form className="sec-pairing" onSubmit={(event) => void showCode(event)}>
          <p className="sec-muted">
            A paired device keeps access after you sign out. The code is good for ninety seconds
            and works once.
          </p>
          {!needConfirm ? null : ssoSession ? (
            <p className="sec-muted">You will confirm with {ACCOUNT_NAME}.</p>
          ) : (
            <label className="sec-label">
              <span>Account password</span>
              <input
                className="sec-input"
                type="password"
                autoComplete="current-password"
                value={password}
                disabled={busy}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
            </label>
          )}
          <div className="sec-actions">
            <button type="submit" disabled={busy || (needConfirm && !ssoSession && !password)}>
              {busy ? "Confirming…" : "Show pairing code"}
            </button>
          </div>
        </form>
      </>
    );
  }

  if (!pairingStatus.configured) {
    return (
      <p className="sec-muted">
        {pairingStatus.configurationError ?? "Pairing is not configured on the server yet. Set PAIRING_SECRET first."}
      </p>
    );
  }

  return (
    <div className="sec-pairing">
      {approvals}
      <p className="sec-muted">
        Scan this from the {APP_NAME} app to pair a device. The app receives the server URL automatically.
        This code is good for {Math.round(ttlMs / 1000)} seconds and works once. The device can
        read mail only after you approve it here.
      </p>

      <div className="sec-pairing-scan">
        {qrDataUrl ? (
          <div className="sec-qr">
            <img
              src={qrDataUrl}
              alt="Native mobile pairing QR code"
              width={QR_CODE_WIDTH_PX}
              height={QR_CODE_WIDTH_PX}
            />
            {showBar ? (
              <div
                className="sec-qr-timer-track"
                style={{ width: `${QR_CODE_WIDTH_PX}px` }}
                aria-hidden="true"
              >
                <div
                  className="sec-qr-timer-bar"
                  style={{ width: `${barWidth}px`, background: pairingBarColor(remainingMs, ttlMs) }}
                />
              </div>
            ) : null}
          </div>
        ) : (
          <p className="sec-muted">Preparing pairing code…</p>
        )}

        <div className="sec-pairing-meta">
          <span className="sec-eyebrow">Subscriber ID</span>
          <strong>{pairingStatus.subscriberId || "Not available"}</strong>
        </div>

        <div className="sec-actions">
          <button type="button" className="sec-action-quiet" onClick={() => applyPairingStatus(null)}>
            New code
          </button>
          <button type="button" onClick={() => pairThisDevice(pairingStatus)}>
            Pair this device
          </button>
        </div>
      </div>
    </div>
  );
}
