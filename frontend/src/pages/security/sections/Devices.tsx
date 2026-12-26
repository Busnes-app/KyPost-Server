import { useState } from "react";
import { deleteJSON, postJSON, putJSON, toErrorMessage } from "../../../api/client";
import { setDeviceApprover, setPushApproval, type NativeDeliveryMode } from "../../../api/devices";
import { useAuth } from "../../../auth";
import {
  DeviceMailAccessStatus,
  DeviceMailPanel,
  type MailPanel
} from "../../../components/DeviceMailAccess";
import { DeviceList } from "../DeviceList";
import { PairingPanel } from "../PairingPanel";
import type { DeviceRow } from "../deviceJoin";
import type { MfaStatus } from "../types";
import { ACCOUNT_NAME } from "../../../brand";

const noop = () => {};
const noopAsync = async () => {};

export type DevicesProps = {
  /** Current MFA status. Optional so this renders (no push approval) with zero props. */
  status?: MfaStatus | null;
  refreshStatus?: () => Promise<void>;
  /** Surfaces a message on SecurityPage's shared, page-level status line. */
  setMessage?: (message: string) => void;
  /**
   * The device inventory, joined against `status.approverDevices` — computed
   * once in SecurityPage because its own page-level summary (paired/approver
   * counts) needs the same join, and a second copy here could disagree with it.
   */
  deviceRows?: DeviceRow[];
  /** Phones that only have to sign in again: not listed, but revoked with the rest. */
  endedDevices?: number;
  devicesError?: string;
  refreshDevices?: () => Promise<void>;
  deliveryMode?: NativeDeliveryMode;
  setDeliveryMode?: (mode: NativeDeliveryMode) => void;
  pushOn?: boolean;
  approvalsOn?: boolean;
  /** The account's PGP fingerprint, for the device-enrollment card. */
  pgpFingerprint?: string;
  /** Whether the PGP identity is client-protected — the only mode with a key to seal. */
  pgpClientProtected?: boolean;
  /** Whether the PGP vault is unlocked right now. */
  pgpUnlocked?: boolean;
  /** Opens SecurityPage's page-level PgpUnlockDialog. */
  setUnlockOpen?: (open: boolean) => void;
  /** Switches SecurityPage to the Sign-in tab. */
  onGoToSignIn?: () => void;
};

export function Devices({
  status = null,
  refreshStatus = noopAsync,
  setMessage = noop,
  deviceRows = [],
  endedDevices = 0,
  devicesError = "",
  refreshDevices = noopAsync,
  deliveryMode = "push",
  setDeliveryMode = noop,
  pushOn = false,
  approvalsOn = false,
  pgpFingerprint = "",
  pgpClientProtected = false,
  pgpUnlocked = false,
  setUnlockOpen = noop,
  onGoToSignIn
}: DevicesProps = {}) {
  const { ssoSession = false } = useAuth();
  const [busy, setBusy] = useState(false);
  // Sign-in approval changes re-prove the account; one field serves them all.
  const [approvalPassword, setApprovalPassword] = useState("");
  const approvalLocked = !ssoSession && !approvalPassword;
  const [deviceRemoveBusyId, setDeviceRemoveBusyId] = useState("");
  const [unpairBusy, setUnpairBusy] = useState(false);
  const [pairingOpen, setPairingOpen] = useState(false);
  const [deliveryModeBusy, setDeliveryModeBusy] = useState(false);
  // Which row has a panel open, and which panel. Lifted out of the rows so
  // opening one closes every other: two "Account password" fields on screen at
  // once invites an entry into the wrong one.
  const [openPanel, setOpenPanel] = useState<{ deviceId: string; panel: MailPanel }>({
    deviceId: "",
    panel: "none"
  });

  async function changeDeliveryMode(mode: NativeDeliveryMode) {
    if (mode === deliveryMode || deliveryModeBusy) {
      return;
    }
    const previous = deliveryMode;
    setDeliveryMode(mode); // optimistic
    setDeliveryModeBusy(true);
    try {
      const res = await putJSON<{ ok: boolean; deliveryMode: NativeDeliveryMode }>(
        "/api/notifications/native/mode",
        { mode }
      );
      setDeliveryMode(res.deliveryMode === "pull" ? "pull" : "push");
      setMessage(res.deliveryMode === "pull"
        ? "Switched to App Pull notifications (bypasses Cloudflare and Firebase)."
        : "Switched to relay push notifications.");
    } catch (err) {
      setDeliveryMode(previous); // roll back
      setMessage(`Failed to change notification delivery: ${toErrorMessage(err, "unknown error")}`);
    } finally {
      setDeliveryModeBusy(false);
    }
  }

  async function removeDevice(deviceId: string) {
    const cleaned = deviceId.trim();
    if (!cleaned) {
      return;
    }
    setDeviceRemoveBusyId(cleaned);
    try {
      await deleteJSON<{ ok: boolean; removed: boolean; devices: number }>(
        "/api/notifications/native/devices",
        { deviceId: cleaned }
      );
      await refreshDevices();
      // The removed device may have been an approver, so the MFA status is now
      // stale too — refreshing only the inventory would leave its approver row
      // behind, flagged as missing from a list it was just removed from.
      await refreshStatus();
      setMessage("Removed paired device.");
    } catch (err) {
      setMessage(`Failed to remove paired device: ${toErrorMessage(err, "unknown error")}`);
    } finally {
      setDeviceRemoveBusyId("");
    }
  }

  async function revokePairedDevices() {
    setUnpairBusy(true);
    try {
      await postJSON<{ ok: boolean }>("/api/notifications/native/unpair", {});
      await refreshDevices();
      await refreshStatus();
      setMessage("Revoked every paired device.");
    } catch (err) {
      setMessage(`Failed to revoke paired devices: ${toErrorMessage(err, "unknown error")}`);
    } finally {
      setUnpairBusy(false);
    }
  }

  async function togglePush(enabled: boolean) {
    setBusy(true);
    setMessage("");
    const confirm = { ssoSession, accountPassword: approvalPassword };
    setApprovalPassword("");
    try {
      await setPushApproval(confirm, enabled);
      await refreshStatus();
    } catch (err) {
      setMessage(toErrorMessage(err, "Failed to update push approval."));
    } finally {
      setBusy(false);
    }
  }

  async function toggleApprover(deviceId: string, approver: boolean) {
    setBusy(true);
    setMessage("");
    const confirm = { ssoSession, accountPassword: approvalPassword };
    setApprovalPassword("");
    try {
      await setDeviceApprover(confirm, deviceId, approver);
      await refreshStatus();
    } catch (err) {
      setMessage(toErrorMessage(err, "Failed to update device."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="sec-card">
        <div className="sec-card-head">
          <p className="sec-eyebrow">Devices</p>
          <h3>Pair a new device</h3>
        </div>
        {pairingOpen ? (
          <>
            <PairingPanel
              onDevicesMayHaveChanged={() => void refreshDevices()}
              onStatus={setMessage}
            />
            <div className="sec-actions">
              <button
                type="button"
                className="sec-action-quiet"
                onClick={() => {
                  setPairingOpen(false);
                  void refreshDevices();
                }}
              >
                Done
              </button>
            </div>
          </>
        ) : (
          <div className="sec-section">
            <p className="sec-muted">
              Pairing shows a code that is valid for ninety seconds. It stays hidden until you ask for
              it, so simply having this page open never leaves a live pairing code on your screen.
            </p>
            <div className="sec-actions">
              <button type="button" onClick={() => setPairingOpen(true)}>
                Pair a new device
              </button>
            </div>
          </div>
        )}
      </div>

      <div className={`sec-card ${approvalsOn ? "sec-card-on" : ""}`}>
        <div className="sec-card-head">
          <p className="sec-eyebrow">Devices</p>
          <h3>Your devices</h3>
        </div>

        <div className="sec-section">
          {!status?.totpEnabled ? (
            <p className="sec-muted">
              {onGoToSignIn ? (
                <>
                  Sign-in approval needs an authenticator app first — set one up on the{" "}
                  <button type="button" className="sec-link-button" onClick={onGoToSignIn}>
                    Sign-in tab
                  </button>
                  .
                </>
              ) : (
                <>Sign-in approval needs an authenticator app first — set one up in {ACCOUNT_NAME}.</>
              )}{" "}
              Push approval always keeps a code as its fallback, so it can only be turned on once
              that is active.
            </p>
          ) : (
            <>
              {ssoSession ? (
                <p className="sec-muted">Changes to sign-in approval are confirmed with {ACCOUNT_NAME}.</p>
              ) : (
                <label className="sec-label">
                  <span>Account password to change sign-in approval</span>
                  <input
                    className="sec-input"
                    type="password"
                    autoComplete="current-password"
                    value={approvalPassword}
                    disabled={busy}
                    onChange={(e) => setApprovalPassword(e.target.value)}
                  />
                </label>
              )}
              <label className="sec-check">
                <input
                  type="checkbox"
                  checked={pushOn}
                  disabled={busy || approvalLocked}
                  onChange={(e) => void togglePush(e.target.checked)}
                />
                Let a paired device approve sign-ins with a tap
              </label>
            </>
          )}

          {devicesError ? (
            <p className="sec-verdict sec-verdict-risk">{devicesError}</p>
          ) : (
            <DeviceList
              rows={deviceRows}
              pushEnabled={pushOn && Boolean(status?.totpEnabled)}
              approvalsKnown={status !== null}
              busy={busy}
              approvalLocked={approvalLocked}
              removingId={deviceRemoveBusyId}
              onToggleApprover={(id, approver) => void toggleApprover(id, approver)}
              onRemove={(id) => void removeDevice(id)}
              // Reading encrypted mail is a per-device capability, like
              // approving sign-ins, so it belongs in the row rather than in a
              // second list of the same hardware further down the tab. It shows
              // only for a client-protected account — DeviceMailAccessStatus
              // returns null otherwise, so nobody else gets a blank column.
              renderMailAccess={(row) => (
                <DeviceMailAccessStatus
                  mailAccess={row.mailAccess}
                  clientProtected={pgpClientProtected}
                  fingerprint={pgpFingerprint}
                  onOpenPanel={(panel) => {
                    if (panel !== "enroll") {
                      setOpenPanel({ deviceId: row.deviceId, panel });
                      return;
                    }
                    // Android rotates its key for each attempt. Refresh before
                    // mounting the ceremony, which freezes the key for SAS/sealing.
                    setOpenPanel({ deviceId: "", panel: "none" });
                    void refreshDevices().then(() => setOpenPanel({ deviceId: row.deviceId, panel }));
                  }}
                  onRefresh={() => void refreshDevices()}
                />
              )}
              renderMailPanel={(row) =>
                row.device ? (
                  <DeviceMailPanel
                    device={row.device}
                    panel={openPanel.deviceId === row.deviceId ? openPanel.panel : "none"}
                    fingerprint={pgpFingerprint}
                    unlocked={pgpUnlocked}
                    onRequestUnlock={() => setUnlockOpen(true)}
                    onClose={() => setOpenPanel({ deviceId: "", panel: "none" })}
                    onChanged={() => void refreshDevices()}
                  />
                ) : null
              }
            />
          )}
        </div>

        <div className="sec-section">
          <h4>How pushes reach your devices</h4>
          <p className="sec-muted">
            App Pull fetches notifications straight from this server over HTTP, bypassing Cloudflare
            and Firebase.
          </p>
          <div className="sec-delivery-toggle" role="group" aria-label="Notification delivery method">
            <button
              type="button"
              className={`sec-delivery-option${deliveryMode === "push" ? " active" : ""}`}
              aria-pressed={deliveryMode === "push"}
              onClick={() => void changeDeliveryMode("push")}
              disabled={deliveryModeBusy}
            >
              Relay Push
            </button>
            <button
              type="button"
              className={`sec-delivery-option${deliveryMode === "pull" ? " active" : ""}`}
              aria-pressed={deliveryMode === "pull"}
              onClick={() => void changeDeliveryMode("pull")}
              disabled={deliveryModeBusy}
            >
              App Pull
            </button>
          </div>
        </div>

        {deviceRows.length > 0 || endedDevices > 0 ? (
          <div className="sec-section">
            {endedDevices > 0 ? (
              <p className="sec-muted">
                {endedDevices === 1 ? "1 phone was" : `${endedDevices} phones were`} signed out in the last 100
                days, for example by a new password, and kept {endedDevices === 1 ? "its" : "their"} mail. If one is
                lost, revoke every paired device: these phones then delete their mail too, as soon as they connect.
              </p>
            ) : null}
            <div className="sec-actions">
              <button
                type="button"
                className="sec-action-danger"
                onClick={() => void revokePairedDevices()}
                disabled={unpairBusy}
              >
                {unpairBusy ? "Revoking..." : "Revoke every paired device"}
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {/* Enrollment used to live here, as a second card listing the same
          devices again. It is in the rows above now — see the renderMailAccess
          prop. The refetch-on-identity-change its security rests on moved to
          SecurityPage, which owns the list both readings come from. */}
    </>
  );
}
