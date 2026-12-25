import { getJSON, postJSON, putJSON } from "./client";
import { credentialFields, deriveCredential } from "./auth";
import { withSSOStepUp } from "./stepup";

/**
 * A paired native device, as GET /api/notifications/native/devices serves it.
 *
 * Mirrors state.NativeDevice's JSON tags (backend/internal/state/store.go:67)
 * after Redacted() strips the secret hash.
 *
 * This type lives here rather than on a page because more than one caller needs
 * it and they drifted: a page-private copy predated the enrollment fields, so
 * every device read as never having published a key.
 *
 * Two of the three renderings have since merged. Now that the inventory and the
 * approver toggles are rows in one table on Security's Devices tab, showing the
 * same hardware twice was the defect, not the separation — see
 * `pages/security/deviceJoin.ts` for how the two sources are reconciled.
 *
 * "Which device can read my mail" is still rendered apart, in
 * `components/DeviceEnrollmentCard.tsx`, and that is deliberate rather than
 * leftover: it applies only to a client-protected account, so as a column it
 * would be blank for everyone else, and the card owns the enrollment ceremony
 * whose security rests on refetching when the identity changes.
 */
export type NativeDevice = {
  deviceId: string;
  platform: string;
  pushToken: string;
  deviceName?: string;
  appVersion?: string;
  userAgent?: string;
  registeredAt?: string;
  updatedAt?: string;
  transport?: string;
  /**
   * The device's EC P-256 public key for encrypted mail: base64 of the
   * uncompressed SEC1 point. Absent until the device publishes one, which is
   * what makes the enrollment UI self-gating before the mobile half ships.
   */
  enrollmentPublicKey?: string;
  enrollmentKeyAt?: string;
  /** Published with the enrollment key. Missing/null means no claim: nothing can be sealed. */
  enrollmentEnvelopeVersions?: number[];
  /**
   * DEVICE-REPORTED: whether it can still open its local envelope. Not the
   * server's opinion — reinstalling the app destroys the key that answers this,
   * so the device re-reports it on every registration.
   */
  encryptionEnrolled: boolean;
  /** Device-reported OpenPGP codecs; omitted on old servers means v4 only. */
  openpgp?: ("v4" | "v6" | "rfc9980")[];
  /**
   * What the server delivered to this device and the device confirmed: the
   * envelope version, material generation and active fingerprint. Absent on
   * older servers and for a device never delivered to. A confirmed generation
   * that is not the account's current one is a device holding retired
   * material; it cannot send until it enrolls again.
   */
  enrolledVersion?: number;
  enrolledGeneration?: number;
  enrolledFingerprint?: string;
};

/** How pushes reach paired native devices. Account-wide, not per-device. */
export type NativeDeliveryMode = "push" | "pull";

/**
 * The paired-device inventory, plus the account's delivery mode.
 *
 * `deliveryMode` is served here rather than read from
 * `POST /api/notifications/pairing` on purpose: that endpoint mints a live
 * 90-second pairing token, so reading a setting from it would hand out a
 * credential every time the tab opened. Absent on older servers.
 *
 * `endedDevices` counts phones that only have to sign in again and are no longer
 * listed; "unpair" still revokes them. Absent on older servers.
 */
export async function listNativeDevices(): Promise<{
  devices: NativeDevice[];
  endedDevices?: number;
  deliveryMode?: NativeDeliveryMode;
}> {
  const result = await getJSON<{ devices: (Omit<NativeDevice, "enrollmentEnvelopeVersions" | "openpgp"> & {
    enrollmentEnvelopeVersions?: unknown;
    openpgp?: unknown;
  })[]; endedDevices?: number; deliveryMode?: NativeDeliveryMode }>("/api/notifications/native/devices");
  return { ...result, devices: result.devices.map(device => ({
    ...device, openpgp: openpgpCapabilities(device.openpgp), enrollmentEnvelopeVersions: enrollmentVersions(device.enrollmentEnvelopeVersions),
  })) };
}

function openpgpCapabilities(value: unknown): ("v4" | "v6" | "rfc9980")[] {
  if (value === undefined || value === null) return ["v4"];
  if (!Array.isArray(value) || value.length < 1 || value.length > 16 ||
      !value.every((v: unknown): v is "v4" | "v6" | "rfc9980" => v === "v4" || v === "v6" || v === "rfc9980")) {
    throw new Error("Invalid device OpenPGP capabilities. Refresh the device list.");
  }
  return (["v4", "v6", "rfc9980"] as const).filter(v => value.includes(v));
}

function enrollmentVersions(value: unknown): number[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.length > 16 ||
      !value.every((v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 2 && v <= 65535) ||
      new Set(value).size !== value.length) {
    throw new Error("Invalid device enrollment versions. Refresh the device list.");
  }
  return value.slice().sort((a, b) => a - b);
}

/**
 * Polls until `deviceId` reports that it can open its envelope, or gives up.
 *
 * Enrollment has two parties and the browser is only one of them. The browser
 * seals the private key to the device's public key and PUTs it; that request
 * returning 200 means the envelope is STORED, not that the device has taken it.
 * `encryptionEnrolled` is written only by the device itself, on a
 * device-authenticated route, after it has fetched that envelope and opened it.
 *
 * So at the instant the PUT returns, the inventory still correctly reports the
 * device as not enrolled — and a UI that reads the answer right then reports a
 * success as a failure. This waits for the other party instead of guessing.
 *
 * Returns false on timeout, which is NOT failure: the sealing is stored either
 * way and the device will pick it up. Callers must not word it as an error.
 */
export async function waitForDeviceEnrollment(
  deviceId: string,
  { timeoutMs = 12_000, intervalMs = 1_500 }: { timeoutMs?: number; intervalMs?: number } = {}
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const { devices } = await listNativeDevices();
      if (devices?.some((d) => d.deviceId === deviceId && d.encryptionEnrolled)) return true;
    } catch {
      // A failed poll is not a failed enrollment. Keep waiting until the
      // deadline; the caller's pending wording is true either way.
    }
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

/** The caller's step-up: their account password, unused for a KySignOn session. */
export type DeviceConfirm = { ssoSession: boolean; accountPassword: string };

/**
 * Pairing, push approval and the approver flag each grant something that
 * outlives the session, so the server re-proves the caller on every one.
 */
async function confirmed<T>(confirm: DeviceConfirm, body: object, send: (body: object, headers: Record<string, string>) => Promise<T>): Promise<T> {
  const signed = { ...body, ...(confirm.ssoSession ? {} : credentialFields(await deriveCredential("", confirm.accountPassword))) };
  return withSSOStepUp((headers) => send(signed, headers));
}

/**
 * Mints a 90-second pairing token. Without `confirm` it relies on the Security
 * page's own step-up, which the server accepts for five minutes and otherwise
 * refuses with 403 `step_up_required`.
 */
export function mintPairing<T>(confirm?: DeviceConfirm): Promise<T> {
  if (!confirm) return postJSON<T>("/api/notifications/pairing", { pageStepUp: true });
  return confirmed(confirm, {}, (b, h) => postJSON<T>("/api/notifications/pairing", b, h));
}

/**
 * A device that redeemed a pairing code and waits for the user's decision, as
 * GET /api/notifications/native/pending serves it. Every string but requestIp,
 * approvalCode and the timestamps is device-supplied. See docs/device-approval.md.
 */
export type PendingDevice = {
  deviceId: string;
  deviceName?: string;
  platform?: string;
  osVersion?: string;
  appVersion?: string;
  userAgent?: string;
  requestIp?: string;
  approvalCode: string;
  requestedAt?: string;
  expiresAt?: string;
};

export async function listPendingDevices(): Promise<PendingDevice[]> {
  const result = await getJSON<{ pending?: PendingDevice[] }>("/api/notifications/native/pending");
  return result.pending ?? [];
}

export function decidePendingDevice(
  deviceId: string,
  decision: "approve" | "deny",
  confirm?: DeviceConfirm
): Promise<unknown> {
  const path = `/api/notifications/native/pending/${encodeURIComponent(deviceId)}/${decision}`;
  if (decision === "approve" && confirm) {
    return confirmed(confirm, { pageStepUp: false }, (b, h) => postJSON(path, b, h));
  }
  return postJSON(path, decision === "approve" ? { pageStepUp: true } : {});
}

export function setPushApproval(confirm: DeviceConfirm, enabled: boolean): Promise<unknown> {
  return confirmed(confirm, { enabled }, (b, h) => putJSON("/api/mfa/push/enabled", b, h));
}

export function setDeviceApprover(confirm: DeviceConfirm, deviceId: string, approver: boolean): Promise<unknown> {
  return confirmed(confirm, { approver }, (b, h) =>
    putJSON(`/api/notifications/native/devices/${encodeURIComponent(deviceId)}/mfa`, b, h));
}
