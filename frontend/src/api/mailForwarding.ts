import { BrowserSessionChanged, getJSON, HttpError, SessionExpiredError, type captureBrowserSession } from "./client";
import { isBlockValue, mailUserHeaders, withConfirmedMailAction, type MailActionProof } from "./mailBlocks";

const endpoint = "/api/mail/forwarding";
export const maxForwardingDestinations = 3;
const destinationIdPattern = /^[\w-]{1,128}$/;

type Destination = { id: string; address: string; verified: boolean };
type ForwardingSettings = { destinationId: string; enabled: boolean; keepCopy: boolean; revision: number };
type Day = { day: string; count: number };
export type MailForwarding = ForwardingSettings & { available: boolean; reason?: string; destinations: Destination[]; days?: Day[] };
export type ForwardingAction =
  | { kind: "update"; settings: ForwardingSettings }
  | { kind: "add"; address: string }
  | { kind: "resend" | "remove"; id: string };

function invalid(): never { throw new Error("Invalid forwarding settings."); }

function readDestination(value: unknown): Destination {
  if (typeof value !== "object" || value === null || !("id" in value) || typeof value.id !== "string" ||
      !destinationIdPattern.test(value.id) || !("address" in value) || typeof value.address !== "string" ||
      !isBlockValue("address", value.address) || !("verified" in value) || typeof value.verified !== "boolean") invalid();
  return { id: value.id, address: value.address, verified: value.verified };
}

function readDay(value: unknown): Day {
  if (typeof value !== "object" || value === null || !("day" in value) || typeof value.day !== "string" ||
      !/^\d{4}-\d{2}-\d{2}$/.test(value.day) || !("count" in value) || typeof value.count !== "number" ||
      !Number.isSafeInteger(value.count) || value.count < 0) invalid();
  const time = Date.parse(value.day);
  if (!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== value.day) invalid();
  return { day: value.day, count: value.count };
}

export async function readMailForwarding(userId: string): Promise<MailForwarding | null> {
  let data: unknown;
  try {
    data = await getJSON<unknown>(endpoint, mailUserHeaders(userId));
  } catch (error) {
    if (error instanceof HttpError && error.status === 404) return null;
    throw error;
  }
  if (typeof data !== "object" || data === null || !("available" in data) || typeof data.available !== "boolean" ||
      !("enabled" in data) || typeof data.enabled !== "boolean" || !("keepCopy" in data) || typeof data.keepCopy !== "boolean" ||
      !("revision" in data) || typeof data.revision !== "number" || !Number.isSafeInteger(data.revision) || data.revision < 0 ||
      !("destinationId" in data) || typeof data.destinationId !== "string" ||
      (data.destinationId !== "" && !destinationIdPattern.test(data.destinationId)) ||
      !("destinations" in data) || !Array.isArray(data.destinations) || data.destinations.length > maxForwardingDestinations) invalid();
  const reason = "reason" in data ? data.reason : undefined;
  if (reason !== undefined && typeof reason !== "string") invalid();
  const rawDays = "days" in data ? data.days : undefined;
  if (rawDays !== undefined && (!Array.isArray(rawDays) || rawDays.length > 30)) invalid();
  const days = rawDays?.map(readDay).sort((a, b) => b.day.localeCompare(a.day));
  const destinations = data.destinations.map(readDestination);
  if (new Set(destinations.map(({ id }) => id)).size !== destinations.length ||
      (days && new Set(days.map(({ day }) => day)).size !== days.length)) invalid();
  return { available: data.available, reason, enabled: data.enabled, keepCopy: data.keepCopy,
    revision: data.revision, destinationId: data.destinationId, destinations, days };
}

export class UnverifiedForwardingChange extends Error {}

export async function changeMailForwarding({ action, browserSession, ...proof }: MailActionProof & {
  action: ForwardingAction; browserSession: ReturnType<typeof captureBrowserSession>;
}): Promise<void> {
  const { isCurrent, writeJSON } = browserSession;
  const assertCurrent = () => { if (!isCurrent()) throw new BrowserSessionChanged(); };
  assertCurrent();
  await withConfirmedMailAction(proof, async (credential, headers) => {
    // writeJSON checks the captured session after derivation and on either KySignOn request.
    let reply: unknown;
    try {
      switch (action.kind) {
        case "update":
          // The revision and consent refer to exactly the settings displayed at confirmation.
          reply = await writeJSON("PUT", endpoint, { ...action.settings, consentVersion: 1, ...credential }, headers);
          break;
        case "add":
          reply = await writeJSON("POST", `${endpoint}/destinations`, { address: action.address, ...credential }, headers);
          break;
        case "resend":
          reply = await writeJSON("POST", `${endpoint}/destinations/${encodeURIComponent(action.id)}/resend`, credential, headers);
          break;
        case "remove":
          reply = await writeJSON("DELETE", `${endpoint}/destinations/${encodeURIComponent(action.id)}`, credential, headers);
          break;
      }
    } catch (error) {
      assertCurrent();
      if (error instanceof SessionExpiredError || (error instanceof HttpError && error.status < 500)) throw error;
      throw new UnverifiedForwardingChange();
    }
    assertCurrent();
    if (reply !== undefined) throw new UnverifiedForwardingChange();
  });
  assertCurrent();
}
