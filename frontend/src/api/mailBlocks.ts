import { credentialFields, deriveCredential } from "./auth";
import { deleteJSON, getJSON, HttpError, postJSON } from "./client";
import { withSSOStepUp } from "./stepup";

const endpoint = "/api/mail/blocks";
const dayMs = 86_400_000;
const blockId = /^[0-9a-f]{32}$/;

export const mailBlockScopeNote = "Only personal mail received through native SMTP or continuous Cloudflare pickup is covered. The one-message Cloudflare pilot and external IMAP are not affected.";

export type BlockTarget = { kind: "address" | "domain"; value: string };
export type MailBlock = BlockTarget & { id: string };
export type MailBlocks = { blocks: MailBlock[]; days: { date: string; count: number }[] };
export type MailBlockSession = { userId: string; kySignOn: boolean; hasPassword: boolean };
export type MailBlockAction = { type: "add"; target: BlockTarget } | { type: "remove"; target: MailBlock };
export type MailActionConfirmation = { kind: "sso" } | { kind: "local"; password: string; code: string };

export const mailUserHeaders = (userId: string) => ({ "X-KyPost-User": userId });
const isKind = (kind: unknown): kind is BlockTarget["kind"] => kind === "address" || kind === "domain";

// Screen out incomplete or decorated input before asking for credentials. The
// server still decides validity and canonicalizes the domain (IDNA) and case.
export function isBlockValue(kind: BlockTarget["kind"], value: string): boolean {
  if (!value || /[\s\p{Cc}\p{Cf}\p{Cs}<>(),;:"\\\[\]]/u.test(value) || new TextEncoder().encode(value).length > 320) return false;
  const parts = value.split("@");
  const domain = parts[parts.length - 1];
  return (kind === "domain" ? parts.length === 1 : parts.length === 2 && parts[0] !== "") &&
    domain !== "" && !/[*\/?#%]/.test(domain);
}

export function readBlock(value: unknown): MailBlock {
  if (typeof value !== "object" || value === null || !("id" in value) || !("kind" in value) || !("value" in value) ||
      typeof value.id !== "string" || !blockId.test(value.id) || !isKind(value.kind) ||
      typeof value.value !== "string" || !isBlockValue(value.kind, value.value)) {
    throw new Error("Invalid sender block.");
  }
  return { id: value.id, kind: value.kind, value: value.value };
}

export function matchesBlock(target: BlockTarget, block: MailBlock): boolean {
  if (target.kind !== block.kind) return false;
  const lowerASCII = (part: string) => part.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  const at = target.value.lastIndexOf("@");
  const domain = lowerASCII(target.value.slice(at + 1));
  const blockAt = block.value.lastIndexOf("@");
  // The server performs IDNA conversion; for an international domain don't
  // try to duplicate it here. The local part is only ever ASCII-folded.
  return lowerASCII(target.value.slice(0, at + 1)) === block.value.slice(0, blockAt + 1) &&
    (/[^\x00-\x7f]/.test(domain) || domain === block.value.slice(blockAt + 1));
}

function readDay(value: unknown): MailBlocks["days"][number] {
  if (typeof value !== "object" || value === null || !("date" in value) || !("count" in value) ||
      typeof value.date !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value.date) ||
      typeof value.count !== "number" || !Number.isSafeInteger(value.count) || value.count < 0) {
    throw new Error("Invalid sender block count.");
  }
  const time = Date.parse(value.date);
  if (!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== value.date) {
    throw new Error("Invalid sender block date.");
  }
  return { date: value.date, count: value.count };
}

export async function listMailBlocks(userId: string): Promise<MailBlocks | null> {
  let data: unknown;
  try {
    data = await getJSON<unknown>(endpoint, mailUserHeaders(userId));
  } catch (error) {
    if (error instanceof HttpError && error.status === 404) return null;
    throw error;
  }
  if (typeof data !== "object" || data === null || !("blocks" in data) || !Array.isArray(data.blocks) || data.blocks.length > 500 ||
      !("days" in data) || !Array.isArray(data.days) || data.days.length !== 30) {
    throw new Error("Invalid sender block list.");
  }
  const blocks = data.blocks.map(readBlock);
  const days = data.days.map(readDay).sort((a, b) => a.date.localeCompare(b.date));
  if (new Set(blocks.map((block) => block.id)).size !== blocks.length ||
      new Set(blocks.map((block) => `${block.kind}:${block.value}`)).size !== blocks.length ||
      days.some((day, index) => index > 0 && Date.parse(day.date) - Date.parse(days[index - 1].date) !== dayMs)) {
    throw new Error("Invalid sender block list.");
  }
  return { blocks, days };
}

export async function mailBlockMFAEnabled(userId: string): Promise<boolean> {
  const data = await getJSON<unknown>("/api/mfa/status", mailUserHeaders(userId));
  if (typeof data !== "object" || data === null || !("totpEnabled" in data) || typeof data.totpEnabled !== "boolean") {
    throw new Error("Invalid two-factor status.");
  }
  return data.totpEnabled;
}

export class UnverifiedMailBlockChange extends Error {}

export type MailActionProof = {
  userId: string; confirmation: MailActionConfirmation; signal: AbortSignal; purpose: string;
};

export async function withConfirmedMailAction({ userId, confirmation, signal, purpose }: MailActionProof,
  request: (credential: Record<string, string>, headers: Record<string, string>) => Promise<void>,
): Promise<void> {
  const headers = mailUserHeaders(userId);
  signal.throwIfAborted();
  const credential = confirmation.kind === "local"
    ? { ...credentialFields(await deriveCredential("", confirmation.password, headers)), ...(confirmation.code && { code: confirmation.code }) }
    : {};
  const send = (grant: Record<string, string>) => {
    signal.throwIfAborted();
    return request(credential, { ...headers, ...grant });
  };
  if (confirmation.kind === "sso") await withSSOStepUp(send, purpose, { headers, signal });
  else await send({});
  signal.throwIfAborted();
}

export async function changeMailBlock({ action, ...proof }: MailActionProof & { action: MailBlockAction }): Promise<void> {
  await withConfirmedMailAction(proof, async (credential, headers) => {
    const { kind, value } = action.target;
    try {
      if (action.type === "add") {
        const reply = await postJSON<unknown>(endpoint, { kind, value, ...credential }, headers);
        if (typeof reply === "object" && reply !== null && "block" in reply && matchesBlock(action.target, readBlock(reply.block))) return;
      } else if (blockId.test(action.target.id)) {
        const reply = await deleteJSON<unknown>(`${endpoint}/${action.target.id}`, credential, headers);
        if (typeof reply === "object" && reply !== null && "removed" in reply && reply.removed === true) return;
      }
    } catch (error) {
      if (error instanceof HttpError && error.status < 500) throw error;
    }
    throw new UnverifiedMailBlockChange();
  });
}
