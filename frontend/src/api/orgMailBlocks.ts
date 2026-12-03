import { postJSON } from "./client";
import { mailUserHeaders, matchesBlock, readBlock, withConfirmedMailAction, type MailActionProof, type MailBlock, type MailBlockAction } from "./mailBlocks";

const base = "/api/org/mail/blocks";
const requestID = /^[0-9a-f]{64}$/;

type OrgBlockAction = { type: "list" } | MailBlockAction;
export type PendingOrgBlock = { request: string; portalUrl: string; action: OrgBlockAction };

export async function stageOrgBlock(action: OrgBlockAction, userId: string, proof?: MailActionProof): Promise<PendingOrgBlock> {
  const body = action.type === "add" ? { action: action.type, kind: action.target.kind, value: action.target.value }
    : action.type === "remove" ? { action: action.type, id: action.target.id } : { action: action.type };
  const stage = (headers: Record<string, string>) => postJSON<unknown>(`${base}/requests`, body, headers);
  let reply: unknown;
  if (action.type === "list") reply = await stage(mailUserHeaders(userId));
  else if (proof?.confirmation.kind === "sso" && proof.userId === userId) {
    await withConfirmedMailAction(proof, async (_, headers) => { reply = await stage(headers); });
  }
  if (typeof reply !== "object" || reply === null || !("request" in reply) || typeof reply.request !== "string" ||
      !requestID.test(reply.request) || !("portalUrl" in reply) || typeof reply.portalUrl !== "string") {
    throw new Error("Invalid organization approval request.");
  }
  const portal = new URL(reply.portalUrl);
  if (portal.protocol !== "https:" || portal.username || portal.password || portal.search ||
      new URLSearchParams(portal.hash.slice(1)).get("request") !== reply.request) {
    throw new Error("Invalid organization approval link.");
  }
  return { request: reply.request, portalUrl: portal.href, action };
}

export async function finishOrgBlock(pending: PendingOrgBlock, userId: string, current: MailBlock[]): Promise<MailBlock[]> {
  const reply = await postJSON<unknown>(`${base}/requests/${encodeURIComponent(pending.request)}/finish`, {}, mailUserHeaders(userId));
  const action = pending.action;
  if (typeof reply === "object" && reply !== null) {
    if (action.type === "list" && "blocks" in reply && Array.isArray(reply.blocks) && reply.blocks.length <= 2000) {
      const blocks = reply.blocks.map(readBlock);
      if (new Set(blocks.map((block) => block.id)).size === blocks.length &&
          new Set(blocks.map((block) => `${block.kind}:${block.value}`)).size === blocks.length) return blocks;
    }
    if (action.type === "add" && "block" in reply) {
      const block = readBlock(reply.block);
      if (matchesBlock(action.target, block)) return [...current.filter((entry) => entry.id !== block.id), block];
    }
    if (action.type === "remove" && "removed" in reply && reply.removed === true) {
      return current.filter((block) => block.id !== action.target.id);
    }
  }
  throw new Error("Could not verify the result. Load the organization list again before retrying.");
}
