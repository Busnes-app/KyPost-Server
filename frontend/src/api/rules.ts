import { getJSON, postJSON, putJSON, deleteJSON, type captureBrowserSession } from "./client";

export type RuleScope = {
  folders?: string[];
};

export type MatchGroup = {
  op: string;
  conditions: Condition[];
};

export type Condition = {
  negate?: boolean;
  group?: MatchGroup;
  field?: string;
  /** Header name tested when field is "header", e.g. "X-Spam-Flag". */
  header?: string;
  comparator?: string;
  value?: string;
  /** Plus-address part of from/to/cc/bcc (Sieve subaddress): "user" before the +, "detail" after it. */
  part?: "user" | "detail";
};

export type Action = {
  type: string;
  value?: string;
};

export type Rule = {
  id: string;
  name: string;
  enabled: boolean;
  order: number;
  scope: RuleScope;
  match: MatchGroup;
  actions: Action[];
  rev: number;
  createdAt: string;
  updatedAt: string;
  guiEditable: boolean;
};

type RulesListResponse = { rules: Rule[]; revision?: number };

export type ProtectedRuleEdit = {
  write: ReturnType<typeof captureBrowserSession>["writeJSON"];
  headers: Record<string, string>;
  consent: Record<string, string | number>;
};

export async function listRules(): Promise<RulesListResponse> {
  const res = await getJSON<RulesListResponse>("/api/rules");
  return { rules: res.rules ?? [], revision: res.revision };
}

export function createRule(rule: Partial<Rule>): Promise<Rule> {
  return postJSON<Rule>("/api/rules", rule);
}

export function updateRule(id: string, rule: Partial<Rule>, edit?: ProtectedRuleEdit): Promise<Rule> {
  const path = `/api/rules/${encodeURIComponent(id)}`;
  return edit ? edit.write("PUT", path, { ...rule, forwardConsent: edit.consent }, edit.headers) : putJSON<Rule>(path, rule);
}

export function deleteRule(id: string, edit?: ProtectedRuleEdit): Promise<{ ok: boolean; removed: boolean }> {
  const path = `/api/rules/${encodeURIComponent(id)}`;
  return edit ? edit.write("DELETE", path, { forwardConsent: edit.consent }, edit.headers) : deleteJSON(path);
}

export function reorderRules(ids: string[], edit?: ProtectedRuleEdit): Promise<{ ok: boolean }> {
  const path = "/api/rules/reorder";
  return edit ? edit.write("POST", path, { ids, forwardConsent: edit.consent }, edit.headers) : postJSON(path, { ids });
}

export async function getRuleSieve(id: string): Promise<string> {
  const res = await getJSON<{ script: string }>(`/api/rules/${encodeURIComponent(id)}/sieve`);
  return res.script;
}

export function putRuleSieve(id: string, script: string, edit?: ProtectedRuleEdit): Promise<Rule> {
  const path = `/api/rules/${encodeURIComponent(id)}/sieve`;
  return edit ? edit.write("PUT", path, { script, forwardConsent: edit.consent }, edit.headers) : putJSON(path, { script });
}

export type RunRulesResult = {
  scanned: number;
  matched: number;
  applied: number;
  failed: number;
  arrivalOnly?: number;
  /** Messages a rule could not be judged on: encrypted, or unreadable. */
  unjudged?: number;
};

export function runRulesNow(mailbox: string): Promise<RunRulesResult> {
  return postJSON<RunRulesResult>("/api/rules/run", { mailbox });
}
