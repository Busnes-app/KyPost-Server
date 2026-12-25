import { useEffect, useState } from "react";
import { BrowserSessionChanged, captureBrowserSession, getJSON, HttpError, toErrorMessage } from "../../api/client";
import {
  type Action,
  type Condition,
  type MatchGroup,
  type ProtectedRuleEdit,
  type Rule,
  type RunRulesResult,
  createRule,
  deleteRule,
  getRuleSieve,
  listRules,
  putRuleSieve,
  reorderRules,
  runRulesNow,
  updateRule
} from "../../api/rules";
import { isOwnMailbox, mailboxName, useMailboxes } from "../../app/mailboxes";
import { RulesHelpModal } from "../../components/RulesHelpModal";
import { MailActionDialog } from "../../components/MailBlockDialog";
import { withConfirmedMailAction, type MailActionProof } from "../../api/mailBlocks";
import { readMailForwarding, type MailForwarding } from "../../api/mailForwarding";
import { useAuth } from "../../auth";
import { visible } from "../../lib/visibleText";
import { ACTION_TYPES, ruleActionsError } from "../../lib/ruleActions";
import { APP_NAME } from "../../brand";

const FIELD_OPTIONS = ["from", "to", "cc", "bcc", "subject", "body", "keyword", "header"] as const;
const COMPARATOR_OPTIONS = ["contains", "is", "matches", "regex"] as const;
// "exists" compiles to a Sieve exists test, which only headers have.
const EXISTS_FIELDS: readonly string[] = ["from", "to", "cc", "bcc", "subject", "header"];
// Plus-address parts (Sieve subaddress) apply to address fields only.
const ADDRESS_FIELDS: readonly string[] = ["from", "to", "cc", "bcc"];
const PART_LABELS = { "": "whole address", user: "name before +", detail: "tag after +" } as const;
type ConfirmRuleEdit = { title: string; write: (proof: MailActionProof) => Promise<void>; after: () => void };

function actionNeedsValue(type: string): boolean {
  return type === "keyword" || type === "unkeyword" || type === "move";
}

function actionValueLabel(type: string): string {
  return type === "move" ? "Target folder" : "Keyword";
}

function summarizeCondition(c: Condition): string {
  if (c.group) {
    const joiner = c.group.op === "anyof" ? " OR " : " AND ";
    return "(" + c.group.conditions.map(summarizeCondition).join(joiner) + ")";
  }
  const neg = c.negate ? "NOT " : "";
  const field = c.field === "header" ? `header ${c.header ?? ""}` : c.part ? `${c.field} ${PART_LABELS[c.part]}` : c.field;
  return `${neg}${field} ${c.comparator}${c.value ? ` "${c.value}"` : ""}`;
}

function summarizeAction(a: Action): string {
  switch (a.type) {
    case "keyword":
      return `add keyword "${a.value ?? ""}"`;
    case "unkeyword":
      return `remove keyword "${a.value ?? ""}"`;
    case "move":
      return `move to "${a.value ?? ""}"`;
    case "redirect":
      return "redirect and keep a copy";
    case "read":
      return "mark as read";
    case "archive":
      return "archive";
    case "spam":
      return "mark as spam";
    case "delete":
      return "delete";
    case "stop":
      return "stop processing further rules";
    default:
      return a.type;
  }
}

function summarizeRule(rule: Rule): string {
  const op = rule.match.op === "anyof" ? "ANY" : "ALL";
  const conditions = rule.match.conditions.map(summarizeCondition).join(", ") || "(no conditions)";
  const actions = rule.actions.map(summarizeAction).join(", ") || "(no actions)";
  return `If ${op} of: ${conditions} → ${actions}`;
}

function blankRule(): Partial<Rule> {
  return {
    name: "New rule",
    enabled: false,
    scope: {},
    match: { op: "allof", conditions: [{ field: "from", comparator: "contains", value: "" }] },
    actions: [{ type: "archive" }]
  };
}

export function Filters() {
  const { userId, ssoSession, hasPassword, mustChangePassword, exportOnly } = useAuth();
  const session = userId && !mustChangePassword && !exportOnly
    ? { userId, kySignOn: ssoSession === true, hasPassword: hasPassword !== false }
    : null;
  const [forwarding, setForwarding] = useState<{ owner: string; view: MailForwarding } | null>(null);
  const [confirmation, setConfirmation] = useState<ConfirmRuleEdit | null>(null);
  const [revision, setRevision] = useState<number>();
  const [draftRevision, setDraftRevision] = useState<number>();
  const [scriptRevision, setScriptRevision] = useState<Record<string, number | undefined>>({});
  const [rules, setRules] = useState<Rule[]>([]);
  const hasRedirects = rules.some((rule) => rule.actions.some((action) => action.type === "redirect"));
  const forwardingView = forwarding?.owner === userId ? forwarding?.view : undefined;
  const verified = forwardingView?.destinations.filter((item) => item.verified) ?? [];
  const canRedirect = forwardingView?.available === true && verified.length > 0 && revision !== undefined;

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Rule | null>(null);
  const [scriptMode, setScriptMode] = useState<Record<string, boolean>>({});
  const [scriptText, setScriptText] = useState<Record<string, string>>({});
  const [scriptError, setScriptError] = useState<Record<string, string>>({});
  const [scriptBusy, setScriptBusy] = useState<Record<string, boolean>>({});
  const [availableKeywords, setAvailableKeywords] = useState<string[]>([]);
  const [runFolder, setRunFolder] = useState("INBOX");
  const { mailboxes, selected } = useMailboxes();
  const runMailbox = selected ? mailboxes.find((m) => m.id === selected) : undefined;
  const [runBusy, setRunBusy] = useState(false);
  const [runError, setRunError] = useState("");
  const [runResult, setRunResult] = useState<RunRulesResult | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const [creatingRule, setCreatingRule] = useState(false);

  // The server rejects these outright (rules.ValidateRule); showing the reason
  // while the rule is being composed beats surfacing it as a 400 on Save.
  const draftActionsError = draft ? ruleActionsError(draft.actions) : "";

  async function loadRules() {
    setLoading(true);
    setError("");
    try {
      const list = await listRules();
      setRules(list.rules);
      setRevision(list.revision);
      return list.revision;
    } catch (e) {
      setError(toErrorMessage(e, "failed to load rules"));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadRules();
    getJSON<{ configured: string[]; imap: string[] }>("/api/labels")
      .then((data) => {
        const merged = new Set([...(data.configured ?? []), ...(data.imap ?? [])]);
        setAvailableKeywords(Array.from(merged).sort());
      })
      .catch(() => setAvailableKeywords([]));
  }, []);

  useEffect(() => {
    if (!userId) return;
    let active = true;
    void readMailForwarding(userId).then((view) => {
      if (active && view) setForwarding({ owner: userId, view });
    }, () => {});
    return () => { active = false; };
  }, [userId]);

  async function editRule(title: string, write: (edit?: ProtectedRuleEdit) => Promise<unknown>,
    after: () => void, expected = revision, introducesRedirect = false) {
    if (!hasRedirects && !introducesRedirect) {
      await write();
      after();
      return;
    }
    if (!session || (!session.hasPassword && !session.kySignOn) || expected === undefined) {
      throw new Error("Sign in again and reload filters before changing rules that redirect mail.");
    }
    const browserSession = captureBrowserSession();
    setConfirmation({ title, after, write: (proof) => withConfirmedMailAction(proof, async (credential, headers) => {
      await write({ write: browserSession.writeJSON, headers, consent: { revision: expected, version: 1, ...credential } });
    }) });
  }

  async function handleCreateRule() {
    if (creatingRule) return;
    setCreatingRule(true);
    setError("");
    try {
      const created = await createRule(blankRule());
      const savedRevision = await loadRules();
      setDraftRevision(savedRevision);
      setExpandedId(created.id);
      setDraft(created);
    } catch (e) {
      setError(toErrorMessage(e, "failed to create rule"));
    } finally {
      setCreatingRule(false);
    }
  }

  async function handleToggleEnabled(rule: Rule) {
    setError("");
    try {
      await editRule("Confirm rule change", (edit) => updateRule(rule.id, { ...rule, enabled: !rule.enabled }, edit), () => { void loadRules(); });
    } catch (e) {
      setError(toErrorMessage(e, "failed to update rule"));
    }
  }

  async function handleDeleteRule(id: string) {
    if (!hasRedirects && !window.confirm("Delete this rule?")) return;
    setError("");
    try {
      await editRule("Confirm rule deletion", (edit) => deleteRule(id, edit), () => {
        if (expandedId === id) {
          setExpandedId(null);
          setDraft(null);
        }
        void loadRules();
      });
    } catch (e) {
      setError(toErrorMessage(e, "failed to delete rule"));
    }
  }

  async function handleMove(index: number, direction: -1 | 1) {
    const target = index + direction;
    if (target < 0 || target >= rules.length) return;
    const ids = rules.map((r) => r.id);
    const [moved] = ids.splice(index, 1);
    ids.splice(target, 0, moved);
    setError("");
    try {
      await editRule("Confirm rule order", (edit) => reorderRules(ids, edit), () => { void loadRules(); });
    } catch (e) {
      setError(toErrorMessage(e, "failed to reorder rules"));
    }
  }

  function beginEdit(rule: Rule) {
    setExpandedId(rule.id);
    setDraft(structuredClone(rule));
    setDraftRevision(revision);
  }

  function updateDraftMatch(next: MatchGroup) {
    setDraft((current) => (current ? { ...current, match: next } : current));
  }

  function updateDraftCondition(index: number, patch: Partial<Condition>) {
    if (!draft) return;
    const conditions = draft.match.conditions.slice();
    conditions[index] = { ...conditions[index], ...patch };
    updateDraftMatch({ ...draft.match, conditions });
  }

  function addDraftCondition() {
    if (!draft) return;
    updateDraftMatch({
      ...draft.match,
      conditions: [...draft.match.conditions, { field: "from", comparator: "contains", value: "" }]
    });
  }

  function removeDraftCondition(index: number) {
    if (!draft) return;
    const conditions = draft.match.conditions.filter((_, i) => i !== index);
    updateDraftMatch({ ...draft.match, conditions });
  }

  function updateDraftAction(index: number, patch: Partial<Action>) {
    if (!draft) return;
    const actions = draft.actions.slice();
    actions[index] = { ...actions[index], ...patch };
    setDraft({ ...draft, actions });
  }

  // "keyword", not "archive": archive is visibility-changing and so must be the
  // rule's last action, which made the default for "+ Action" the one type that
  // is invalid to append to a rule that already ends in one.
  function addDraftAction() {
    if (!draft) return;
    setDraft({ ...draft, actions: [...draft.actions, { type: "keyword", value: "" }] });
  }

  function removeDraftAction(index: number) {
    if (!draft) return;
    setDraft({ ...draft, actions: draft.actions.filter((_, i) => i !== index) });
  }

  async function saveDraft() {
    if (!draft) return;
    setError("");
    try {
      await editRule("Confirm filter change", (edit) => updateRule(draft.id, draft, edit), () => {
        setExpandedId(null);
        setDraft(null);
        void loadRules();
      }, draftRevision, draft.actions.some((action) => action.type === "redirect"));
    } catch (e) {
      setError(toErrorMessage(e, "failed to save rule"));
    }
  }

  async function toggleScriptView(rule: Rule) {
    const nowOn = !scriptMode[rule.id];
    setScriptMode((current) => ({ ...current, [rule.id]: nowOn }));
    if (!nowOn) return;
    setScriptBusy((current) => ({ ...current, [rule.id]: true }));
    setScriptError((current) => ({ ...current, [rule.id]: "" }));
    try {
      const script = await getRuleSieve(rule.id);
      setScriptText((current) => ({ ...current, [rule.id]: script }));
      setScriptRevision((current) => ({ ...current, [rule.id]: revision }));
    } catch (e) {
      setScriptError((current) => ({ ...current, [rule.id]: toErrorMessage(e, "failed to load script") }));
    } finally {
      setScriptBusy((current) => ({ ...current, [rule.id]: false }));
    }
  }

  async function saveScript(rule: Rule) {
    const text = scriptText[rule.id] ?? "";
    setScriptBusy((current) => ({ ...current, [rule.id]: true }));
    setScriptError((current) => ({ ...current, [rule.id]: "" }));
    try {
      await editRule("Confirm Sieve change", (edit) => putRuleSieve(rule.id, text, edit), () => {
        void loadRules().then(async (savedRevision) => {
          const recompiled = await getRuleSieve(rule.id);
          setScriptText((current) => ({ ...current, [rule.id]: recompiled }));
          setScriptRevision((current) => ({ ...current, [rule.id]: savedRevision }));
        }).catch((error: unknown) => setScriptError((current) => ({ ...current, [rule.id]: toErrorMessage(error, "failed to reload script") })));
      }, scriptRevision[rule.id], /\bredirect\b/i.test(text));
    } catch (e) {
      // A parse error must NOT discard the user's edits — leave scriptText
      // exactly as they typed it, just show the error.
      setScriptError((current) => ({ ...current, [rule.id]: toErrorMessage(e, "failed to save script") }));
    } finally {
      setScriptBusy((current) => ({ ...current, [rule.id]: false }));
    }
  }

  async function handleRunNow() {
    setRunBusy(true);
    setRunError("");
    setRunResult(null);
    try {
      const result = await runRulesNow(runFolder.trim() || "INBOX");
      setRunResult(result);
    } catch (e) {
      setRunError(toErrorMessage(e, "failed to run rules"));
    } finally {
      setRunBusy(false);
    }
  }

  return (
    <>
      <header className="security-header">
        <p>Automatically tag, move, or act on incoming mail — rules run on every new message and can also be run on demand against existing mail.</p>
        <p>Rules about the subject or text can't look into encrypted mail, so they leave it alone; rules about the sender, recipients or labels still work.</p>
        <button type="button" className="contacts-action" onClick={() => setHelpOpen(true)}>
          How to write rules
        </button>
      </header>

      <RulesHelpModal isOpen={helpOpen} onClose={() => setHelpOpen(false)} />
      {confirmation && session && <MailActionDialog title={confirmation.title} session={session}
        target={verified.map(({ address }) => address).join(", ") || "Your saved forwarding destinations"}
        explanation={`${APP_NAME} sends matching new mail, including attachments, before encrypting your ${APP_NAME} copy. The destination mail service can read it. Rule redirects always keep a copy in ${APP_NAME} and do not forward old mail.`}
        consentLabel={`I understand that redirected mail is not end-to-end encrypted by ${APP_NAME}.`}
        change={confirmation.write} refreshMessage={(error) => error instanceof BrowserSessionChanged ||
          (error instanceof HttpError && (error.status === 409 || error.status === 404)) ? "Reload filters and check the verified destinations before trying again." : undefined}
        onDismiss={(refresh) => { setConfirmation(null); if (refresh) void loadRules(); }}
        onSaved={() => { setConfirmation(null); confirmation.after(); }} />}

      {error ? <p className="security-muted">{error}</p> : null}

      <div className="security-layout">
        <div className="security-card">
          <div className="security-card-head">
            <h3>Mailbox Rules</h3>
            <button type="button" onClick={handleCreateRule} disabled={creatingRule}>
              + New rule
            </button>
          </div>

          {loading ? <p className="security-muted">Loading…</p> : null}
          {!loading && rules.length === 0 ? <p className="security-muted">No rules yet.</p> : null}

          {rules.map((rule, index) => (
            <div className="security-section rule-row" key={rule.id}>
              <div className="rule-row-head">
                <label className="security-check">
                  <input type="checkbox" checked={rule.enabled} onChange={() => void handleToggleEnabled(rule)} />
                  <strong>{rule.name}</strong>
                </label>
                <div className="security-actions">
                  <button type="button" onClick={() => handleMove(index, -1)} disabled={index === 0}>
                    ↑
                  </button>
                  <button type="button" onClick={() => handleMove(index, 1)} disabled={index === rules.length - 1}>
                    ↓
                  </button>
                  <button type="button" onClick={() => beginEdit(rule)}>
                    Edit
                  </button>
                  <button type="button" onClick={() => void toggleScriptView(rule)}>
                    {scriptMode[rule.id] ? "Hide script" : "View as script"}
                  </button>
                  <button type="button" className="security-action-danger" onClick={() => void handleDeleteRule(rule.id)}>
                    Delete
                  </button>
                </div>
              </div>
              <p className="security-muted rule-summary">{summarizeRule(rule)}</p>

              {scriptMode[rule.id] ? (
                <div className="rule-script-editor">
                  {scriptBusy[rule.id] ? <p className="security-muted">Loading…</p> : null}
                  <textarea
                    className="rule-script-textarea"
                    value={scriptText[rule.id] ?? ""}
                    onChange={(e) => setScriptText((current) => ({ ...current, [rule.id]: e.target.value }))}
                    rows={8}
                    spellCheck={false}
                  />
                  {scriptError[rule.id] ? <p className="rule-script-error">{scriptError[rule.id]}</p> : null}
                  <div className="security-actions">
                    <button type="button" onClick={() => void saveScript(rule)} disabled={scriptBusy[rule.id]}>
                      Save script
                    </button>
                  </div>
                </div>
              ) : null}

              {expandedId === rule.id && draft ? (
                <div className="rule-builder">
                  {!draft.guiEditable ? (
                    <p className="security-muted">
                      This rule's conditions are too complex for the visual builder (hand-edited script with nested
                      groups) — use "View as script" above to edit it.
                    </p>
                  ) : (
                    <>
                      <label>
                        <div>Name</div>
                        <input
                          type="text"
                          value={draft.name}
                          onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                        />
                      </label>

                      <label>
                        <div>Match</div>
                        <select
                          value={draft.match.op}
                          onChange={(e) => updateDraftMatch({ ...draft.match, op: e.target.value })}
                        >
                          <option value="allof">ALL of the following (AND)</option>
                          <option value="anyof">ANY of the following (OR)</option>
                        </select>
                      </label>

                      {draft.match.conditions.map((c, i) => (
                        <div className="rule-condition-row" key={i}>
                          <label className="security-check">
                            <input
                              type="checkbox"
                              checked={!!c.negate}
                              onChange={(e) => updateDraftCondition(i, { negate: e.target.checked })}
                            />
                            NOT
                          </label>
                          <select
                            value={c.field}
                            onChange={(e) =>
                              updateDraftCondition(i, {
                                field: e.target.value,
                                ...(c.comparator === "exists" && !EXISTS_FIELDS.includes(e.target.value)
                                  ? { comparator: "contains" }
                                  : {}),
                                ...(ADDRESS_FIELDS.includes(e.target.value) ? {} : { part: undefined })
                              })
                            }
                          >
                            {FIELD_OPTIONS.map((f) => (
                              <option key={f} value={f}>
                                {f}
                              </option>
                            ))}
                          </select>
                          {c.field === "header" && (
                            <input
                              type="text"
                              aria-label="Header name"
                              value={c.header ?? ""}
                              onChange={(e) => updateDraftCondition(i, { header: e.target.value })}
                              placeholder="X-Spam-Flag"
                            />
                          )}
                          {ADDRESS_FIELDS.includes(c.field ?? "") && c.comparator !== "exists" && (
                            <select
                              aria-label="Address part"
                              value={c.part ?? ""}
                              onChange={(e) => updateDraftCondition(i, { part: (e.target.value || undefined) as Condition["part"] })}
                            >
                              {(Object.keys(PART_LABELS) as (keyof typeof PART_LABELS)[]).map((p) => (
                                <option key={p} value={p}>
                                  {PART_LABELS[p]}
                                </option>
                              ))}
                            </select>
                          )}
                          <select
                            value={c.comparator}
                            onChange={(e) => updateDraftCondition(i, { comparator: e.target.value })}
                          >
                            {COMPARATOR_OPTIONS.map((c2) => (
                              <option key={c2} value={c2}>
                                {c2}
                              </option>
                            ))}
                            {EXISTS_FIELDS.includes(c.field ?? "") && !c.part && (
                              <option value="exists">exists</option>
                            )}
                          </select>
                          {c.comparator !== "exists" && (
                            <input
                              type="text"
                              value={c.value ?? ""}
                              onChange={(e) => updateDraftCondition(i, { value: e.target.value })}
                              placeholder="value"
                            />
                          )}
                          <button type="button" onClick={() => removeDraftCondition(i)}>
                            Remove
                          </button>
                        </div>
                      ))}
                      <div className="security-actions">
                        <button type="button" onClick={addDraftCondition}>
                          + Condition
                        </button>
                      </div>

                      <div>Actions</div>
                      {draft.actions.map((a, i) => (
                        <div className="rule-action-row" key={i}>
                          <select value={a.type} onChange={(e) => updateDraftAction(i, { type: e.target.value, value: "" })}>
                            {ACTION_TYPES.filter((t) => t !== "redirect" || canRedirect || a.type === "redirect").map((t) => (
                              <option key={t} value={t}>
                                {t === "redirect" ? "Redirect and keep a copy" : t}
                              </option>
                            ))}
                          </select>
                          {a.type === "redirect" ? (
                            <select aria-label="Verified forwarding destination" value={a.value ?? ""}
                              onChange={(e) => updateDraftAction(i, { value: e.target.value })}>
                              <option value="">Choose a verified address</option>
                              {a.value && !verified.some(({ id }) => id === a.value) && <option value={a.value}>Destination unavailable</option>}
                              {verified.map(({ id, address }) => <option key={id} value={id}>{visible(address)}</option>)}
                            </select>
                          ) : actionNeedsValue(a.type) ? (
                            <input
                              type="text"
                              value={a.value ?? ""}
                              onChange={(e) => updateDraftAction(i, { value: e.target.value })}
                              placeholder={actionValueLabel(a.type)}
                              list={a.type !== "move" ? "rule-keyword-options" : undefined}
                            />
                          ) : null}
                          <button type="button" onClick={() => removeDraftAction(i)}>
                            Remove
                          </button>
                        </div>
                      ))}
                      <div className="security-actions">
                        <button type="button" onClick={addDraftAction}>
                          + Action
                        </button>
                      </div>
                      {draftActionsError ? <p className="rule-script-error">{draftActionsError}</p> : null}
                    </>
                  )}

                  <div className="security-actions">
                    <button
                      type="button"
                      className="btn-primary"
                      onClick={saveDraft}
                      disabled={!draft.guiEditable || draftActionsError !== ""}
                    >
                      Save
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setExpandedId(null);
                        setDraft(null);
                      }}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          ))}

          <datalist id="rule-keyword-options">
            {availableKeywords.map((kw) => (
              <option key={kw} value={kw} />
            ))}
          </datalist>
        </div>

        <div className="security-card">
          <div className="security-card-head">
            <h3>Run rules now</h3>
          </div>
          <div className="security-section">
            <p className="security-muted">
              Apply every enabled rule to existing mail in a folder right now, independent of the automatic poller.
            </p>
            {isOwnMailbox(mailboxes, selected) ? <>
            {runMailbox ? <p className="security-muted">Runs in the mailbox you have open: {mailboxName(runMailbox)}</p> : null}
            <label>
              <div>Folder</div>
              <input type="text" value={runFolder} onChange={(e) => setRunFolder(e.target.value)} placeholder="INBOX" />
            </label>
            <div className="security-actions">
              <button type="button" onClick={() => void handleRunNow()} disabled={runBusy}>
                {runBusy ? "Running…" : "Run rules now"}
              </button>
            </div>
            </> : <p className="security-muted">A shared mailbox is open, and only its owner can run rules there. Open one of your own mailboxes to run them.</p>}
            {runError ? <p className="security-muted">{runError}</p> : null}
            {runResult ? (
              <ul className="rule-run-results">
                <li>Scanned: {runResult.scanned}</li>
                <li>Matched: {runResult.matched}</li>
                <li>Applied: {runResult.applied}</li>
                <li>Failed: {runResult.failed}</li>
                {!!runResult.arrivalOnly && <li>Redirect skipped for {runResult.arrivalOnly} messages: redirects run only on new arrivals.</li>}
                {!!runResult.unjudged && <li>Not judged by every rule: {runResult.unjudged}, because they are encrypted or can't be read.</li>}
              </ul>
            ) : null}
          </div>
        </div>
      </div>
    </>
  );
}
