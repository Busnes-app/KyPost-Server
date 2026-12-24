// What compose is given to edit, a quote or a stored draft, stays whole in the real editor.
import { createElement } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { ComposeWindow } from "../components/ComposeWindow";
import { buildForwardBody, buildReplyBody } from "../pages/read/compose";
import type { InboxEmail } from "../pages/read/types";
import { useCompose, type Compose } from "./useCompose";

vi.mock("../api/signatures", () => ({ getSignatures: async () => ({ signatures: [], defaultId: "", byAddress: {}, onReply: false, onForward: false }) }));
vi.mock("../api/sendas", () => ({ listSendAsAliases: async () => [] }));
vi.mock("../api/scheduled", () => ({ getSendDelay: async () => 0, cancelScheduled: vi.fn() }));

afterEach(() => { cleanup(); window.sessionStorage.clear(); });

const mailboxes = [{ id: "u1", kind: "primary" as const, addresses: ["alice@example.com"] }];
async function editing(body: string): Promise<HTMLElement> {
  const result: { current?: Compose } = {};
  render(createElement(function Harness() {
    const compose = useCompose({ userId: "u1", mailboxes });
    result.current = compose;
    return createElement(ComposeWindow, { compose, mailboxes });
  }));
  act(() => result.current?.openDraftInCompose({ body }));
  const editor = await waitFor(() => {
    const el = document.querySelector<HTMLElement>(".ql-editor");
    if (!el?.textContent) throw new Error("not filled yet");
    return el;
  }, { timeout: 15000 });
  const filled = editor.innerHTML;
  await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
  expect(editor.innerHTML).toBe(filled);
  return editor;
}

const mail = (over: Partial<InboxEmail>): InboxEmail => ({ messageId: "1", sender: "Ann <ann@example.com>", subject: "Rota", status: "read", atUtc: "2026-09-14T10:00:00Z", ...over });

it.each([
  ["a plain-text message", { body: "First  line\n\n> older <b>\nLast line", bodyMode: "plain" as const }, ["First \u00a0line".replace(" \u00a0", "\u00a0 "), "> older <b>", "Last line"]],
  ["a message in <div>s", { body: "<div dir=\"ltr\">Hello<div>second <b>part</b></div></div>", bodyMode: "html" as const }, ["Hello", "second part"]],
  ["a message with a list and a table", { body: "<ul><li>one</li><li>two</li></ul><div><table><tbody><tr><td>cell</td></tr></tbody></table></div>", bodyMode: "html" as const }, ["one", "two", "cell"]]
])("a reply and a forward keep %s", async (_name, over, texts) => {
  for (const build of [buildReplyBody, buildForwardBody]) {
    const editor = await editing(build(mail(over)));
    for (const text of ["Rota", ...texts]) expect(editor.textContent).toContain(text);
    cleanup();
  }
});

it("shows a quoted plain-text message as a quote, line by line", async () => {
  const editor = await editing(buildReplyBody(mail({ body: "one\ntwo", bodyMode: "plain" })));
  expect(Array.from(editor.querySelectorAll("blockquote")).map((q) => q.textContent)).toEqual(expect.arrayContaining(["one", "two"]));
});

it("keeps a draft of another client whole", async () => {
  const editor = await editing("<div>Dear all,</div><div><br></div><pre>  indented</pre><ol><li>first</li></ol><p>Bye</p>");
  for (const text of ["Dear all,", "  indented", "first", "Bye"]) expect(editor.textContent).toContain(text);
});

it("leaves a body the editor wrote itself exactly as it is", async () => {
  const own = "<p>Hi  there</p><p><br></p><h1>Head</h1><blockquote>said</blockquote><p><strong>bold</strong></p>";
  expect((await editing(own)).innerHTML).toBe(own);
});
