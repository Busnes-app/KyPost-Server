import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ComposeWindow } from "./ComposeWindow";
import type { Compose } from "../hooks/useCompose";
import { MailboxContext } from "../app/mailboxes";
import { AuthContext } from "../auth";
import type { RecipientFieldState, RecipientToken } from "../lib/recipients";

afterEach(cleanup);

// Only the fields the window reads matter; anything else is a no-op.
const fake = (fields: Record<string, unknown>) => new Proxy(fields, {
  get: (target, key: string) => (key in target ? target[key] : key.endsWith("Ref") ? { current: null } : () => {})
}) as unknown as Compose;

describe("ComposeWindow New meeting", () => {
  const compose = fake({
    composeBillingURL: "", composeEncryptBlocked: "", composeCloseBlocked: "", composeHolds: [],
    composeOpen: true, composeSending: false, composeSavingDraft: false, composeFromChoices: [], composeFromMasked: false, composeFromRequired: false, composeAccountOnly: false, sendAsOptions: [],
    composeTo: { tokens: [{ email: "bob@example.net", isCustom: true }], draft: "" },
    composeCc: { tokens: [{ email: "carol@example.org", isCustom: true }], draft: "" },
    composeBcc: { tokens: [{ email: "hidden@example.org", isCustom: true }], draft: "" },
    composeSubject: "Budget", composeAttachments: [], composeRecipientTiers: {},
    drive: { driveStatus: { available: false }, driveOffer: [], driveUploads: [], driveOutside: null }
  });

  it("is absent without KyCalendar and opens the editor with subject, To and Cc (never Bcc)", async () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    const { unmount } = render(<ComposeWindow compose={compose} mailboxes={[]} />);
    expect(screen.queryByRole("button", { name: "New meeting", hidden: true })).toBeNull();
    unmount();
    render(<ComposeWindow compose={compose} mailboxes={[]} calendarOrigin="https://cal.example" />);
    await userEvent.click(screen.getByRole("button", { name: "New meeting", hidden: true }));
    expect(open).toHaveBeenCalledWith("https://cal.example/new?title=Budget&attendees=bob%40example.net%2Ccarol%40example.org", "_blank", "noopener,noreferrer");
    open.mockRestore();
  });

  it("is absent while the mailbox list is not known", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    render(
      <MailboxContext.Provider value={{ mailboxes: [], selected: "", known: false }}>
        <ComposeWindow compose={compose} mailboxes={[]} calendarOrigin="https://cal.example" />
      </MailboxContext.Provider>
    );
    expect(screen.queryByRole("button", { name: "New meeting", hidden: true })).toBeNull();
  });

  it.each([
    ["a masked From", { composeFromMasked: true, composeFrom: "quiet@example.com" }, false],
    ["a From still to be chosen", { composeFromRequired: true, composeFrom: "" }, false],
    ["a chosen From", { composeFromRequired: true, composeFromMasked: false, composeFrom: "alice@example.com" }, true]
  ])("with %s", (_name, fields, offered) => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    render(<ComposeWindow compose={fake({ ...compose, ...fields })} mailboxes={[]} calendarOrigin="https://cal.example" />);
    expect(screen.queryByRole("button", { name: "New meeting", hidden: true }) !== null).toBe(offered);
  });

  it("asks an account without mailboxes for a From, the default included", async () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const setComposeFrom = vi.fn();
    render(<ComposeWindow compose={fake({ ...compose, composeFrom: "", composeFromRequired: true, composeAccountOnly: true, setComposeFrom })} mailboxes={[]} />);
    const from = screen.getByRole("combobox", { name: "From", hidden: true }) as HTMLSelectElement;
    expect(from.selectedOptions[0].textContent).toBe("Choose an address…");
    await userEvent.selectOptions(from, screen.getByRole("option", { name: "Default (your account address)", hidden: true }));
    expect(setComposeFrom).toHaveBeenCalledWith("");
  });

  it("says why mail from a masked address isn't signed", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const { rerender } = render(<ComposeWindow compose={fake({ ...compose, composeSign: false, composeFromMasked: true })} mailboxes={[]} />);
    const sign = () => screen.getByRole("checkbox", { name: "Sign", hidden: true }) as HTMLInputElement;
    expect(sign().disabled).toBe(true);
    expect(document.getElementById(sign().getAttribute("aria-describedby")!)?.textContent).toContain("masked address isn't signed");
    rerender(<ComposeWindow compose={fake({ ...compose, composeSign: false, composeFromMasked: false })} mailboxes={[]} />);
    expect(sign().disabled).toBe(false);
  });

  it.each(["composeSending", "composeSavingDraft"])("locks the recipients and Sign during %s", (busy) => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const locked = () => [...["To", "Cc", "Bcc"].map((f) => screen.getByRole("combobox", { name: `${f} recipients`, hidden: true })), screen.getByRole("checkbox", { name: "Sign", hidden: true })]
      .map((e) => (e as HTMLInputElement).disabled);
    const { rerender } = render(<ComposeWindow compose={fake({ ...compose, composeSign: true, composeFromMasked: false })} mailboxes={[]} />);
    expect(locked()).toEqual([false, false, false, false]);
    rerender(<ComposeWindow compose={fake({ ...compose, composeSign: true, composeFromMasked: false, [busy]: true })} mailboxes={[]} />);
    expect(locked()).toEqual([true, true, true, true]);
    expect(screen.getAllByRole("button", { name: /^Remove /, hidden: true }).map((b) => b.getAttribute("aria-disabled"))).toEqual(["true", "true", "true"]);
  });

  it("on a hosted server says who gets which copy, and has no Encrypt switch", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const show = (fields: Record<string, unknown>) => {
      cleanup();
      render(<ComposeWindow compose={fake({ ...compose, composeEncrypt: true, composeHosted: true, composeSendLinkForKeyless: false, ...fields })} mailboxes={[]} />);
      return document.body.textContent ?? "";
    };
    expect(show({ composeCopies: { encrypted: ["a@x.test"], readable: [] } })).toContain("Encrypted for: a@x.test.");
    expect(screen.queryByRole("checkbox", { name: "Encrypt", hidden: true })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: /One-time link/, hidden: true })).toBeNull();
    const mixed = { composeCopies: { encrypted: ["a@x.test", "b@x.test"], readable: ["c@y.test"] } };
    expect(show(mixed)).toContain("Encrypted for: a@x.test, b@x.test. Readable copy for: c@y.test.");
    expect(screen.getByRole("checkbox", { name: /One-time link/, hidden: true })).toBeTruthy();
    expect(show({ ...mixed, composeSendLinkForKeyless: true })).toContain("Encrypted for: a@x.test, b@x.test. One-time link for: c@y.test.");
    expect(show({ composeCopies: { encrypted: [], readable: ["c@y.test"] } })).toContain("Not end-to-end encrypted. Readable copy for: c@y.test.");
    expect(show({ composeCopies: { encrypted: [], readable: [], problem: "Try again." } })).toContain("Try again.");
    // Each chip says the same as the note.
    const chip = (fields: Record<string, unknown>) => {
      show({ composeRecipientTiers: { "bob@example.net": "none" }, ...fields });
      return document.querySelector(".compose-token-pill-badge")?.textContent ?? "";
    };
    const bob = ["bob@example.net"];
    expect(chip({ composeCopies: { encrypted: bob, readable: [] } })).toContain("encrypted");
    expect(chip({ composeCopies: { encrypted: [], readable: bob } })).toBe("readable copy");
    expect(chip({ composeCopies: { encrypted: [], readable: bob }, composeSendLinkForKeyless: true })).toBe("one-time link");
    expect(chip({ composeCopies: { encrypted: [], readable: [], broken: bob } })).toContain("can't be used");
    expect(chip({ composeCopies: null })).toBe("");
    expect(chip({ composeCopies: { encrypted: [], readable: [], unreachable: bob } })).toContain("can't be sent to");
    expect(document.body.textContent).toContain("bob@example.net can't get mail from here");
    expect(document.body.textContent).not.toMatch(/readable copy|one-time link/i);
    // A message that can't go to all of them: who, why, and the way out.
    const splitCompose = vi.fn();
    const stuck = show({ ...mixed, composeCannotMix: true, composeCanSplit: true, splitCompose });
    expect(stuck).toContain("These people can't get the same message: c@y.test. Send it in two messages, or take them out. This message isn't signed because Sign is off");
    expect(stuck).not.toContain("Readable copy for");
    screen.getByRole("button", { name: "Split into two messages", hidden: true }).click();
    expect(splitCompose).toHaveBeenCalledTimes(1);
    expect(show({ ...mixed, composeCannotMix: true, composeCanSplit: false, composeFromMasked: true })).toContain("choose another From address");
    expect(screen.queryByRole("button", { name: "Split into two messages", hidden: true })).toBeNull();
    // A confirmed key that can't be used: a question, not a readable copy.
    const sendWithoutBrokenKeys = vi.fn();
    const asked = show({ composeCopies: { encrypted: ["a@x.test"], readable: [], broken: ["d@y.test"] }, sendWithoutBrokenKeys });
    expect(asked).toContain("The key you confirmed for d@y.test can't be used");
    expect(asked).not.toContain("Readable copy for");
    screen.getByRole("button", { name: "Send them a readable copy", hidden: true }).click();
    expect(sendWithoutBrokenKeys).toHaveBeenCalledTimes(1);
    show({ composeCopies: null, composeEncryptBlocked: "No key." });
    expect(screen.queryByRole("button", { name: "Turn off Encrypt" })).toBeNull();
  });

  it("announces the payment refusal and keeps billing outside the draft tab", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const blocked = fake({ ...compose, composeError: "Sending outside Krotri unlocks when your subscription starts. Nothing was sent.", composeBillingURL: "https://billing.krotri.app/billing" });
    render(<ComposeWindow compose={blocked} mailboxes={[]} />);
    expect(screen.getByRole("alert").textContent).toContain("Nothing was sent");
    const link = screen.getByRole("link", { name: "Open billing" });
    expect(link.getAttribute("href")).toBe("https://billing.krotri.app/billing");
    expect(link.getAttribute("target")).toBe("_blank");
    expect(link.getAttribute("rel")).toContain("noopener");
  });

  it("says why a message can't be closed, with the unlock only where a prompt can do it", async () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const closeComposeAnyway = vi.fn();
    const setComposeUnlockOpen = vi.fn();
    const blocked = (why: string) => fake({ ...compose, composeError: "", composeCloseBlocked: why, closeComposeAnyway, setComposeUnlockOpen });
    const { rerender } = render(<ComposeWindow compose={blocked("locked")} mailboxes={[]} />);
    expect(screen.getByRole("alert").textContent).toContain("your PGP key is locked");
    await userEvent.click(screen.getByRole("button", { name: "Unlock key" }));
    expect(setComposeUnlockOpen).toHaveBeenCalledWith(true);
    expect(closeComposeAnyway).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Close and lose the text" }));
    expect(closeComposeAnyway).toHaveBeenCalledTimes(1);
    for (const [why, text] of [["loading", "hasn't loaded"], ["failed", "couldn't be stored"], ["kept", "your earlier unsent draft is"]]) {
      rerender(<ComposeWindow compose={blocked(why)} mailboxes={[]} />);
      expect(screen.getByRole("alert").textContent).toContain(text);
      expect(screen.queryByRole("button", { name: "Unlock key" })).toBeNull();
    }
    rerender(
      <AuthContext.Provider value={{ authenticated: true, keyring: {} as never }}>
        <ComposeWindow compose={blocked("locked")} mailboxes={[]} />
      </AuthContext.Provider>
    );
    expect(screen.queryByRole("button", { name: "Unlock key" })).toBeNull();
  });

  it("stays on screen until compose itself has closed", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const closeComposeWindow = vi.fn();
    const { container } = render(<ComposeWindow compose={fake({ ...compose, closeComposeWindow })} mailboxes={[]} />);
    const dialog = container.querySelector("dialog.compose-backdrop") as HTMLDialogElement;
    // Escape in a file picker is not Escape in the window.
    container.querySelector("input[type=file]")!.dispatchEvent(new Event("cancel", { bubbles: true }));
    expect(closeComposeWindow).not.toHaveBeenCalled();
    const escape = new Event("cancel", { cancelable: true });
    dialog.dispatchEvent(escape);
    expect(escape.defaultPrevented).toBe(true);
    expect(closeComposeWindow).toHaveBeenCalledTimes(1);
    // The second Escape cannot be prevented: the browser closes the dialog.
    dialog.open = false;
    dialog.dispatchEvent(new Event("close"));
    expect(dialog.open).toBe(true);
  });

  it("offers both ways out of a refused encrypted draft, the key page outside the draft tab", async () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const turnOffComposeEncrypt = vi.fn();
    render(<ComposeWindow compose={fake({ ...compose, composeError: "", composeEncryptBlocked: "This draft can't be saved encrypted.", turnOffComposeEncrypt })} mailboxes={[]} />);
    expect(screen.getByRole("alert").textContent).toContain("can't be saved encrypted");
    const link = screen.getByRole("link", { name: "Set up a key" });
    expect(link.getAttribute("href")).toBe("/settings/account?tab=mail");
    expect(link.getAttribute("target")).toBe("_blank");
    expect(link.getAttribute("rel")).toContain("noopener");
    await userEvent.click(screen.getByRole("button", { name: "Turn off Encrypt" }));
    expect(turnOffComposeEncrypt).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Save Draft" }));
  });
});

describe("ComposeWindow recipients", () => {
  afterEach(() => vi.restoreAllMocks());

  it.each(["To", "Cc", "Bcc"] as const)("%s adds the address typed, not a contact that contains it", async (label) => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => new Response(JSON.stringify(
      String(input).startsWith("/api/contacts/search") ? { contacts: [{ uid: "c", fn: "Joann", emails: [{ value: "joann@x.test" }] }] } : { people: [] }
    ), { headers: { "Content-Type": "application/json" } }));
    const empty: RecipientFieldState = { tokens: [], draft: "" };
    let now: Record<string, RecipientFieldState> = {};
    function Window() {
      const [to, setTo] = useState(empty);
      const [cc, setCc] = useState(empty);
      const [bcc, setBcc] = useState(empty);
      const set = { to: setTo, cc: setCc, bcc: setBcc };
      now = { To: to, Cc: cc, Bcc: bcc };
      return <ComposeWindow mailboxes={[]} compose={fake({
        composeBillingURL: "", composeEncryptBlocked: "", composeCloseBlocked: "", composeError: "", composeHolds: [],
        composeOpen: true, composeSending: false, composeSavingDraft: false, composeFromChoices: [], sendAsOptions: [],
        composeTo: to, composeCc: cc, composeBcc: bcc, setComposeTo: setTo, setComposeCc: setCc, setComposeBcc: setBcc,
        addTokenToField: (field: keyof typeof set, token: RecipientToken) => set[field]((prev) => ({ tokens: [...prev.tokens, token], draft: "" })),
        composeSubject: "", composeAttachments: [], composeRecipientTiers: {},
        drive: { driveStatus: { available: false }, driveOffer: [], driveUploads: [], driveOutside: null }
      })} />;
    }
    const user = userEvent.setup();
    render(<Window />);
    const box = screen.getByRole("combobox", { name: `${label} recipients`, hidden: true });
    await user.type(box, "ann@x.test");
    await screen.findByRole("option", { name: /Joann/, hidden: true });
    expect(box.getAttribute("aria-activedescendant")).toBeNull();
    await user.tab();
    expect(now[label].tokens).toEqual([{ email: "ann@x.test", isCustom: true }]);
    expect(Object.entries(now).filter(([field]) => field !== label).flatMap(([, state]) => state.tokens)).toEqual([]);
  });
});
