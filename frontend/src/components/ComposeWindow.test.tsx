import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ComposeWindow } from "./ComposeWindow";
import type { Compose } from "../hooks/useCompose";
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
    composeOpen: true, composeSending: false, composeSavingDraft: false, composeFromChoices: [], sendAsOptions: [],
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

  it("says why mail from a masked address isn't signed", () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true; };
    const { rerender } = render(<ComposeWindow compose={fake({ ...compose, composeSign: false, composeFromMasked: true })} mailboxes={[]} />);
    const sign = () => screen.getByRole("checkbox", { name: "Sign", hidden: true }) as HTMLInputElement;
    expect(sign().disabled).toBe(true);
    expect(document.getElementById(sign().getAttribute("aria-describedby")!)?.textContent).toContain("masked address isn't signed");
    rerender(<ComposeWindow compose={fake({ ...compose, composeSign: false, composeFromMasked: false })} mailboxes={[]} />);
    expect(sign().disabled).toBe(false);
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
