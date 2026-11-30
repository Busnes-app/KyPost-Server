import { useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { isBlockValue, type MailBlockAction, type MailBlockSession } from "../../api/mailBlocks";
import { MailBlockDialog } from "../../components/MailBlockDialog";
import { firstAddressFromText } from "../../lib/addressText";
import { WarningIcon } from "./icons";

export function ReaderMoreActions({ sender, session, menuOpen, children }: {
  sender: string;
  session: MailBlockSession | null;
  menuOpen: RefObject<boolean>;
  children: ReactNode;
}) {
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const [action, setAction] = useState<MailBlockAction | null>(null);
  const [notice, setNotice] = useState("");
  useLayoutEffect(() => () => { menuOpen.current = false; }, [menuOpen]);
  // Do not use an angle address from a quoted display name with no mailbox after it.
  const address = /[<>]/.test(sender) && !sender.trimEnd().endsWith(">") ? "" : firstAddressFromText(sender);
  const domain = address.slice(address.lastIndexOf("@") + 1);

  return <>
    <button ref={button} type="button" popoverTarget={id}>More actions</button>
    <div id={id} popover="auto" className="email-reader-tools suite-action-menu"
      onToggle={(event) => { menuOpen.current = event.newState === "open"; }}
      onClickCapture={(event) => {
        if (event.target instanceof Element && event.target.closest("button:not([data-keep-open])")) event.currentTarget.hidePopover?.();
      }}>
      <p className="suite-action-menu-title">Message actions</p>
      {children}
      {session && isBlockValue("address", address) && (["address", "domain"] as const).map((kind) => (
        <button key={kind} type="button" className="inbox-action-button btn-ghost" onClick={() => {
          button.current?.focus();
          setNotice("");
          setAction({ type: "add", target: { kind, value: kind === "address" ? address : domain } });
        }}>
          <span className="inbox-action-icon" aria-hidden="true"><WarningIcon /></span>
          <span className="inbox-action-text">Block {kind}…</span>
        </button>
      ))}
    </div>
    <div className="mail-block-reader-status" role="status">{notice}</div>
    {action && session && <MailBlockDialog action={action} session={session} onSaved={() => {
      setNotice("Sender block added.");
      setAction(null);
    }} onDismiss={() => setAction(null)} />}
  </>;
}
