import { useEffect, useState } from "react";
import { getJSON } from "../../api/client";
import { PanelTabs } from "../../components/PanelTabs";
import { EmailServer } from "../../settings/sections/EmailServer";
import { SendAs } from "../../settings/sections/SendAs";
import { Addresses } from "../../settings/sections/Addresses";
import { OwnDomainAddresses } from "../../settings/sections/OwnDomainAddresses";
import { Filters } from "../../settings/sections/Filters";
import { MailStorage } from "../../settings/sections/MailStorage";
import { KyCalendar } from "../../settings/sections/KyCalendar";
import { KyPulse } from "../../settings/sections/KyPulse";
import { Conversations } from "../../settings/sections/Conversations";
import { Signatures } from "../../settings/sections/Signatures";
import { SenderName } from "../../settings/sections/SenderName";
import { SendDelay } from "../../settings/sections/SendDelay";
import { OutOfOffice } from "../../settings/sections/OutOfOffice";
import { BlockedSenders } from "../../settings/sections/BlockedSenders";
import { Forwarding } from "../../settings/sections/Forwarding";
import { useAuth } from "../../auth";
import { CALENDAR_NAME, MASKED } from "../../brand";

/**
 * Everything about getting mail in and out: the server it comes from, the
 * addresses it can go out as, the contacts that ride alongside it, and the
 * rules applied on arrival.
 *
 * Import and export live under Security, behind its re-authentication.
 *
 * Tabbed rather than stacked — the sections each have their own controls, and
 * there are more than one scroll can present clearly.
 */
export function MailPanel() {
  const { nativeOnly } = useAuth();
  // The server answers this list to the account holder only, and only where own domains are on.
  const [ownDomains, setOwnDomains] = useState(false);
  useEffect(() => {
    if (!nativeOnly) return;
    let live = true;
    getJSON<unknown>("/api/domain-addresses").then(() => { if (live) setOwnDomains(true); }).catch(() => undefined);
    return () => { live = false; };
  }, [nativeOnly]);
  const tabs = [
    ...(nativeOnly ? [] : [{ id: "email-server", label: "Email settings", body: <EmailServer /> }]),
    { id: "conversations", label: "Conversations", body: <Conversations /> },
    { id: "storage", label: "Storage", body: <MailStorage /> },
    ...(nativeOnly ? [] : [{ id: "send-as", label: "Send-as addresses", body: <SendAs /> }]),
    { id: "addresses", label: "Masked & plus addresses", body: <Addresses /> },
    ...(nativeOnly && ownDomains ? [{ id: "own-domains", label: "Own domain addresses", body: <OwnDomainAddresses /> }] : []),
    { id: "sender-name", label: "Sender name", body: <SenderName /> },
    { id: "signatures", label: "Signatures", body: <Signatures /> },
    { id: "send-delay", label: "Send delay", body: <SendDelay /> },
    { id: "out-of-office", label: "Out of office", body: <OutOfOffice /> },
    { id: "forwarding", label: "Forwarding", body: <Forwarding /> },
    { id: "kycalendar", label: CALENDAR_NAME, body: <KyCalendar /> },
    ...(nativeOnly ? [] : [{ id: "kypulse", label: "KyPulse", body: <KyPulse /> }]),
    { id: "rules", label: "Mailbox rules", body: <Filters /> },
    { id: "blocked-senders", label: "Blocked senders", body: <BlockedSenders /> }
  ];
  return (
    <section className="panel">
      <div className="config-header">
        <h2 className="visually-hidden">Mail</h2>
        <p>{nativeOnly ? "Conversation grouping" : "Your mail server, conversation grouping"}, mailbox storage, {nativeOnly ? "your sender name and signatures" : "your sender name, the addresses you send as and their signatures"}, plus addresses and {MASKED.many}, your out-of-office reply, forwarding, {CALENDAR_NAME} invitations, {nativeOnly ? "" : "KyPulse alerts, "}contact sync and mailbox rules.</p>
      </div>
      <PanelTabs
        ariaLabel="Mail sections"
        tabs={tabs}
      />
    </section>
  );
}
