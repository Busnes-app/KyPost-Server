import { useAuth } from "../../auth";
import { PanelTabs } from "../../components/PanelTabs";
import { ApplicationRuntime } from "../../admin/sections/ApplicationRuntime";
import { SSOConfig } from "../../admin/sections/SSOConfig";
import { OfficeNetworks } from "../../admin/sections/OfficeNetworks";
import { EncryptionPolicy } from "../../admin/sections/EncryptionPolicy";
import { KyCalendarStatus } from "../../admin/sections/KyCalendarStatus";
import { KyDriveStatus } from "../../admin/sections/KyDriveStatus";
import { KyMessagesStatus } from "../../admin/sections/KyMessagesStatus";
import { WkdDomains } from "../../admin/sections/WkdDomains";
import { LabelRules } from "../../admin/sections/LabelRules";
import { MailDefaults } from "../../admin/sections/MailDefaults";
import { Backup } from "../../admin/sections/Backup";
import { Users } from "../../admin/sections/Users";
import { MailDomain } from "../../admin/sections/MailDomain";
import { MailAddresses } from "../../admin/sections/MailAddresses";
import { MaskedDomains } from "../../admin/sections/MaskedDomains";
import { Quarantine } from "../../admin/sections/Quarantine";
import { SenderBlocks } from "../../admin/sections/SenderBlocks";

/**
 * Server-level settings: how the instance runs, what it can prove it owns,
 * and who can sign in to it.
 *
 * WKD domain verification lives here rather than with Automation because
 * proving DNS control over a mail domain is identity infrastructure, not
 * classification. The per-user "publish my key" opt-in is a different control
 * and stays on Security.
 *
 * The default label list is here for the same reason: it is the house list a
 * new account is seeded from, saved through PUT /api/config (withAdmin). Each
 * account's OWN labels live on Email Labels and are not affected by it.
 */
export function ServerPanel() {
  const { nativeOnly } = useAuth();
  return (
    <section className="panel">
      <div className="config-header">
        <h2 className="visually-hidden">Server</h2>
        <p>Runtime behaviour, updates, verified mail domains, and user accounts.</p>
      </div>
      <PanelTabs
        ariaLabel="Server sections"
        tabs={[
          { id: "runtime", label: "Application", body: <ApplicationRuntime /> },
          { id: "backup", label: "Backup", body: <Backup /> },
          { id: "sso", label: "Single Sign-On (SSO)", body: <SSOConfig /> },
          { id: "security", label: "Security", body: <EncryptionPolicy /> },
          { id: "office-networks", label: "Office networks", body: <OfficeNetworks /> },
          { id: "kycalendar", label: "KyCalendar", body: <KyCalendarStatus /> },
          { id: "kydrive", label: "KyDrive", body: <KyDriveStatus /> },
          { id: "kymessages", label: "KyMessages", body: <KyMessagesStatus /> },
          { id: "mail-domain", label: "Mail domain", body: <MailDomain /> },
          { id: "mail-addresses", label: "Mail addresses", body: <><MailAddresses /><MaskedDomains /></> },
          { id: "quarantine", label: "Quarantine", body: <Quarantine /> },
          { id: "sender-blocks", label: "Sender blocks", body: <SenderBlocks /> },
          ...(nativeOnly ? [] : [{ id: "mail-defaults", label: "Default Mail Server", body: <MailDefaults /> }]),
          { id: "label-rules", label: "Default Labels", body: <LabelRules /> },
          { id: "wkd-domains", label: "WKD Domains", body: <WkdDomains /> },
          { id: "users", label: "Manage Users", body: <Users /> }
        ]}
      />
    </section>
  );
}
