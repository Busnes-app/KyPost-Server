// Security's tabs. Pure, so the URL-to-tab fallback is testable.

/**
 * The questions the page answers, in the order they render.
 *
 * These are the eyebrow labels the cards already carried — "Approvals" is gone
 * because approving a sign-in is something a device does, so it belongs with the
 * devices rather than beside them.
 *
 * CardDAV access is its own tab rather than a card under Devices: it is a
 * credential you issue for an app, not a device you paired, and it owns a
 * one-time secret whose loss is unrecoverable — which is hard to notice
 * appended below a device list. AI agents is its own tab for the same reason:
 * it issues one-time tokens, for agents rather than apps.
 */
export const SECURITY_TABS = ["signin", "devices", "carddav", "agents", "mail", "import", "export"] as const;

export type SecurityTab = (typeof SECURITY_TABS)[number];

export const SECURITY_TAB_LABELS: Record<SecurityTab, string> = {
  signin: "Sign-in",
  devices: "Devices",
  carddav: "CardDAV",
  agents: "AI agents",
  // "Encryption", not "Mail": the tab holds nothing but the PGP key and who
  // can read with it, and "Mail" collided with the top-level Mail nav item
  // that goes somewhere else entirely. The `mail` slug stays — it is in
  // ?tab= links people already have.
  mail: "Encryption",
  // Here rather than under Mail: an export hands out every stored message, so
  // it sits behind the same page re-authentication as the key backup.
  import: "Import Mail",
  export: "Export Mail"
};

/**
 * Hosted (multi-tenant) accounts: sign-in lives in the account provider, and
 * encryption keys are set up automatically, so those tabs are hidden.
 */
const HOSTED_HIDDEN_TABS: readonly SecurityTab[] = ["signin", "mail"];

/**
 * The one switch for CardDAV on hosted accounts (this tab and the Mail
 * settings "CardDAV client" entry). Flip to true to bring it back; the server
 * refuses minting a CardDAV password in multi-tenant mode too, so lift that
 * with it.
 */
export const HOSTED_CARDDAV_ENABLED = false;

/** The tabs this flavour shows, in order. */
export function visibleSecurityTabs(hosted: boolean): SecurityTab[] {
  return SECURITY_TABS.filter(
    (tab) => !hosted || (!HOSTED_HIDDEN_TABS.includes(tab) && (tab !== "carddav" || HOSTED_CARDDAV_ENABLED))
  );
}

/** Falls back to the first visible tab for anything unrecognised or hidden, so a bad link still renders. */
export function resolveSecurityTab(raw: string | null, hosted = false): SecurityTab {
  const value = (raw ?? "").trim();
  const visible = visibleSecurityTabs(hosted);
  return visible.includes(value as SecurityTab) ? (value as SecurityTab) : visible[0];
}
