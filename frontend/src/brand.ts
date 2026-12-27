// Display names from ky-ui's vendored brand.json (brand-krotri.json when vite.config.ts
// selects Krotri). Identifiers (X-KyPost-* headers, kypost-* storage keys, the kypost://
// scheme) stay Ky.
import brand from "./ky-ui/brand.json";
import build from "./ky-ui/brand-build.json";

const footer: { suite: string; strings: { operatorLine: string }; legal?: { eula: string; privacy: string } } = build;
export const OPERATOR_LINE = footer.strings.operatorLine;
export const LEGAL_LINKS = footer.legal;

/** The build's profile: 'krotri' only when vite.config.ts selected it from KY_BRAND. */
export const profile = __KY_BRAND__;

/** The hosted (Krotri) build's notice, where the server also serves the key pages' code; undefined in every other build. */
export const CODE_NOTICE = profile !== "ky" ? `Code not verified: you're trusting ${footer.suite}'s server for this page.` : undefined;

/**
 * The mail domain of the hosted service's own addresses (owner's decision of 2 Dec 2026);
 * empty in the self-hosted build. Staging uses another one, which the domains of a person's
 * own addresses cover.
 */
export const HOSTED_MAIL_DOMAIN = __KY_BRAND__ === "krotri" ? "krotrimail.com" : "";

/** What the hosted service calls masked addresses; the self-hosted build keeps the plain name. */
export const MASKED = profile !== "ky"
  ? { heading: `${footer.suite} Private Address`, one: "private address", many: "private addresses", kind: "Private" }
  : { heading: "Masked addresses", one: "masked address", many: "masked addresses", kind: "Masked" };

export const APP_NAME = brand.products.kypost.name;
export const DRIVE_NAME = brand.products.kydrive.name;
export const CALENDAR_NAME = brand.products.kycalendar.name;
export const CHAT_NAME = brand.products.kymessage.name;
export const ACCOUNT_NAME = brand.products.kyidentity.name;
export const TECHNOLOGY_LINE = brand.strings.technologyLine;
export const ENCRYPTED_SUBJECT = brand.strings.encryptedMailSubject;
