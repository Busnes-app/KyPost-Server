// Display names from ky-ui's vendored brand.json. Identifiers (X-KyPost-*
// headers, kypost-* storage keys, the kypost:// scheme) stay Ky.
import brand from "./ky-ui/brand.json";

export const APP_NAME = brand.products.kypost.name;
export const DRIVE_NAME = brand.products.kydrive.name;
export const CALENDAR_NAME = brand.products.kycalendar.name;
export const CHAT_NAME = brand.products.kymessage.name;
export const ACCOUNT_NAME = brand.products.kyidentity.name;
export const TECHNOLOGY_LINE = brand.strings.technologyLine;
export const ENCRYPTED_SUBJECT = brand.strings.encryptedMailSubject;
