import { privateContacts, withBook, saveRow, findRow, withPhotoBook } from "../lib/contactBook";
import { credentialFields, deriveCredential } from "./auth";
import { apiURL, getJSON, postJSON, putJSON, deleteJSON, postFormData } from "./client";
import { withSSOStepUp } from "./stepup";

export type ContactValue = {
  label?: string;
  value: string;
};

export type ContactAddress = {
  label?: string;
  street?: string;
  city?: string;
  region?: string;
  postalCode?: string;
  country?: string;
};

// Fixed IM/social-media service catalog. "" (empty service) means "Other",
// with the user-supplied service name carried in label.
export type IMService = "whatsapp" | "signal" | "telegram" | "instagram" | "x" | "linkedin" | "facebook" | "mastodon" | "matrix" | "";

export const IM_SERVICES: { value: IMService; label: string }[] = [
  { value: "whatsapp", label: "WhatsApp" },
  { value: "signal", label: "Signal" },
  { value: "telegram", label: "Telegram" },
  { value: "instagram", label: "Instagram" },
  { value: "x", label: "X (Twitter)" },
  { value: "linkedin", label: "LinkedIn" },
  { value: "facebook", label: "Facebook" },
  { value: "mastodon", label: "Mastodon" },
  { value: "matrix", label: "Matrix" },
  { value: "", label: "Other" }
];

export type ContactIM = {
  service?: IMService;
  label?: string;
  value: string;
};

export type ContactURL = {
  label?: string;
  value: string;
};

export type ContactRelation = {
  label?: string;
  name: string;
};

export type ContactEvent = {
  label?: string;
  date: string;
};

export type ContactCustomField = {
  label: string;
  value: string;
};

type ContactExtendedFields = {
  photoRef?: string;
  groupIDs?: string[];
  pgpKey?: string;
  pgpKeySource?: string;
  pgpKeyFingerprint?: string;
  pgpKeyVerified?: boolean;
  pgpKeyV6Verified?: boolean;
  pgpKeyV6?: string;
  pgpKeyV6Fingerprint?: string;
  discoverySuppressed?: boolean;
  discoveryCreated?: boolean;
  ims?: ContactIM[];
  websites?: ContactURL[];
  relations?: ContactRelation[];
  events?: ContactEvent[];
  phoneticGivenName?: string;
  phoneticFamilyName?: string;
  department?: string;
  customFields?: ContactCustomField[];
  pronouns?: string;
};

export type Contact = {
  uid: string;
  rev: number;
  deleted?: boolean;
  createdAt: string;
  updatedAt: string;
  fn: string;
  givenName?: string;
  familyName?: string;
  middleName?: string;
  prefix?: string;
  suffix?: string;
  nickname?: string;
  org?: string;
  title?: string;
  emails?: ContactValue[];
  phones?: ContactValue[];
  addresses?: ContactAddress[];
  notes?: string;
  birthday?: string;
  mergedUIDs?: string[];
  mergedInto?: string;
  isSelf?: boolean;
} & ContactExtendedFields;

export type ContactInput = {
  fn: string;
  givenName?: string;
  familyName?: string;
  middleName?: string;
  prefix?: string;
  suffix?: string;
  nickname?: string;
  org?: string;
  title?: string;
  emails?: ContactValue[];
  phones?: ContactValue[];
  addresses?: ContactAddress[];
  notes?: string;
  birthday?: string;
} & ContactExtendedFields;

type ContactsListResponse = {
  contacts: Contact[];
};

export async function listContacts(): Promise<Contact[]> {
  if (privateContacts()) return withBook(rows => rows, false);
  const res = await getJSON<ContactsListResponse>("/api/contacts");
  return res.contacts ?? [];
}

export function createContact(input: ContactInput): Promise<Contact> {
  if (privateContacts()) return withBook(rows => saveRow(rows, input));
  return postJSON<Contact>("/api/contacts", input);
}

export function updateContact(uid: string, input: ContactInput): Promise<Contact> {
  if (privateContacts()) return withBook(rows => saveRow(rows, input, uid));
  return putJSON<Contact>(`/api/contacts/${encodeURIComponent(uid)}`, input);
}

export function deleteContact(uid: string): Promise<{ ok: boolean; removed: boolean }> {
  if (privateContacts()) return withBook(rows => {
    const row = findRow(rows, uid);
    rows.splice(rows.indexOf(row), 1);
    return { ok: true, removed: true };
  });
  return deleteJSON<{ ok: boolean; removed: boolean }>(`/api/contacts/${encodeURIComponent(uid)}`);
}

export function setContactAsSelf(uid: string, self: boolean): Promise<Contact> {
  if (privateContacts()) return withBook(rows => {
    const row = findRow(rows, uid);
    if (self) for (const other of rows) other.isSelf = false;
    row.isSelf = self;
    return row;
  });
  return postJSON<Contact>(`/api/contacts/${encodeURIComponent(uid)}/self`, { self });
}

export type DedupeMerge = {
  survivor: string;
  absorbed: string[];
};

export type DedupeReport = {
  mergedCount: number;
  groups: DedupeMerge[];
};

export function dedupeContacts(): Promise<DedupeReport> {
  if (privateContacts()) return withBook(rows => {
    // Only collapse identical records. A broader merge can bind a pin to a new address.
    const seen = new Map<string, string>();
    const groups: DedupeMerge[] = [];
    for (const row of [...rows]) {
      const content = JSON.stringify(row, (k, v) =>
        ["uid", "createdAt", "updatedAt", "rev"].includes(k) ? undefined : v);
      const survivor = seen.get(content);
      if (!survivor) seen.set(content, row.uid);
      else {
        groups.push({ survivor, absorbed: [row.uid] });
        rows.splice(rows.indexOf(row), 1);
      }
    }
    return { mergedCount: groups.length, groups };
  });
  return postJSON<DedupeReport>("/api/contacts/dedupe", {});
}

/**
 * Confirms a contact's pinned key after the user compared its fingerprint with
 * the correspondent. It changes which signatures read as verified, so the
 * server re-proves the caller like any other trust grant.
 */
export async function confirmContactPGPKey(
  uid: string,
  fingerprint: string,
  confirm: { ssoSession: boolean; accountPassword: string }
): Promise<Contact> {
  if (privateContacts()) {
    await withSSOStepUp(headers => postJSON("/api/contact-book/confirm", {}, headers), "Confirm this contact’s key.");
    return withBook(rows => {
      const row = findRow(rows, uid);
      if (fingerprint && row.pgpKeyV6 && row.pgpKeyV6Fingerprint === fingerprint) row.pgpKeyV6Verified = true;
      else if (fingerprint && row.pgpKey && row.pgpKeyFingerprint === fingerprint) row.pgpKeyVerified = true;
      else throw new Error("Contact key changed.");
      return row;
    });
  }
  const body = { fingerprint, ...(confirm.ssoSession ? {} : credentialFields(await deriveCredential("", confirm.accountPassword))) };
  return withSSOStepUp(
    (headers) => postJSON<Contact>(`/api/contacts/${encodeURIComponent(uid)}/pgp-key/confirm`, body, headers),
    "Confirm this contact's PGP key, so their signatures read as verified."
  );
}

type BulkDeleteFailure = {
  id: string;
  error: string;
};

type BulkDeleteResult = {
  ok: boolean;
  processed: number;
  failed: BulkDeleteFailure[];
};

// Must not exceed maxContactsBulkDeleteIDs in backend/internal/api/contacts_handlers.go,
// which answers 413 above it. Each request is one full rewrite of contacts.json under the
// store lock, so the batches go one at a time rather than concurrently.
const BULK_DELETE_BATCH = 500;

export async function bulkDeleteContacts(ids: string[]): Promise<BulkDeleteResult> {
  if (privateContacts()) return withBook(rows => {
    const remove = new Set(ids);
    const before = rows.length;
    for (let i = rows.length - 1; i >= 0; i--) if (remove.has(rows[i].uid)) rows.splice(i, 1);
    return { ok: true, processed: before - rows.length, failed: [] };
  });
  const result: BulkDeleteResult = { ok: true, processed: 0, failed: [] };
  for (let i = 0; i < ids.length; i += BULK_DELETE_BATCH) {
    const batch = await postJSON<BulkDeleteResult>("/api/contacts/bulk-delete", {
      ids: ids.slice(i, i + BULK_DELETE_BATCH),
    });
    result.ok = result.ok && batch.ok;
    result.processed += batch.processed;
    result.failed.push(...batch.failed);
  }
  return result;
}

export function exportContactsUrl(format: "vcard" | "csv"): string {
  return apiURL(`/api/contacts/export?format=${encodeURIComponent(format)}`);
}

type ImportResult = {
  omittedPhotos?: number;
  imported: number;
  skipped: number;
  errors: string[];
  // Total number of errors encountered, which may exceed errors.length: the
  // server caps how many error strings it returns but still reports the
  // true count here so truncation isn't silently dropped.
  errorCount: number;
};

export function importContacts(file: File): Promise<ImportResult> {
  if (privateContacts()) return import("../lib/contactFiles").then(m => m.importBook(file));
  const formData = new FormData();
  formData.append("file", file);
  return postFormData<ImportResult>("/api/contacts/import", formData);
}

export function contactPhotoUrl(uid: string): string {
  if (privateContacts()) throw new Error("Encrypted photos must be opened locally.");
  return apiURL(`/api/contacts/${encodeURIComponent(uid)}/photo`);
}

export function uploadContactPhoto(uid: string, file: File): Promise<{ photoRef: string; photoUrl: string }> {
  if (privateContacts()) return withPhotoBook(async (rows, _groups, stage) => {
    const row = findRow(rows, uid);
    const photoRef = await stage(file);
    row.photoRef = photoRef;
    return { photoRef, photoUrl: "" };
  });
  const formData = new FormData();
  formData.append("photo", file);
  return postFormData<{ photoRef: string; photoUrl: string }>(`/api/contacts/${encodeURIComponent(uid)}/photo`, formData);
}

export function deleteContactPhoto(uid: string): Promise<{ ok: boolean }> {
  if (privateContacts()) return withBook(rows => {
    delete findRow(rows, uid).photoRef;
    return { ok: true };
  });
  return deleteJSON<{ ok: boolean }>(`/api/contacts/${encodeURIComponent(uid)}/photo`);
}

export function searchContacts(q: string, limit = 5): Promise<{ contacts: Contact[] }> {
  if (privateContacts()) return withBook(rows => {
    const query = q.toLowerCase().trim();
    return { contacts: rows.filter(c => [c.fn, c.givenName, c.familyName, ...(c.emails ?? []).map(e => e.value)]
      .some(v => v?.toLowerCase().includes(query))).slice(0, limit) };
  }, false);
  return getJSON(`/api/contacts/search?q=${encodeURIComponent(q)}&limit=${limit}`);
}
