// @vitest-environment node
import * as openpgp from "openpgp";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { confirmContactPGPKey, createContact, listContacts, searchContacts, updateContact, deleteContact, uploadContactPhoto, type Contact } from "../api/contacts";
import { HttpError, SessionExpiredError } from "../api/client";
import { createGroup, deleteGroup, listGroups } from "../api/groups";
import { lock, unlockWithArmoredKey } from "./keyVault";
import { getPGPMessagePayload, checkPGPRecipients, resolveRecipientKeys } from "../api/pgp";
import { exportBook, importBook } from "./contactFiles";
import { savedKeys, setContactSession, openPhoto, localSigners, readBookOnly, withBook, migrateWithoutMissingPhotos } from "./contactBook";
import { wasmEngine } from "./pgpEngineWasm";
import { sealEnvelope, type CachedKek } from "../ky-ui/keyring.js";

const api = vi.hoisted(() => ({ getJSON: vi.fn(), putJSON: vi.fn(), postJSON: vi.fn() }));
vi.mock("../api/client", async original => ({ ...await original<object>(), ...api }));
const scope = { orgId: "org", userId: "member", issuer: "https://issuer.test", clientId: "mail" };
type Book = { envelope: string; index: { tag: string; primary?: string }[]; photos: string[] };
let snapshot: { revision: number; book: Book | null; org: string; subject: string; legacy?: Contact[] };
let key: CachedKek;
const input = { fn: "Secret Person", notes: "private note", emails: [{ value: "Person@Example.test" }] };

beforeEach(async () => {
  vi.resetAllMocks();
  const kek = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "HKDF", false, ["deriveBits", "deriveKey"]);
  key = { kek, scope: [], key_version: 1, keyring_version: "1", cachedAt: Date.now() };
  setContactSession({ scope, load: async () => key });
  snapshot = { revision: 0, book: null, org: scope.orgId, subject: scope.userId };
  api.getJSON.mockImplementation(async (path: string) => {
    expect(path).toBe("/api/contact-book");
    return structuredClone(snapshot);
  });
  api.putJSON.mockImplementation(async (path: string, body: typeof snapshot) => {
    expect(path).toBe("/api/contact-book");
    expect(body.revision).toBe(snapshot.revision);
    snapshot = { ...structuredClone(body), revision: body.revision + 1 };
    return { ok: true };
  });
});
afterEach(() => setContactSession());

it("reads a book with a nameless group, and refuses one that is no list of contacts", async () => {
  snapshot.legacy = [{ uid: "a", fn: "Ann", groupIDs: ["g1", "g2"] }] as Contact[];
  (snapshot as { groups?: unknown }).groups = [{ id: "g1", name: "" }, { id: "g2", name: "Friends" }];
  const book = (await readBookOnly())!;
  expect(await (await exportBook(book.rows, "vcard", book.groups, book.photo)).text()).toContain("CATEGORIES:Friends\r\n");
  for (const damaged of [{ rows: {}, groups: [] }, { rows: [null], groups: [] }, { rows: [], groups: "x" }]) {
    Object.assign(snapshot, { legacy: damaged.rows, groups: damaged.groups });
    await expect(readBookOnly()).rejects.toThrow("damaged");
  }
});

it("sends no readable fields, looks up locally and keeps tags stable across edits only within the same account", async () => {
  const row = await createContact(input);
  const first = snapshot.book!;
  expect(atob(first.index[0].tag)).toHaveLength(32);
  expect(JSON.stringify(api.putJSON.mock.calls)).not.toMatch(/Secret Person|private note|Person@Example/);
  expect((await searchContacts("secret")).contacts[0]).toMatchObject(input);
  await updateContact(row.uid, { ...input, emails: [{ value: " person@example.test " }] });
  expect(snapshot.book!.index).toEqual(first.index);
  expect(snapshot.book!.envelope).not.toBe(first.envelope);
  await deleteContact(row.uid);
  expect(await listContacts()).toEqual([]);
  const other = { ...scope, userId: "other" };
  setContactSession({ scope: other, load: async () => key });
  await expect(listContacts()).rejects.toThrow();
  snapshot = { ...snapshot, subject: other.userId };
  await expect(listContacts()).rejects.toThrow();
  snapshot.book = null;
  await createContact(input);
  expect(snapshot.book!.index).not.toEqual(first.index);
});

it("opens only the matching revision and refuses an altered envelope without rewriting it", async () => {
  await createContact(input);
  snapshot.revision++;
  await expect(listContacts()).rejects.toThrow();
  snapshot.revision--;
  const raw = Buffer.from(snapshot.book!.envelope, "base64");
  raw[raw.length - 1] ^= 1;
  snapshot.book!.envelope = raw.toString("base64");
  await expect(createContact(input)).rejects.toThrow();
  expect(api.putJSON).toHaveBeenCalledTimes(1);
});

it("migrates contacts and groups once and requires a fresh confirmation before using the original public certificate", async () => {
  const pair = await wasmEngine.generate([{ name: input.fn, email: input.emails[0].value }], "v4");
  const row = { ...input, uid: "old", rev: 4, createdAt: "", updatedAt: "", pgpKey: pair.armoredPublicKey, pgpKeyVerified: true };
  snapshot.legacy = [row];
  const [rows] = await Promise.all([listContacts(), listGroups()]);
  expect(rows[0].pgpKeyVerified).toBe(false);
  expect(api.putJSON).toHaveBeenCalledTimes(1);
  const primary = Buffer.from(snapshot.book!.index[0].primary!, "base64");
  expect(primary[0]).toBe(0xc6);
  expect(primary.toString()).not.toContain(input.emails[0].value);
  expect(await localSigners(input.emails[0].value)).toEqual([]);
  const email = input.emails[0].value;
  await expect(resolveRecipientKeys([email])).rejects.toThrow(/confirm/);
  await withBook(rows => { rows[0].pgpKeyVerified = true; });
  expect((await resolveRecipientKeys([email])).results[0].publicKey).toBe(pair.armoredPublicKey);
  expect((await localSigners(email))[0].addresses).toEqual([email.toLowerCase()]);
  api.getJSON.mockResolvedValueOnce({ sender: `"${email}" <other@example.test>`, resolvedSender: "other@example.test", signerKeys: [{ verified: true }] });
  expect((await getPGPMessagePayload("inbox", 1)).signerKeys).toEqual([]);
  api.getJSON.mockResolvedValueOnce({ resolvedSender: email });
  expect((await getPGPMessagePayload("inbox", 2)).signerKeys[0].publicKey).toBe(pair.armoredPublicKey);
  expect(api.postJSON).not.toHaveBeenCalled();
  await expect(createContact({ ...input, pgpKey: pair.armoredPrivateKey })).rejects.toThrow();
  await updateContact("old", { ...input, pgpKey: pair.armoredPublicKey, emails: [{ value: "new@example.test" }] });
  expect(await localSigners(input.emails[0].value)).toEqual([]);
});

it("stores photos separately, authenticates the reference and encrypts group membership", async () => {
  const group = await createGroup("Sensitive circle");
  const row = await createContact({ ...input, groupIDs: [group.id] });
  let photo = "";
  api.postJSON.mockImplementation(async (path: string, data: { envelope: string }) => {
    expect(path).toBe("/api/contact-book/photos");
    photo = data.envelope;
    const digest = await crypto.subtle.digest("SHA-256", Buffer.from(photo, "base64"));
    return { ref: Buffer.from(digest).toString("hex") + ".enc" };
  });
  const file = new File(["photo bytes"], "profile.png", { type: "image/png" });
  const { photoRef } = await uploadContactPhoto(row.uid, file);
  expect(JSON.stringify(snapshot)).not.toMatch(/photo bytes|Sensitive circle/);
  expect(snapshot.book!.photos).toEqual([photoRef]);
  api.getJSON.mockResolvedValueOnce({ envelope: photo });
  expect(await openPhoto(photoRef)).toBe("data:image/png;base64," + btoa("photo bytes"));
  api.getJSON.mockResolvedValueOnce({ envelope: photo });
  await expect(openPhoto("0".repeat(64) + ".enc")).rejects.toThrow();
  await deleteGroup(group.id);
  expect((await listContacts())[0].groupIDs).toEqual([]);
});

it("imports and exports locally, escaping vCard lines and spreadsheet formulas", async () => {
  await createContact({ ...input, notes: "=formula\nEND:VCARD" });
  const rows = await listContacts();
  const card = await exportBook(rows, "vcard");
  expect(await (await exportBook(rows, "csv")).text()).toContain("'=formula");
  expect(await importBook(new File([card], "book.vcf"))).toMatchObject({ imported: 1 });
  expect((await listContacts())[1].notes).toBe(rows[0].notes);
  expect(api.postJSON).not.toHaveBeenCalled();
});

it("names every card and folds its lines at 75 bytes", async () => {
  const base = { ...input, fn: "", emails: [], uid: "a", rev: 1, createdAt: "", updatedAt: "" } as unknown as Contact;
  const notes = "é€😀".repeat(60) + "x".repeat(200), photo = "data:image/png;base64," + "A".repeat(1000);
  const names: [Partial<Contact>, string][] = [[{ prefix: "Dr", givenName: "Ann", familyName: "Lee" }, "Dr Ann Lee"], [{ nickname: "Annie" }, "Annie"], [{ org: "Small, Inc" }, "Small\\, Inc"],
    [{ emails: [{ value: "a@example.test" }] }, "a@example.test"], [{ phones: [{ value: "+1" }] }, "+1"], [{ fn: "  " }, "Unnamed contact"], [{ fn: "Ann" }, "Ann"]];
  for (const [fields, name] of names) expect(await (await exportBook([{ ...base, ...fields } as Contact], "vcard")).text()).toContain(`\r\nFN:${name}\r\n`);
  const text = await (await exportBook([{ ...base, fn: "Ann", notes, photoRef: "p" } as Contact], "vcard", [], async () => photo)).text();
  const lines = text.split("\r\n");
  expect(Math.max(...lines.map(l => new TextEncoder().encode(l).length))).toBe(75);
  expect(lines.filter(l => l && !/^( |[A-Z])/.test(l))).toEqual([]);
  expect(text).not.toContain("\ufffd");
  const whole = text.replace(/\r\n /g, "");
  expect(whole).toContain(`\r\nNOTE:${notes}\r\n`);
  expect(whole).toContain(`\r\nPHOTO:${photo}\r\n`);
  await importBook(new File([await (await exportBook([{ ...base, fn: "Ann", notes } as Contact], "vcard")).text()], "folded.vcf"));
  expect((await listContacts())[0]).toMatchObject({ fn: "Ann", notes });
});

it("migrates four maximum-size photos separately and retries interrupted staging without publishing a partial book", async () => {
  snapshot.legacy = Array.from({ length: 4 }, (_, i) => ({
    ...input, uid: String(i), photoRef: i + ".png", rev: i + 1, createdAt: "", updatedAt: "",
  }));
  const bytes = new Uint8Array(5 * 1024 * 1024);
  vi.stubGlobal("fetch", async () => new Response(bytes, { headers: { "Content-Type": "image/png" } }));
  try {
    api.postJSON.mockRejectedValueOnce(new Error("interrupted"));
    await expect(listContacts()).rejects.toThrow("interrupted");
    expect(api.putJSON).not.toHaveBeenCalled();
    api.postJSON.mockImplementation(async (_, data) => {
      const digest = await crypto.subtle.digest("SHA-256", Buffer.from(data.envelope, "base64"));
      return { ref: Buffer.from(digest).toString("hex") + ".enc" };
    });
    expect(await listContacts()).toHaveLength(4);
    expect(api.postJSON.mock.calls.map(call => call[1].restart)).toEqual([true, true, false, false, false]);
    expect(snapshot.book!.photos).toHaveLength(4);
    expect(snapshot.book!.envelope.length).toBeLessThan(8192);
  } finally {
    vi.unstubAllGlobals();
  }
}, 30000);

it("round-trips hosted vCard labels, groups and extended fields without restoring trust", async () => {
  const group = await createGroup("Team, East");
  const fields = {
    ...input, department: "Ops; EU", org: "Small, Inc", pronouns: "they/them",
    phoneticGivenName: "P", phoneticFamilyName: "Q",
    emails: [{ label: "work", value: "work@example.test" }],
    phones: [{ label: "Desk: 1; 2", value: "+123" }],
    addresses: [{ label: "home", street: "Road; 1", city: "Town" }],
    ims: [{ service: "signal" as const, label: "Personal", value: "a,b" }],
    websites: [{ label: "Profile", value: "https://example.test" }],
    relations: [{ label: "Friend", name: "Alex" }],
    events: [{ label: "First visit", date: "2020-02-02" }],
    customFields: [{ label: 'Code^"\nLine', value: "blue" }],
  };
  await createContact({ ...fields, groupIDs: [group.id] });
  const text = await (await exportBook(await listContacts(), "vcard", await listGroups())).text();
  expect(text).toContain("CATEGORIES:Team\\, East");
  expect(text).not.toContain(group.id);
  await deleteGroup(group.id);
  await importBook(new File([text], "contacts.vcf"));
  const groups = await listGroups();
  expect(groups.map(g => g.name)).toEqual(["Team, East"]);
  expect((await listContacts())[1]).toMatchObject({ ...fields, groupIDs: [groups[0].id], pgpKeyVerified: false });
});

it("imports binary OpenPGP certificates from vCard KEY data URIs without granting trust", async () => {
  const pair = await wasmEngine.generate([{ name: input.fn, email: input.emails[0].value }], "v4");
  const raw = await wasmEngine.dearmor(pair.armoredPublicKey);
  const card = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Test\r\nKEY:data:application/pgp-keys;base64," +
    Buffer.from(raw).toString("base64") + "\r\nEND:VCARD\r\n";
  await importBook(new File([card], "binary.vcf"));
  const [row] = await listContacts();
  expect(row.pgpKey).toContain("BEGIN PGP PUBLIC KEY BLOCK");
  expect(await wasmEngine.dearmor(row.pgpKey!)).toEqual(raw);
  expect(row.pgpKeyVerified).toBe(false);
});

it("keeps a migrated v6-only certificate but requires reconfirmation after an email edit", async () => {
  const v6 = await wasmEngine.generate([{ name: input.fn, email: input.emails[0].value }], "v6");
  snapshot.legacy = [{ ...input, uid: "old", createdAt: "", updatedAt: "", rev: 1, pgpKeyV6: v6.armoredPublicKey }];
  const [row] = await listContacts();
  const confirm = { ssoSession: true, accountPassword: "" };
  await confirmContactPGPKey(row.uid, row.pgpKeyV6Fingerprint!, confirm);
  const email = "corrected@example.test";
  await updateContact(row.uid, { ...input, emails: [{ value: email }], pgpKey: undefined });
  const [edited] = await listContacts();
  expect(edited.pgpKeyV6).toBe(v6.armoredPublicKey);
  expect(edited.pgpKeyV6Fingerprint).toBe(row.pgpKeyV6Fingerprint);
  expect(edited.pgpKeyV6Verified).toBe(false);
  await expect(resolveRecipientKeys([email])).rejects.toThrow(/confirm/);
  await confirmContactPGPKey(row.uid, edited.pgpKeyV6Fingerprint!, confirm);
  expect((await resolveRecipientKeys([email])).results[0].publicKey).toBe(v6.armoredPublicKey);
});

it("retains both keys on address edits and retires the secondary when the primary is replaced", async () => {
  const ids = [{ name: input.fn, email: input.emails[0].value }];
  const v4 = await wasmEngine.generate(ids, "v4");
  const v6 = await wasmEngine.generate(ids, "v6");
  snapshot.legacy = [{ ...input, uid: "dual", createdAt: "", updatedAt: "", rev: 1,
    pgpKey: v4.armoredPublicKey + "\n", pgpKeyV6: v6.armoredPublicKey }];
  const [row] = await listContacts();
  const confirm = { ssoSession: true, accountPassword: "" };
  await confirmContactPGPKey(row.uid, row.pgpKeyFingerprint!, confirm);
  await confirmContactPGPKey(row.uid, row.pgpKeyV6Fingerprint!, confirm);
  const edit = { ...input, emails: [{ value: "new@example.test" }], pgpKey: v4.armoredPublicKey.trim() };
  const edited = await updateContact(row.uid, edit);
  expect(edited).toMatchObject({ pgpKeyFingerprint: row.pgpKeyFingerprint, pgpKeyVerified: false,
    pgpKeyV6: v6.armoredPublicKey, pgpKeyV6Fingerprint: row.pgpKeyV6Fingerprint, pgpKeyV6Verified: false });
  const replacement = await wasmEngine.generate(ids, "v4");
  const changed = await updateContact(row.uid, { ...edit, pgpKey: replacement.armoredPublicKey });
  expect(changed.pgpKeyV6).toBeUndefined();
  expect(changed.pgpKeyV6Fingerprint).toBeUndefined();
});

it("selects confirmed v6 or v4 according to signing material, including a v6-only contact", async () => {
  const email = input.emails[0].value;
  const ids = [{ name: input.fn, email }];
  const v4 = await wasmEngine.generate(ids, "v4");
  const v6 = await wasmEngine.generate(ids, "v6");
  snapshot.legacy = [{ ...input, uid: "dual", createdAt: "", updatedAt: "", rev: 1,
    pgpKey: v4.armoredPublicKey, pgpKeyV6: v6.armoredPublicKey, pgpKeyV6Verified: true }];
  const [row] = await listContacts();
  expect(row.pgpKeyV6Verified).toBe(false);
  const confirm = { ssoSession: true, accountPassword: "" };
  const primary = await confirmContactPGPKey(row.uid, row.pgpKeyFingerprint!, confirm);
  expect(primary.pgpKeyV6Verified).toBe(false);
  expect((await resolveRecipientKeys([email])).results[0].publicKey).toBe(v4.armoredPublicKey);
  await confirmContactPGPKey(row.uid, row.pgpKeyV6Fingerprint!, confirm);
  expect(api.postJSON).toHaveBeenCalledTimes(2);
  api.postJSON.mockClear();
  const resolve = async (sign: boolean) => (await resolveRecipientKeys([email], sign)).results[0];
  try {
    expect((await resolve(false)).publicKey).toBe(v6.armoredPublicKey);
    unlockWithArmoredKey(v4.armoredPrivateKey);
    expect((await resolve(true)).publicKey).toBe(v4.armoredPublicKey);
    expect((await checkPGPRecipients([email], true)).results[0].selectedCapability).toBe("v4");
    unlockWithArmoredKey(v6.armoredPrivateKey);
    expect((await resolve(true)).publicKey).toBe(v6.armoredPublicKey);
    expect(await localSigners(email)).toHaveLength(2);
    await withBook(rows => { delete rows[0].pgpKey; });
    expect((await resolve(true)).publicKey).toBe(v6.armoredPublicKey);
    unlockWithArmoredKey(v4.armoredPrivateKey);
    await expect(resolve(true)).rejects.toThrow(/compatible signing key/);
    await withBook(rows => { rows[0].pgpKeyV6Fingerprint = "changed"; });
    await expect(resolve(false)).rejects.toThrow(/key changed/i);
    expect(api.postJSON).not.toHaveBeenCalled();
  } finally {
    lock();
  }
});

it("still reports a confirmed key that is damaged or not the confirmed one, as unusable", async () => {
  const email = "person@example.test";
  const { armoredPublicKey } = await wasmEngine.generate([{ name: input.fn, email }], "v4");
  snapshot.legacy = [{ ...input, uid: "one", createdAt: "", updatedAt: "", rev: 1, pgpKey: armoredPublicKey }];
  const [row] = await listContacts();
  const pin = row.pgpKeyFingerprint!;
  const saved = async () => (await savedKeys([email])).get(email);
  expect(await saved()).toMatchObject([{ fingerprint: pin, confirmed: false, encrypts: true }]);
  await confirmContactPGPKey(row.uid, pin, { ssoSession: true, accountPassword: "" });
  expect(await saved()).toMatchObject([{ fingerprint: pin, confirmed: true, encrypts: true }]);
  // Stored contacts are checked when written, so the damage is made here.
  const inspect = vi.spyOn(wasmEngine, "inspect").mockRejectedValue(new Error("damaged"));
  expect(await saved()).toMatchObject([{ fingerprint: pin, confirmed: true, encrypts: false }]);
  inspect.mockRestore();
  await withBook(rows => { rows[0].pgpKeyFingerprint = "0000"; });
  expect(await saved()).toMatchObject([{ confirmed: true, encrypts: false }]);
});

it("tells a saved key that was revoked from one that expired", async () => {
  const email = "person@example.test";
  const saved = async (pgpKey: string) => {
    setContactSession({ scope, load: async () => key });
    snapshot = { revision: 0, book: null, org: scope.orgId, subject: scope.userId,
      legacy: [{ ...input, uid: "one", createdAt: "", updatedAt: "", rev: 1, pgpKey }] };
    return (await savedKeys([email])).get(email);
  };
  const userIDs = [{ name: input.fn, email }];
  const { privateKey, publicKey } = await openpgp.generateKey({ userIDs, format: "object" });
  const fingerprint = publicKey.getFingerprint().toUpperCase();
  expect(await saved(publicKey.armor())).toMatchObject([{ fingerprint, encrypts: true, revoked: [] }]);
  const whole = await openpgp.revokeKey({ key: privateKey, format: "object" });
  expect(await saved(whole.publicKey.armor())).toMatchObject([{ fingerprint, encrypts: false, revoked: [fingerprint] }]);
  // Found however the contact's address is written.
  for (const value of ["person@example.test (Person)", '"Person"@EXAMPLE.test']) {
    setContactSession({ scope, load: async () => key });
    snapshot = { revision: 0, book: null, org: scope.orgId, subject: scope.userId,
      legacy: [{ ...input, emails: [{ value }], uid: "one", createdAt: "", updatedAt: "", rev: 1, pgpKey: publicKey.armor() }] };
    expect((await savedKeys([email])).get(email)).toMatchObject([{ fingerprint }]);
  }
  const old = await openpgp.generateKey({ userIDs, format: "object", date: new Date(Date.now() - 86_400_000), keyExpirationTime: 60 });
  expect(await saved(old.publicKey.armor())).toMatchObject([{ encrypts: false, revoked: [] }]);
});

it.each([
  ["PHOTO;ENCODING=b;TYPE=JPEG:", "jpeg"],
  ['PHOTO;TYPE="PNG";encoding=BASE64:', "png"],
  ["PHOTO:data:image/webp;base64,", "webp"],
])("keeps folded photo bytes through encrypted vCard import and export (%s)", async (prefix, mime) => {
  const encoded = btoa("private photo bytes");
  const card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Pat\r\n" + prefix + encoded.slice(0, 8) +
    "\r\n " + encoded.slice(8) + "\r\nEND:VCARD\r\n";
  let envelope = "";
  api.postJSON.mockImplementation(async (path, body) => {
    expect(path).toBe("/api/contact-book/photos");
    envelope = body.envelope;
    const digest = await crypto.subtle.digest("SHA-256", Buffer.from(envelope, "base64"));
    return { ref: Buffer.from(digest).toString("hex") + ".enc" };
  });
  expect(await importBook(new File([card], "photo.vcf"))).toMatchObject({ imported: 1, skipped: 0 });
  const rows = await listContacts();
  expect(rows[0].photoRef).toMatch(/^[a-f0-9]{64}\.enc$/);
  expect(JSON.stringify(api.postJSON.mock.calls)).not.toContain(encoded);
  api.getJSON.mockResolvedValueOnce({ envelope });
  expect(await (await exportBook(rows, "vcard")).text()).toContain("PHOTO:data:image/" + mime + ";base64," + encoded);
});

it("reports unsupported photos without fetching remote images or losing the contact", async () => {
  const fetchPhoto = vi.fn();
  vi.stubGlobal("fetch", fetchPhoto);
  try {
    const card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Pat\r\nPHOTO;VALUE=URI:https://example.test/photo\r\nEND:VCARD\r\n";
    expect(await importBook(new File([card], "remote.vcf"))).toMatchObject({ imported: 1, skipped: 0, omittedPhotos: 1 });
    expect((await listContacts())[0].fn).toEqual("Pat");
    expect(fetchPhoto).not.toHaveBeenCalled();
    expect(api.postJSON).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});

it("reimports an exported book larger than 10 MiB across chunk boundaries", async () => {
  const notes = "x".repeat(1024 * 1024);
  const rows = Array.from({ length: 11 }, (_, i) => ({
    uid: String(i), fn: "Person " + i, notes, createdAt: "", updatedAt: "", rev: 1
  }));
  const file = new File([await exportBook(rows, "vcard")], "large.vcf");
  expect(file.size).toBeGreaterThan(10 * 1024 * 1024);
  expect(await importBook(file)).toMatchObject({ imported: rows.length, skipped: 0 });
  expect((await listContacts())[rows.length - 1].notes).toBe(notes);
}, 120_000); // 11 MiB written, read and encrypted: seconds, or minutes on a busy machine

it("keeps a split end marker and a final card without a newline", async () => {
  const first = "BEGIN:VCARD\r\nFN:First\r\nNOTE:";
  const padding = "x".repeat(1024 * 1024 - first.length - 6);
  const file = new File([first, padding, "\r\nEND:VCARD\r\nBEGIN:VCARD\nFN:Last\nEND:VCARD"], "split.vcf");
  expect(await importBook(file)).toMatchObject({ imported: 2, skipped: 0 });
  expect((await listContacts()).map(row => row.fn)).toEqual(["First", "Last"]);
});

it("does not stage photos for cards with an invalid secondary key", async () => {
  const card = "BEGIN:VCARD\nFN:Pat\nPHOTO:data:image/png;base64,YWJj\nKEY;X-KY-SLOT=6:invalid\nEND:VCARD\n";
  await expect(importBook(new File([card], "invalid.vcf"))).rejects.toThrow(/No readable/);
  expect(api.postJSON).not.toHaveBeenCalled();
});

it("discards the import's staged photos when publication fails", async () => {
  const card = "BEGIN:VCARD\nFN:Pat\nPHOTO:data:image/png;base64,YWJj\nEND:VCARD\n";
  let ref = "";
  api.postJSON.mockImplementationOnce(async (_, data) => {
    const digest = await crypto.subtle.digest("SHA-256", Buffer.from(data.envelope, "base64"));
    ref = Buffer.from(digest).toString("hex") + ".enc";
    return { ref };
  });
  api.putJSON.mockRejectedValueOnce(new Error("conflict"));
  await expect(importBook(new File([card], "failed.vcf"))).rejects.toThrow("conflict");
  expect(api.postJSON).toHaveBeenLastCalledWith("/api/contact-book/photos/discard", { refs: [ref] });
});

it("reimports Mail CSV including multiline notes, quotes and international numbers", async () => {
  const row = await createContact({ ...input, fn: 'Dana, "D"', notes: "one\ntwo",
    phones: [{ value: "+12025550123" }, { value: "555" }] });
  const csv = await exportBook([row], "csv");
  await deleteContact(row.uid);
  expect(await importBook(new File([csv], "contacts.csv"))).toMatchObject({ imported: 1 });
  expect((await listContacts())[0]).toMatchObject({ fn: row.fn, notes: row.notes, phones: row.phones, emails: row.emails });
});

it("requires explicit consent to omit missing legacy photos and never skips server errors", async () => {
  snapshot.legacy = [{ ...input, uid: "old", photoRef: "lost.png", createdAt: "", updatedAt: "", rev: 1 }];
  const read = vi.fn(async () => new Response(null, { status: 404 }));
  vi.stubGlobal("fetch", read);
  try {
    await expect(listContacts()).rejects.toThrow(/missing/i);
    expect(api.putJSON).not.toHaveBeenCalled();
    read.mockResolvedValueOnce(new Response(null, { status: 503 }));
    await expect(migrateWithoutMissingPhotos()).rejects.toThrow();
    expect(api.putJSON).not.toHaveBeenCalled();
    expect(await migrateWithoutMissingPhotos()).toBe(1);
    const [saved] = await listContacts();
    expect(saved).toMatchObject(input);
    expect(saved.photoRef).toBeUndefined();
  } finally {
    vi.unstubAllGlobals();
  }
});

it("round-trips literal apostrophes and spreadsheet prefixes in hosted CSV", async () => {
  const notes = ["'=example", "''=example", "' +123", "'@name", "'-1", "'\ttext", "'plain", "''plain", "=example", "  +123", "\ttext"];
  const rows = notes.map((note, i) => ({
    uid: String(i), fn: "Person " + i, notes: note, createdAt: "", updatedAt: "", rev: 1
  }));
  const csv = await exportBook(rows, "csv");
  const text = await csv.text();
  expect(text).toContain("\"'=example\"");
  expect(text).toContain("\"''=example\"");
  expect(text).not.toContain("\"=example\"");
  expect(await importBook(new File([csv], "contacts.csv"))).toMatchObject({ imported: notes.length });
  expect((await listContacts()).map(row => row.notes)).toEqual(notes);
});

it("reads a book for the export and writes nothing: encrypted, or from before the encryption without a key", async () => {
  const group = { id: "g1", name: "Family" };
  const legacy = [{ ...input, uid: "old", photoRef: "old.png", groupIDs: ["g1", "gone"], createdAt: "", updatedAt: "", rev: 1 }];
  snapshot.legacy = legacy;
  Object.assign(snapshot, { groups: [group] });
  setContactSession({ scope, load: async () => null });
  const fetched = vi.fn(async (_url: string) => new Response("photo bytes", { headers: { "Content-Type": "image/png" } }));
  vi.stubGlobal("fetch", fetched);
  try {
    const plain = (await readBookOnly())!;
    const card = await (await exportBook(plain.rows, "vcard", plain.groups, plain.photo)).text();
    expect(card).toContain("Secret Person");
    expect(card).toContain("CATEGORIES:Family\r\n");
    expect(card).toContain("PHOTO:data:image/png;base64," + btoa("photo bytes"));
    expect(fetched.mock.calls[0][0]).toContain("/api/contacts/old/photo");
    fetched.mockImplementation(async () => new Response("", { status: 404 }));
    expect(await plain.photo(plain.rows[0])).toBe("");
    fetched.mockImplementation(async () => new Response("", { status: 503 }));
    await expect(plain.photo(plain.rows[0])).rejects.toThrow();
  } finally {
    vi.unstubAllGlobals();
  }
  expect(api.putJSON).not.toHaveBeenCalled();
  expect(api.postJSON).not.toHaveBeenCalled();

  delete snapshot.legacy;
  setContactSession({ scope, load: async () => key });
  await createContact(input);
  api.putJSON.mockClear();
  const sealed = (await readBookOnly())!;
  expect(sealed.rows).toMatchObject([input]);
  api.getJSON.mockRejectedValueOnce(new HttpError("gone", 404, null));
  expect(await sealed.photo({ ...sealed.rows[0], photoRef: "a".repeat(64) + ".enc" })).toBe("");
  api.getJSON.mockRejectedValueOnce(new HttpError("down", 503, null));
  await expect(sealed.photo({ ...sealed.rows[0], photoRef: "a".repeat(64) + ".enc" })).rejects.toThrow("down");
  for (const [refused, answer] of [[new HttpError("no", 401, null), "no"], [new SessionExpiredError(), "session expired"], [new TypeError("Failed to fetch"), "Failed to fetch"], [new Error("odd"), "odd"]] as const) {
    api.getJSON.mockRejectedValueOnce(refused);
    await expect(sealed.photo({ ...sealed.rows[0], photoRef: "a".repeat(64) + ".enc" })).rejects.toThrow(answer);
  }
  // A photo that was changed, one under another key and one with a name no photo has.
  const other = await crypto.subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveBits", "deriveKey"]);
  const foreign = new Uint8Array(await sealEnvelope(other, { app: "kypost", orgId: scope.orgId, userId: scope.userId, purpose: "contacts/photo/1", keyVersion: 1 }, new Uint8Array(9)));
  const ref = Buffer.from(await crypto.subtle.digest("SHA-256", foreign)).toString("hex") + ".enc";
  for (const photoRef of ["a".repeat(64) + ".enc", ref, "../x"]) {
    api.getJSON.mockResolvedValueOnce({ envelope: Buffer.from(foreign).toString("base64") });
    expect(await sealed.photo({ ...sealed.rows[0], photoRef })).toBe("");
    api.getJSON.mockReset().mockImplementation(async () => structuredClone(snapshot));
  }
  // Of several keys the one that opens it; none of them is a KeyringError, not "no key here".
  const wrong = { ...key, kek: other };
  setContactSession({ scope, load: async () => wrong, keys: async () => [wrong, key] });
  expect((await readBookOnly())!.rows).toMatchObject([input]);
  setContactSession({ scope, load: async () => wrong, keys: async () => [wrong] });
  await expect(readBookOnly()).rejects.toMatchObject({ code: "decrypt_failed" });
  setContactSession({ scope, load: async () => null });
  expect(await readBookOnly()).toBeNull();
  expect(api.putJSON).not.toHaveBeenCalled();
  expect(api.postJSON).not.toHaveBeenCalled();
});
