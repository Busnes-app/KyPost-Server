import { pgpEngine } from "./pgpEngine";
import type { Group } from "../api/groups";
import { IM_SERVICES, type Contact, type ContactInput } from "../api/contacts";
import { openPhoto, publicInfo, prepareRow, withBook, withPhotoBook } from "./contactBook";

const escapeText = (s: string) => s.replace(/([\\,;])/g, "\\$1").replace(/\r\n?|\n/g, "\\n");
const unescapeText = (s: string) => s.replace(/\\([nN,;\\])/g, (_, c) => /[nN]/.test(c) ? "\n" : c);
const field = (name: string, value?: string) => value ? [name + ":" + escapeText(value)] : [];

// RFC 6868 protects quoted parameters separately from vCard text escaping.
function param(name: string, value?: string) {
  if (!value) return "";
  return ";" + name + '="' + value.replaceAll("^", "^^").replaceAll('"', "^'").replace(/\r\n?|\n/g, "^n") + '"';
}

/** Folds a content line at 75 bytes (RFC 6350 3.2), never inside a character. */
function fold(line: string) {
  const parts: string[] = [];
  let start = 0, room = 75;
  if (/^[\x00-\x7f]*$/.test(line)) { // photos: megabytes of base64
    for (; line.length - start > room; start += room, room = room === 75 ? 74 : room) parts.push(line.slice(start, start + room));
  } else {
    let at = 0, bytes = 0;
    for (const c of line) {
      const code = c.codePointAt(0)!, size = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
      if (bytes + size > room) {
        parts.push(line.slice(start, at));
        start = at; bytes = 0; room = 74; // the space that begins it counts
      }
      bytes += size; at += c.length;
    }
  }
  return [...parts, line.slice(start)].join("\r\n ");
}

/** A card must name its contact: failing a name, by what else identifies it. */
const cardName = (c: Contact) => [c.fn, [c.prefix, c.givenName, c.middleName, c.familyName, c.suffix].filter(Boolean).join(" "),
  c.nickname, c.org, c.emails?.[0]?.value, c.phones?.[0]?.value].find(v => v?.trim()) ?? "Unnamed contact";

function splitField(value: string, separator: string) {
  const parts: string[] = [];
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    if (value[i] === "\\") i++;
    else if (value[i] === separator) {
      parts.push(unescapeText(value.slice(start, i)));
      start = i + 1;
    }
  }
  return [...parts, unescapeText(value.slice(start))];
}

function property(line: string) {
  const params = new Map<string, string>();
  let quoted = false, start = 0, name = "";
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '"') quoted = !quoted;
    if (quoted || (line[i] !== ";" && line[i] !== ":")) continue;
    const part = line.slice(start, i);
    if (!start) name = part.split(".").pop()!.toUpperCase();
    else {
      const eq = part.indexOf("=");
      if (eq > 0) params.set(part.slice(0, eq).toUpperCase(), part.slice(eq + 1)
        .replace(/^"(.*)"$/, "$1").replace(/\^([\^'nN])/g, (_, c) => c === "^" ? "^" : c === "'" ? '"' : "\n"));
    }
    if (line[i] === ":") return { name, params, raw: line.slice(i + 1) };
    start = i + 1;
  }
}

// A full 200 MiB photo allowance expands to about 267 MiB in base64.
// Leave room for escaped text and group names from the encrypted snapshot.
const maxFileBytes = 384 * 1024 * 1024;
const maxCardBytes = 64 * 1024 * 1024;

// Prefix the whole run of literal apostrophes before a spreadsheet trigger.
// The importer removes exactly the one added by the exporter.
const csvNeedsPrefix = /^'*(?:\s*[=+@-]|[\t\r\n])/;

const storedPhoto = (row: Contact) => openPhoto(row.photoRef!);

/** `photo` answers "" to leave a photo out. */
export async function exportBook(rows: Contact[], format: "csv" | "vcard", groups: Group[] = [], photo = storedPhoto) {
  if (format === "csv") {
    const quote = (v = "") => '"' + (csvNeedsPrefix.test(v) ? "'" : "") + v.replaceAll('"', '""') + '"';
    const csv = [csvHeader, ...rows.map(c =>
      [c.fn, c.org, c.title, c.emails?.map(e => e.value).join("; "), c.phones?.map(p => p.value).join("; "), c.notes, c.birthday]
        .map(quote).join(","))].join("\r\n");
    const file = new Blob([csv], { type: "text/csv" });
    if (file.size > maxCSVBytes) throw new Error("Mail CSV exceeds 32 MiB. Export as vCard instead.");
    return file;
  }
  const groupNames = new Map(groups.map(g => [g.id, g.name]));
  const cards: Blob[] = [];
  let size = 0;
  for (const c of rows) {
    const names = [c.familyName, c.givenName, c.middleName, c.prefix, c.suffix].map(v => escapeText(v ?? "")).join(";");
    const categories = (c.groupIDs ?? []).map(id => {
      const name = groupNames.get(id);
      if (!name) throw new Error("Reload contact groups before exporting.");
      return escapeText(name);
    });
    const picture = c.photoRef ? await photo(c) : "";
    const lines = ["BEGIN:VCARD", "VERSION:4.0", "FN:" + escapeText(cardName(c)), "N:" + names,
      ...(c.org || c.department ? ["ORG:" + escapeText(c.org ?? "") + ";" + escapeText(c.department ?? "")] : []),
      ...(categories.length ? ["CATEGORIES:" + categories.join(",")] : []),
      ...field("X-PHONETIC-FIRST-NAME", c.phoneticGivenName), ...field("X-PHONETIC-LAST-NAME", c.phoneticFamilyName),
      ...field("X-ABPRONOUNS", c.pronouns),
      ...(c.ims ?? []).flatMap(im => field("IMPP" + param("X-SERVICE-TYPE", im.service) + param("TYPE", im.label), im.value)),
      ...(c.relations ?? []).flatMap(r => field("RELATED" + param("TYPE", r.label), r.name)),
      ...(c.events ?? []).flatMap(e => field("X-ABDATE" + param("TYPE", e.label), e.date)),
      ...(c.customFields ?? []).map((f, i) => "X-CUSTOM-" + (i + 1) + param("TYPE", f.label) + ":" + escapeText(f.value)),
      ...field("TITLE", c.title), ...field("NICKNAME", c.nickname),
      ...field("NOTE", c.notes), ...field("BDAY", c.birthday),
      ...(c.emails ?? []).flatMap(e => field("EMAIL" + param("TYPE", e.label), e.value)),
      ...(c.phones ?? []).flatMap(p => field("TEL" + param("TYPE", p.label), p.value)),
      ...(c.websites ?? []).flatMap(w => field("URL" + param("TYPE", w.label), w.value)),
      ...(c.addresses ?? []).map(a => "ADR" + param("TYPE", a.label) + ":;;" + [a.street, a.city, a.region, a.postalCode, a.country].map(v => escapeText(v ?? "")).join(";")),
      ...(picture ? ["PHOTO:" + picture] : []),
      ...field("KEY", c.pgpKey), ...field("KEY;X-KY-SLOT=6", c.pgpKeyV6), "END:VCARD", ""];
    const card = new Blob([lines.map(fold).join("\r\n")]);
    size += card.size;
    if (card.size > maxCardBytes || size > maxFileBytes) throw new Error("vCard export exceeds the import size limit.");
    cards.push(card);
  }
  return new Blob(cards, { type: "text/vcard" });
}

export async function downloadBook(rows: Contact[], format: "csv" | "vcard", groups: Group[], photo = storedPhoto) {
  const file = await exportBook(rows, format, groups, photo);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = format === "csv" ? "contacts.csv" : "contacts.vcf";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// vCard 3 uses inline binary with ENCODING=b. vCard 4 uses a data URI.
// Never fetch a contact's external URI during import.
function inlinePhoto(raw: string, params: Map<string, string>): Blob | undefined {
  const uri = /^data:image\/(jpeg|png|gif|webp);base64,(.+)$/i.exec(raw);
  if (!uri && !/^(b|base64)$/i.test(params.get("ENCODING") ?? "")) return;
  const subtype = (uri?.[1] ?? params.get("TYPE") ?? "").toLowerCase().replace(/^image\//, "").replace(/^jpg$/, "jpeg");
  if (!/^(jpeg|png|gif|webp)$/.test(subtype)) return;
  const encoded = uri?.[2] ?? raw;
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return;
  }
  if (!binary.length || binary.length > 5 * 1024 * 1024) return;
  return new Blob([Uint8Array.from(binary, ch => ch.charCodeAt(0))], { type: "image/" + subtype });
}

async function parseCard(text: string) {
  let photo: Blob | undefined;
  let omittedPhotos = 0;
  const categories = new Set<string>();
  const c: ContactInput = { fn: "" };
  for (const line of text.split(/\r?\n/)) {
    const parsed = property(line);
    if (!parsed) continue;
    const { name, params, raw } = parsed;
    const label = params.get("TYPE");
    const value = unescapeText(raw);
    switch (name) {
      case "FN": c.fn = value; break;
      case "N": [c.familyName, c.givenName, c.middleName, c.prefix, c.suffix] = splitField(raw, ";"); break;
      case "NICKNAME": c.nickname = value; break;
      case "ORG": [c.org, c.department] = splitField(raw, ";"); break;
      case "CATEGORIES": for (const group of splitField(raw, ",")) if (group.trim()) categories.add(group); break;
      case "X-PHONETIC-FIRST-NAME": c.phoneticGivenName = value; break;
      case "X-PHONETIC-LAST-NAME": c.phoneticFamilyName = value; break;
      case "X-ABPRONOUNS": c.pronouns = value; break;
      case "IMPP":
      case "X-SOCIALPROFILE": {
        const kind = params.get("X-SERVICE-TYPE") ?? label;
        const service = IM_SERVICES.find(s => s.value === kind?.toLowerCase())?.value;
        (c.ims ??= []).push({ service: service ?? "", label: label ?? (service ? undefined : kind), value });
        break;
      }
      case "RELATED": (c.relations ??= []).push({ label, name: value }); break;
      case "ANNIVERSARY": (c.events ??= []).push({ label: "anniversary", date: value }); break;
      case "X-ABDATE": (c.events ??= []).push({ label, date: value }); break;
      default: if (/^X-CUSTOM-\d+$/.test(name)) (c.customFields ??= []).push({ label: label ?? "", value }); break;
      case "TITLE": c.title = value; break;
      case "NOTE": c.notes = value; break;
      case "BDAY": c.birthday = value; break;
      case "EMAIL": (c.emails ??= []).push({ label, value: value.replace(/^mailto:/i, "") }); break;
      case "TEL": (c.phones ??= []).push({ label, value: value.replace(/^tel:/i, "") }); break;
      case "URL": (c.websites ??= []).push({ label, value }); break;
      case "ADR": {
        const [, , street, city, region, postalCode, country] = splitField(raw, ";");
        (c.addresses ??= []).push({ label, street, city, region, postalCode, country });
        break;
      }
      case "KEY": {
        const prefix = "data:application/pgp-keys;base64,";
        let key = value;
        if (value.toLowerCase().startsWith(prefix)) {
          const decoded = atob(value.slice(prefix.length));
          const bytes = Uint8Array.from(decoded, ch => ch.charCodeAt(0));
          key = decoded.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            ? new TextDecoder("utf-8", { fatal: true }).decode(bytes)
            : await (await pgpEngine()).armor(bytes, "PGP PUBLIC KEY BLOCK");
        }
        if (params.get("X-KY-SLOT") === "6") c.pgpKeyV6 = key;
        else if (key.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")) c.pgpKey = key;
        break;
      }
      case "PHOTO": {
        if (photo) omittedPhotos++;
        else {
          photo = inlinePhoto(raw, params);
          if (!photo) omittedPhotos++;
        }
        break;
      }
    }
  }
  c.fn ||= [c.givenName, c.familyName].filter(Boolean).join(" ") || c.emails?.[0]?.value || "";
  if (!c.fn.trim()) throw new Error("Missing contact name.");
  return { input: c, categories, omittedPhotos, photo };
}

// Split only at complete END lines. Keep UTF-8 and folded lines intact
// across reads without decoding the entire photo collection into one string.
async function* readCards(file: File) {
  const decoder = new TextDecoder();
  const chunk = 1024 * 1024;
  let pending = "";
  for (let offset = 0; offset < file.size; offset += chunk) {
    const more = offset + chunk < file.size;
    const bytes = await file.slice(offset, offset + chunk).arrayBuffer();
    const end = /^END:VCARD\r?\n/gim;
    // Resume where a partial terminator could have started.
    end.lastIndex = Math.max(0, pending.length - "END:VCARD\r".length);
    pending += decoder.decode(bytes, { stream: more }) + (more ? "" : "\n");
    let start = 0;
    let match;
    while ((match = end.exec(pending))) {
      const card = pending.slice(start, match.index);
      start = end.lastIndex;
      if (new Blob([card]).size > maxCardBytes) throw new Error("A single vCard exceeds 64 MiB.");
      const begin = /^BEGIN:VCARD\r?\n/im.exec(card);
      if (begin) yield card.slice(begin.index + begin[0].length).replace(/\r?\n[ \t]/g, "");
    }
    pending = pending.slice(start);
    if (pending.length > maxCardBytes) throw new Error("A single vCard exceeds 64 MiB.");
  }
}

const maxCSVBytes = 32 * 1024 * 1024;
const csvHeader = "Name,Organization,Title,Email(s),Phone(s),Notes,Birthday";

// Both the hosted and legacy Mail exporters use seven columns. Quoted
// fields can contain commas, doubled quotes and literal line breaks.
function* csvRows(text: string) {
  const cell = /(?:"((?:[^"]|"")*)"|([^",\r\n]*))(,|\r\n?|\n|$)/y;
  let row: string[] = [];
  while (cell.lastIndex < text.length) {
    const match = cell.exec(text);
    if (!match || row.length === 7) throw new Error("Invalid Mail CSV row.");
    const value = match[1] === undefined ? match[2] : match[1].replaceAll('""', '"');
    row.push(value.startsWith("'") && csvNeedsPrefix.test(value) ? value.slice(1) : value);
    if (match[3] === "," && cell.lastIndex < text.length) continue;
    if (match[3] === ",") row.push("");
    if (row.length !== 1 || row[0] !== "") yield row;
    row = [];
  }
}

async function importCSV(file: File) {
  if (file.size > maxCSVBytes) throw new Error("Choose a Mail CSV file up to 32 MiB.");
  const records = csvRows(await file.text());
  const header = records.next().value;
  if (!header || header.length !== 7 || header.join(",") !== csvHeader) throw new Error("Choose a CSV exported by Mail.");
  const values = (field: string) => field.split(";").map(v => v.trim()).filter(Boolean).map(value => ({ value }));
  return withBook(async rows => {
    let imported = 0, skipped = 0;
    for (const fields of records) {
      if (fields.length !== 7 || !fields[0].trim()) {
        skipped++;
        continue;
      }
      if (rows.length >= 10000) throw new Error("The address book holds at most 10,000 contacts.");
      const [fn, org, title, emails, phones, notes, birthday] = fields;
      rows.push(await prepareRow({ fn, org, title, emails: values(emails), phones: values(phones), notes, birthday }));
      imported++;
    }
    if (!imported) throw new Error("No readable contacts in the CSV file.");
    return { imported, skipped, omittedPhotos: 0, errorCount: skipped, errors: [] };
  });
}

export async function importBook(file: File) {
  if (/\.csv$/i.test(file.name) || file.type === "text/csv") return importCSV(file);
  if (file.size > maxFileBytes) throw new Error("Choose a vCard file up to 384 MiB.");
  return withPhotoBook(async (rows, groups, stage) => {
    const byName = new Map(groups.map(g => [g.name, g.id]));
    let imported = 0, skipped = 0, omittedPhotos = 0;
    for await (const card of readCards(file)) {
      if (rows.length >= 10000) throw new Error("The address book holds at most 10,000 contacts.");
      try {
        const { input, categories, photo, omittedPhotos: omitted } = await parseCard(card);
        const missing = [...categories].filter(name => !byName.has(name));
        if (groups.length + missing.length > 1000) throw new Error("Too many groups.");
        const v6 = input.pgpKeyV6 ? await publicInfo(input.pgpKeyV6) : undefined;
        if (v6 && v6.version !== 6) throw new Error("Invalid secondary key.");
        const row = await prepareRow(input);
        if (v6) {
          row.pgpKeyV6 = input.pgpKeyV6;
          row.pgpKeyV6Fingerprint = v6.fingerprint;
          row.pgpKeyV6Verified = false;
        }
        if (photo) row.photoRef = await stage(photo);
        for (const name of missing) {
          const id = crypto.randomUUID();
          groups.push({ id, name, rev: 1, createdAt: row.createdAt, updatedAt: row.updatedAt });
          byName.set(name, id);
        }
        row.groupIDs = [...categories].map(name => byName.get(name)!);
        rows.push(row);
        omittedPhotos += omitted;
        imported++;
      } catch {
        skipped++;
      }
    }
    if (!imported) throw new Error("No readable vCards. Check the file, public keys and photo storage.");
    return { imported, skipped, omittedPhotos, errorCount: skipped, errors: [] };
  });
}
