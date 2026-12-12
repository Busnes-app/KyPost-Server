import type { Contact, ContactInput } from "../api/contacts";
import { openPhoto, saveRow, stagePhoto, withBook } from "./contactBook";

const escapeText = (s: string) => s.replace(/([\\,;])/g, "\\$1").replace(/\r\n?|\n/g, "\\n");
const unescapeText = (s: string) => s.replace(/\\([nN,;\\])/g, (_, c) => /[nN]/.test(c) ? "\n" : c);
const field = (name: string, value?: string) => value ? [name + ":" + escapeText(value)] : [];

export async function exportBook(rows: Contact[], format: "csv" | "vcard") {
  if (format === "csv") {
    const quote = (v = "") => '"' + (/^\s*[=+@-]|^[\t\r\n]/.test(v) ? "'" : "") + v.replaceAll('"', '""') + '"';
    return ["Name,Organization,Title,Email(s),Phone(s),Notes,Birthday", ...rows.map(c =>
      [c.fn, c.org, c.title, c.emails?.map(e => e.value).join("; "), c.phones?.map(p => p.value).join("; "), c.notes, c.birthday]
        .map(quote).join(","))].join("\r\n");
  }
  const cards: string[] = [];
  for (const c of rows) {
    const names = [c.familyName, c.givenName, c.middleName, c.prefix, c.suffix].map(v => escapeText(v ?? "")).join(";");
    cards.push("BEGIN:VCARD", "VERSION:4.0", ...field("FN", c.fn), "N:" + names,
      ...field("ORG", c.org), ...field("TITLE", c.title), ...field("NICKNAME", c.nickname),
      ...field("NOTE", c.notes), ...field("BDAY", c.birthday),
      ...(c.emails ?? []).flatMap(e => field("EMAIL", e.value)),
      ...(c.phones ?? []).flatMap(p => field("TEL", p.value)),
      ...(c.websites ?? []).flatMap(w => field("URL", w.value)),
      ...(c.addresses ?? []).map(a => "ADR:;;" + [a.street, a.city, a.region, a.postalCode, a.country].map(v => escapeText(v ?? "")).join(";")),
      ...(c.photoRef ? ["PHOTO:" + await openPhoto(c.photoRef)] : []),
      ...field("KEY", c.pgpKey), "END:VCARD");
  }
  return cards.join("\r\n") + "\r\n";
}

export async function downloadBook(rows: Contact[], format: "csv" | "vcard") {
  const text = await exportBook(rows, format);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: format === "csv" ? "text/csv" : "text/vcard" }));
  link.download = format === "csv" ? "contacts.csv" : "contacts.vcf";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function parseCard(text: string): Promise<ContactInput> {
  const c: ContactInput = { fn: "" };
  for (const line of text.split(/\r?\n/)) {
    const sep = line.indexOf(":");
    if (sep < 1) continue;
    const name = line.slice(0, sep).split(";")[0].split(".").pop()?.toUpperCase();
    const raw = line.slice(sep + 1);
    const value = unescapeText(raw);
    switch (name) {
      case "FN": c.fn = value; break;
      case "N": [c.familyName, c.givenName, c.middleName, c.prefix, c.suffix] = raw.split(/(?<!\\);/).map(unescapeText); break;
      case "NICKNAME": c.nickname = value; break;
      case "ORG": c.org = value; break;
      case "TITLE": c.title = value; break;
      case "NOTE": c.notes = value; break;
      case "BDAY": c.birthday = value; break;
      case "EMAIL": (c.emails ??= []).push({ value: value.replace(/^mailto:/i, "") }); break;
      case "TEL": (c.phones ??= []).push({ value: value.replace(/^tel:/i, "") }); break;
      case "URL": (c.websites ??= []).push({ value }); break;
      case "ADR": {
        const [, , street, city, region, postalCode, country] = raw.split(/(?<!\\);/).map(unescapeText);
        (c.addresses ??= []).push({ street, city, region, postalCode, country });
        break;
      }
      case "KEY": if (value.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")) c.pgpKey = value; break;
      case "PHOTO": {
        const match = /^data:(image\/(?:jpeg|png|gif|webp));base64,(.+)$/i.exec(raw);
        if (match) c.photoRef = await stagePhoto(new Blob([Uint8Array.from(atob(match[2]), ch => ch.charCodeAt(0))], { type: match[1] }));
        break;
      }
    }
  }
  c.fn ||= [c.givenName, c.familyName].filter(Boolean).join(" ") || c.emails?.[0]?.value || "";
  if (!c.fn.trim()) throw new Error("Missing contact name.");
  return c;
}

export async function importBook(file: File) {
  if (file.size > 10 * 1024 * 1024) throw new Error("Choose a vCard file up to 10 MiB.");
  const text = (await file.text()).replace(/\r?\n[ \t]/g, "");
  return withBook(async rows => {
    let imported = 0, skipped = 0;
    for (const match of text.matchAll(/^BEGIN:VCARD\r?\n([\s\S]*?)^END:VCARD\r?$/gim)) {
      try {
        const input = await parseCard(match[1]);
        const row = await saveRow(rows, input);
        row.photoRef = input.photoRef;
        imported++;
      } catch {
        skipped++;
      }
    }
    if (!imported) throw new Error("No readable vCards. Check the file, public keys and photo storage.");
    return { imported, skipped, errorCount: skipped, errors: [] };
  });
}
