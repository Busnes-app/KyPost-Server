// The one form of a recipient on a hosted server: local@domain without name, comment or
// quotes, the domain lower case and in ASCII. The lookup, saved keys, the domain rule and the
// delivery all get this value. The server and the Android app use the same form:
// testdata/recipient-addresses.json has the cases all three share.

/**
 * The address inside an entry as it is written there, or "" when it can't be told which one is
 * meant: quotes, comments or a <...> that don't end, a second <...>, or text after it.
 */
export function bareEntry(entry: string): string {
  let out = "", angle: string | null = null, open = -1, comments = 0, quoted = false;
  for (let i = 0; i < entry.length; i++) {
    const c = entry[i];
    if (c === "\\" && (quoted || comments > 0)) {
      if (quoted) out += c + (entry[i + 1] ?? "");
      i++;
    } else if (quoted) {
      out += c;
      quoted = c !== '"';
    } else if (c === "(") comments++;
    else if (comments > 0) comments -= c === ")" ? 1 : 0;
    else if (angle !== null) {
      if (c.trim() !== "") return "";
    } else if ((c === "<" && open >= 0) || (c === ">" && open < 0)) return "";
    else if (c === ">") angle = out.slice(open);
    else {
      out += c;
      if (c === '"') quoted = true;
      else if (c === "<") open = out.length;
    }
  }
  if (quoted || comments > 0 || (open >= 0 && angle === null)) return "";
  return (angle ?? out).trim().replace(/^"([^"\\\s@]+)"@/, "$1@");
}

function asciiDomain(domain: string): string {
  if (/^[\x21-\x7e]*$/.test(domain)) return domain.toLowerCase();
  // Only letters, digits, hyphens and dots reach the URL parser, which would read more into others.
  if (!/^[\p{L}\p{M}\p{N}.。．｡-]+$/u.test(domain)) return "";
  try {
    return new URL(`http://${domain}`).hostname;
  } catch {
    return "";
  }
}

/** The one form of a recipient, or "" for what isn't a clean local@domain: nothing can be sent there. */
export function mailAddress(entry: string): string {
  const [, local = "", typed = ""] = /^([\w!#$%&'*+/=?^`{|}~-]+(?:\.[\w!#$%&'*+/=?^`{|}~-]+)*)@([^@]+)$/.exec(bareEntry(entry)) ?? [];
  const domain = asciiDomain(typed);
  const clean = local.length <= 64 && domain.length <= 253 && /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?!-)(?=[a-z0-9-]{1,63}$)[a-z0-9-]*[a-z][a-z0-9-]*$/.test(domain) && !domain.endsWith("-");
  return clean ? `${local}@${domain}` : "";
}

/** The domain of a recipient, or "". */
export const mailDomain = (entry: string) => mailAddress(entry).split("@")[1] ?? "";

/** What keeps an entry from being an address that mail can go to, for the person who wrote it. */
function whyNot(entry: string): string {
  const [, local = "", domain = ""] = /^(.*)@([^@]*)$/s.exec(bareEntry(entry)) ?? [];
  if (/^\[.*\]$|^[\d.]+$/.test(domain)) return "an IP address can't stand after the @. Use an address with a domain name.";
  if (/[^ -~]/.test(local)) return "the part before the @ can only have letters from a to z, digits and signs, no accents or other scripts. Ask them for an address without those.";
  return "write one address as name@example.com, without anything around it.";
}

/** Names the entries nothing can be sent to, and says what is wrong with each. */
export const notAnAddressText = (entries: string[]) => entries.map((entry) => `${entry} can't be sent to: ${whyNot(entry)}`).join(" ");
