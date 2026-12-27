// Display formatting for the read view. Pure — no React, no I/O — so it is
// unit-testable without rendering the page.

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatTimestamp(value: string): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function formatInboxListTime(value: string): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  const now = new Date();
  const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const emailStart = new Date(date.getFullYear(), date.getMonth(), date.getDate());
  const diffDays = Math.floor((todayStart.getTime() - emailStart.getTime()) / 86_400_000);

  if (diffDays === 0) {
    return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  }
  if (diffDays === 1) {
    return "Yesterday";
  }
  if (diffDays > 1 && diffDays <= 6) {
    return date.toLocaleDateString([], { weekday: "short" });
  }
  return date.toLocaleDateString([], date.getFullYear() === now.getFullYear()
    ? { month: "short", day: "numeric" }
    : { month: "short", day: "numeric", year: "numeric" });
}

/** The reader's sent time beside the sender: "Aug 10, 2026, 9:02 AM". */
export function formatReaderTime(value: string): string {
  const date = new Date(value);
  if (!value || Number.isNaN(date.getTime())) return value || "";
  return date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

/** The longest From a name is read from; a longer one shows its address. */
export const NAME_HEADER_MAX = 4096;

/**
 * The display name of a single "Name <address>", or "". One pass over a
 * capped input, so a sender-written header of any size costs little: the
 * name is everything before the first "<", optionally quoted (then \" and
 * \\ stand for " and \), and the first ">" after it must end the value.
 */
export function displayName(sender: string): string {
  const value = sender.slice(0, NAME_HEADER_MAX).trim();
  const open = value.indexOf("<");
  if (open < 0 || value.indexOf(">", open) !== value.length - 1) return "";
  let name = value.slice(0, open).trim();
  const quoted = /^"((?:[^"\\]|\\.)*)"$/.exec(name);
  if (quoted) return quoted[1].replace(/\\(.)/g, "$1").trim();
  if (name.startsWith('"')) name = name.slice(1);
  if (name.endsWith('"')) name = name.slice(0, -1);
  return name.includes('"') ? "" : name.trim();
}

/** C0 and C1 controls, shown as spaces. */
const CONTROLS = /[\u0000-\u001f\u007f-\u009f]/g;
/** Bidi embeddings, overrides, isolates and marks: sender-written text must not reorder what is around it. */
const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Sender-written text (a name, subject or snippet) as one line of at most `max`
 * characters: controls become spaces, bidi controls are dropped, and a longer
 * value ends in "…". Render it in an element with dir="auto" so its direction
 * stays isolated from the row around it.
 */
export function displayText(value: string, max: number): string {
  const text = value.slice(0, max * 4).replace(BIDI, "").replace(CONTROLS, " ").replace(/\s+/g, " ").trim();
  const chars = Array.from(text);
  return chars.length > max ? `${chars.slice(0, max - 1).join("").trimEnd()}…` : text;
}

/** The display name from `Name <address>`, else the bare address. */
export function senderName(sender: string): string {
  return displayName(sender) || sender.replace(/[<>]/g, "").trim() || "-";
}

export function formatUpdatedLabel(lastLoadedAt: Date | null, now: number): string {
  if (!lastLoadedAt) return "Not updated yet";
  const elapsedMs = now - lastLoadedAt.getTime();
  if (elapsedMs < 3 * 60 * 1000) {
    return "Updated just now";
  }
  return `Updated ${lastLoadedAt.toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit"
  })}`;
}

