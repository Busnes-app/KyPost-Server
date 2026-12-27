import { describe, expect, it } from "vitest";
import { firstAddressFromText } from "../../lib/addressText";
import { decodeRFC2047 } from "../../lib/mimeContent";
import { displayName, displayText, formatInboxListTime, senderName } from "./format";
import { listSenderName } from "./listHeaders";

describe("senderName", () => {
  it("shows the display name and drops the address", () => {
    expect(senderName("Alice Demo <alice@kypost-demo.local>")).toBe("Alice Demo");
    expect(senderName('"Ops, Dana" <dana@example.net>')).toBe("Ops, Dana");
  });

  it("falls back to the bare address", () => {
    expect(senderName("news@example.org")).toBe("news@example.org");
    expect(senderName("<news@example.org>")).toBe("news@example.org");
    expect(senderName("")).toBe("-");
  });
});

describe("displayName", () => {
  // The expression this replaced, kept as the reference for ordinary input.
  const reference = (s: string) => s.match(/^\s*"?([^"<]*?)"?\s*<[^>]*>\s*$/)?.[1]?.trim() ?? "";

  it("agrees with the old expression on every short header over its special characters", () => {
    const alphabet = ['"', "<", ">", " ", "a", "@"];
    const walk = (prefix: string, depth: number) => {
      expect(displayName(prefix), JSON.stringify(prefix)).toBe(reference(prefix));
      if (depth > 0) for (const c of alphabet) walk(prefix + c, depth - 1);
    };
    walk("", 6);
  });

  it("reads ordinary names", () => {
    expect(displayName('  "Ops, Dana"  <dana@example.net> ')).toBe("Ops, Dana");
    expect(displayName('"Dana \\"Dee\\" Ops \\\\ Co" <dana@example.net>')).toBe('Dana "Dee" Ops \\ Co');
    expect(displayName('"Dana "Dee" Ops" <dana@example.net>')).toBe("");
    expect(displayName("Alice <a@x> <b@y>")).toBe("");
    expect(displayName("a@x")).toBe("");
  });

  it("costs little on a sender-written megabyte, through every parser a protected From reaches", () => {
    const hostile = [
      `x${" ".repeat(1 << 20)}<a@b.c> junk`,
      `"${" ".repeat(1 << 20)}<a@b.c>`,
      `${"<".repeat(1 << 19)}${"a@b.c>".repeat(1 << 16)}`,
      `"${"\\".repeat(4000)}<a@b.c>`,
      `=?${"a".repeat(1 << 20)}`,
      `${"=?u?B?".repeat(1 << 17)}`
    ];
    const started = performance.now();
    for (const from of hostile) {
      displayName(from);
      senderName(from);
      firstAddressFromText(from);
      decodeRFC2047(from);
      listSenderName("a@b.c", from, () => undefined);
      listSenderName(from, from, () => undefined);
      displayText(from, 80);
    }
    // Linear parsing takes a few hundred milliseconds here; the old pattern took minutes.
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe("displayText", () => {
  it("drops bidi controls, turns other controls into spaces and keeps one line", () => {
    expect(displayText("\u202Egnp.exe\u202C invoice", 80)).toBe("gnp.exe invoice");
    expect(displayText("a\u2066b\u2069\u200Fc\u061C", 80)).toBe("abc");
    expect(displayText("line one\r\nline\ttwo\u0000\u0085end", 80)).toBe("line one line two end");
    expect(displayText("  שלום  עולם ", 80)).toBe("שלום עולם");
  });

  it("caps a long value with an ellipsis, never splitting a character", () => {
    expect(displayText("x".repeat(500), 80)).toBe(`${"x".repeat(79)}…`);
    expect(displayText("😀".repeat(100), 10)).toBe(`${"😀".repeat(9)}…`);
    expect(displayText("short", 80)).toBe("short");
  });
});

describe("formatInboxListTime", () => {
  it("uses a short month and day for older mail this year, and adds the year otherwise", () => {
    const now = new Date();
    const thisYear = new Date(now.getFullYear(), 0, 2, 9, 30).toISOString();
    const lastYear = new Date(now.getFullYear() - 1, 7, 11, 9, 30).toISOString();
    if (now.getMonth() > 0 || now.getDate() > 9) {
      expect(formatInboxListTime(thisYear)).toBe(new Date(thisYear).toLocaleDateString([], { month: "short", day: "numeric" }));
    }
    expect(formatInboxListTime(lastYear)).toContain(String(now.getFullYear() - 1));
  });
});
