import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

const script = readFileSync("public/pickup-decrypt.js", "utf8");

// What the outside reader of a one-time link sees, by the server's answer.
describe("pickup-decrypt.js", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.location.hash = "";
  });

  it.each([
    [503, "This message can't be opened at the moment. Try again later."],
    [410, "This message has already been viewed, or the link has expired."],
    [500, "Could not fetch the message (500)."],
  ])("answer %i", async (status, text) => {
    document.body.innerHTML = '<h1 id="subject"></h1><div id="status"></div><button id="reveal"></button><pre id="body" hidden></pre><p id="notice" hidden></p>';
    window.location.hash = "#key";
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status })));
    vi.spyOn(document, "currentScript", "get").mockReturnValue(document.createElement("script"));
    new Function(script)();
    document.getElementById("reveal")!.click();
    await vi.waitFor(() => expect(document.getElementById("status")!.textContent).toBe(text));
    // The key stays in the address, so the same link can be opened again.
    expect(window.location.hash).toBe("#key");
  });
});
