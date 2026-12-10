import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchPinned } from "./wasmPin";

afterEach(() => vi.unstubAllGlobals());

const bytes = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
const pin = `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
const url = new URL("https://mail.example/assets/kypost-pgp.wasm");
const serve = (body: Uint8Array<ArrayBuffer>, status = 200) => vi.stubGlobal("fetch", async () => new Response(body, { status }));

describe("pinned OpenPGP Wasm (hosted build)", () => {
  it("returns the bytes only when they hash to the pin", async () => {
    serve(bytes);
    expect(new Uint8Array(await fetchPinned(url, pin))).toEqual(bytes);
    const tampered = new Uint8Array(bytes);
    tampered[tampered.length - 1] ^= 1;
    serve(tampered);
    await expect(fetchPinned(url, pin)).rejects.toThrow("integrity");
    serve(bytes);
    await expect(fetchPinned(url, "sha384-")).rejects.toThrow("integrity");
  });

  it("refuses a failed fetch", async () => {
    serve(bytes, 404);
    await expect(fetchPinned(url, pin)).rejects.toThrow("404");
  });
});
