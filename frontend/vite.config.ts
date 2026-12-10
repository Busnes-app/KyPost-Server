/// <reference types="vitest" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Only KY_BRAND=krotri (our private hosted build) selects Krotri; anything else is Ky (ky-ui
// README "Brand"). The choice is made once here: the alias swaps every import of ky-ui's
// brand.json and brand-build.json for the Krotri pair, so a build ships one profile only.
const profile = process.env.KY_BRAND === "krotri" ? "krotri" : "ky";
const suffix = profile === "krotri" ? "-krotri" : "";
// The page title, the install names and the service worker's notification title come from
// the selected brand-build JSON at build, so a white-label sync (--brand-config) rebrands them too.
const brand = JSON.parse(readFileSync(new URL(`./src/ky-ui/brand-build${suffix}.json`, import.meta.url), "utf8")).products.kypost;
const staticBrand: Plugin = {
  name: "ky-brand",
  transformIndexHtml: (html) => html.replace(/<title>[^<]*<\/title>/, `<title>${brand.title}</title>`),
  writeBundle({ dir = "dist" }) {
    const manifest = join(dir, "manifest.webmanifest");
    writeFileSync(manifest, JSON.stringify({ ...JSON.parse(readFileSync(manifest, "utf8")), ...brand.manifest }, null, 2) + "\n");
    const sw = join(dir, "sw.js");
    const source = readFileSync(sw, "utf8");
    const title = /(payload\.title : )"[^"]*";/;
    if (!title.test(source)) throw new Error("ky-brand: no notification title in sw.js");
    writeFileSync(sw, source.replace(title, `$1${JSON.stringify(brand.title)};`));
  }
};

// The OpenPGP engine is ~9 MB of WebAssembly, and the server sends static
// files as they are on disk. Emit .br and .gz beside it; handleFrontend
// (backend/internal/api/server.go) serves the one the browser accepts.
const precompressWasm: Plugin = {
  name: "kypost-precompress-wasm",
  apply: "build",
  generateBundle(_options, bundle) {
    for (const asset of Object.values(bundle)) {
      if (asset.type !== "asset" || !asset.fileName.endsWith(".wasm")) continue;
      const source = Buffer.from(asset.source);
      this.emitFile({ type: "asset", fileName: `${asset.fileName}.br`, source: brotliCompressSync(source, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }) });
      this.emitFile({ type: "asset", fileName: `${asset.fileName}.gz`, source: gzipSync(source, { level: 9 }) });
    }
  }
};

// The hosted build is served with `Integrity-Policy: blocked-destinations=(script)` (backend
// handleFrontend), so every script the page loads needs SRI: dynamic imports are inlined into one
// entry script, and index.html gets the SHA-384 of that script and the stylesheet as written. The
// OpenPGP Wasm is fetched, which SRI does not cover, so its SHA-384 goes into the entry script
// (lib/wasmPin.ts). Same approach as KyMessages-Native and kynotes-server.
const hostedSRI = (): Plugin => ({
  name: "ky-sri",
  apply: "build",
  // Only a hosted build pins the Wasm; the dev server and tests keep the null pin and stream it.
  config: () => ({ define: { __PGP_WASM_PIN__: JSON.stringify(wasmPinSlot) } }),
  generateBundle(_options, bundle) {
    const files = Object.values(bundle);
    const entry = files.filter((f) => f.type === "chunk" && f.isEntry);
    if (entry.length !== 1 || entry[0].type !== "chunk" || files.some((f) => f.type === "chunk" && !f.isEntry)) throw new Error("ky-sri: the hosted build must be one script");
    const wasm = files.filter((f) => f.type === "asset" && f.fileName.endsWith(".wasm"));
    if (wasm.length !== 1 || wasm[0].type !== "asset" || !entry[0].code.includes(wasmPinSlot)) throw new Error("ky-sri: expected one Wasm module and its pin slot");
    entry[0].code = entry[0].code.replaceAll(wasmPinSlot, `sha384-${createHash("sha384").update(wasm[0].source).digest("base64")}`);
  },
  writeBundle({ dir = "dist" }) {
    const page = join(dir, "index.html");
    const sri = (file: string) => ` integrity="sha384-${createHash("sha384").update(readFileSync(join(dir, file))).digest("base64")}"`;
    const html = readFileSync(page, "utf8").replace(/<(?:script\b[^>]*\bsrc|link\b[^>]*\brel="stylesheet"[^>]*\bhref)="\/([^"]+)"[^>]*>/gi, (tag, file: string) => {
      if (tag.includes(" integrity=")) throw new Error(`ky-sri: unexpected ${tag}`);
      return tag.replace(/>$/, `${sri(file)}>`);
    });
    if (/modulepreload|<script\s*>/i.test(html) || (html.match(/<script\b/gi) ?? []).length !== 1 || (html.match(/ integrity="/g) ?? []).length !== 2) {
      throw new Error("ky-sri: hosted index.html needs one hashed script, one hashed stylesheet and no preload or inline script");
    }
    writeFileSync(page, html);
  }
});
const wasmPinSlot = "__KY_PIN_PGP_WASM__";

export default defineConfig({
  plugins: [react(), precompressWasm, staticBrand, ...(suffix ? [hostedSRI()] : [])],
  // ky-sri sets the pin in a hosted build; elsewhere it is null and the check is compiled out.
  define: { __KY_BRAND__: JSON.stringify(profile), __PGP_WASM_PIN__: "null" },
  // One ~1.5 MB script in the hosted build (ky-sri), so its size warning starts above that.
  ...(suffix ? { build: { chunkSizeWarningLimit: 2000, rolldownOptions: { output: { codeSplitting: false } } } } : {}),
  resolve: { alias: suffix ? [{ find: /^(.*\/ky-ui\/brand(?:-build)?)\.json$/, replacement: `$1${suffix}.json` }] : [] },
  server: {
    port: 5173
  },
  test: {
    // jsdom, not node: the email sanitizer under test uses DOMParser and
    // DOMPurify, both of which need a real DOM.
    environment: "jsdom",
    setupFiles: ["src/test/setup.ts", "src/test/pgpWasmSetup.ts"],
    // Component tests run past the 5s default when every worker is busy.
    testTimeout: 15000,
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"]
  }
});
