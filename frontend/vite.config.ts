/// <reference types="vitest" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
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

export default defineConfig({
  plugins: [react(), precompressWasm, staticBrand],
  define: { __KY_BRAND__: JSON.stringify(profile) },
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
