#!/usr/bin/env bash
# Usage: scripts/check-brand-builds.sh (after `npm run build` in frontend/, with the PGP wasm built)
#        scripts/check-brand-builds.sh --ky DIR (only the built Ky web app in DIR)
#        scripts/check-brand-builds.sh --krotri DIR (only the built Krotri web app in DIR, such as
#        the Dockerfile's frontend stage built with KY_BRAND=krotri for the private hosted image)
# The public build (frontend/dist) is Ky and only KY_BRAND=krotri builds Krotri (ky-ui README
# "Brand"). Each build's title, install manifest and service worker pass ky-ui `check-brand
# --built` and name its own product; its bundle names no other brand. The bundles skip `--built`
# because ky-ui itself ships the lowercase `krotri` catalog tag and CSS selector, which that check
# counts as copy. Every build reads the Krotri outer subject of encrypted mail, so the Ky bundle
# check leaves that one string out.
set -euo pipefail
cd "$(dirname "$0")/.."
check() { # profile dist title manifest-name manifest-short-name foreign-pattern own-pattern
  KY_BRAND=$1 node frontend/src/ky-ui/check-brand.mjs --built "$2/index.html" "$2/manifest.webmanifest" "$2/sw.js"
  grep -q "<title>$3</title>" "$2/index.html" || { echo "::error::$2/index.html: title is not $3" >&2; exit 1; }
  node -e 'const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); if (m.name !== process.argv[2] || m.short_name !== process.argv[3]) throw new Error(process.argv[1] + ": " + m.name + " / " + m.short_name)' "$2/manifest.webmanifest" "$4" "$5"
  grep -qF "payload.title : \"$3\";" "$2/sw.js" || { echo "::error::$2/sw.js: notification title is not $3" >&2; exit 1; }
  # grep reads the whole stream: with pipefail, `grep -q` could stop sed early (SIGPIPE) and hide a match.
  if sed 's/\[Encrypted\] Email sent by Krotri Mail//g' "$2"/assets/*.js | grep -- "$6" >/dev/null; then echo "::error::the $1 bundle names $6" >&2; exit 1; fi
  grep -q "$7" "$2"/assets/*.js || { echo "::error::the $1 bundle never names $3" >&2; exit 1; }
}
# The hosted (Krotri) build is served with an enforcing Integrity-Policy: its index.html loads one
# script and one stylesheet, each with the SHA-384 of the file as built, and the script pins every
# Wasm module it fetches (frontend vite.config.ts ky-sri) and carries the Krotri trust text. The Ky
# build carries neither.
sri() { # dist hosted(1|0)
  node -e '
    const fs = require("fs"), crypto = require("crypto"), [dir, hosted] = process.argv.slice(1);
    const hash = (f) => "sha384-" + crypto.createHash("sha384").update(fs.readFileSync(dir + "/" + f)).digest("base64");
    const html = fs.readFileSync(dir + "/index.html", "utf8");
    const fail = (m) => { console.error("::error::" + dir + ": " + m); process.exit(1); };
    const hostedText = "Signing in to them opens a Krotri Account page";
    const bundles = fs.readdirSync(dir + "/assets").filter((f) => f.endsWith(".js")).map((f) => fs.readFileSync(dir + "/assets/" + f, "utf8"));
    if (hosted !== "1") {
      if (html.includes(" integrity=")) fail("the Ky build carries SRI");
      if (bundles.some((js) => js.includes(hostedText))) fail("the Ky build carries the hosted trust text");
      process.exit(0);
    }
    const tags = html.match(/<script\b[^>]*>|<link\b[^>]*rel="(?:stylesheet|modulepreload)"[^>]*>/gi) ?? [];
    const scripts = tags.filter((t) => /^<script/i.test(t));
    if (scripts.length !== 1 || tags.length !== 2 || /modulepreload|<script\s*>/i.test(html)) fail("want one script and one stylesheet tag, no preload or inline script");
    for (const t of tags) {
      const file = /(?:src|href)="\/([^"]+)"/.exec(t)?.[1], sri = / integrity="([^"]+)"/.exec(t)?.[1];
      if (!file || sri !== hash(file)) fail("integrity does not match " + file);
    }
    const js = fs.readFileSync(dir + "/" + /src="\/([^"]+)"/.exec(scripts[0])[1], "utf8");
    for (const w of fs.readdirSync(dir + "/assets").filter((f) => f.endsWith(".wasm"))) if (!js.includes(hash("assets/" + w))) fail("the script does not pin " + w);
    if (!js.includes(hostedText)) fail("the script lacks the hosted trust text");
  ' "$1" "$2"
}
case "${1:-}" in
  --ky)
    check ky "${2:?usage: check-brand-builds.sh --ky DIR}" KyPost KyPost KyPost 'Krotri' 'kypost:{name:.KyPost.'
    sri "$2" 0
    echo "check-brand-builds: Ky build clean"
    ;;
  --krotri)
    check krotri "${2:?usage: check-brand-builds.sh --krotri DIR}" 'Krotri Mail' 'Krotri Mail' Mail 'name:.KyPost.' 'kypost:{name:.Krotri Mail.'
    sri "$2" 1
    echo "check-brand-builds: Krotri build clean"
    ;;
  "")
    krotri=$(mktemp -d)
    trap 'rm -rf "$krotri"' EXIT
    (cd frontend && KY_BRAND=krotri npx vite build --outDir "$krotri" --emptyOutDir --logLevel warn)
    check ky frontend/dist KyPost KyPost KyPost 'Krotri' 'kypost:{name:.KyPost.'
    check krotri "$krotri" 'Krotri Mail' 'Krotri Mail' Mail 'name:.KyPost.' 'kypost:{name:.Krotri Mail.'
    sri frontend/dist 0
    sri "$krotri" 1
    echo "check-brand-builds: Ky and Krotri builds clean"
    ;;
  *)
    echo "usage: check-brand-builds.sh [--ky DIR | --krotri DIR]" >&2
    exit 2
    ;;
esac
