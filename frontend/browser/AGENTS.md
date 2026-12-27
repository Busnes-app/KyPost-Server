# Browser harness

## Purpose

Drive the built frontend through Chromium (Playwright) against a real, disposable KyPost server with its production CSP, CSRF and sign-in, to capture screenshots and measurements and to host browser specs.

## Ownership

This directory owns the disposable server launch (`server.mjs`), the global setup (`setup.mjs`) and the specs (`*.spec.mjs`). The parent owns `playwright.config.mjs`, the `test:browser` script and the exact `@playwright/test` pin.

## Local Contracts

- `server.mjs` builds nothing. It expects a prebuilt `frontend/dist` and a server binary at `frontend/.browser/server` (both ignored), seeds the first-run admin with `--mode bootstrap-admin` (`MUST_CHANGE_PASSWORD=true`), then runs the default mode with a minimal environment (`PATH`, `CONFIG_DIR`, `STATE_DIR`, `LOG_DIR`, `SECRET_DIR`, `FRONTEND_DIR`, `WEB_PORT=5391`, `PUSH_RELAY_URL=""`, `APNS_RELAY_URL=""`, `KY_PUSH_ENABLED="false"`) in an owned temporary directory, deleted on exit. Server log: `test-results/server.log`.
- The server has no bind-address setting and listens on all interfaces on 5391 for the run; the browser uses `http://127.0.0.1:5391` only. Credentials are disposable test values.
- `setup.mjs` signs in once through the real form (proof of work and credential derivation run in the browser), rotates the forced password, sets Server → Security encryption policy to key Optional / incoming Off (a fresh server requires a key, which needs a mail account), dismisses the offered setup with "Not now", creates `CONTACTS` through `POST /api/contacts` with the app's CSRF header, and saves `test-results/admin-state.json`, which every spec reuses. One sign-in per run keeps it far from any lockout; a step-up (ReauthGate) is a password confirm, not a sign-in.
- The default run does not need a mail account. For `message-protection.spec.mjs`, `KYPOST_BROWSER_IMAP_REPO` points to a local kypost-demo-IMAP checkout. The harness serves only synthetic ciphertext over loopback IMAPS on port 5392, using an ephemeral certificate trusted only by this run and the server’s named sandbox allowlist. It imports the existing public test fixture identity through Account and decrypts on open; no API responses are mocked.
- Real authentication and API state only: do not mock responses, relax CSP/CSRF or block service workers.
- `external-send-proof.mjs` is driven by backend `TestExternalSendBrowserProof` with built production assets and a disposable real native account/session/CSRF fixture. It submits to the real send route, checks payment403, draft retention and the fixed billing link at390/1280px in light/dark, and never navigates to billing or contacts SMTP. Run from backend with `KYPOST_BROWSER_PAYMENT_PROOF=1` and optional `KYPOST_PAYMENT_SHOTS` after the frontend build; Node/Chromium are local prerequisites. It proves UI/server integration, not OIDC login or live payment/delivery.
- `hosted-compose-proof.mjs` is driven by backend `TestHostedComposeBrowserProof` the same way (`KYPOST_BROWSER_COMPOSE_PROOF=1`, optional `KYPOST_COMPOSE_SHOTS`): hosted compose names who gets a readable copy, then sends once to a member, a Bcc member and an outside address. The test opens the queued copies with the recipients' keys. The relay is a closed port.
- `readable-export-proof.mjs` is driven by backend `TestReadableExportBrowserProof` (`KYPOST_BROWSER_COMPOSE_PROOF=1`; `KYPOST_PROOF_BROWSER` picks chromium, firefox or webkit, `KYPOST_EXPORT_MB` adds that much mail): a readable copy whose session ends halfway and goes on in the next one. The test compares every saved message with the original bytes under its signature line. It blocks service workers, because Playwright's WebKit hangs with one registered.
- `reading-proof.mjs` is driven by backend `TestReadingBrowserProof` with the same switch and options: signed in as a member of a shared mailbox it reads there, reloads, stays, and answers from the member's own mailbox, and it fails on any request with the shared mailbox that the server refuses. Then an encrypted message and an encrypted draft found by search open with what is inside them, and compose holds the whole quote and draft.
- `capture.spec.mjs` writes `<widget>-<project>.png` and `measurements-<project>.json` to `$SHOTS_DIR` (default `test-results/shots`): widgets `recipients`, `recipients-error`, `panel-tabs`, `security-tabs`, `page-tabs`. Measurements select by class names (`.compose-token-*`, `.recipient-autocomplete*`, `.config-tab(s)`, `.sec-tab(s)`, `.contacts-page-tab`); keep those classes or update the `TARGETS` map. Each widget's `dom` records which build was on screen: the entry script name and the ARIA only the Base UI build has (recipient input `role="combobox"`, option count, tab `tabindex`/`aria-controls`, tabpanel `aria-labelledby`, the contacts pagination nav's `aria-current`). Check it before trusting a before/after pair: the restyle is pixel-identical, so identical PNGs alone prove nothing either way. The JSON also holds the CSP header, `<style>` elements present at load and added after it, and `securitypolicyviolation` events and CSP console messages.
- `brand.spec.mjs` is the brand gallery (ky-launch#11): for the build in `dist` (`KY_BRAND=krotri` selects the Krotri expectations) it captures sign-in, inbox and Appearance as `brand-<build>-<page>-<project>.png` in `$SHOTS_DIR`, and checks the page title, the operator line (`.ky-legal-line` text with its non-breaking spaces), that the other build's product name never shows, and that Appearance offers only the build's own brand pair with `defaultTheme` checked. CI runs it for Ky, rebuilds with `KY_BRAND=krotri` and runs it again, and uploads `brand-gallery`.
- CI (`ci-frontend`) runs `brand.spec.mjs` for both builds, plus `tabs.spec.mjs` and `pgp-wasm.spec.mjs` on the Ky build, on every PR, against the same build and server. Every other spec runs by hand. `message-protection.spec.mjs` stays out of CI because it needs the private kypost-demo-IMAP repository: run it by hand on the Linux test host (Usagi) before changing the reader or the inbox list.
- `engineChunk()` in `setup.mjs` names the built `pgpEngineWasm-*.js` chunk for specs that load the engine, and fails with an explanation when `dist` has none. `pgp-wasm.spec.mjs` also drops and 404s that chunk: each import fails without hanging, the browser fetches it again on the next try, and it loads once restored.
- Projects are light/dark × 390/1280 wide (900 tall), one worker. `tabs.spec.mjs` runs in light-1280 and dark-390 only; `pgp-wasm.spec.mjs` and `pqc-upgrade.spec.mjs` in light-1280. Port 5391 is shared with other products' suites: run under `flock /tmp/ky-heavy-test.lock`.

## Work Guidance

- Organisation suggestions (`/api/suite/people`) need KyIdentity, which this harness does not run, so `organisationHeader` measures `null`.
- Contacts paginate at `CONTACTS_PER_PAGE` (20, `src/pages/contacts/formState.ts`); setup creates 25.

## Verification

From `frontend/`, with Node 26:

```sh
npm ci && npm run build:pgp-wasm && npm run build
(cd ../backend && go build -buildvcs=false -trimpath -o ../frontend/.browser/server ./cmd)
npx playwright install chromium   # once per Playwright version
SHOTS_DIR=/path/to/shots flock /tmp/ky-heavy-test.lock npm run test:browser
```

`message-protection.spec.mjs` also checks that, once the vault is open, unopened encrypted rows list their real Subject and snippet, and that listing `fixtures/pixel.eml` (Riley: HTML with remote images, a srcset, a CSS background and a stylesheet on `pixel.invalid`, encrypted to `testdata/openpgp-v6/v4.pub.asc`) requests none of them, nor does `fixtures/bare.eml` (Quinn: bare HTML with no MIME headers, so no declared type, also asking for `pixel.invalid` resources). With the IMAP fixture the server runs with `KYPOST_DISABLE_AI_SORTING=true` (no Ollama here, so the classifier would hold each message ~10 s), and every test first asks `POST /api/admin/mail/poll-now` and waits until all fixture messages are listed, so no test depends on the 90 s first poll or on running after another. With `KYPOST_BROWSER_LIST_COPIES=N` (20 or more) the server first seeds N copies of each placeholder fixture (150 gives ~300 messages); dated a day before the five originals so those stay on page 1; then only its performance test runs, recording decrypt time, CPU and long tasks for two list pages (`list-perf.json`).

Its `prepare()` polls (each up to 180 s) until every fixture message is listed and then until none is left in `byTab.Uncategorized`: a cold server labels about three a second, and a test opening a tab before that finds its rows missing.

To run just the real mail-reader regression and capture both lock states: `KYPOST_BROWSER_IMAP_REPO=~/git/kypost-demo-IMAP npm run test:browser -- message-protection.spec.mjs` (same port lock as above).

`email-html.spec.mjs` needs the same fixture. Its invented HTML mails live in `fixtures/html-mails.mjs` and are served by the same IMAP account; `mailbox.mjs` holds what both mail specs share (account, key, waiting for the list). It listens on port 5393 as the "sender's" picture server and counts every request. `SHOTS_DIR=…` receives one picture per mail and project.

`pgp-wasm.spec.mjs` also opens the shared Go X-Wing v6 enrollment vector, seals/opens through the production WASM bridge and refuses changed binding under the app-shell CSP.

- `pqc-upgrade.spec.mjs` creates a disposable ordinary user through the real admin API, saves loopback mail configuration, generates v4 and completes the recovery-first P4 UI upgrade. It requires v4 retention, both v2 active certificates and browser-only readiness, and captures matching before/after light 1280px views with recovery secrets masked. It also checks the compose warning for a classical-only contact. It never tests production credentials or contacts a production relay.

- `legal-footer.spec.mjs` verifies the actual built Ky or Krotri artifact (`KY_BRAND=krotri` must match the build): sign-in, Inbox and encryption first-run, both project themes and widths, plus 320px at 200% text size. It checks exact `textContent`, build-only links with safe new-tab attributes, bottom placement, no clipping and unbroken U+00A0 phrases. `SHOTS_DIR` receives before/after views; `FOOTER_BEFORE=1` is capture-only for the pre-change artifact.

## Child DOX Index

None.
