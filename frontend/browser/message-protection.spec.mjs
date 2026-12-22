import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { ADMIN, PROTECTION_IMAP_PORT } from './setup.mjs';

test.use({ hasTouch: true });
test.skip(!process.env.KYPOST_BROWSER_IMAP_REPO, 'requires the local demo IMAP fixture');

const privateKey = readFileSync(new URL('../../testdata/openpgp-v6/v4.sec.asc', import.meta.url), 'utf8');

const PLACEHOLDER = '[Encrypted] Email sent by Krotri Mail';
const copies = Number(process.env.KYPOST_BROWSER_LIST_COPIES || 0);

/** Points the admin at the fixture IMAP account, imports the fixture key and waits for the mail, once. */
async function prepare(page) {
  await page.goto('/read');
  const configured = await page.evaluate(async (port) => {
    const csrf = decodeURIComponent(document.cookie.match(/(?:^|; )csrf_token=([^;]*)/)?.[1] ?? '');
    const r = await fetch('/api/imap/config', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({ host: 'localhost', port, username: 'lock-fixture@example.test', password: 'browser-fixture', mailbox: 'INBOX' }),
    });
    return { status: r.status, body: await r.text() };
  }, PROTECTION_IMAP_PORT);
  expect(configured.status, configured.body).toBe(200);

  const hasKey = await page.evaluate(async () => Boolean((await (await fetch('/api/pgp/bootstrap')).json()).fingerprint));
  if (!hasKey) {
    await page.goto('/settings/account?tab=mail');
    const gate = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Confirm it is you' }) });
    await gate.getByLabel('Account password').fill(ADMIN.password);
    await gate.getByRole('button', { name: 'Continue', exact: true }).click();
    await page.getByRole('button', { name: 'Import existing key' }).click();
    await page.getByLabel('Armored private key').fill(privateKey);
    await page.getByRole('button', { name: 'Import', exact: true }).click();
    const prompt = page.getByRole('dialog', { name: 'Enter your account password' });
    await prompt.getByLabel('Account password').fill(ADMIN.password);
    await prompt.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByText('PGP identity imported and encrypted with your account password.')).toBeVisible();
  }

  // The first poll otherwise lands up to 90 s after start, so the first test
  // after a cold server would find an empty list. Ask for one now, then wait
  // until every fixture message (five, plus two per seeded copy) is listed.
  const want = 5 + 2 * copies;
  await expect.poll(async () => page.evaluate(async () => {
    const csrf = decodeURIComponent(document.cookie.match(/(?:^|; )csrf_token=([^;]*)/)?.[1] ?? '');
    await fetch('/api/admin/mail/poll-now', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: '{}' });
    const r = await fetch('/api/inbox?limit=500&bodies=0');
    if (!r.ok) return 0;
    const data = await r.json();
    return Object.values(data.byTab ?? {}).flat().filter((m) => /@example\.test>?$/.test(m.sender)).length;
  }), { message: `waiting for ${want} fixture messages to be listed`, timeout: 180_000, intervals: [2_000, 5_000] }).toBeGreaterThanOrEqual(want);

  // A listed message is labelled afterwards, about three a second on a cold
  // server; until then it sits in Uncategorized rather than in the tab a test
  // opens, so whichever test ran first used to fail. Wait for every one.
  await expect.poll(async () => page.evaluate(async () => {
    const r = await fetch('/api/inbox?limit=500&bodies=0');
    if (!r.ok) return -1;
    const data = await r.json();
    return (data.byTab?.Uncategorized ?? []).filter((m) => /@example\.test>?$/.test(m.sender)).length;
  }), { message: 'waiting for every fixture message to be labelled', timeout: 180_000, intervals: [2_000, 5_000] }).toBe(0);
}

/** Opening an encrypted message asks for the vault; this answers it. */
async function unlockVault(page) {
  const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
  await expect(unlock).toBeVisible();
  await unlock.getByLabel('Account password').fill(ADMIN.password);
  await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
}

test('reader explains sender encryption and arrival sealing after opening the ciphertext', async ({ page }, info) => {
  test.skip(copies > 0, 'the extra copies make sender names ambiguous');
  await prepare(page);
  await page.goto('/read');
  const reader = page.locator('.email-reader-backdrop');
  const lock = reader.locator('.email-reader-protection');
  const open = (sender) => page.locator('.inbox-row').getByText(sender, { exact: true }).click();
  const close = () => reader.getByRole('button', { name: 'Close', exact: true }).click();

  await open('Jordan');
  const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
  await expect(unlock).toBeVisible();
  await expect(lock).toHaveCount(0);
  await unlock.getByLabel('Account password').fill(ADMIN.password);
  await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(reader.getByRole('heading', { name: 'Thursday workshop' })).toBeVisible();
  const arrival = lock.locator('summary');
  await expect(arrival).toHaveAccessibleName('Encrypted on arrival');
  const arrivalDetail = lock.getByText(/This protection starts at arrival/);
  await expect(arrivalDetail).toBeHidden();
  if (info.project.name.endsWith('-390')) await arrival.tap(); else await arrival.click();
  await expect(arrivalDetail).toBeVisible();
  await expect(reader.getByText('The workshop starts at 10. Bring your notebook.')).toBeVisible();
  await page.screenshot({ path: info.outputPath('arrival.png') });
  await close();

  await open('Morgan');
  await expect(reader.getByRole('heading', { name: 'Notes for our next meeting' })).toBeVisible();
  const sender = lock.locator('summary');
  await expect(sender).toHaveAccessibleName('End-to-end encrypted by sender');
  await expect(lock).not.toHaveAttribute('open', '');
  await sender.focus();
  await sender.press('Enter');
  await expect(lock.getByText(/Encryption does not verify who sent it/)).toBeVisible();
  await expect(reader.getByText('Here are the notes we discussed. I kept a copy for our next meeting.')).toBeVisible();
  await page.screenshot({ path: info.outputPath('sender.png') });
  await close();

  await open('Casey');
  await expect(reader.getByRole('heading', { name: 'Earlier mail' })).toBeVisible();
  await expect(reader.getByText('These are the earlier notes.')).toBeVisible();
  await expect(lock).toHaveCount(0);
});

test('the inbox list shows the real subject, snippet and sender of encrypted mail', async ({ page }, info) => {
  test.skip(copies > 0, 'the extra copies make sender names ambiguous');
  await prepare(page);
  // Riley's HTML body asks for remote images, a srcset, a CSS background and a
  // stylesheet, all on pixel.invalid; Quinn's is bare HTML with no declared
  // type, asking for an image and a background there. Listing them must fetch
  // none of them.
  const pixels = [];
  page.context().on('request', (r) => { if (new URL(r.url()).hostname.endsWith('pixel.invalid')) pixels.push(r.url()); });
  await page.goto('/read');
  const row = (sender) => page.locator('.inbox-row').filter({ has: page.getByText(sender, { exact: true }) });

  // Locked: the list has only what the server holds.
  await expect(row('Jordan')).toContainText(PLACEHOLDER);
  await expect(row('Casey')).toContainText(PLACEHOLDER);
  await expect(row('Riley')).toContainText(PLACEHOLDER);

  // Morgan's outer Subject is real; opening it asks for the vault. Jordan and Casey stay unopened.
  await page.locator('.inbox-row').getByText('Morgan', { exact: true }).click();
  await unlockVault(page);
  const reader = page.locator('.email-reader-backdrop');
  await expect(reader.getByRole('heading', { name: 'Notes for our next meeting' })).toBeVisible();
  await reader.getByRole('button', { name: 'Close', exact: true }).click();

  await expect(row('Jordan').locator('.inbox-subject')).toHaveText('Thursday workshop');
  await expect(row('Jordan').locator('.inbox-snippet')).toHaveText('The workshop starts at 10. Bring your notebook.');
  await expect(row('Casey').locator('.inbox-subject')).toHaveText('Earlier mail');
  await expect(row('Casey').locator('.inbox-snippet')).toContainText('These are the earlier notes.');
  await expect(row('Riley').locator('.inbox-subject')).toHaveText('Open day');
  await expect(row('Riley').locator('.inbox-snippet')).toHaveText('See the new building on Saturday. Doors open at 9. Map attached at the desk.');
  await expect(row('Quinn').locator('.inbox-subject')).toHaveText('Gallery night');
  await expect(row('Quinn').locator('.inbox-snippet')).toHaveText('Gallery night starts at 7. Bring a friend.');
  await expect(page.locator('.inbox-row').getByText(PLACEHOLDER)).toHaveCount(0);
  // Riley's and Quinn's rows are never opened: anything their markup fetched would come from listing them.
  await page.waitForTimeout(1_000);
  expect(pixels).toEqual([]);
  await page.locator('.inbox-table-wrap').screenshot({ path: info.outputPath('list.png') });
});

test('list decryption of a few hundred messages keeps the page responsive', async ({ page }, info) => {
  test.skip(copies < 20, 'set KYPOST_BROWSER_LIST_COPIES (150 for a ~300-message mailbox)');
  test.setTimeout(300_000);
  await prepare(page);
  await page.addInitScript(() => {
    window.__longTasks = [];
    new PerformanceObserver((l) => window.__longTasks.push(...l.getEntries().map((e) => e.duration))).observe({ type: 'longtask', buffered: true });
  });
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Performance.enable');
  const cpu = async () => (await cdp.send('Performance.getMetrics')).metrics.find((m) => m.name === 'TaskDuration').value;

  // The first full listing of a few hundred IMAP messages takes seconds
  // server-side; wait for that response, then for the table it fills.
  const navigated = Date.now();
  const listed = page.waitForResponse((r) => r.url().includes('/api/inbox?') && r.url().includes('since=0'), { timeout: 60_000 });
  await page.goto('/read');
  const inboxResponse = await listed;
  const inboxMs = Date.now() - navigated;
  const rows = page.locator('.inbox-row');
  await expect(rows).toHaveCount(20, { timeout: 30_000 });
  const firstRenderMs = Date.now() - navigated;
  const report = { firstLoad: { inboxStatus: inboxResponse.status(), inboxResponseMs: inboxMs, rowsVisibleMs: firstRenderMs } };
  // Attach now, so the first-load numbers survive a later failure.
  await info.attach('list-first-load.json', { body: JSON.stringify(report.firstLoad, null, 2), contentType: 'application/json' });
  await rows.filter({ hasText: 'Morgan' }).locator('.inbox-unit').click({ timeout: 10_000 });
  await unlockVault(page);
  await page.locator('.email-reader-backdrop').getByRole('button', { name: 'Close', exact: true }).click();

  for (const pageNo of [1, 2]) {
    if (pageNo > 1) await page.getByRole('navigation', { name: 'Email pages' }).getByRole('button', { name: String(pageNo), exact: true }).click();
    const started = Date.now();
    const cpuBefore = await cpu();
    await page.evaluate(() => { window.__longTasks = []; });
    await expect(rows.getByText(PLACEHOLDER)).toHaveCount(0, { timeout: 30_000 });
    const longTasks = await page.evaluate(() => window.__longTasks);
    report[`page${pageNo}`] = { decryptedMs: Date.now() - started, cpuSeconds: +((await cpu()) - cpuBefore).toFixed(3), longTasks };
    // No frame-dropping work: nothing near the 200 ms a user notices as a stall.
    expect(Math.max(0, ...longTasks)).toBeLessThan(200);
  }
  report.listed = await page.evaluate(async () => {
    const t = performance.now();
    const data = await (await fetch('/api/inbox?limit=500&bodies=0&preview=1&since=0')).json();
    return { rows: Object.values(data.byTab ?? {}).flat().length, fetchMs: Math.round(performance.now() - t) };
  });
  await info.attach('list-perf.json', { body: JSON.stringify(report, null, 2), contentType: 'application/json' });
  console.log(JSON.stringify(report));
});
