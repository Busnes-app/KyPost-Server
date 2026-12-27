// What the specs that read real mail share: the fixture account and its key.
import { expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { ADMIN, PROTECTION_IMAP_PORT } from './setup.mjs';

const privateKey = readFileSync(new URL('../../testdata/openpgp-v6/v4.sec.asc', import.meta.url), 'utf8');

/**
 * Points the admin at the fixture IMAP account, imports the fixture key and waits
 * until `want` messages from `domain` are listed and labelled, once.
 */
export async function prepareMailbox(page, want, domain = 'example.test') {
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
  // until every wanted message is listed.
  await expect.poll(async () => page.evaluate(async (domain) => {
    const csrf = decodeURIComponent(document.cookie.match(/(?:^|; )csrf_token=([^;]*)/)?.[1] ?? '');
    await fetch('/api/admin/mail/poll-now', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: '{}' });
    const r = await fetch('/api/inbox?limit=500&bodies=0');
    if (!r.ok) return 0;
    const data = await r.json();
    return Object.values(data.byTab ?? {}).flat().filter((m) => m.sender.replace(/>$/, '').endsWith(`@${domain}`)).length;
  }, domain), { message: `waiting for ${want} fixture messages to be listed`, timeout: 180_000, intervals: [2_000, 5_000] }).toBeGreaterThanOrEqual(want);

  // A listed message is labelled afterwards, about three a second on a cold
  // server; until then it sits in Uncategorized rather than in the tab a test
  // opens, so whichever test ran first used to fail. Wait for every one.
  await expect.poll(async () => page.evaluate(async (domain) => {
    const r = await fetch('/api/inbox?limit=500&bodies=0');
    if (!r.ok) return -1;
    const data = await r.json();
    return (data.byTab?.Uncategorized ?? []).filter((m) => m.sender.replace(/>$/, '').endsWith(`@${domain}`)).length;
  }, domain), { message: 'waiting for every fixture message to be labelled', timeout: 180_000, intervals: [2_000, 5_000] }).toBe(0);
}

/** Opening an encrypted message asks for the vault; this answers it. */
export async function unlockVault(page) {
  const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
  await expect(unlock).toBeVisible();
  await unlock.getByLabel('Account password').fill(ADMIN.password);
  await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
}
