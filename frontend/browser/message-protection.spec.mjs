import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { ADMIN, PROTECTION_IMAP_PORT } from './setup.mjs';

test.use({ hasTouch: true });
test.skip(!process.env.KYPOST_BROWSER_IMAP_REPO, 'requires the local demo IMAP fixture');

const privateKey = readFileSync(new URL('../../testdata/openpgp-v6/v4.sec.asc', import.meta.url), 'utf8');

test('reader explains sender encryption and arrival sealing after opening the ciphertext', async ({ page }, info) => {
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
