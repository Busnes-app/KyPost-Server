// Driven by backend TestReadableExportBrowserProof: a readable copy whose session ends halfway
// and which goes on after the next sign-in. The test compares the saved files with the mail.
import * as playwright from '@playwright/test';
import { mkdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const { expect } = playwright;
const input = JSON.parse(await readFile(process.argv[2], 'utf8'));
const origin = new URL(input.URL);
if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1' || !input.Session) throw new Error('The proof requires a disposable loopback server and test session');
const browser = await playwright[input.Browser].launch({ headless: true });
try {
  // Playwright's WebKit loses its network process over a service worker, and then hangs. The export uses none.
  const context = await browser.newContext({ viewport: { width: 390, height: 900 }, acceptDownloads: true, serviceWorkers: 'block' });
  const signIn = (session, csrf) => context.addCookies([
    { name: 'kypost_session', value: session, url: input.URL, httpOnly: true, sameSite: 'Lax' },
    { name: 'csrf_token', value: csrf, url: input.URL, httpOnly: false, sameSite: 'Lax' }
  ]);
  await signIn(input.Session, input.CSRF);
  const page = await context.newPage();
  const violations = [], saves = [];
  page.on('console', (m) => { if (/Content Security Policy|Refused to/.test(m.text())) violations.push(m.text()); });
  page.on('download', (d) => saves.push(d.saveAs(join(input.Out, d.suggestedFilename()))));
  const shot = async (name) => {
    if (!input.Shots) return;
    await mkdir(input.Shots, { recursive: true });
    await page.screenshot({ path: join(input.Shots, `readable-export-${name}-${input.Browser}.png`), fullPage: true });
  };
  page.setDefaultTimeout(60000);
  const started = Date.now();
  const run = async (button) => {
    await page.goto(`${input.URL}/settings/security?tab=export`);
    // The settings page first asks who is sitting here.
    await page.getByRole('heading', { name: 'Confirm it is you' }).waitFor();
    await page.getByRole('textbox', { name: 'Account password' }).first().fill(input.Password);
    await page.keyboard.press('Enter');
    await expect(page.getByRole('radio', { name: /^Readable copy/ })).toBeChecked({ timeout: 30000 }); // the key derivation is slow on purpose
    await expect(page.getByRole('option', { name: 'Work/Client' })).toBeAttached();
    await page.getByRole('group', { name: 'What to export' }).getByLabel('Account password').fill(input.Password);
    if (button === 'Export mail') await shot('start');
    if (button === 'Continue') await page.getByLabel('First missing file').selectOption('none');
    await page.getByRole('button', { name: button, exact: true }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('input[type=password]').fill(input.Password);
    await dialog.getByRole('button', { name: /unlock/i }).click();
  };
  await run('Export mail').catch(async (e) => { await shot('failed'); throw e; });
  await expect(page.getByText(/^Your sign-in or its confirmation ran out/)).toBeVisible({ timeout: 200000 });
  await shot('ended');
  await signIn(input.NextSession, input.NextCSRF);
  await run('Continue');
  await expect(page.getByText(/^The whole mailbox or folder was read/)).toBeVisible({ timeout: 30000 });
  await expect(page.getByText('2 messages could not be opened. They are in the files as stored:')).toBeVisible();
  await shot('done');
  const marks = () => page.evaluate(() => Object.entries(localStorage).filter(([k]) => k.startsWith('kypost-mail-export')));
  const left = await marks();
  expect(left).toHaveLength(1);
  expect(left[0][1]).not.toMatch(/@|gr\u00fc/); // where it ended, and nothing of the mail
  await page.getByLabel('First missing file').selectOption('none');
  await page.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(page.getByText('Your copy is complete.', { exact: true })).toBeVisible();
  expect(await marks()).toEqual([]);
  await Promise.all(saves);
  expect(violations).toEqual([]);
  console.log(`${input.Browser}: ${saves.length} files in ${Math.round((Date.now() - started) / 1000)} s`);
} finally {
  await browser.close();
}
