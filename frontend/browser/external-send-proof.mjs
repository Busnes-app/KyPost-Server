import { chromium, expect } from '@playwright/test';
import { readFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';

const input = JSON.parse(await readFile(process.argv[2], 'utf8'));
const origin = new URL(input.URL);
if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1' || typeof input.Session !== 'string' || !input.Session) {
  throw new Error('The proof requires a disposable loopback server and test session');
}
const browser = await chromium.launch({ headless: true });
try {
  for (const width of [390, 1280]) for (const colorScheme of ['light', 'dark']) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme });
    try {
      await context.addCookies([
        { name: 'kypost_session', value: input.Session, url: input.URL, httpOnly: true, sameSite: 'Lax' },
        { name: 'csrf_token', value: input.CSRF, url: input.URL, httpOnly: false, sameSite: 'Lax' }
      ]);
      const page = await context.newPage();
      const violations = [];
      page.on('console', message => { if (/Content Security Policy|Refused to/.test(message.text())) violations.push(message.text()); });
      await page.goto(`${input.URL}/read`);
      await page.getByRole('button', { name: 'New email', exact: true }).first().click();
      const compose = page.getByRole('dialog', { name: 'New message' });
      await expect(compose).toBeVisible();
      await compose.getByRole('combobox').first().fill('outside@external.test');
      await compose.getByRole('combobox').first().press(',');
      await compose.getByPlaceholder('Subject', { exact: true }).fill('Retained payment draft');
      await compose.locator('.ql-editor').fill('Synthetic unsent body, retained after refusal.');
      await expect(compose.getByText('Readable copy for: outside@external.test.')).toBeVisible();
      // Signing asks again who has a key; until that answer the note still standing says nothing.
      const signedLookup = page.waitForResponse(response => response.url().endsWith('/api/pgp/recipients/check') && response.request().postDataJSON().sign === true);
      await compose.getByRole('checkbox', { name: 'Sign', exact: true }).check();
      await signedLookup;
      await expect(compose.getByText('Readable copy for: outside@external.test.')).toBeVisible();
      const answer = page.waitForResponse(response => response.url().endsWith('/api/mail/send-pgp') && response.request().method() === 'POST');
      await compose.getByRole('button', { name: 'Send', exact: true }).click();
      const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
      await unlock.locator('input[type=password]').fill(input.Password);
      await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
      const response = await answer;
      expect(response.status()).toBe(403);
      const reply = await response.json();
      expect(reply, JSON.stringify(reply)).toHaveProperty('code', 'external_send_blocked');
      const notice = compose.getByRole('alert');
      await expect(notice).toContainText('Sending outside Krotri unlocks when your subscription starts');
      await expect(notice).toContainText('outside@external.test');
      await expect(notice).toContainText('Nothing was sent');
      const billing = notice.getByRole('link', { name: 'Open billing', exact: true });
      await expect(billing).toHaveAttribute('href', 'https://billing.krotri.app/billing');
      await expect(billing).toHaveAttribute('target', '_blank');
      await expect(billing).toHaveAttribute('rel', /noopener/);
      await billing.focus();
      await expect(billing).toBeFocused();
      await expect(compose.getByPlaceholder('Subject', { exact: true })).toHaveValue('Retained payment draft');
      await expect(compose.locator('.ql-editor')).toHaveText('Synthetic unsent body, retained after refusal.');
      await expect(compose.locator('.compose-token-pill-label').first()).toHaveText('outside@external.test');
      await expect(compose.getByRole('button', { name: 'Send', exact: true })).toBeEnabled();
      const box = await notice.boundingBox();
      expect(box).not.toBeNull();
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(width + 1);
      expect(violations).toEqual([]);
      if (input.Shots) {
        await mkdir(input.Shots, { recursive: true });
        await page.screenshot({ path: join(input.Shots, `external-refusal-${width}-${colorScheme}.png`) });
      }
      console.log(`PASS real session/CSRF/send403, billing link, retained recipients/subject/body, CSP: ${width}px ${colorScheme}`);
    } finally { await context.close(); }
  }
} finally { await browser.close(); }
