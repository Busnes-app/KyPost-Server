// Driven by backend TestHostedComposeBrowserProof: one message to a member with a key, one
// person outside, and a Bcc member with a key. The test opens the copies afterwards.
import { chromium, expect } from '@playwright/test';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const input = JSON.parse(await readFile(process.argv[2], 'utf8'));
const origin = new URL(input.URL);
if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1' || !input.Session) throw new Error('The proof requires a disposable loopback server and test session');
const browser = await chromium.launch({ headless: true });
try {
  for (const [width, colorScheme] of [[390, 'dark'], [1280, 'light']]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme });
    await context.addCookies([
      { name: 'kypost_session', value: input.Session, url: input.URL, httpOnly: true, sameSite: 'Lax' },
      { name: 'csrf_token', value: input.CSRF, url: input.URL, httpOnly: false, sameSite: 'Lax' }
    ]);
    const page = await context.newPage();
    const violations = [];
    page.on('console', (m) => { if (/Content Security Policy|Refused to/.test(m.text())) violations.push(m.text()); });
    await page.goto(`${input.URL}/read`);
    await page.getByRole('button', { name: 'New email', exact: true }).first().click();
    const compose = page.getByRole('dialog', { name: 'New message' });
    await expect(compose).toBeVisible();
    await expect(compose.getByRole('checkbox', { name: 'Encrypt', exact: true })).toHaveCount(0);
    const add = async (name, address) => {
      const field = compose.getByRole('combobox', { name: `${name} recipients`, exact: true });
      await field.fill(address);
      await field.press(','); // adds what was typed; Enter only takes a suggestion
      await expect(compose.getByRole('button', { name: `Remove ${address}` })).toBeVisible();
    };
    await add('To', input.To);
    await expect(compose.getByText(`Encrypted for: ${input.To}.`, { exact: true })).toBeVisible();
    await add('To', input.Outside);
    await add('Bcc', input.Bcc);
    // The key is still locked, so Sign is off: said before Send, with both ways out.
    const cannotMix = compose.getByText(`These people can't get the same message: ${input.Outside}.`);
    await expect(cannotMix).toBeVisible();
    await expect(cannotMix).toContainText('turn on Sign');
    await expect(compose.getByRole('button', { name: 'Split into two messages', exact: true })).toBeVisible();
    if (input.Shots) {
      await mkdir(input.Shots, { recursive: true });
      await page.screenshot({ path: join(input.Shots, `hosted-compose-split-${width}-${colorScheme}.png`) });
    }
    const note = compose.getByText(`Encrypted for: ${input.To}, ${input.Bcc}. Readable copy for: ${input.Outside}.`);
    await compose.getByPlaceholder('Subject', { exact: true }).fill('Saturday');
    await compose.locator('.ql-editor').fill('Meet at the old mill.');
    const sign = compose.getByRole('checkbox', { name: 'Sign', exact: true });
    // Ticking Sign asks again, so the note goes and comes back.
    const signedLookup = page.waitForResponse((r) => r.url().endsWith('/api/pgp/recipients/check') && r.request().postDataJSON().sign === true);
    await sign.check();
    await signedLookup;
    await expect(async () => {
      const box = await note.boundingBox();
      expect(box).not.toBeNull();
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(width + 1);
    }).toPass({ timeout: 10000 });
    if (input.Shots) {
      await mkdir(input.Shots, { recursive: true });
      await page.screenshot({ path: join(input.Shots, `hosted-compose-${width}-${colorScheme}.png`) });
    }
    if (width === 1280) {
      let readable = 0;
      page.on('request', (r) => { if (new URL(r.url()).pathname === '/api/mail/send') readable++; });
      const answered = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/mail/send-pgp');
      await compose.getByRole('button', { name: 'Send', exact: true }).click();
      const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
      await unlock.locator('input[type=password]').fill(input.Password);
      await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
      const answer = await answered;
      const body = await answer.json();
      // Queued: the test's relay is a closed port.
      if (!body.outboxId) throw new Error(`send-pgp: ${answer.status()} ${JSON.stringify(body)}`);
      await writeFile(input.Out, JSON.stringify(body));
      expect(readable).toBe(0);
    }
    expect(violations).toEqual([]);
    console.log(`PASS ${width}px ${colorScheme}`);
    await context.close();
  }
} finally { await browser.close(); }
