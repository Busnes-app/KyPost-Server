// Driven by backend TestHostedComposeKeyAfterLookupBrowserProof: a recipient gets a key
// between compose's lookup and Send. The server refuses the readable copy once.
import { chromium, expect } from '@playwright/test';
import { readFile, writeFile } from 'node:fs/promises';

const input = JSON.parse(await readFile(process.argv[2], 'utf8'));
const origin = new URL(input.URL);
if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1' || !input.Session) throw new Error('The proof requires a disposable loopback server and test session');
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  await context.addCookies([
    { name: 'kypost_session', value: input.Session, url: input.URL, httpOnly: true, sameSite: 'Lax' },
    { name: 'csrf_token', value: input.CSRF, url: input.URL, httpOnly: false, sameSite: 'Lax' }
  ]);
  const page = await context.newPage();
  await page.goto(`${input.URL}/read`);
  await page.getByRole('button', { name: 'New email', exact: true }).first().click();
  const compose = page.getByRole('dialog', { name: 'New message' });
  const field = compose.getByRole('combobox', { name: 'To recipients', exact: true });
  for (const address of [input.To, input.Late]) {
    await field.fill(address);
    await field.press(',');
    await expect(compose.getByRole('button', { name: `Remove ${address}` })).toBeVisible();
  }
  await compose.getByPlaceholder('Subject', { exact: true }).fill('Saturday');
  await compose.locator('.ql-editor').fill('Meet at the old mill.');
  await compose.getByRole('checkbox', { name: 'Sign', exact: true }).check();
  await expect(compose.getByText(`Encrypted for: ${input.To}. Readable copy for: ${input.Late}.`)).toBeVisible();
  const answers = [];
  let lookups = 0;
  page.on('request', (r) => { if (answers.length > 0 && new URL(r.url()).pathname.startsWith('/api/pgp/recipients/')) lookups++; });
  page.on('response', (r) => { if (/^\/api\/mail\/send/.test(new URL(r.url()).pathname) && r.request().method() === 'POST') answers.push(r); });
  await compose.getByRole('button', { name: 'Send', exact: true }).click();
  const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
  await unlock.locator('input[type=password]').fill(input.Password);
  await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect.poll(() => answers.length, { timeout: 30000 }).toBe(2);
  const [refused, sent] = await Promise.all(answers.map((r) => r.json()));
  if (answers[0].status() !== 409 || refused.code !== 'encryption_required' || refused.recipients.join() !== input.Late) throw new Error(`first: ${answers[0].status()} ${JSON.stringify(refused)}`);
  if (!sent.outboxId) throw new Error(`second: ${answers[1].status()} ${JSON.stringify(sent)}`);
  expect(lookups).toBeGreaterThan(0);
  await writeFile(input.Out, JSON.stringify(sent));
  console.log('PASS late key');
} finally { await browser.close(); }
