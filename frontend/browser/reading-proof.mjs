// Driven by backend TestReadingBrowserProof, signed in as a member of a shared mailbox:
// read it and stay in it, answer from one's own, then open an encrypted message and an
// encrypted draft from search.
import { chromium, expect } from '@playwright/test';
import { mkdir, readFile } from 'node:fs/promises';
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
    const refused = [];
    let sharedReads = 0;
    page.on('response', (r) => {
      if (r.request().headers()['x-kypost-mailbox'] !== input.SharedID) return;
      if (r.status() >= 400) refused.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`);
      else sharedReads++;
    });
    const shot = async (name) => {
      if (!input.Shots) return;
      await mkdir(input.Shots, { recursive: true });
      await page.screenshot({ path: join(input.Shots, `reading-${name}-${width}-${colorScheme}.png`) });
    };
    const reader = (title) => page.getByRole('dialog', { name: title });
    const text = (title) => reader(title).locator('pre.email-reader-body-block');
    const compose = page.getByRole('dialog', { name: 'New message' });
    const closeCompose = async () => {
      page.once('dialog', (d) => void d.accept());
      await compose.getByRole('button', { name: /^(Discard|Close)/ }).first().click();
      const sure = page.getByRole('button', { name: /^Discard/ });
      if (await compose.isVisible() && await sure.last().isVisible()) await sure.last().click();
      await expect(compose).toBeHidden();
    };

    await page.goto(`${input.URL}/read`);
    const boxes = page.getByRole('combobox', { name: 'Your mailboxes' });
    await boxes.selectOption({ label: input.Shared });
    await page.locator('.inbox-unit:not(.inbox-unit-head)').first().click();
    const unlock = page.getByRole('dialog', { name: 'Unlock your PGP key' });
    await unlock.locator('input[type=password]').fill(input.Password);
    await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
    await expect(text('Team rota')).toContainText('Bring the blue folder.');
    await expect(reader('Team rota').getByRole('button', { name: 'Delete', exact: true })).toHaveCount(0);
    await expect(page.getByRole('searchbox', { name: 'Search mail' })).toHaveCount(0);
    await shot('shared');
    // Still there after a reload, before and after the list of mailboxes has arrived.
    await page.reload();
    await expect(page.locator('.inbox-unit:not(.inbox-unit-head)')).toHaveCount(1);
    await page.waitForLoadState('networkidle');
    await expect(boxes).toHaveValue(input.SharedID);
    await expect(page.getByText('no longer available')).toHaveCount(0);
    expect(refused).toEqual([]);
    expect(sharedReads).toBeGreaterThan(3);

    await page.locator('.inbox-unit:not(.inbox-unit-head)').first().click();
    await unlock.locator('input[type=password]').fill(input.Password);
    await unlock.getByRole('button', { name: 'Unlock', exact: true }).click();
    await reader('Team rota').getByRole('button', { name: 'Reply', exact: true }).click();
    await expect(compose.getByPlaceholder('Subject', { exact: true })).toHaveValue('Re: Team rota');
    await expect(compose.getByRole('combobox', { name: 'From' })).toHaveValue(input.Own);
    for (const quoted of ['Subject: Team rota', 'Bring the blue folder.']) await expect(compose.locator('.ql-editor')).toContainText(quoted);
    await shot('reply');
    await closeCompose();
    expect(refused).toEqual([]);

    await boxes.selectOption({ label: input.Own });
    const search = page.getByRole('searchbox', { name: 'Search mail' });
    await search.fill('ann@outside.test');
    await search.press('Enter');
    await expect(page.getByText('Found 1 result')).toBeVisible();
    await page.locator('.inbox-unit').first().click();
    await expect(text('Saturday')).toContainText('Meet at the old mill.');
    await shot('search');

    await page.evaluate(() => { history.pushState({}, '', '/read?mailbox=Drafts'); dispatchEvent(new PopStateEvent('popstate')); });
    await expect(page.getByRole('heading', { name: 'Drafts', level: 1 })).toBeVisible();
    await search.fill('ann@outside.test');
    await search.press('Enter');
    await expect(page.getByText('Found 1 result')).toBeVisible();
    await page.locator('.inbox-unit').first().click();
    await expect(compose.getByPlaceholder('Subject', { exact: true })).toHaveValue('Half a letter');
    for (const kept of ['Dear all,', 'one more thing.', 'the mill']) await expect(compose.locator('.ql-editor')).toContainText(kept);
    await expect(compose.getByText(/encrypted\.asc|application\/pgp/)).toHaveCount(0);
    await shot('draft');
    console.log(`PASS ${width}px ${colorScheme}`);
    await context.close();
  }
} finally { await browser.close(); }
