// How HTML mail looks and what it may load, with invented mail over the real
// reader. SHOTS_DIR receives one picture per mail and project; EMAIL_BEFORE=1
// only takes those pictures, for a build from before this layout.
import { test, expect } from '@playwright/test';
import { createServer } from 'node:http';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { HTML_MAILS, PICTURE_PORT } from './fixtures/html-mails.mjs';
import { prepareMailbox, unlockVault } from './mailbox.mjs';

test.skip(!process.env.KYPOST_BROWSER_IMAP_REPO, 'requires the local demo IMAP fixture');
test.setTimeout(120_000);

const before = process.env.EMAIL_BEFORE === '1';
const shots = process.env.SHOTS_DIR || 'test-results/shots';
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');

/** Everything asked of the picture server, whoever asked and whatever came of it. */
let hits = [];
let server;
test.beforeAll(async () => {
  mkdirSync(shots, { recursive: true });
  server = createServer((req, res) => {
    if (req.url === '/blank') { res.setHeader('Content-Type', 'text/html'); res.end('<!doctype html><title>blank</title>'); return; }
    hits.push(req.url);
    res.setHeader('Content-Type', req.url.endsWith('.css') ? 'text/css' : 'image/png');
    res.end(req.url.endsWith('.css') ? '' : PNG);
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(PICTURE_PORT, '127.0.0.1', resolve));
});
test.afterAll(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
test.beforeEach(async ({ page }) => {
  await prepareMailbox(page, HTML_MAILS.length, 'mail.example');
  hits = [];
  await page.goto('/read');
});

const reader = (page) => page.locator('.email-reader-backdrop');
const body = (page) => page.frameLocator('.email-reader-body-frame');
const bar = (page) => page.getByText('Images are not shown, to prevent tracking.');

async function open(page, sender) {
  await page.locator('.inbox-row').getByText(sender, { exact: true }).click();
  await expect(page.locator('.email-reader-body-frame')).toBeVisible();
  await expect(body(page).locator('body')).not.toBeEmpty();
}
const close = (page) => reader(page).getByRole('button', { name: 'Close', exact: true }).click();
const backdrop = (page) => body(page).locator('body').evaluate((el) => getComputedStyle(el).backgroundColor);

test('pictures of every mail', async ({ page }, info) => {
  for (const { from } of HTML_MAILS) {
    await open(page, from);
    await page.waitForTimeout(300);
    await page.screenshot({ path: join(shots, `email-${from.toLowerCase().replace(/ /g, '-')}-${info.project.name}.png`) });
    if (!before) {
      // Whatever is in it, a mail never makes the page itself scroll sideways.
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), from).toBeLessThanOrEqual(0);
      expect(await body(page).locator('html').evaluate((el) => el.scrollWidth - el.clientWidth), from).toBeLessThanOrEqual(0);
    }
    await close(page);
  }
  if (!before) expect(hits).toEqual([]);
});

test('a receipt keeps its layout and loads nothing until asked', async ({ page }) => {
  test.skip(before);
  await open(page, 'Harbor Books');
  const mail = body(page);
  await expect(mail.getByText('Hidden preview line')).toBeHidden();
  await expect(mail.getByRole('heading', { name: 'Subscription confirmed' })).toHaveCount(1);
  expect(await backdrop(page)).toBe('rgb(255, 255, 255)');

  // Values stand to the right of their labels, on one line, in a centred column.
  const box = (text) => mail.getByText(text, { exact: true }).boundingBox();
  const [label, value] = [await box('Order'), await box('1042')];
  expect(value.x).toBeGreaterThan(label.x + label.width - 1);
  expect(Math.abs(value.y - label.y)).toBeLessThan(2);
  await expect(mail.getByText('1042', { exact: true })).toHaveCSS('text-align', 'right');
  const column = await mail.locator('table[style*="440px"]').boundingBox();
  const frame = await page.locator('.email-reader-body-frame').boundingBox();
  expect(column.width).toBeLessThanOrEqual(441);
  expect(Math.abs(column.x + column.width / 2 - (frame.x + frame.width / 2))).toBeLessThan(10);

  // Two boxes stand in for the two pictures; the tracking pixel leaves nothing.
  await expect(mail.locator('img')).toHaveCount(2);
  const logo = await mail.getByAltText('Harbor Books').boundingBox();
  expect([logo.width, logo.height]).toEqual([140, 36]);
  await page.waitForTimeout(500);
  expect(hits).toEqual([]);

  await expect(bar(page)).toBeVisible();
  await reader(page).getByRole('button', { name: 'Show images', exact: true }).click();
  await expect(bar(page)).toHaveCount(0);
  await expect.poll(() => [...new Set(hits)].sort()).toEqual(['/item.png', '/logo.png', '/open.gif']);

  // The choice is for this opening of this message only.
  await close(page);
  await open(page, 'Harbor Books');
  await expect(bar(page)).toBeVisible();
});

test('only a mail with its own colours is shown on white paper', async ({ page }) => {
  test.skip(before);
  const theme = await page.evaluate(() => { const el = document.createElement('i'); el.style.color = 'var(--bg)'; document.body.append(el); const c = getComputedStyle(el).color; el.remove(); return c; });
  await open(page, 'Robin');
  expect(await backdrop(page)).toBe(theme);
  await expect(bar(page)).toHaveCount(0);
  await close(page);

  await open(page, 'Night Radio');
  // Its own page colour fills the card, with no white left around it.
  expect(await backdrop(page)).toBe('rgb(16, 20, 24)');
  const text = body(page).getByText('Slow songs from nine until midnight.');
  await expect(text).toHaveCSS('color', 'rgb(242, 244, 247)');
  await close(page);

  await open(page, 'Stock Desk');
  expect(await backdrop(page)).toBe('rgb(255, 255, 255)');
});

test('a mail laid out by its style block keeps it, and follows the width of the frame', async ({ page }) => {
  test.skip(before);
  await open(page, 'City Library');
  const mail = body(page);
  expect(await backdrop(page)).toBe('rgb(238, 241, 245)');
  await expect(mail.locator('p.title')).toHaveCSS('color', 'rgb(122, 46, 46)');
  // The sender's dark variant would follow the device, not the page it is on.
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect(mail.locator('.shell')).toHaveCSS('background-color', 'rgb(255, 255, 255)');
  await expect(mail.locator('p.notice')).toHaveCSS('position', 'static');

  // The reading pane is narrow in every project, so the wide layout needs a wider window.
  const phone = mail.getByText('Shown on a narrow screen');
  const columns = () => Promise.all(['The Long Garden', 'Tide Tables'].map((text) => mail.getByText(text).boundingBox()));
  expect(await mail.locator('html').evaluate(() => innerWidth)).toBeLessThanOrEqual(600);
  await expect(phone).toBeVisible();
  let [one, two] = await columns();
  expect(two.y).toBeGreaterThan(one.y + one.height - 1);

  await page.setViewportSize({ width: 2200, height: 900 });
  await expect(phone).toBeHidden();
  expect(await mail.locator('html').evaluate(() => innerWidth)).toBeGreaterThan(600);
  [one, two] = await columns();
  expect(Math.abs(two.y - one.y)).toBeLessThan(2);
  expect(two.x).toBeGreaterThan(one.x + one.width - 1);
  await page.screenshot({ path: join(shots, `email-city-library-wide-${test.info().project.name}.png`) });

  // Not even after the reader asked for pictures: this mail has none.
  await page.waitForTimeout(500);
  expect(hits).toEqual([]);
});

test('mails printed together keep their styles apart', async ({ page }) => {
  test.skip(before);
  // The frame is taken away once printing is over; this keeps it to look at.
  await page.evaluate(() => { HTMLIFrameElement.prototype.remove = () => {}; });
  for (const from of ['City Library', 'Town Hall', 'Robin']) {
    await page.locator('.inbox-row').filter({ has: page.getByText(from, { exact: true }) }).locator('.inbox-checkbox').check();
  }
  await page.getByRole('button', { name: 'Print', exact: true }).first().click();
  const paper = page.frameLocator('iframe.print-frame');
  await expect(paper.locator('article')).toHaveCount(3);
  await expect(paper.locator('p.title', { hasText: 'Due this week' })).toHaveCSS('color', 'rgb(122, 46, 46)');
  await expect(paper.locator('p.title', { hasText: 'Road works' })).toHaveCSS('color', 'rgb(29, 79, 145)');
  await expect(paper.getByText('Shall we have lunch on')).toHaveCSS('color', 'rgb(17, 17, 17)');
  // A rule reaches its own mail, and neither the others nor KyPost's headings around them.
  await expect(paper.getByText('Not shown')).toHaveCSS('display', 'none');
  for (const part of ['article', 'article > h2', 'article > .mail']) {
    for (const found of await paper.locator(part).all()) {
      await expect(found).not.toHaveCSS('display', 'none');
      await expect(found).toHaveCSS('color', 'rgb(17, 17, 17)');
      await expect(found).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
    }
  }
  expect(hits).toEqual([]);
});

test('a wide mail scrolls inside its own card, and preformatted text wraps', async ({ page }) => {
  test.skip(before);
  await open(page, 'Stock Desk');
  const wide = body(page).locator('.mail');
  expect(await wide.evaluate((el) => el.scrollWidth)).toBeGreaterThanOrEqual(1000);
  expect(await wide.evaluate((el) => { el.scrollLeft = 9999; return el.scrollLeft > 0; })).toBe(await wide.evaluate((el) => el.clientWidth < 1000));
  // The height the frame was given settles; it does not feed itself.
  const height = () => page.locator('.email-reader-body-frame').evaluate((el) => el.style.minHeight);
  await page.waitForTimeout(500);
  const settled = await height();
  await page.waitForTimeout(700);
  expect(await height()).toBe(settled);
  await close(page);

  await open(page, 'Build Bot');
  expect(await body(page).locator('.mail').evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
});

test('a decrypted mail loads nothing either', async ({ page }) => {
  test.skip(before);
  await prepareMailbox(page, 5);
  const remote = [];
  page.context().on('request', (r) => { if (new URL(r.url()).hostname.endsWith('pixel.invalid')) remote.push(r.url()); });
  await page.goto('/read');
  await page.locator('.inbox-row').getByText('Riley', { exact: true }).click();
  await unlockVault(page);
  await expect(body(page).getByText('See the new building on Saturday.')).toBeVisible();
  await expect(bar(page)).toBeVisible();
  await page.waitForTimeout(1_000);
  expect(remote).toEqual([]);
  // The same listener does see the requests once they are wanted.
  await reader(page).getByRole('button', { name: 'Show images', exact: true }).click();
  await expect.poll(() => remote.length).toBeGreaterThan(0);
});

// The second wall on its own: markup that no cleaner touched, in the document the
// reader builds, on an origin without the app's CSP. Only the frame's own policy
// is left to stop it.
test('the frame policy blocks remote loads without the cleaner or the app policy', async ({ page }) => {
  test.skip(before);
  await open(page, 'Harbor Books');
  const rendered = await page.locator('.email-reader-body-frame').evaluate((el) => ({ doc: el.getAttribute('srcdoc'), sandbox: el.getAttribute('sandbox') }));
  const policy = /<head>(<meta http-equiv="Content-Security-Policy"[^>]*>)/;
  expect(rendered.doc).toMatch(policy);
  const at = (name) => `http://127.0.0.1:${PICTURE_PORT}/${name}`;
  const raw = `<img src="${at('img')}"><img srcset="${at('srcset')} 1x"><picture><source srcset="${at('source')}"><img></picture>
    <table background="${at('background')}"><tr><td>x</td></tr></table><div style="background:url(${at('style')});height:9px">x</div>
    <style>@import "${at('import.css')}";@font-face{font-family:f;src:url(${at('font')})}.f{font-family:f;list-style:url(${at('list')})}</style><ul><li class="f">x</li></ul>
    <link rel="stylesheet" href="${at('link.css')}"><link rel="preload" as="image" href="${at('preload')}"><link rel="icon" href="${at('icon')}">
    <svg><image href="${at('svg')}" width="9" height="9"/></svg><video poster="${at('poster')}" src="${at('video')}"></video><audio src="${at('audio')}" preload="auto"></audio>
    <iframe src="${at('iframe')}"></iframe><object data="${at('object')}"></object><embed src="${at('embed')}"><input type="image" src="${at('input')}">
    <img id="own" src="data:image/png;base64,${PNG.toString('base64')}">`;
  const hostile = rendered.doc.replace(/<body>[\s\S]*<\/body>/, () => `<body>${raw}</body>`);

  await page.goto(at('blank'));
  const load = async (srcdoc) => {
    hits = [];
    const own = await page.evaluate(({ srcdoc, sandbox }) => new Promise((resolve) => {
      const frame = document.createElement('iframe');
      frame.setAttribute('sandbox', sandbox);
      frame.srcdoc = srcdoc;
      frame.onload = () => setTimeout(() => { resolve(frame.contentDocument.getElementById('own').naturalWidth); frame.remove(); }, 1_000);
      document.body.append(frame);
    }), { srcdoc, sandbox: rendered.sandbox });
    return { own, hits: [...new Set(hits)].filter((url) => url !== '/favicon.ico') };
  };
  expect(await load(hostile)).toEqual({ own: 1, hits: [] });
  // Without the policy the same document reaches the server many ways.
  const unguarded = await load(hostile.replace(policy, '<head>'));
  expect(unguarded.hits.length).toBeGreaterThan(8);
});
