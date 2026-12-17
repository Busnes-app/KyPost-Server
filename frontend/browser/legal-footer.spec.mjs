import { test, expect } from '@playwright/test';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import ky from '../src/ky-ui/brand-build.json' with { type: 'json' };
import krotri from '../src/ky-ui/brand-build-krotri.json' with { type: 'json' };

const build = process.env.KY_BRAND === 'krotri' ? krotri : ky;
const before = process.env.FOOTER_BEFORE === '1';
const shots = process.env.SHOTS_DIR ?? 'test-results/legal-footer';

for (const route of ['signin', 'main', 'first-run']) {
  test(`legal footer: ${route}`, async ({ browser, page }, info) => {
    const signedOut = route === 'signin' ? await browser.newContext({ ...info.project.use, storageState: { cookies: [], origins: [] } }) : null;
    const view = signedOut ? await signedOut.newPage() : page;
    try {
      await view.goto(route === 'signin' ? '/login?signedOut=1' : route === 'first-run' ? '/setup/encryption' : '/read');
      await expect(route === 'first-run' ? view.getByRole('heading', { name: 'Set up email encryption', exact: true }) : view.locator('h1')).toBeVisible();
      await view.evaluate(() => document.fonts.ready);
      await mkdir(shots, { recursive: true });
      await view.screenshot({ path: join(shots, `${route}-${info.project.name}.png`), fullPage: true });
      if (before) return;
      const footer = view.locator('.ky-legal-footer');
      await expect(footer).toHaveCount(1);
      // textContent, not innerText: layout whitespace normalization hides NBSP regressions.
      expect(await footer.locator('.ky-legal-line').first().textContent()).toBe(build.strings.operatorLine);
      // The hosted build's boxed "Code not verified" notice follows the operator line; other builds have none.
      expect(await footer.locator('.ky-code-notice[role="note"]').allTextContents()).toEqual(build.legal ? [`Code not verified: you're trusting ${build.suite}'s server for this page.`] : []);
      const links = footer.locator('a');
      await expect(links).toHaveCount(build.legal ? 2 : 0);
      if (build.legal) {
        for (const [name, href] of [['EULA', build.legal.eula], ['Privacy Policy', build.legal.privacy]]) {
          const link = footer.getByRole('link', { name, exact: true });
          await expect(link).toHaveAttribute('href', href);
          await expect(link).toHaveAttribute('target', '_blank');
          await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
        }
      }
      const normal = await assertGeometry(view, footer, false);
      await view.setViewportSize({ width: 320, height: 900 });
      // Browser text-only zoom, not page/device scaling: enlargement must cause reflow.
      await view.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
      const enlarged = await assertGeometry(view, footer, true);
      await writeFile(join(shots, `${route}-${info.project.name}.json`), JSON.stringify({ normal, enlarged }, null, 2));
      await view.screenshot({ path: join(shots, `${route}-${info.project.name}-320-text200.png`), fullPage: true });
    } finally {
      await signedOut?.close();
    }
  });
}

async function assertGeometry(page, footer, enlarged) {
  await footer.scrollIntoViewIfNeeded();
  const geometry = await footer.evaluate((node) => {
    const line = node.querySelector('.ky-legal-line');
    const text = line.firstChild;
    const all = document.createRange();
    all.selectNodeContents(line);
    const rects = [...all.getClientRects()].map(({ x, y, width, height }) => ({ x, y, width, height }));
    const phrases = ['busnes.app LLC', 'Ky Technologies'].filter((phrase) => text.textContent.includes(phrase)).map((phrase) => {
      const range = document.createRange();
      const start = text.textContent.indexOf(phrase);
      range.setStart(text, start); range.setEnd(text, start + phrase.length);
      return { phrase, lines: range.getClientRects().length };
    });
    const bounds = node.getBoundingClientRect();
    const style = getComputedStyle(line);
    return { rects, phrases, footerBottom: bounds.bottom + parseFloat(getComputedStyle(node.parentElement).paddingBottom), viewport: innerHeight,
      documentBottom: document.documentElement.scrollHeight - scrollY,
      width: innerWidth, scrollWidth: node.scrollWidth, clientWidth: node.clientWidth,
      color: style.color, background: getComputedStyle(node).backgroundColor,
      overflow: style.overflow, textOverflow: style.textOverflow };
  });
  expect(geometry.rects.length).toBeGreaterThan(0);
  if (!enlarged) expect(geometry.rects).toHaveLength(1);
  expect(geometry.scrollWidth).toBeLessThanOrEqual(geometry.clientWidth + 1);
  expect(['hidden', 'clip']).not.toContain(geometry.overflow);
  expect(geometry.textOverflow).not.toBe('ellipsis');
  for (const rect of geometry.rects) {
    expect(rect.x).toBeGreaterThanOrEqual(-1);
    expect(rect.x + rect.width).toBeLessThanOrEqual(geometry.width + 1);
  }
  for (const phrase of geometry.phrases) expect(phrase.lines, phrase.phrase).toBe(1);
  expect(Math.abs(geometry.footerBottom - Math.min(geometry.viewport, geometry.documentBottom))).toBeLessThanOrEqual(2);
  const luminance = (rgb) => rgb.match(/[\d.]+/g).slice(0, 3).map(Number).map((n) => n / 255).map((n) => n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4).reduce((sum, n, i) => sum + n * [0.2126, 0.7152, 0.0722][i], 0);
  const luma = [luminance(geometry.color), luminance(geometry.background)].sort((a, b) => b - a);
  geometry.contrast = (luma[0] + 0.05) / (luma[1] + 0.05);
  expect(geometry.contrast).toBeGreaterThanOrEqual(4.5);
  return geometry;
}
