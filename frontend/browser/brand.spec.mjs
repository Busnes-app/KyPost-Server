// The brand gallery: each build (KY_BRAND=krotri, else Ky) shows its own names, theme and
// operator line (ky-launch#11). Screenshots go to $SHOTS_DIR as brand-<build>-<page>-<project>.png.
import { test, expect } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import ky from '../src/ky-ui/brand-build.json' with { type: 'json' };
import krotri from '../src/ky-ui/brand-build-krotri.json' with { type: 'json' };

const profile = process.env.KY_BRAND === 'krotri' ? 'krotri' : 'ky';
const build = profile === 'krotri' ? krotri : ky;
const other = profile === 'krotri' ? ky : krotri;
const [ownPair, otherPair] = profile === 'krotri' ? ['Heather', 'Busnes'] : ['Busnes', 'Heather'];
const shots = process.env.SHOTS_DIR ?? 'test-results/brand';

for (const route of ['signin', 'read', 'appearance']) {
  test(`brand gallery: ${route}`, async ({ browser, page }, info) => {
    const signedOut = route === 'signin' ? await browser.newContext({ ...info.project.use, storageState: { cookies: [], origins: [] } }) : null;
    const view = signedOut ? await signedOut.newPage() : page;
    try {
      await view.goto({ signin: '/login?signedOut=1', read: '/read', appearance: '/settings/appearance' }[route]);
      await expect(view.locator('h1').first()).toBeVisible();
      await view.evaluate(() => document.fonts.ready);
      await expect(view).toHaveTitle(build.products.kypost.title);
      // textContent keeps the operator line's non-breaking spaces.
      expect(await view.locator('.ky-legal-line').first().textContent()).toBe(build.strings.operatorLine);
      const text = await view.locator('body').innerText();
      expect(text).not.toContain(other.products.kypost.title);
      if (route === 'appearance') {
        expect(text).toContain(ownPair);
        expect(text).not.toContain(otherPair);
        await expect(view.locator('input[name="kypost-theme"]:checked')).toHaveValue(build.defaultTheme);
      }
      await mkdir(shots, { recursive: true });
      await view.screenshot({ path: join(shots, `brand-${profile}-${route}-${info.project.name}.png`), fullPage: true });
    } finally {
      await signedOut?.close();
    }
  });
}
