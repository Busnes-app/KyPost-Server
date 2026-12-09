// The step-up window closes itself once the proof landed. The app opens it
// detached (opener = null), so only the page's own same-origin script can do it.
// The fixture body is the page's script tag, served under the real app's headers
// (CSP script-src 'self', COOP); the Go unit test pins the real page's markup.
import { test, expect } from '@playwright/test';

test('a detached popup closes through the same-origin script, under the real CSP', async ({ page, context }) => {
  const app = await page.request.get('/');
  const headers = { ...app.headers(), 'content-type': 'text/html; charset=utf-8' };
  delete headers['content-length'];
  await context.route('**/__stepup-done', (route) =>
    route.fulfill({ status: 200, headers, body: '<!doctype html><title>done</title><p>You can close this window.</p><script src="/stepup-done.js"></script>' }));
  await page.goto('/');
  const violations = [];
  page.on('console', (m) => { if (/Content Security Policy|Refused to/.test(m.text())) violations.push(m.text()); });
  const popupEvent = page.waitForEvent('popup');
  await page.evaluate(() => {
    const popup = window.open('about:blank', '_blank', 'popup,width=600,height=750');
    popup.opener = null;
    popup.location.href = '/__stepup-done';
  });
  const popup = await popupEvent;
  await popup.waitForEvent('close', { timeout: 15000 });
  expect(popup.isClosed()).toBe(true);
  expect(violations).toEqual([]);
});
