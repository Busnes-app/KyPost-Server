// Invented HTML mail for email-html.spec.mjs. Nothing here is a real message,
// company or address. Pictures point at the spec's own counting server, so a
// request that should not have been made is a number, not a guess.
export const PICTURE_PORT = 5393;
const pic = (name) => `http://127.0.0.1:${PICTURE_PORT}/${name}`;

const row = (label, value) => `<tr>
  <td style="padding:6px 0;color:#6b7280;font-size:14px">${label}</td>
  <td style="padding:6px 0;color:#111827;font-size:14px;text-align:right">${value}</td></tr>`;
const card = (inner) => `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f4f4f5;border-radius:12px;margin-bottom:16px"><tr><td style="padding:20px">${inner}</td></tr></table>`;

export const HTML_MAILS = [
  {
    from: 'Harbor Books', subject: 'Your receipt from Harbor Books',
    html: `<html><body style="margin:0;background-color:#ffffff;font-family:Helvetica,Arial,sans-serif">
<div style="display:none;max-height:0;overflow:hidden">Hidden preview line</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 0">
<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;max-width:440px"><tr><td>
<img src="${pic('logo.png')}" width="140" height="36" alt="Harbor Books" style="display:block;margin:0 auto 24px">
<h1 style="font-size:22px;color:#111827;text-align:center;margin:0 0 20px">Subscription confirmed</h1>
${card(`<table width="100%" cellpadding="0" cellspacing="0">${row('Order', '1042')}${row('Date', '2 December 2026')}${row('Paid with', 'Card ending 0000')}</table>`)}
${card(`<img src="${pic('item.png')}" width="48" height="48" alt="" style="float:left;margin-right:12px;border-radius:8px">
<div style="font-size:14px;color:#111827;font-weight:600">Reading plan</div><div style="font-size:13px;color:#6b7280">Monthly</div>
<table width="100%" cellpadding="0" cellspacing="0" style="clear:both;margin-top:12px;border-top:1px solid #e4e4e7">${row('Subtotal', '12.00')}${row('Tax', '2.40')}${row('Total', '<strong>14.40</strong>')}</table>`)}
<p style="font-size:12px;color:#6b7280;text-align:center;margin:0">Harbor Books, 1 Example Street</p>
<img src="${pic('open.gif')}" width="1" height="1" alt="">
</td></tr></table></td></tr></table></body></html>`,
  },
  {
    from: 'Garden News', subject: 'Winter in the garden',
    html: `<body bgcolor="#e8efe6"><table width="600" align="center" cellpadding="0" cellspacing="0" bgcolor="#ffffff">
<tr><td background="${pic('band.png')}" bgcolor="#2f5d3a" style="padding:20px;color:#ffffff;font-size:24px">Garden News</td></tr>
<tr><td style="padding:16px"><img src="${pic('wide.jpg')}" width="568" height="180" alt="Frost on a hedge"></td></tr>
<tr><td><table width="100%" cellpadding="12"><tr>
<td width="50%" valign="top"><font color="#2f5d3a"><b>Pruning</b></font><br>Wait for a dry day.</td>
<td width="50%" valign="top"><font color="#2f5d3a"><b>Bulbs</b></font><br>Plant them before the frost.</td></tr></table></td></tr>
<tr><td style="padding:16px"><a href="https://garden.example/read" style="display:inline-block;background:#2f5d3a;color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none">Read more</a></td></tr>
</table></body>`,
  },
  { from: 'Robin', subject: 'Lunch on Friday', html: '<p>Hi Sam,</p><p>Shall we have lunch on <b>Friday</b>?</p><ul><li>Noon</li><li>The usual place</li></ul><p>Robin</p>' },
  {
    from: 'Night Radio', subject: 'Tonight on air',
    html: `<body style="background-color:#101418;color:#f2f4f7;margin:0"><div style="padding:24px;font-family:Georgia,serif">
<h2 style="color:#ffd166;margin-top:0">Tonight on air</h2><p>Slow songs from nine until midnight.</p><p style="color:#9aa4b2;font-size:12px">Night Radio</p></div></body>`,
  },
  {
    from: 'Stock Desk', subject: 'Stock list',
    html: `<table border="1" cellpadding="6" style="width:1000px;min-width:1000px;border-collapse:collapse"><tr>${Array.from({ length: 10 }, (_, i) => `<th style="width:100px;background:#eef2ff">Column ${i + 1}</th>`).join('')}</tr><tr>${Array.from({ length: 10 }, (_, i) => `<td>${1000 + i}</td>`).join('')}</tr></table>`,
  },
  {
    from: 'City Library', subject: 'Due this week',
    html: `<html><head><style>
@import url("${pic('import.css')}");
@font-face { font-family: Sender; src: url("${pic('font.woff2')}"); }
body { margin: 0; background-color: #eef1f5; color: #1f2933; font-family: Sender, Verdana, sans-serif; }
.shell { width: 100%; max-width: 560px; margin: 0 auto; background: #ffffff url("${pic('grain.png')}"); }
.col { display: inline-block; width: 48%; vertical-align: top; }
.title { color: #7a2e2e; font-weight: 700; }
.phone { display: none; }
.notice, .email-reader-backdrop { position: fixed; top: 0; left: 0; }
@media only screen and (max-width: 600px) { .col { display: block !important; width: 100% !important; } .phone { display: block !important; } }
@media (prefers-color-scheme: dark) { .shell { background: #000000; } }
</style></head><body><div class="shell"><p class="title">Due this week</p><div class="col">The Long Garden</div><div class="col">Tide Tables</div><p class="phone">Shown on a narrow screen</p><p class="notice">Bring your card.</p></div></body></html>`,
  },
  {
    // Shares a class name with City Library, and has rules for what surrounds it in print.
    from: 'Town Hall', subject: 'Road works',
    html: `<html><head><style>
body { background-color: #fff5e0; } body + *, body ~ article { color: #ff0000; }
.title { color: #1d4f91; } h2, article, .mail { display: none; }
</style></head><body><p class="title">Road works on Monday</p><h2>Not shown</h2></body></html>`,
  },
  { from: 'Build Bot', subject: 'Build log', html: `<p>The log:</p><pre style="white-space:pre">${'compile module and link it to the next one, '.repeat(12)}\nsecond line</pre>` },
];

const slug = (name) => name.toLowerCase().replace(/ /g, '.');

/** One mail as it comes over IMAP. Dated before the encrypted fixtures, so those stay on top. */
export function wire({ from, subject, html }) {
  return [
    `From: ${from} <${slug(from)}@mail.example>`, 'To: lock-fixture@example.test', `Subject: ${subject}`,
    'Date: Tue, 1 Dec 2026 09:00:00 +0000', `Message-ID: <${slug(from)}@mail.example>`, 'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8', '', html, '',
  ].join('\n').replace(/\r?\n/g, '\r\n');
}
