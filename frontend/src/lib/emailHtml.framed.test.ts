import { describe, expect, it } from "vitest";
import { processEmailHtml, processFramedEmailHtml, sanitizeEmailHtml } from "./emailHtml";

const TRACKER = "https://tracker.example/p.gif";
const framed = (html: string, showImages = false, inline?: ReadonlyMap<string, string>) =>
  processFramedEmailHtml(html, showImages, inline);

/** The cleaned markup as a browser would see it. */
function tree(html: string): HTMLElement {
  return new DOMParser().parseFromString(html, "text/html").body;
}
function picture(html: string): string {
  const src = tree(html).querySelector("img")?.getAttribute("src") ?? "";
  expect(src).toMatch(/^data:image\/svg\+xml,/);
  return decodeURIComponent(src.slice("data:image/svg+xml,".length));
}

describe("the two entry points", () => {
  const mail = '<table bgcolor="#ffffff"><tr><td style="color:#111;text-align:right" class="notice" id="x">Total</td></tr></table>';

  it("keeps the sender's layout only in the framed one", () => {
    expect(framed(mail).html).toContain("text-align:right");
    for (const strict of [processEmailHtml(mail, false), processEmailHtml(mail, true), sanitizeEmailHtml(mail)]) {
      expect(strict).not.toMatch(/style=|bgcolor|color/);
    }
  });

  it("keeps class and id only in the framed one", () => {
    expect(framed(mail).html).toMatch(/class="notice".*id="x"/);
    expect(processEmailHtml(mail, true)).not.toMatch(/class=|id=/);
  });

  it("keeps <style> out of the strict one, with its text", () => {
    expect(processEmailHtml("<style>p{color:red}</style><p>x</p>", true)).toBe("<p>x</p>");
  });

  it("keeps what the strict one refuses for safety refused", () => {
    const out = framed(
      `<link rel="stylesheet" href="https://t.example/x.css"><form action="https://t.example"><input name="p"><button>Go</button></form>` +
        `<p onclick="alert(1)">Hi</p><script>alert(1)</script><iframe src="https://t.example"></iframe><base href="https://t.example"><meta http-equiv="refresh" content="0;url=https://t.example">` +
        `<a href="kypost://native-pair?x=1">pair</a><a href="https://ok.example" target="top" rel="opener">ok</a>`,
      true
    ).html;
    expect(out).not.toMatch(/<(style|link|form|input|button|script|iframe|base|meta)|onclick|t\.example/i);
    expect(out).toContain("[Blocked link: kypost:]");
    expect(out).toContain('target="_blank"');
    expect(out).toContain('rel="noopener noreferrer"');
  });
});

describe("a sender's styles", () => {
  it("keeps hidden preview text hidden", () => {
    expect(framed('<div style="display:none;max-height:0;overflow:hidden">Preview</div>').html).toContain("display:none");
  });

  it("drops the attribute when nothing in it is allowed", () => {
    expect(framed('<p style="position:fixed;inset:0;z-index:9">x</p>').html).toBe("<p>x</p>");
  });

  it("cannot break out of the attribute it is written into", () => {
    const out = framed(`<p style='font-family:"&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"'>x</p>`).html;
    expect(tree(out).querySelectorAll("*")).toHaveLength(1);
    expect(tree(out).querySelector("[onerror]")).toBeNull();
  });

  it("cleans styles on elements that only appear in the sanitizer's own parse", () => {
    const out = framed(`<math><mtext><table><mglyph><style><p style="position:fixed;background:url(${TRACKER})">x</p><img src="${TRACKER}">`).html;
    expect(out).not.toMatch(/position|tracker/);
  });

  it("keeps the ground and type set on <body>, around the whole message", () => {
    const out = framed('<html><body style="background:#000;color:#fff;position:fixed">Hello</div></body></html>');
    const wrapper = tree(out.html).firstElementChild as HTMLElement;
    expect(wrapper.style.backgroundColor).toBe("rgb(0, 0, 0)");
    expect(wrapper.style.position).toBe("");
    expect(wrapper.textContent).toBe("Hello");
    expect(out.ownColours).toBe(true);
    expect(out.ground).toBe("rgb(0, 0, 0)");
  });

  it.each(["rgba(0, 0, 0, 0.5)", "transparent", "currentcolor", "inherit", "url(https://t.example/p)", "var(--x)", "red}body{color:red"])(
    "does not fill the page with %s",
    (value) => {
      expect(framed(`<body style="background-color:${value}">Hello</body>`).ground).toBe("");
    }
  );

  it("fills the page only with the colour of <body>", () => {
    expect(framed('<div style="background:#000">Hello</div>').ground).toBe("");
  });

  it("reads the old attributes of <body> as well", () => {
    const out = framed('<body bgcolor="#000000" text="#ffffff"><p>Hello</p></body>');
    const wrapper = tree(out.html).firstElementChild as HTMLElement;
    expect(wrapper.style.backgroundColor).toBe("rgb(0, 0, 0)");
    expect(wrapper.style.color).toBe("rgb(255, 255, 255)");
    expect(framed('<body text="#ffffff">Hello</body>').ownColours).toBe(true);
    expect(framed('<body bgcolor="url(https://t.example/p)">Hello</body>').html).toBe("Hello");
  });
});

describe("a sender's <style>", () => {
  /** Where the reader puts it: a leading <style> on its own would parse into <head>. */
  const placed = (html: string) => tree(`<div class="mail">${framed(html).html}</div>`);
  const css = (html: string) => placed(html).querySelector("style")?.textContent ?? "";

  it("is written out again, held inside the message", () => {
    const out = framed('<html><head><style>.a{text-align:right}</style></head><body><p class="a">x</p></body></html>');
    expect(out.html).toBe('<style>[data-mail="0"] .a{text-align:right;}\n</style><div data-mail="0"><p class="a">x</p></div>');
    expect(out.ownColours).toBe(false);
  });

  it("is found in the head and in the body", () => {
    const out = css("<head><style>.a{width:1px}</style></head><body>x<style>.b{width:2px}</style></body>");
    expect(out).toMatch(/\.a\{width:1px[\s\S]*\.b\{width:2px/);
  });

  it("counts for colours and fills the page with the body's", () => {
    const mail = (rule: string, body = "") => framed(`<style>${rule}</style><body ${body}><p>x</p></body>`);
    expect(mail("p{color:#333}").ownColours).toBe(true);
    expect(mail("p{margin:0}").ownColours).toBe(false);
    expect(mail("body{background:#101418}").ground).toBe("rgb(16, 20, 24)");
    expect(mail(".page{background:#101418}", 'class="page"').ground).toBe("rgb(16, 20, 24)");
    expect(mail(".page{background:#101418}", 'class="other"').ground).toBe("");
    expect(mail("body{background:#101418}", 'style="background:#fff"').ground).toBe("rgb(255, 255, 255)");
    expect(mail("@media (max-width:600px){body{background:#101418}}").ground).toBe("");
    expect(mail("p{background:#101418}").ground).toBe("");
  });

  it("tells messages in one document apart, whatever they claim", () => {
    const out = processFramedEmailHtml('<style>.a{width:1px}</style><p class="a" data-mail="0">x</p>', false, undefined, 3).html;
    expect(out).toContain('[data-mail="3"] .a{');
    expect(out).not.toContain('data-mail="0"');
  });

  it("cannot end the element it is written into", () => {
    for (const rule of [
      ".a\\3c /style\\3e <img src=x onerror=alert(1)>{color:red}",
      ".a{font-family:'\\3c/style\\3e\\3cimg src=x onerror=alert(1)\\3e'}",
      "[title='\\3c/style\\3e\\3cimg src=x onerror=alert(1)\\3e']{color:red}",
      "@media \\3c/style\\3e {a{color:red}}",
      "</sty</style>le><img src=x onerror=alert(1)>{color:red}"
    ]) {
      const out = placed(`<style>${rule}</style><p>x</p>`);
      expect(out.querySelector("[onerror]"), rule).toBeNull();
      expect(out.querySelectorAll("style").length, rule).toBeLessThanOrEqual(1);
    }
  });

  it("loads nothing", () => {
    const out = framed(
      `<style>@import "${TRACKER}";@import url(${TRACKER});@font-face{font-family:f;src:url(${TRACKER})}` +
        `.a{background:url(${TRACKER});list-style:url(${TRACKER});color:red}@supports (display:grid){.a{background:url(${TRACKER})}}</style><p class="a">x</p>`,
      true
    ).html;
    expect(out).not.toMatch(/tracker|import|font-face|url/i);
    expect(out).toContain("color:");
  });
});

describe("own colours", () => {
  it.each([
    '<p style="color:#333">x</p>',
    '<div style="background:#fff">x</div>',
    '<font color="#000000">x</font>',
    '<table bgcolor="#eeeeee"><tr><td>x</td></tr></table>'
  ])("reports %s", (html) => {
    expect(framed(html).ownColours).toBe(true);
  });
  it.each(["<p>x</p>", '<p style="margin:0;color:inherit">x</p>', '<p align="center">x</p>', '<a href="https://a.example">x</a>'])(
    "leaves %s to the reader's theme",
    (html) => {
      expect(framed(html).ownColours).toBe(false);
    }
  );
});

describe("blocked images", () => {
  it("stands in for one in its declared size, with its alternative text", () => {
    const out = framed(`<img src="${TRACKER}" width="120" height="40" alt="Shop &lt;logo&gt;" style="border-radius:8px">`);
    expect(out.blocked).toBe(true);
    expect(out.html).not.toContain("tracker");
    expect(out.html).toContain('width="120"');
    expect(out.html).toContain("border-top-left-radius:8px");
    const svg = picture(out.html);
    expect(svg).toContain('width="120" height="40"');
    expect(svg).toContain("Shop &lt;logo&gt;");
  });

  it("shows nothing for a tracking pixel or a hidden image", () => {
    for (const attrs of [
      'width="1" height="1"',
      'width="0" height="0"',
      'style="width:1px;height:1px"',
      'width="1"',
      'height="1" alt="x"',
      "hidden",
      'style="display:none" width="200" height="50"',
      'style="visibility:hidden" width="200"'
    ]) {
      const out = framed(`<p>Hi</p><img src="${TRACKER}" ${attrs}>`);
      expect(out.html, attrs).toBe("<p>Hi</p>");
      expect(out.blocked, attrs).toBe(true);
    }
  });

  it("keeps a spacer's room and draws nothing in it", () => {
    const svg = picture(framed(`<img src="${TRACKER}" width="600" height="1">`).html);
    expect(svg).toContain('width="600" height="1"');
    expect(svg).not.toContain("<rect");
  });

  it("limits the size a sender can claim", () => {
    for (const size of ['width="99999" height="99999"', 'style="width:99999px;height:99999px"']) {
      const out = framed(`<img src="${TRACKER}" ${size}>`).html;
      expect(out, size).not.toContain("99999");
      expect(picture(out)).toContain('width="1200" height="800"');
    }
  });

  it("copes with text no picture can hold", () => {
    const svg = picture(framed(`<img src="${TRACKER}" alt="${"a".repeat(199)}😀&#1;\u202e">`).html);
    expect(new DOMParser().parseFromString(svg, "image/svg+xml").querySelector("parsererror")).toBeNull();
  });

  it("leaves no other way to load one", () => {
    const out = framed(
      `<table background="${TRACKER}"><tr><td>x</td></tr></table><img src="${TRACKER}" srcset="${TRACKER} 2x">` +
        `<picture><source srcset="${TRACKER}"><img src="${TRACKER}"></picture><svg><image href="${TRACKER}"/></svg>` +
        `<video poster="${TRACKER}" src="${TRACKER}"></video><audio src="${TRACKER}"></audio>` +
        `<div style="background:url(${TRACKER})">x</div><ul style="list-style:url(${TRACKER})"><li>x</li></ul>`
    );
    expect(out.html).not.toContain("tracker");
    expect(out.blocked).toBe(true);
  });

  it("says nothing was left out when nothing was", () => {
    const inline = new Map([["logo", "data:image/png;base64,AAAA"]]);
    const out = framed('<p>Hi</p><img src="cid:logo" width="10">', false, inline);
    expect(out.blocked).toBe(false);
    expect(out.html).toContain('src="data:image/png;base64,AAAA"');
    expect(framed(`<table background="${TRACKER}"><tr><td>x</td></tr></table>`).blocked).toBe(true);
  });

  it("loads them once asked to, still without styles that load", () => {
    const out = framed(`<img src="${TRACKER}" width="1" height="1"><p style="background:url(${TRACKER}?css)">x</p>`, true);
    expect(out.html).toContain(`src="${TRACKER}"`);
    expect(out.html).not.toContain("?css");
    expect(out.blocked).toBe(false);
  });

  it.each(["querySelectorAll", "createTextNode", "body", "documentElement"])("reads a mail whose elements are named %s", (name) => {
    for (const named of [`<img name="${name}">`, `<form name="${name}"></form>`, `<form name="${name}"></form><img name="${name}">`]) {
      const out = framed(`${named}<style>.a{color:#123456}</style><p class="a">Hi</p><a href="kypost://x">y</a><img src="${TRACKER}">`);
      expect(out.html).toContain('[data-mail="0"] .a{color:');
      expect(out.html).toContain(">Hi</p>");
      expect(out.html).toContain("[Blocked link: kypost:]");
      expect(out.html).not.toContain("tracker");
      expect(out.blocked).toBe(true);
    }
  });
});
