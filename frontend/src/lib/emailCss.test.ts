import { describe, expect, it, vi } from "vitest";
import { cleanSheet, cleanStyle, setsColour } from "./emailCss";

/** The style a sender wrote, read by the CSS parser as the hook gets it. */
function parsed(css: string): CSSStyleDeclaration {
  const el = document.createElement("p");
  el.setAttribute("style", css);
  return el.style;
}
const clean = (css: string) => cleanStyle(parsed(css));

describe("cleanStyle", () => {
  it.each([
    ["color:#6b7280", "color:rgb(107, 114, 128)"],
    ["background:#f4f4f5", "background-color:rgb(244, 244, 245)"],
    ["text-align:right", "text-align:right"],
    ["border-spacing:0", "border-spacing:0"],
    ["display:none", "display:none"],
    ["max-width:440px", "max-width:440px"],
    ["margin:0 auto", "margin-left:auto"],
    ["padding:24px", "padding-top:24px"],
    ["border:1px solid #eee", "border-top-style:solid"],
    ["border-radius:12px", "border-top-left-radius:12px"],
    ["font-size:14px;font-weight:600", "font-weight:600"],
    ["width:calc(100% - 20px)", "width:calc(100% - 20px)"]
  ])("keeps the layout in %s", (css, kept) => {
    expect(clean(css)).toContain(kept);
  });

  it("keeps the sender's priority", () => {
    expect(clean("display:none !important")).toBe("display:none !important;");
  });

  it.each([
    "position:fixed;inset:0",
    "position:absolute;top:0;left:0",
    "z-index:2147483647",
    "transform:scale(100)",
    "translate:0 -100px",
    "animation:x 1s infinite",
    "transition:all 1s",
    "filter:invert(1)",
    "backdrop-filter:blur(9px)",
    "content:'Verified'",
    "cursor:none",
    "pointer-events:none",
    "clip-path:inset(0)",
    "mask-image:linear-gradient(#000,#fff)",
    "background-image:linear-gradient(#000,#fff)",
    "unicode-bidi:bidi-override",
    "--x:url(https://t.example/p)",
    "behavior:url(#x)",
    "-moz-binding:url(https://t.example/x.xml#a)",
    "zoom:9",
    "appearance:button"
  ])("drops %s", (css) => {
    expect(clean(css)).toBe("");
  });

  // Every property that is allowed at all, so a new entry in the allowlist is
  // covered without anybody remembering this test.
  const everyProperty = [
    "color", "font", "font-family", "font-size", "font-weight", "line-height", "letter-spacing", "word-spacing",
    "text-align", "text-indent", "text-transform", "text-decoration", "text-decoration-color", "vertical-align",
    "direction", "white-space", "word-break", "overflow-wrap", "hyphens", "list-style", "list-style-type",
    "background", "background-color", "opacity", "visibility", "display", "box-sizing", "overflow", "float", "clear",
    "width", "min-width", "max-width", "height", "min-height", "max-height", "margin", "margin-top", "padding",
    "padding-left", "border", "border-top", "border-top-width", "border-left-color", "border-image", "border-radius",
    "border-collapse", "border-spacing", "table-layout", "caption-side", "empty-cells", "flex", "flex-direction",
    "flex-basis", "justify-content", "align-items", "gap", "row-gap"
  ];
  const loads = [
    "url(https://t.example/p)",
    "url('//t.example/p')",
    "URL(https://t.example/p)",
    "u\\72l(https://t.example/p)",
    "\\75\\72\\6c(https://t.example/p)",
    "url/**/(https://t.example/p)",
    "image-set('https://t.example/p' 1x)",
    "-webkit-image-set(url(https://t.example/p) 1x)",
    "image(https://t.example/p)",
    "cross-fade(url(https://t.example/p),red)",
    "src('https://t.example/p')",
    "element(#t.example)",
    "var(--x,url(https://t.example/p))",
    "calc(1px + var(--x,url(https://t.example/p)))",
    "max(1px,attr(data-x type(<url>),url(https://t.example/p)))",
    "env(t.example)",
    "paint(t.example)",
    "expression(alert('t.example'))"
  ];
  it.each(everyProperty)("lets nothing load through %s", (property) => {
    for (const value of loads) {
      const out = clean(`${property}:${value}`);
      expect(out, `${property}:${value}`).not.toMatch(/url|t\.example|image|var\(|attr|env\(|\\/i);
      const beside = clean(`${property}:red ${value}`);
      expect(beside, `${property}:red ${value}`).not.toMatch(/url|t\.example|image|var\(|attr|env\(|\\/i);
    }
  });

  it("refuses a function it does not know, at any depth", () => {
    for (const css of [
      "width:max(1px,var(--w))",
      "width:calc(1px + env(safe-area-inset-top))",
      "color:light-dark(red,blue)",
      "color:color-mix(in srgb, red, var(--x))",
      "width:attr(data-w px)"
    ]) {
      expect(clean(css), css).toBe("");
    }
  });

  it.each([
    "color:red;}body{display:none",
    "color:red</style><script>alert(1)</script>",
    'color:red"onmouseover="alert(1)',
    "color:red;/*;position:fixed;*/position:fixed",
    "color:red;po\\73ition:fixed",
    "color:red;pos/**/ition:fixed",
    "color:red;@import 'https://t.example/x.css'",
    "color:red;position:fixed;;;:::{{{"
  ])("writes out only what the parser understood in %s", (css) => {
    expect(clean(css)).toMatch(/^(color:(red|rgb\(255, 0, 0\));)?$/);
  });

  it("refuses a font name that could end the attribute, the rule or the style", () => {
    for (const name of ["a\\22 b", "a;b", "a}b", "a</style>b", "a\\5c b", "a/*b"]) {
      expect(clean(`font-family:'${name}',serif`), name).not.toMatch(/[;{}<\\](?!$)|\/\*/);
    }
    expect(clean("font-family:'Helvetica Neue',Arial")).toContain("Helvetica Neue");
  });

  it("refuses units that follow the height of the frame they would size", () => {
    for (const unit of ["vh", "svh", "lvh", "dvh", "vmin", "vmax", "vb", "vi", "cqh"]) {
      expect(clean(`height:150${unit}`), unit).toBe("");
      expect(clean(`min-height:calc(1px + 100${unit})`), unit).toBe("");
    }
    expect(clean("width:50vw")).toBe("width:50vw;");
  });
});

describe("setsColour", () => {
  it.each(["color:#111", "background:#fff", "background-color:rgb(0,0,0)", "color:white"])("sees %s", (css) => {
    expect(setsColour(parsed(css))).toBe(true);
  });
  it.each(["", "color:inherit", "color:currentcolor", "background:none", "background:transparent", "background-color:inherit", "margin:0", "border:1px solid #ccc", "color:var(--x)"])(
    "does not count %j",
    (css) => {
      expect(setsColour(parsed(css))).toBe(false);
    }
  );
});

describe("cleanSheet", () => {
  function sheet(css: string, bodyAttrs = "", media = "") {
    const doc = new DOMParser().parseFromString(`<body ${bodyAttrs}>`, "text/html");
    const style = doc.createElement("style");
    style.textContent = css;
    if (media) style.media = media;
    return cleanSheet([style], "[m]", doc.body).css.trim();
  }
  const selectors = (selector: string, bodyAttrs = "") => sheet(`${selector}{width:1px}`, bodyAttrs).replace(/\{width:1px;\}$/, "");

  it.each([
    [".a", "[m] .a"],
    ["#a", "[m] #a"],
    ["*", "[m] *"],
    ["table.a td > p", "[m] table.a td>p"],
    [".a, .b .c", "[m] .a,[m] .b .c"],
    [".sm\\:w-full", "[m] .sm\\:w-full"],
    ['a[href="x"]', '[m] a[href="x"]'],
    ['[class*="col"]', '[m] [class*="col"]'],
    ["a:hover", "[m] a:hover"],
    ["td:nth-child(2n+1)", "[m] td:nth-child(2n+1)"],
    ["h1 + p", "[m] h1+p"],
    ["body", "[m]"],
    ["html", "[m]"],
    ["html, body", "[m],[m]"],
    ["html body", "[m]"],
    [":root", "[m]"],
    ["body.a .b", "[m].a .b"],
    ["body > table", "[m]>table"]
  ])("holds %s inside the message", (selector, expected) => {
    expect(selectors(selector)).toBe(expected);
  });

  it("means the body by its own class as well", () => {
    expect(selectors(".page", 'class="page"')).toBe("[m] .page,[m].page");
    expect(selectors("td.page", 'class="page"')).toBe("[m] td.page");
  });

  it.each([
    "body + div", "body ~ *", "html + *", "body ~ h2 > strong",
    ".a::before", "::selection", ":is(.a, .b)", ":has(.a)", ":not(.a)", ":host", ":scope", "[title='<']", "[title='\\22 ']", "[title='a, b']",
    ".a\\7b ", ".a\\,b", "a:hover-x", "& .a", ""
  ])("drops a rule for %j", (selector) => {
    expect(sheet(`${selector}{color:red}`)).toBe("");
  });

  it("drops the whole rule when one of its selectors is refused", () => {
    expect(sheet(".a, .b::after{color:red}")).toBe("");
  });

  it("puts every rule through the same allowlist", () => {
    expect(sheet(".a{position:fixed;inset:0;z-index:9;content:'x';animation:x 1s;height:100vh}")).toBe("");
    expect(sheet(".a{position:fixed;width:1px!important}")).toBe("[m] .a{width:1px !important;}");
    expect(sheet("@media (max-width:600px){.a{position:fixed;width:1px}}")).toBe("@media (max-width:600px){[m] .a{width:1px;}\n}".replace("max-width:6", "max-width: 6"));
  });

  it.each([
    "@import 'https://t.example/x.css';", "@import url(https://t.example/x.css) screen;",
    "@font-face{font-family:f;src:url(https://t.example/f)}", "@keyframes k{from{width:0}to{width:9px}}",
    "@supports (display:grid){.a{width:1px}}", "@layer x{.a{width:1px}}", "@container (width>1px){.a{width:1px}}",
    "@page{margin:0}", "@namespace url(https://t.example/n);", "@property --x{syntax:'*';inherits:false}",
    "@scope (.a){p{width:1px}}", "@unknown x{.a{width:1px}}", "@media (max-width:600px){@media (min-width:1px){.a{width:1px}}}",
    "@media (max-width:600px){@supports (display:grid){.a{width:1px}}}", "@media (max-width:600px){@font-face{font-family:f;src:url(https://t.example/f)}}"
  ])("leaves out %s", (rule) => {
    expect(sheet(rule)).toBe("");
    expect(sheet(`${rule} .z{width:2px}`)).toBe("[m] .z{width:2px;}");
  });

  it("does not write out a rule nested in another", () => {
    expect(sheet(".a{width:1px;.b{width:2px}}")).not.toContain("2px");
  });

  it.each([
    "screen", "print", "all", "only screen and (max-width: 600px)", "(max-width: 600px)", "screen and (min-width: 30em) and (max-width: 600px)",
    "screen and (max-device-width: 480px)", "screen, (max-width: 480px)", "(width <= 600px)"
  ])("keeps @media %s", (media) => {
    expect(sheet(`@media ${media}{.a{width:1px}}`)).toMatch(/^@media .*\{\[m\] \.a\{width:1px;\}\s*\}$/);
    expect(sheet(".a{width:1px}", "", media)).toMatch(/^@media .*\{\[m\] \.a\{width:1px;\}\s*\}$/);
  });

  it.each([
    "(prefers-color-scheme: dark)", "(max-height: 600px)", "(orientation: portrait)", "(aspect-ratio: 1/1)", "not screen",
    "screen and (max-width: 600px) and (min-height: 1px)", "screen, (min-height: 1px)", "(max-width: calc(1px + 1vh))"
  ])("leaves out @media %s", (media) => {
    expect(sheet(`@media ${media}{.a{width:1px}}`)).toBe("");
    expect(sheet(".a{width:1px}", "", media)).toBe("");
  });

  it("drops a rule that asks something of a root word before the last", () => {
    for (const selector of ["html.dark body", 'html[lang="en"] body .a', "html.dark > body", "html#x body.b"]) {
      expect(sheet(`${selector}{color:red}`)).toBe("");
    }
    for (const selector of ["html body", ":root body .a", "html body.b"]) expect(sheet(`${selector}{color:red}`)).toContain("red");
    expect(sheet("html.dark body,.a{color:red}")).toContain(".a");
  });

  // Counted, not timed: a copy of the rest at every word made this quadratic.
  it("reads a long run of root words in one pass", () => {
    const copies = vi.spyOn(Array.prototype, "slice");
    const css = sheet(`${"html ".repeat(5_000)}.a{width:1px}`);
    const count = copies.mock.calls.length;
    copies.mockRestore();
    expect(css).toContain(".a{");
    expect(count).toBeLessThan(500);
  });

  it("stops at a limit, and reads hostile text quickly", () => {
    expect(sheet(".a{width:1px}".repeat(5_000)).split("\n").length).toBe(2_000);
    const started = performance.now();
    for (const css of [`${".a ".repeat(60_000)}{width:1px}`, `${".a,".repeat(60_000)}.b{width:1px}`, `.${"a-".repeat(100_000)}{width:1px}`, "@media ".repeat(40_000), `[a="${" ".repeat(200_000)}{width:1px}`]) {
      sheet(css);
    }
    expect(performance.now() - started).toBeLessThan(5_000);
    expect(sheet(`.a{width:1px}/*${"x".repeat(300_000)}*/`)).toBe("");
  });

  // Counted, not timed: making the sheet is what costs, whatever is in it.
  it.each([
    ["empty", "", 1],
    ["blank", " \n", 1],
    ["comment", "/**/", 100],
    ["at-rule", "@x;", 100],
    ["one-rule", ".b{width:2px}", 100]
  ])("makes a bounded number of sheets for 50,000 %s blocks", (_name, css, most) => {
    const doc = new DOMParser().parseFromString(`<style>.a{width:1px}</style>${`<style>${css}</style>`.repeat(50_000)}<style>.z{width:3px}</style><body>`, "text/html");
    const made = vi.spyOn(CSSStyleSheet.prototype, "replaceSync");
    const out = cleanSheet(doc.querySelectorAll("style"), "[m]", doc.body).css;
    const count = made.mock.calls.length;
    made.mockRestore();
    expect(out).toContain("[m] .a{width:1px;}");
    // Blank blocks do not use up the limit, so the design after them still counts.
    expect(out.includes(".z{")).toBe(most === 1);
    expect(count).toBe(most === 1 ? 2 : most);
  });
});
