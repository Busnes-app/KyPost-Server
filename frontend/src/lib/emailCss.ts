// The CSS a sender may keep in the framed read view and in print (emailHtml.ts
// processFramedEmailHtml). Everywhere else a sender's CSS is dropped whole.
// cleanStyle handles one declaration block; cleanSheet handles <style>, and
// puts every rule's block through cleanStyle.
//
// An allowlist over what the browser's own CSS parser understood, written out
// again from the parsed result. Never match on the raw attribute text: escapes,
// comments and broken declarations are read differently by a regex and by the
// parser, and only the parser's reading counts.
//
// Not here on purpose: position, z-index, transform, animation, transition,
// filter, content, cursor, custom properties, unicode-bidi (it can reverse what
// an address says) and every property whose value is an image. The shorthands
// that can carry one are absent; their longhands are asked for one by one.
const sides = ["top", "right", "bottom", "left"];
const allowedProperties = [
  // text
  "color", "font-family", "font-size", "font-style", "font-weight", "font-stretch", "font-width",
  "font-variant-caps", "line-height", "letter-spacing", "word-spacing", "text-align", "text-indent",
  "text-transform", "text-decoration-line", "text-decoration-style", "text-decoration-color",
  "text-decoration-thickness", "vertical-align", "direction", "white-space", "white-space-collapse",
  "text-wrap-mode", "word-break", "overflow-wrap", "hyphens", "list-style-type", "list-style-position",
  // colour and box
  "background-color", "opacity", "visibility", "display", "box-sizing", "overflow-x", "overflow-y",
  "float", "clear", "width", "min-width", "max-width", "height", "min-height", "max-height",
  ...sides.flatMap((side) => [
    `margin-${side}`, `padding-${side}`, `border-${side}-width`, `border-${side}-style`, `border-${side}-color`
  ]),
  "border-top-left-radius", "border-top-right-radius", "border-bottom-right-radius", "border-bottom-left-radius",
  // tables and rows of boxes
  "border-collapse", "border-spacing", "table-layout", "caption-side", "empty-cells",
  "flex-direction", "flex-wrap", "flex-grow", "flex-shrink", "flex-basis", "justify-content",
  "align-items", "align-self", "align-content", "row-gap", "column-gap"
];

// Colours and arithmetic. Any other function is refused, known or not: url(),
// image-set(), var(), attr(), env(), and whatever CSS gains next.
const allowedFunctions = new Set(["rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch", "calc", "min", "max", "clamp"]);

// Characters no serialized value of ours needs. A backslash would be an escape
// this check and the frame's parser could read differently.
const forbiddenInValue = /[\\{}<>;@]|\/\*/;

// Units that follow the frame's height, which follows the content: a box sized
// in them grows the frame that sizes it (EmailBodyFrame's MAX_FRAME_HEIGHT).
const frameHeightUnit = /\d(?:[sld]?v(?:h|b|i|min|max)|cq[a-z]+)/i;

function isAllowedValue(value: string): boolean {
  if (!value || forbiddenInValue.test(value) || frameHeightUnit.test(value)) return false;
  return Array.from(value.matchAll(/([\w-]*)\(/g)).every(([, name]) => !name || allowedFunctions.has(name.toLowerCase()));
}

/** The allowed part of a parsed style, as text for a style attribute. */
export function cleanStyle(style: CSSStyleDeclaration): string {
  let out = "";
  if (!style.length) return out;
  // Asks for the allowed names instead of listing what is there: engines list
  // some of them under names of their own (Chrome's -webkit-border-*-spacing).
  for (const name of allowedProperties) {
    const value = style.getPropertyValue(name);
    if (!isAllowedValue(value)) continue;
    out += `${name}:${value}${style.getPropertyPriority(name) ? " !important" : ""};`;
  }
  return out;
}

const noInk = /^(inherit|unset|currentcolor)$/i;
const noPaper = /^(inherit|unset|initial|revert|revert-layer|transparent|none|rgba\(0, 0, 0, 0\))$/i;

/** A parsed style's background colour if nothing shows through it, else "". */
export function solidGround(style: CSSStyleDeclaration): string {
  const paper = style.getPropertyValue("background-color");
  return /^(rgb\(\d+, \d+, \d+\)|[a-z]+)$/i.test(paper) && !noPaper.test(paper) && !noInk.test(paper) ? paper : "";
}

/** Whether a parsed style picks a text or background colour of its own. */
export function setsColour(style: CSSStyleDeclaration): boolean {
  const ink = style.getPropertyValue("color");
  const paper = style.getPropertyValue("background-color");
  return (isAllowedValue(ink) && !noInk.test(ink)) || (isAllowedValue(paper) && !noPaper.test(paper));
}

/** The attribute on the element that stands in for the message's <body>. */
export const SCOPE = "data-mail";

// What one selector may be made of, read left to right from the browser's own
// serialized text. Anything else drops the whole rule: strings with odd
// characters, functions such as :is() and :has(), pseudo-elements.
const name = String.raw`(?:[\w-]|[^\x00-\x7f]|\\[:./%!+])+`;
const selectorToken = new RegExp(
  String.raw`(?<comma>\s*,\s*)|(?<join>\s*[>+~]\s*|\s+)|(?<type>\*|[a-z][\w-]*)|(?<part>[.#]${name}|\[[\w-]+(?:[~|^$*]?="[\w \-:;#%./]*"(?: i)?)?\]|:(?:link|visited|hover|active|focus|root|first-child|last-child|only-child|first-of-type|last-of-type|nth-(?:last-)?(?:child|of-type)\([\dn+\- a-z]{1,20}\))(?![\w(-]))`,
  "iuy"
);

type Compound = { join: string; type: string; rest: string };

/** A selector list as compounds, or null when any of it is not allowed. */
function readSelectors(text: string): Compound[][] | null {
  const list: Compound[][] = [[{ join: "", type: "", rest: "" }]];
  selectorToken.lastIndex = 0;
  while (selectorToken.lastIndex < text.length) {
    const found = selectorToken.exec(text)?.groups;
    if (!found) return null;
    const selector = list[list.length - 1];
    const last = selector[selector.length - 1];
    const empty = !last.type && !last.rest;
    if (found.comma || found.join) {
      if (empty) return null;
      if (found.comma) list.push([{ join: "", type: "", rest: "" }]);
      else selector.push({ join: found.join.trim() || " ", type: "", rest: "" });
    } else if (found.type) {
      if (!empty) return null;
      last.type = found.type;
    } else {
      last.rest += found.part;
    }
  }
  const end = list[list.length - 1];
  return end[end.length - 1].type || end[end.length - 1].rest ? list : null;
}

const isRoot = ({ type, rest }: Compound) => /^(html|body)$/i.test(type) || (!type && rest === ":root");

/**
 * One selector, held inside the message. The element carrying `scope` plays both
 * <html> and <body>. `onBody` says whether the last word is that element itself.
 */
function scoped(selector: Compound[], scope: string, body: Element): { text: string; onBody: boolean }[] {
  let roots = 0;
  while (roots < selector.length && isRoot(selector[roots]) && (!roots || /[ >]/.test(selector[roots].join))) roots++;
  // Only the last root word stands for the message. A condition on one before it, as in
  // `html.dark body`, is about a page that is not there, so the rule never applies.
  if (selector.slice(0, Math.max(roots - 1, 0)).some(({ rest }) => rest && rest !== ":root")) return [];
  const root = roots ? selector[roots - 1].rest.replace(/^:root$/, "") : "";
  const rest = selector.slice(roots);
  const text = (compounds: Compound[]) => compounds.map(({ join, type, rest: more }) => join + type + more).join("");
  // Never a sibling of the message: in print the next one is KyPost's own heading.
  if (roots) return rest.length && !/[ >]/.test(rest[0].join) ? [] : [{ text: scope + root + text(rest), onBody: !rest.length }];
  const out = [{ text: `${scope} ${text(rest)}`, onBody: false }];
  // The body can also be meant by its class or id alone.
  const [first, second] = rest;
  if (!first.type && (body.hasAttribute("class") || body.id) && (!second || /[ >]/.test(second.join))) {
    out.push({ text: scope + text(rest), onBody: !second });
  }
  return out;
}

// Widths only. Heights and orientation follow the frame's own height, which
// follows the content; a colour scheme would be the device's, not the paper's.
const widthFeature = String.raw`\((?:(?:min|max)-(?:device-)?width: ?|width ?[<>]=? ?)\d{1,5}(?:\.\d{1,4})?(?:px|em|rem)\)`;
const mediaQuery = new RegExp(`^(?:(?:only )?(?:all|screen|print)|${widthFeature})(?: and ${widthFeature})*$`, "i");

function isAllowedMedia(media: string): boolean {
  return media.split(",").every((query) => mediaQuery.test(query.trim()));
}

export type Sheet = { css: string; ownColours: boolean; ground: string };

// Enough for any newsletter; more would only be there to keep the reader busy.
const MAX_SHEET_LENGTH = 300_000;
const MAX_RULES = 2_000;
const MAX_BLOCKS = 100;

/**
 * The allowed part of a message's <style> elements, written out again from what
 * the browser's CSS parser understood, with every rule held under `scope`.
 *
 * Style rules, and @media around them. @import, @font-face and every other
 * at-rule are left out, as is anything nested deeper. `body` is the sender's own.
 */
export function cleanSheet(styles: Iterable<HTMLStyleElement>, scope: string, body: HTMLElement): Sheet {
  const out: Sheet = { css: "", ownColours: false, ground: "" };
  let blocks = 0;
  let length = 0;
  let rules = 0;
  const write = (rule: CSSRule, media: boolean): string => {
    if (!(rule instanceof CSSStyleRule) || ++rules > MAX_RULES) return "";
    const block = cleanStyle(rule.style);
    const targets = block && readSelectors(rule.selectorText)?.flatMap((selector) => scoped(selector, scope, body));
    if (!targets || !targets.length) return "";
    if (setsColour(rule.style)) out.ownColours = true;
    // The page around the message takes the colour of its body, at any width.
    if (!media && targets.some(({ text, onBody }) => onBody && matchesBody(body, text.slice(scope.length)))) {
      out.ground = solidGround(rule.style) || out.ground;
    }
    return `${targets.map(({ text }) => text).join(",")}{${block}}\n`;
  };
  for (const style of styles) {
    const text = style.textContent ?? "";
    // Before a sheet is made: an empty one costs as much as a full one.
    if (!text.trim()) continue;
    length += text.length;
    if (++blocks > MAX_BLOCKS || length > MAX_SHEET_LENGTH || rules >= MAX_RULES) break;
    if (style.media && !isAllowedMedia(style.media)) continue;
    // Belongs to no document, so nothing in it is ever fetched, and it ignores @import.
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(text);
    let css = "";
    for (const rule of Array.from(sheet.cssRules)) {
      if (rule instanceof CSSMediaRule) {
        if (style.media || !isAllowedMedia(rule.media.mediaText)) continue;
        const inner = Array.from(rule.cssRules, (one) => write(one, true)).join("");
        if (inner) css += `@media ${rule.media.mediaText}{${inner}}\n`;
      } else {
        css += write(rule, Boolean(style.media));
      }
    }
    out.css += style.media && css ? `@media ${style.media}{${css}}\n` : css;
  }
  return out;
}

function matchesBody(body: HTMLElement, rest: string): boolean {
  return !rest || body.matches(rest);
}
