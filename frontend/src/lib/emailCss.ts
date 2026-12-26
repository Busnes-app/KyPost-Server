// The CSS a sender may keep in the framed read view and in print (emailHtml.ts
// processFramedEmailHtml). Everywhere else a sender's CSS is dropped whole.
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
