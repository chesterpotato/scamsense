/**
 * Minimal safe element builder for the extension pages (popup, warning, options).
 *
 * Elements are created with document.createElement and text is only ever inserted as
 * text nodes. Attribute names are restricted to a conservative pattern; event-handler
 * attributes, inline `style`, `srcdoc` and non-allow-listed URL schemes (javascript:,
 * data:, vbscript:, …) are rejected with a TypeError, so an untrusted string can never
 * turn into markup or script. Event listeners are attached by callers with
 * addEventListener.
 */

const TAG_PATTERN = /^[a-z][a-z0-9-]*$/;
const ATTRIBUTE_PATTERN = /^[a-z][a-z0-9-]*$/;
const FORBIDDEN_TAGS = new Set([
  'base', 'embed', 'frame', 'frameset', 'iframe', 'link', 'meta', 'object', 'script',
  'style', 'template',
]);
const FORBIDDEN_ATTRIBUTES = new Set(['style', 'srcdoc']);
const URL_ATTRIBUTES = new Set(['action', 'background', 'cite', 'formaction', 'href', 'ping', 'poster', 'src']);
const SAFE_URL_SCHEMES = new Set(['http:', 'https:', 'mailto:', 'tel:', 'blob:', 'chrome-extension:']);

/**
 * True when `value` is a relative URL or uses an allow-listed scheme. The WHATWG URL
 * parser strips tabs, newlines and leading control characters first, so obfuscated
 * forms such as "java\nscript:" are recognised and rejected.
 * @param {unknown} value
 * @returns {boolean}
 */
export function isSafeUrl(value) {
  if (typeof value !== 'string') return false;
  try {
    return SAFE_URL_SCHEMES.has(new URL(value, 'https://relative.invalid/').protocol);
  } catch {
    return false;
  }
}

function setAttribute(element, name, value) {
  if (value === null || value === undefined || value === false) return;
  const key = String(name).toLowerCase();
  if (!ATTRIBUTE_PATTERN.test(key)) throw new TypeError(`h(): invalid attribute name: ${name}`);
  if (key.startsWith('on')) throw new TypeError(`h(): event handler attributes are not allowed: ${name}`);
  if (FORBIDDEN_ATTRIBUTES.has(key)) throw new TypeError(`h(): attribute not allowed: ${name}`);
  const text = value === true ? '' : String(value);
  if (URL_ATTRIBUTES.has(key) && !isSafeUrl(text)) throw new TypeError(`h(): unsafe URL in ${name}`);
  element.setAttribute(key, text);
}

/**
 * Appends children to `parent`: strings and numbers become text nodes, DOM nodes are
 * appended, arrays are flattened, and null / undefined / booleans are skipped.
 * @param {Node} parent
 * @param {...unknown} children
 * @returns {Node} parent
 */
export function append(parent, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || typeof child === 'boolean') continue;
    if (typeof child === 'string' || typeof child === 'number') {
      parent.appendChild(parent.ownerDocument.createTextNode(String(child)));
    } else if (typeof child === 'object' && typeof child.nodeType === 'number') {
      parent.appendChild(child);
    } else {
      throw new TypeError('h(): unsupported child');
    }
  }
  return parent;
}

/**
 * Creates an element: `h('a', { href: url, class: 'link' }, '文字', otherNode)`.
 * @param {string} tag lower-case tag name (script, iframe, style, … are refused)
 * @param {Record<string, unknown> | null} [attrs] attributes; `true` sets an empty
 *   boolean attribute, `false` / null / undefined omit it
 * @param {...unknown} children see append()
 * @returns {HTMLElement}
 */
export function h(tag, attrs = null, ...children) {
  if (typeof tag !== 'string' || !TAG_PATTERN.test(tag) || FORBIDDEN_TAGS.has(tag)) {
    throw new TypeError(`h(): tag not allowed: ${String(tag)}`);
  }
  const element = document.createElement(tag);
  if (attrs !== null && attrs !== undefined) {
    if (typeof attrs !== 'object' || Array.isArray(attrs)) {
      throw new TypeError('h(): attrs must be an object or null');
    }
    for (const [name, value] of Object.entries(attrs)) setAttribute(element, name, value);
  }
  return append(element, children);
}

/**
 * Removes every child of `element`.
 * @param {Element} element
 */
export function clear(element) {
  element.replaceChildren();
}
