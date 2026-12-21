/*
 * ScamSense page-signal collector (design spec §2.4).
 *
 * Classic script: defines globalThis.ScamSenseCollector = { collectPageSignals } and
 * has no other side effect, so it can run as a content script, be injected by Puppeteer
 * and be loaded in Node with jsdom. It only extracts facts; every judgement happens in
 * the core engine.
 *
 * Hostile pages are expected:
 * - every string is truncated and every list capped, and the amount of DOM scanned is
 *   bounded, so a huge or adversarial page cannot blow up time, memory or messages;
 * - each section runs in its own try/catch and returns partial data instead of throwing;
 * - DOM properties are read through the prototype getters of the content script's own
 *   realm, so DOM clobbering (<img name="querySelectorAll">, <input name="action">,
 *   <form name="title">) cannot redirect or crash the extraction;
 * - text is extracted with a TreeWalker (no innerText, which jsdom lacks and which
 *   forces layout), skipping script/style/noscript/template/svg and hidden subtrees.
 */
(() => {
  'use strict';

  const LIMITS = Object.freeze({
    url: 2048,
    title: 300,
    meta: 300,
    heading: 150,
    headings: 20,
    logo: 150,
    logos: 10,
    text: 20000,
    forms: 50,
    inputs: 200,
    field: 100,
    label: 80,
    inputMode: 20,
    type: 30,
    linkHosts: 30,
    imageHosts: 20,
    scriptHosts: 20,
    styleHosts: 10,
    iframeHosts: 10,
    favicons: 5,
  });

  // Work budgets: how much of a huge page is looked at, at most.
  const BUDGET = Object.freeze({
    textNodes: 150000,
    snippetNodes: 2000,
    controls: 5000,
    links: 5000,
    images: 2000,
    resources: 2000,
    labels: 2000,
    distinctHosts: 2000,
    attributeScan: 2048,
  });

  const SKIPPED_SUBTREES = new Set(['script', 'style', 'noscript', 'template', 'svg', 'head', 'iframe', 'object']);
  // Text in these elements flows inline; any other element boundary separates words.
  const INLINE_TAGS = new Set([
    'a', 'abbr', 'b', 'bdi', 'bdo', 'big', 'cite', 'code', 'data', 'del', 'dfn', 'em', 'font', 'i',
    'ins', 'kbd', 'mark', 'nobr', 'q', 's', 'samp', 'small', 'span', 'strong', 'sub', 'sup', 'time',
    'tt', 'u', 'var',
  ]);
  const BREAK_TAGS = new Set(['br', 'hr', 'img', 'input', 'select', 'textarea', 'button']);
  const CONTROL_TAGS = new Set(['input', 'select', 'textarea', 'button']);
  // Option lists and typed values are not label text.
  const LABEL_SKIPPED_SUBTREES = new Set(['select', 'textarea', 'datalist']);
  const HIDDEN_STYLE = /(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)/i;
  const SHOW_ELEMENT_AND_TEXT = 0x1 | 0x4;
  const FILTER_ACCEPT = 1;
  const FILTER_REJECT = 2;
  const FILTER_SKIP = 3;
  const ELEMENT_NODE = 1;
  const TEXT_NODE = 3;
  // Thrown from the NodeFilter to abort a TreeWalker early.
  const BUDGET_EXCEEDED = Object.freeze({ reason: 'node budget exceeded' });
  const OTHER_CONTROL = Object.freeze({ reason: 'text belongs to another control' });

  function emptySignals() {
    return {
      v: 1,
      url: '',
      title: '',
      meta: { ogSiteName: '', ogTitle: '', applicationName: '', description: '', refresh: null },
      headings: [],
      logos: [],
      text: '',
      forms: [],
      inputs: [],
      links: { total: 0, nullCount: 0, hosts: {}, contact: { line: 0, telegram: 0, whatsapp: 0 }, apk: 0 },
      resources: { favicons: [], imageHosts: {}, scriptHosts: {}, styleHosts: {} },
      iframes: { count: 0, hosts: {} },
      stats: { textLength: 0, collectMs: 0, truncated: false },
    };
  }

  /** Cuts `text` to `max` UTF-16 units without leaving half of a surrogate pair. */
  function truncate(text, max) {
    if (text.length <= max) return text;
    const code = text.charCodeAt(max - 1);
    return text.slice(0, code >= 0xd800 && code <= 0xdbff ? max - 1 : max);
  }

  /** Collapses whitespace, trims and truncates; reports truncation through `state`. */
  function clean(value, max, state) {
    if (typeof value !== 'string' || value === '') return '';
    // Bound the regex work for multi-megabyte attribute values before collapsing.
    const head = value.length > max * 4 + 64 ? value.slice(0, max * 4 + 64) : value;
    const text = head.replace(/\s+/g, ' ').trim();
    if (text.length > max || head.length < value.length) state.truncated = true;
    return truncate(text, max);
  }

  /** Accessors bound to the prototypes of `win`, immune to DOM clobbering. */
  function createDom(doc, win) {
    const getter = (proto, name) => {
      const descriptor = Object.getOwnPropertyDescriptor(proto, name);
      if (!descriptor || typeof descriptor.get !== 'function') throw new TypeError(`missing getter ${name}`);
      return descriptor.get;
    };
    const ElementProto = win.Element.prototype;
    const DocumentProto = win.Document.prototype;
    const NodeProto = win.Node.prototype;
    const nodeType = getter(NodeProto, 'nodeType');
    const parentNode = getter(NodeProto, 'parentNode');
    const localName = getter(ElementProto, 'localName');
    const previousElement = getter(ElementProto, 'previousElementSibling');
    const baseURI = getter(NodeProto, 'baseURI');
    const documentTitle = getter(DocumentProto, 'title');
    const body = getter(DocumentProto, 'body');
    const documentElement = getter(DocumentProto, 'documentElement');
    const characterData = getter(win.CharacterData.prototype, 'data');
    const { getAttribute, hasAttribute, closest } = ElementProto;
    const elementQsa = ElementProto.querySelectorAll;
    const documentQsa = DocumentProto.querySelectorAll;
    const { createTreeWalker, getElementById } = DocumentProto;
    const computedStyle = typeof win.getComputedStyle === 'function' ? win.getComputedStyle : null;

    return {
      doc,
      style: (element) => {
        try { return computedStyle ? computedStyle.call(win, element) : null; } catch { return null; }
      },
      nodeType: (node) => nodeType.call(node),
      parent: (node) => parentNode.call(node),
      previous: (element) => previousElement.call(element),
      tag: (element) => localName.call(element),
      attr: (element, name) => {
        const value = getAttribute.call(element, name);
        return value === null ? '' : value;
      },
      hasAttr: (element, name) => hasAttribute.call(element, name),
      closest: (element, selector) => closest.call(element, selector),
      qsa: (root, selector) => (root === doc ? documentQsa.call(doc, selector) : elementQsa.call(root, selector)),
      byId: (id) => getElementById.call(doc, id),
      title: () => documentTitle.call(doc),
      body: () => body.call(doc),
      root: () => documentElement.call(doc),
      base: () => baseURI.call(doc),
      data: (textNode) => characterData.call(textNode),
      walker: (root, filter) => createTreeWalker.call(doc, root, SHOW_ELEMENT_AND_TEXT, filter),
    };
  }

  function isHiddenElement(dom, element) {
    const style = dom.attr(element, 'style');
    if (!dom.hasAttr(element, 'hidden') && !(style !== '' && HIDDEN_STYLE.test(style))) return false;
    // The attribute heuristic can be overridden by page CSS ([hidden]{display:block}):
    // with real layout, trust the computed style instead (only checked for flagged
    // elements, so text extraction stays cheap).
    if (dom.layout === undefined) dom.layout = hasLayout(dom);
    if (!dom.layout) return true;
    const computed = dom.style(element);
    if (!computed) return true;
    return computed.display === 'none' || computed.visibility === 'hidden';
  }

  function blockContainer(dom, textNode) {
    let node = dom.parent(textNode);
    for (let steps = 0; node && steps < 8; steps++) {
      if (dom.nodeType(node) !== ELEMENT_NODE || !INLINE_TAGS.has(dom.tag(node))) return node;
      node = dom.parent(node);
    }
    return node;
  }

  /**
   * Visible-ish text below `root`: words in different blocks are separated by a space,
   * inline markup does not split words. Stops at `max` characters or after visiting
   * `options.budget` nodes.
   * Label mode (`options.label`) ignores option lists; with `options.ownControl` set it
   * returns null as soon as it meets any other form control, because text next to
   * another field is that field's label.
   * @returns {string | null}
   */
  function extractText(dom, root, max, state, { budget = BUDGET.snippetNodes, label = false, ownControl = null } = {}) {
    let pendingSpace = false;
    let visited = 0;
    let otherControl = false;
    const walker = dom.walker(root, (node) => {
      visited += 1;
      if (visited > budget) throw BUDGET_EXCEEDED;
      if (dom.nodeType(node) === TEXT_NODE) return FILTER_ACCEPT;
      const tag = dom.tag(node);
      if (ownControl && node !== ownControl && CONTROL_TAGS.has(tag)) throw OTHER_CONTROL;
      if (SKIPPED_SUBTREES.has(tag) || isHiddenElement(dom, node)) return FILTER_REJECT;
      if (label && LABEL_SKIPPED_SUBTREES.has(tag)) return FILTER_REJECT;
      if (BREAK_TAGS.has(tag)) pendingSpace = true;
      return FILTER_SKIP;
    });
    const parts = [];
    let length = 0;
    let lastBlock = null;
    const next = () => {
      try {
        return walker.nextNode();
      } catch (error) {
        if (error === OTHER_CONTROL) {
          otherControl = true;
          return null;
        }
        if (error !== BUDGET_EXCEEDED) throw error;
        state.truncated = true;
        return null;
      }
    };
    for (let node = next(); node; node = next()) {
      const raw = dom.data(node);
      const block = blockContainer(dom, node);
      if (block !== lastBlock) pendingSpace = true;
      lastBlock = block;
      const text = raw.length > max ? raw.slice(0, max * 2) : raw;
      const collapsed = text.replace(/\s+/g, ' ');
      if (collapsed === '' || collapsed === ' ') {
        if (collapsed === ' ') pendingSpace = true;
        continue;
      }
      if (collapsed[0] === ' ') pendingSpace = true;
      const word = collapsed.trim();
      if (pendingSpace && length > 0) {
        parts.push(' ');
        length += 1;
      }
      parts.push(word);
      length += word.length;
      pendingSpace = collapsed[collapsed.length - 1] === ' ';
      if (length >= max) {
        if (length > max || next()) state.truncated = true;
        break;
      }
    }
    return otherControl ? null : truncate(parts.join(''), max);
  }

  /**
   * Resolves `href` against the page base; returns the URL only for http(s). Very long
   * values are cut before parsing: scheme and host come first, so padding a URL cannot
   * hide where it points.
   */
  function httpUrl(dom, href) {
    const value = href.trim();
    if (value === '' || /^data:/i.test(value)) return null;
    try {
      const url = new URL(value.length > 4096 ? value.slice(0, 4096) : value, dom.base());
      return url.protocol === 'http:' || url.protocol === 'https:' ? url : null;
    } catch {
      return null;
    }
  }

  function countHost(counts, host) {
    if (!host || host.length > 253) return;
    if (counts.has(host)) counts.set(host, counts.get(host) + 1);
    else if (counts.size < BUDGET.distinctHosts) counts.set(host, 1);
  }

  function topHosts(counts, max, state) {
    if (counts.size > max) state.truncated = true;
    const sorted = [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return Object.fromEntries(sorted.slice(0, max));
  }

  function relTokens(dom, element) {
    return dom.attr(element, 'rel').toLowerCase().split(/\s+/);
  }

  function metaContent(dom, selector, state) {
    const element = dom.qsa(dom.doc, selector)[0];
    return element ? clean(dom.attr(element, 'content'), LIMITS.meta, state) : '';
  }

  function collectMeta(dom, signals, state) {
    signals.meta.ogSiteName = metaContent(dom, 'meta[property="og:site_name"], meta[name="og:site_name"]', state);
    signals.meta.ogTitle = metaContent(dom, 'meta[property="og:title"], meta[name="og:title"]', state);
    signals.meta.applicationName = metaContent(dom, 'meta[name="application-name"]', state);
    signals.meta.description = metaContent(dom, 'meta[name="description"]', state);
    for (const element of dom.qsa(dom.doc, 'meta[http-equiv]')) {
      if (dom.attr(element, 'http-equiv').trim().toLowerCase() === 'refresh') {
        signals.meta.refresh = clean(dom.attr(element, 'content'), LIMITS.meta, state);
        break;
      }
    }
  }

  function collectHeadings(dom, signals, state) {
    const headings = dom.qsa(dom.doc, 'h1, h2');
    if (headings.length > LIMITS.headings) state.truncated = true;
    for (let i = 0; i < headings.length && signals.headings.length < LIMITS.headings; i++) {
      const text = extractText(dom, headings[i], LIMITS.heading, state);
      if (text) signals.headings.push(text);
    }
  }

  function fileName(src) {
    const path = src.split(/[?#]/, 1)[0];
    const name = path.slice(path.lastIndexOf('/') + 1);
    try {
      return decodeURIComponent(name);
    } catch {
      return name;
    }
  }

  function collectLogos(dom, signals, state) {
    const images = dom.qsa(dom.doc, 'img');
    const seen = new Set();
    const limit = Math.min(images.length, BUDGET.images);
    for (let i = 0; i < limit && signals.logos.length < LIMITS.logos; i++) {
      const image = images[i];
      const alt = dom.attr(image, 'alt');
      const src = dom.attr(image, 'src').slice(0, BUDGET.attributeScan);
      const haystack = [alt, src, dom.attr(image, 'class'), dom.attr(image, 'id')]
        .map((value) => value.slice(0, BUDGET.attributeScan).toLowerCase())
        .join(' ');
      if (!haystack.includes('logo') && !haystack.includes('標誌')) continue;
      const source = /^data:/i.test(src.trim()) ? '' : fileName(src);
      const value = clean(alt || dom.attr(image, 'title') || source, LIMITS.logo, state);
      if (value && !seen.has(value)) {
        seen.add(value);
        signals.logos.push(value);
      }
    }
  }

  function labelIndex(dom, state) {
    const index = new Map();
    const labels = dom.qsa(dom.doc, 'label[for]');
    const limit = Math.min(labels.length, BUDGET.labels);
    for (let i = 0; i < limit; i++) {
      const id = dom.attr(labels[i], 'for');
      if (id && !index.has(id)) index.set(id, labels[i]);
    }
    return { index, text: (element) => extractText(dom, element, LIMITS.label, state, { label: true }) };
  }

  /** Text just before the control, or of a parent that wraps only this control. */
  function nearbyText(dom, control, state) {
    const options = { label: true, ownControl: control };
    let node = dom.previous(control);
    for (let steps = 0; node && steps < 3 && !CONTROL_TAGS.has(dom.tag(node)); steps++) {
      const text = extractText(dom, node, LIMITS.label, state, options);
      if (text === null) return '';
      if (text) return text;
      node = dom.previous(node);
    }
    const parent = dom.parent(control);
    if (!parent || dom.nodeType(parent) !== ELEMENT_NODE) return '';
    return extractText(dom, parent, LIMITS.label, state, options) ?? '';
  }

  function controlLabel(dom, control, labels, state) {
    const id = dom.attr(control, 'id');
    if (id && labels.index.has(id)) {
      const text = labels.text(labels.index.get(id));
      if (text) return text;
    }
    const wrapping = dom.closest(control, 'label');
    if (wrapping) {
      const text = labels.text(wrapping);
      if (text) return text;
    }
    const labelledBy = dom.attr(control, 'aria-labelledby').trim().split(/\s+/)[0];
    const referenced = labelledBy ? dom.byId(labelledBy) : null;
    if (referenced) {
      const text = labels.text(referenced);
      if (text) return text;
    }
    return nearbyText(dom, control, state);
  }

  function hasLayout(dom) {
    const root = dom.root();
    if (!root || typeof root.getBoundingClientRect !== 'function') return false;
    const rect = root.getBoundingClientRect();
    return rect.width > 0 || rect.height > 0;
  }

  function isVisible(dom, control, type, layout) {
    if (type === 'hidden') return false;
    let node = control;
    for (let depth = 0; node && depth < 12 && dom.nodeType(node) === ELEMENT_NODE; depth++) {
      if (isHiddenElement(dom, node)) return false;
      node = dom.parent(node);
    }
    if (!layout) return true;
    if (typeof control.checkVisibility === 'function'
      && !control.checkVisibility({ visibilityProperty: true, checkVisibilityCSS: true })) {
      return false;
    }
    const rect = control.getBoundingClientRect();
    return rect.width >= 2 && rect.height >= 2;
  }

  function describeControl(dom, control, formIndex, labels, layout, state) {
    const tag = dom.tag(control);
    const declaredType = typeof control.type === 'string' ? control.type : dom.attr(control, 'type') || 'text';
    const type = clean(declaredType.toLowerCase(), LIMITS.type, state);
    const maxLength = Number.parseInt(dom.attr(control, 'maxlength'), 10);
    return {
      form: formIndex,
      tag,
      type,
      name: clean(dom.attr(control, 'name'), LIMITS.field, state),
      id: clean(dom.attr(control, 'id'), LIMITS.field, state),
      placeholder: clean(dom.attr(control, 'placeholder'), LIMITS.field, state),
      autocomplete: clean(dom.attr(control, 'autocomplete'), LIMITS.field, state).toLowerCase(),
      ariaLabel: clean(dom.attr(control, 'aria-label'), LIMITS.field, state),
      label: type === 'hidden' ? '' : controlLabel(dom, control, labels, state),
      maxLength: Number.isSafeInteger(maxLength) && maxLength >= 0 ? maxLength : null,
      inputMode: clean(dom.attr(control, 'inputmode'), LIMITS.inputMode, state).toLowerCase(),
      visible: isVisible(dom, control, type, layout),
    };
  }

  function collectForms(dom, signals, state) {
    const forms = dom.qsa(dom.doc, 'form');
    if (forms.length > LIMITS.forms) state.truncated = true;
    const formIndex = new Map();
    for (let i = 0; i < forms.length && i < LIMITS.forms; i++) {
      const action = httpUrl(dom, dom.attr(forms[i], 'action'));
      formIndex.set(forms[i], i);
      signals.forms.push({
        action: action ? truncate(action.href, LIMITS.url) : '',
        method: dom.attr(forms[i], 'method').trim().toLowerCase() === 'post' ? 'post' : 'get',
        inputCount: 0,
      });
    }
    const controls = dom.qsa(dom.doc, 'input, select, textarea');
    if (controls.length > LIMITS.inputs) state.truncated = true;
    const labels = labelIndex(dom, state);
    const layout = hasLayout(dom);
    const limit = Math.min(controls.length, BUDGET.controls);
    for (let i = 0; i < limit; i++) {
      const control = controls[i];
      const owner = control.form;
      const index = owner && formIndex.has(owner) ? formIndex.get(owner) : -1;
      if (index >= 0) signals.forms[index].inputCount += 1;
      if (signals.inputs.length < LIMITS.inputs) {
        try {
          signals.inputs.push(describeControl(dom, control, index, labels, layout, state));
        } catch {
          state.truncated = true;
        }
      } else {
        // EXT-16: hidden inputs must not crowd out real password / card / OTP fields.
        const rawType = (typeof control.type === 'string' ? control.type : dom.attr(control, 'type') || 'text').trim().toLowerCase();
        if (rawType !== 'hidden') {
          const hiddenIndex = signals.inputs.findIndex((entry) => entry.type === 'hidden');
          if (hiddenIndex >= 0) {
            try {
              const described = describeControl(dom, control, index, labels, layout, state);
              if (described.type !== 'hidden') {
                signals.inputs.splice(hiddenIndex, 1);
                signals.inputs.push(described);
              }
            } catch {
              state.truncated = true;
            }
          }
        }
      }
    }
  }

  function isLineHost(host) {
    return host === 'line.me' || host.endsWith('.line.me') || host === 'lin.ee';
  }

  function isTelegramHost(host) {
    return host === 't.me' || host === 'telegram.me' || host.endsWith('.telegram.me');
  }

  function isWhatsAppHost(host) {
    return host === 'wa.me' || host === 'api.whatsapp.com' || host === 'chat.whatsapp.com';
  }

  function collectLinks(dom, signals, state) {
    const anchors = dom.qsa(dom.doc, 'a[href], area[href]');
    const limit = Math.min(anchors.length, BUDGET.links);
    if (anchors.length > limit) state.truncated = true;
    const links = signals.links;
    const hosts = new Map();
    links.total = limit;
    for (let i = 0; i < limit; i++) {
      const href = dom.attr(anchors[i], 'href').trim();
      if (href === '' || href === '#' || /^javascript:/i.test(href)) {
        links.nullCount += 1;
        continue;
      }
      if (/^line:/i.test(href)) {
        links.contact.line += 1;
        continue;
      }
      const url = httpUrl(dom, href);
      if (!url) continue;
      const host = url.hostname;
      countHost(hosts, host);
      if (isLineHost(host)) links.contact.line += 1;
      else if (isTelegramHost(host)) links.contact.telegram += 1;
      else if (isWhatsAppHost(host)) links.contact.whatsapp += 1;
      if (url.pathname.toLowerCase().endsWith('.apk')) links.apk += 1;
    }
    links.hosts = topHosts(hosts, LIMITS.linkHosts, state);
  }

  function hostsOf(dom, selector, attribute, accept, max, state) {
    const elements = dom.qsa(dom.doc, selector);
    const limit = Math.min(elements.length, BUDGET.resources);
    const hosts = new Map();
    for (let i = 0; i < limit; i++) {
      if (accept && !accept(elements[i])) continue;
      const url = httpUrl(dom, dom.attr(elements[i], attribute));
      if (url) countHost(hosts, url.hostname);
    }
    return topHosts(hosts, max, state);
  }

  function collectResources(dom, signals, state) {
    const resources = signals.resources;
    for (const link of dom.qsa(dom.doc, 'link[rel][href]')) {
      if (resources.favicons.length >= LIMITS.favicons) break;
      if (!relTokens(dom, link).includes('icon')) continue;
      const url = httpUrl(dom, dom.attr(link, 'href'));
      if (url) resources.favicons.push(truncate(url.href, LIMITS.url));
    }
    resources.imageHosts = hostsOf(dom, 'img[src]', 'src', null, LIMITS.imageHosts, state);
    resources.scriptHosts = hostsOf(dom, 'script[src]', 'src', null, LIMITS.scriptHosts, state);
    resources.styleHosts = hostsOf(dom, 'link[rel][href]', 'href', (link) => relTokens(dom, link).includes('stylesheet'), LIMITS.styleHosts, state);
  }

  function collectIframes(dom, signals, state) {
    signals.iframes.count = dom.qsa(dom.doc, 'iframe, frame').length;
    signals.iframes.hosts = hostsOf(dom, 'iframe[src], frame[src]', 'src', null, LIMITS.iframeHosts, state);
  }

  function clockFor(win, options) {
    if (options && typeof options.now === 'function') return options.now;
    const perf = win && win.performance;
    return perf && typeof perf.now === 'function' ? () => perf.now() : () => Date.now();
  }

  /**
   * Extracts the PageSignals of design spec §2.4 from a document. Never throws.
   * @param {Document} doc
   * @param {Window} [win] the document's window (defaults to doc.defaultView)
   * @param {{now?: () => number}} [options] `now` overrides the clock used for collectMs
   * @returns {object} PageSignals v1
   */
  function collectPageSignals(doc, win, options) {
    const signals = emptySignals();
    let clock = () => Date.now();
    let started = 0;
    try {
      const view = win || doc.defaultView;
      clock = clockFor(view, options);
      started = clock();
      const state = { truncated: false };
      const dom = createDom(doc, view);
      const sections = [
        () => { signals.url = truncate(String(view.location.href), LIMITS.url); },
        () => { signals.title = clean(dom.title(), LIMITS.title, state); },
        () => collectMeta(dom, signals, state),
        () => collectHeadings(dom, signals, state),
        () => collectLogos(dom, signals, state),
        () => {
          const root = dom.body() || dom.root();
          if (root) signals.text = extractText(dom, root, LIMITS.text, state, { budget: BUDGET.textNodes });
        },
        () => collectForms(dom, signals, state),
        () => collectLinks(dom, signals, state),
        () => collectResources(dom, signals, state),
        () => collectIframes(dom, signals, state),
      ];
      for (const section of sections) {
        try {
          section();
        } catch {
          state.truncated = true;
        }
      }
      signals.stats.truncated = state.truncated;
    } catch {
      signals.stats.truncated = true;
    }
    signals.stats.textLength = signals.text.length;
    try {
      signals.stats.collectMs = Math.max(0, Math.round((clock() - started) * 10) / 10);
    } catch {
      signals.stats.collectMs = 0;
    }
    return signals;
  }

  globalThis.ScamSenseCollector = Object.freeze({ collectPageSignals });
})();
