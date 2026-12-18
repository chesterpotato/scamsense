/**
 * Renders a synthetic page spec (synthetic-pages.mjs) into a real DOM and extracts
 * PageSignals with the extension's own collector (extension/src/content/collector.js),
 * run inside the jsdom window exactly like Chrome injects it (classic script, no
 * bundling). The DOM is built with createElement / setAttribute / textContent only,
 * so no generated text is ever parsed as HTML.
 *
 * jsdom has no layout engine, so the collector falls back to attribute-based
 * visibility (hidden attribute, inline display:none) as it does in its unit tests.
 */
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

import { JSDOM } from 'jsdom';

import { COLLECTOR_PATH } from './paths.mjs';
import { randomLabel, SCAM_SUFFIXES } from './synthetic-hosts.mjs';

const COLLECTOR = new vm.Script(readFileSync(COLLECTOR_PATH, 'utf8'), { filename: 'collector.js' });
const SKELETON = '<!DOCTYPE html><html><head></head><body></body></html>';

/**
 * Adds the parts every real page has around its content (favicon, logo, navigation,
 * scripts, images, footer links, form target) to a spec.
 * @param {object} spec  page spec from a template
 * @param {object} ctx
 * @param {'scam'|'official'|'benign'} ctx.kind
 * @param {object} ctx.rng
 * @param {string} ctx.host   page host (ASCII)
 * @param {string|null} [ctx.official]  an official domain of the imitated brand (scam pages)
 * @param {string|null} [ctx.brandName]  logo alt text of brand pages (scam and official)
 * @returns {object} decorated spec (new object)
 */
export function decorate(spec, { kind, rng, host, official = null, brandName = null }) {
  const out = { ...spec, links: [...(spec.links ?? [])], images: [], scripts: [], stylesheets: [] };
  if (out.logo && out.logoAlt === undefined && brandName) out.logoAlt = rng.chance(0.7) ? brandName : '';
  const officialWww = official ? `https://www.${official}` : null;

  // Favicon and logo: phishing kits often hot-link the brand's own files.
  if (kind === 'scam' && officialWww && rng.chance(0.35)) out.favicon = `${officialWww}/favicon.ico`;
  else out.favicon = kind === 'scam' && rng.chance(0.15) ? null : '/favicon.ico';
  if (out.logo) {
    out.logoSrc = kind === 'scam' && officialWww && rng.chance(0.3) ? `${officialWww}/images/logo.png` : rng.pick(['/static/img/logo.png', '/images/logo.svg', '/assets/logo.png']);
  }
  if (kind === 'scam' && officialWww && rng.chance(0.25)) {
    const count = rng.between(2, 4);
    for (let i = 0; i < count; i++) out.images.push({ src: `${officialWww}/images/banner_${i + 1}.jpg`, alt: '' });
  } else {
    out.images.push({ src: rng.pick(['/static/img/banner.jpg', '/images/hero.webp', '/upload/top.png']), alt: '' });
  }

  // Scripts and styles.
  if (rng.chance(0.5)) out.scripts.push(rng.pick(['https://code.jquery.com/jquery-3.7.1.min.js', 'https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js']));
  out.scripts.push(rng.pick(['/static/js/app.js', '/assets/main.js', '/js/common.js']));
  if (kind !== 'scam' && rng.chance(0.6)) out.scripts.push('https://www.googletagmanager.com/gtag/js?id=G-XXXX');
  out.stylesheets.push(rng.pick(['/static/css/style.css', '/assets/main.css']));
  if (rng.chance(0.3)) out.stylesheets.push('https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css');

  // Navigation and footer links: scam kits leave most of them dead ("#").
  const navTexts = ['首頁', '最新消息', '服務項目', '常見問題', '聯絡我們', '隱私權政策', '使用條款', '網站地圖'];
  const navCount = rng.between(4, 8);
  const deadShare = kind === 'scam' ? rng.pick([0.5, 0.7, 0.9, 1]) : rng.pick([0, 0, 0.1, 0.2]);
  for (let i = 0; i < navCount; i++) out.links.push({ text: navTexts[i % navTexts.length], href: rng.chance(deadShare) ? '#' : `/${['news', 'service', 'faq', 'contact', 'privacy', 'terms', 'sitemap', 'about'][i % 8]}` });
  for (let i = 0; i < (spec.nullLinks ?? 0); i++) out.links.push({ text: rng.pick(['MetaMask', 'Trust Wallet', 'WalletConnect', 'Coinbase Wallet', '更多錢包']), href: '#' });
  for (let i = 0; i < (spec.lineLinks ?? 0); i++) {
    out.links.push({ text: rng.pick(['加入 LINE 好友', '立即加入 LINE', 'LINE 官方帳號', '聯繫專屬助理']), href: rng.chance(0.6) ? `https://line.me/R/ti/p/@${randomLabel(rng, { digits: 3 })}` : `https://lin.ee/${rng.chars('abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789', 7)}` });
  }
  for (let i = 0; i < (spec.telegramLinks ?? 0); i++) out.links.push({ text: 'Telegram 客服', href: `https://t.me/${randomLabel(rng, { digits: 2 })}` });
  for (let i = 0; i < (spec.apkLinks ?? 0); i++) out.links.push({ text: '下載 APP（Android）', href: rng.chance(0.5) ? '/download/app-release.apk' : `https://${randomLabel(rng)}.${rng.weighted(SCAM_SUFFIXES)}/app.apk` });

  // Where the form posts: same page, same host, or a collection server elsewhere.
  if (out.form && out.form.action === undefined) {
    const where = kind === 'scam' ? rng.weighted([['self', 4], ['path', 3], ['external', 3]]) : rng.weighted([['self', 5], ['path', 5]]);
    out.form = {
      ...out.form,
      action: where === 'self' ? '' : where === 'path' ? rng.pick(['/api/verify.php', '/submit', '/member/post.php', '/order/confirm']) : `https://${randomLabel(rng)}.${rng.weighted(SCAM_SUFFIXES)}/api/${rng.pick(['post.php', 'collect', 'save.php'])}`,
    };
  }
  out.host = host;
  return out;
}

function el(doc, tag, attrs = {}, children = []) {
  const node = doc.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value !== undefined && value !== null && value !== '') node.setAttribute(name, String(value));
  }
  for (const child of children) node.append(typeof child === 'string' ? doc.createTextNode(child) : child);
  return node;
}

function buildField(doc, spec, index, rng) {
  const id = `f${index}-${spec.name}`;
  const attrs = {
    id,
    name: spec.name,
    placeholder: spec.placeholder,
    autocomplete: spec.autocomplete,
    maxlength: spec.maxLength,
    inputmode: spec.inputMode,
  };
  let control;
  if (spec.tag === 'select') {
    control = el(doc, 'select', { id, name: spec.name }, (spec.options ?? []).map((text) => el(doc, 'option', {}, [text])));
  } else if (spec.tag === 'textarea') {
    control = el(doc, 'textarea', { ...attrs, rows: 3 });
  } else {
    control = el(doc, 'input', { ...attrs, type: spec.type ?? 'text' });
  }
  // Label styles seen on real pages: <label for>, a wrapping <label>, or placeholder only.
  const style = rng.weighted([['for', 6], ['wrap', 3], ['none', spec.placeholder ? 1 : 0]]);
  if (style === 'wrap') return el(doc, 'div', { class: 'form-row' }, [el(doc, 'label', {}, [spec.label, ' ', control])]);
  if (style === 'none') return el(doc, 'div', { class: 'form-row' }, [control]);
  return el(doc, 'div', { class: 'form-row' }, [el(doc, 'label', { for: id }, [spec.label]), control]);
}

/** Builds the DOM of a decorated spec into `doc`. */
function build(doc, spec, rng) {
  doc.documentElement.setAttribute('lang', 'zh-Hant-TW');
  const head = doc.head;
  head.append(el(doc, 'meta', { charset: 'utf-8' }), el(doc, 'title', {}, [spec.title ?? '']));
  if (spec.ogSiteName) head.append(el(doc, 'meta', { property: 'og:site_name', content: spec.ogSiteName }));
  if (spec.ogTitle) head.append(el(doc, 'meta', { property: 'og:title', content: spec.ogTitle }));
  if (spec.paragraphs?.length) head.append(el(doc, 'meta', { name: 'description', content: spec.paragraphs[0].slice(0, 120) }));
  if (spec.favicon) head.append(el(doc, 'link', { rel: 'icon', href: spec.favicon }));
  for (const href of spec.stylesheets ?? []) head.append(el(doc, 'link', { rel: 'stylesheet', href }));
  for (const src of spec.scripts ?? []) head.append(el(doc, 'script', { src }));

  const body = doc.body;
  const header = el(doc, 'header', { class: 'site-header' });
  if (spec.logo) header.append(el(doc, 'img', { class: 'logo', src: spec.logoSrc, alt: spec.logoAlt ?? spec.ogSiteName ?? '' }));
  const nav = el(doc, 'nav');
  const links = spec.links ?? [];
  for (const link of links.filter((l) => !/line\.me|lin\.ee|t\.me|\.apk$/.test(l.href))) nav.append(el(doc, 'a', { href: link.href }, [link.text]));
  header.append(nav);
  body.append(header);

  const main = el(doc, 'main');
  (spec.headings ?? []).forEach((text, i) => main.append(el(doc, i === 0 ? 'h1' : 'h2', {}, [text])));
  for (const image of spec.images ?? []) main.append(el(doc, 'img', { src: image.src, alt: image.alt }));
  for (const text of spec.paragraphs ?? []) main.append(el(doc, 'p', {}, [text]));
  if (spec.form) {
    const form = el(doc, 'form', { action: spec.form.action, method: 'post' });
    spec.form.fields.forEach((f, i) => form.append(buildField(doc, f, i, rng)));
    form.append(el(doc, 'input', { type: 'hidden', name: 'token', value: 'x' }), el(doc, 'button', { type: 'submit' }, [spec.form.submit ?? '送出']));
    main.append(form);
  }
  const ctas = links.filter((l) => /line\.me|lin\.ee|t\.me|\.apk$/.test(l.href));
  if (ctas.length > 0) main.append(el(doc, 'div', { class: 'cta' }, ctas.map((l) => el(doc, 'a', { class: 'btn', href: l.href }, [l.text]))));
  body.append(main);

  const footer = el(doc, 'footer');
  for (const text of spec.footer ?? []) footer.append(el(doc, 'p', {}, [text]));
  body.append(footer);
}

/**
 * Renders a decorated spec at `url` and returns the collector's PageSignals.
 * @param {object} spec
 * @param {string} url
 * @param {object} rng  for the label style of each field
 * @returns {object} PageSignals (plain JSON)
 */
export function renderSignals(spec, url, rng) {
  const dom = new JSDOM(SKELETON, { url, runScripts: 'outside-only', pretendToBeVisual: true });
  try {
    build(dom.window.document, spec, rng);
    COLLECTOR.runInContext(dom.getInternalVMContext());
    const signals = dom.window.ScamSenseCollector.collectPageSignals(dom.window.document, dom.window, { now: () => 0 });
    return JSON.parse(JSON.stringify(signals));
  } finally {
    dom.window.close();
  }
}
