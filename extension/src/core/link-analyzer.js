// Passive preview never invokes reputation, records history or changes the tab verdict.
import { normalizeText, compactNormalized } from './text.js';
import { localSignals, normalize } from './taiwan.js';
import { hasKnownTld, lookupHost } from './psl.js';
import { levelForScore } from './scorer.js';

const shorteners = ['reurl.cc','pse.is','myppt.cc','bit.ly','tinyurl.com','t.ly','cutt.ly','is.gd','shorturl.at','goo.gl'];
// Extra names used only to detect misleading text. They confer no site trust.
const extra = [
  [/pinkoi/i, 'Pinkoi', 'pinkoi.com'],
  [/台北捷運/, '台北捷運', 'metro.taipei'],
  [/104(?:人力銀行|找工作)/, '104 人力銀行', '104.com.tw'],
  [/1111(?:人力銀行|找工作)/, '1111 人力銀行', '1111.com.tw'],
];
const belongs = (h,d) => h === d || h.endsWith('.' + d);
const plain = h => h.replace(/^www\./,'').replace(/\.+$/,'');
function shownHost(label, psl) {
  const text = label.normalize('NFKC').trim().replace(/\s*[↗→›»]+$/u,'');
  if (!/^(?:https?:\/\/)?(?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,}(?::\d+)?(?:[/?#][^\s]*)?$/iu.test(text)) return '';
  try {
    const hostname = new URL(/^https?:/i.test(text) ? text : 'https://' + text).hostname;
    return psl && !hasKnownTld(hostname, psl) ? '' : hostname;
  } catch { return ''; }
}

function sameSiteOwner(engine, shown, host) {
  if (plain(shown) === plain(host)) return true;
  if (!engine.psl) return false;
  const a = lookupHost(shown, engine.psl);
  const b = lookupHost(host, engine.psl);
  if (!a?.registrableDomain || a.registrableDomain !== b?.registrableDomain || b.isPrivate) return false;
  return !engine.brandIndex.isUserContentHost?.(host) && !engine.brandIndex.isPlatformDomain?.(b.registrableDomain);
}

export function analyzeLink(engine, item, base, listed, sensitivity) {
  const { host, label, context } = item;
  const text = normalizeText(context + ' ' + label);
  const compact = compactNormalized(text);
  const candidates = engine.brandIndex.matchKeywords(text, compact);
  const brand = candidates.length === 1 ? engine.brandIndex.getBrand(candidates[0]) : null;
  const tw = normalize(text);
  const other = !candidates.length && extra.find(([re]) => re.test(tw));
  const social = ['youtube.com','instagram.com','facebook.com'].some(d=>belongs(host,d))
    && !/登入|密碼|驗證|凍結|付款|卡號|索取/.test(tw);
  const same = brand && (base.officialBrand?.id === brand.id ||
    (brand.category === 'government' && belongs(host,'gov.tw')));
  const conflict = !social && ((brand && !same) || (other && !belongs(host, other[2])));
  const reasons = [];
  const add = (code,points,label) => reasons.push({code,points,label});
  const shown = shownHost(label, engine.psl);
  if (shown && !sameSiteOwner(engine, shown, host)) {
    add('different',45,'顯示的網址為 ' + shown + '，實際目的網域不同。');
  }
  if (item.userinfo) add('userinfo',item.decoy ? 70 : 45,'網址含有登入資訊，請核對 @ 後方的目的網域。');
  if (conflict) {
    add('brand',35,'連結提到「' + (brand?.name || other[1]) + '」，目的網域與該機構不符。');
    if (/登入|登錄|驗證帳戶|帳戶驗證|更新帳號|解鎖帳號/.test(tw)) add('signIn',15,'訊息要求登入或驗證帳戶。');
  }
  if (!/防詐宣導|防範詐騙|反詐騙|識詐教材|小心詐騙/.test(tw)) {
    localSignals(tw,{brandMismatch:!!conflict,link:true},add);
  }
  if ((conflict || reasons.some(r=>r.code==='different')) && base.findings.some(f=>f.id.startsWith('lookalike_'))) {
    add('similar',25,'目的網域的拼法近似品牌名稱，請逐字核對。');
  }
  if (reasons.length && shorteners.some(d=>belongs(host,d))) add('shortener',20,'短網址隱藏了最終目的地。');
  // Use the stronger verdict. Never add the same brand / URL signals twice.
  let score = Math.min(100,reasons.reduce((n,r)=>n+r.points,0));
  if (base.score >= score && base.score > 0) {
    score = base.score;
    reasons.length = 0;
    for (const f of base.findings.slice(0,5)) add(f.id,f.points,f.title);
  }
  if (base.userAllowlisted && !base.findings.some(f=>f.severity==='critical')) {
    score = 0;
    reasons.length = 0;
  }
  const level = levelForScore(score,engine.config.sensitivityPresets[sensitivity]);
  return {host,score,listed,level:level==='medium'?'review':level==='safe'?'low':level,reasons};
}
