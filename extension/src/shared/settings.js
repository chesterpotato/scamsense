/**
 * User settings (design spec §5.4): defaults, validation and storage helpers shared by
 * the service worker, the popup and the options page. Everything read from storage is
 * normalised, so a corrupted or tampered `settings` object can never produce an invalid
 * value (for example a `javascript:` backend URL).
 */

export const SETTINGS_KEY = 'settings';

export const SENSITIVITIES = Object.freeze(['strict', 'balanced', 'relaxed']);

export const DEFAULT_SETTINGS = Object.freeze({
  protectionEnabled: true,
  sensitivity: 'balanced',
  backendEnabled: true,
  backendUrl: 'http://127.0.0.1:8000',
  blocklistSyncEnabled: true,
  demoMode: false,
  localStatsEnabled: true,
});

const BOOLEAN_KEYS = Object.freeze([
  'protectionEnabled',
  'backendEnabled',
  'blocklistSyncEnabled',
  'demoMode',
  'localStatsEnabled',
]);

const MAX_BACKEND_URL_LENGTH = 512;
const LOCAL_HTTP_HOSTS = new Set(['127.0.0.1', 'localhost']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Validates and normalises a backend base URL: `https://…` (any host) or
 * `http://127.0.0.1[:port]` / `http://localhost[:port]` for local development.
 * Credentials, query strings and fragments are rejected; a trailing slash is removed.
 * @param {unknown} input
 * @returns {{ok: true, value: string} | {ok: false, error: string}}
 */
export function validateBackendUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    return { ok: false, error: '請輸入信譽服務網址。' };
  }
  const raw = input.trim();
  if (raw.length > MAX_BACKEND_URL_LENGTH) {
    return { ok: false, error: '網址太長。' };
  }
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) {
    return { ok: false, error: '網址不可包含空白或控制字元。' };
  }
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: '網址格式不正確。' };
  }
  if (url.username || url.password) {
    return { ok: false, error: '網址不可包含帳號或密碼。' };
  }
  if (raw.includes('?') || raw.includes('#')) {
    return { ok: false, error: '網址不可包含查詢字串（?）或片段（#）。' };
  }
  const isHttps = url.protocol === 'https:';
  const isLocalHttp = url.protocol === 'http:' && LOCAL_HTTP_HOSTS.has(url.hostname);
  if (!isHttps && !isLocalHttp) {
    return {
      ok: false,
      error: '只接受 https:// 網址，或本機測試用的 http://127.0.0.1 與 http://localhost。',
    };
  }
  return { ok: true, value: url.origin + url.pathname.replace(/\/+$/, '') };
}

/**
 * Returns a complete, valid settings object: known keys with the right type are kept,
 * everything else falls back to the default.
 * @param {unknown} raw
 * @returns {typeof DEFAULT_SETTINGS}
 */
export function normalizeSettings(raw) {
  const source = isPlainObject(raw) ? raw : {};
  const settings = { ...DEFAULT_SETTINGS };
  for (const key of BOOLEAN_KEYS) {
    if (typeof source[key] === 'boolean') settings[key] = source[key];
  }
  if (SENSITIVITIES.includes(source.sensitivity)) settings.sensitivity = source.sensitivity;
  const backend = validateBackendUrl(source.backendUrl);
  if (backend.ok) settings.backendUrl = backend.value;
  return settings;
}

/**
 * Validates a partial settings update. Unknown keys and wrongly typed values are errors.
 * @param {unknown} patch
 * @returns {{ok: true, value: object} | {ok: false, errors: Record<string, string>}}
 */
export function validateSettingsPatch(patch) {
  if (!isPlainObject(patch)) return { ok: false, errors: { settings: '設定格式不正確。' } };
  const value = {};
  const errors = {};
  for (const [key, item] of Object.entries(patch)) {
    if (BOOLEAN_KEYS.includes(key)) {
      if (typeof item === 'boolean') value[key] = item;
      else errors[key] = '此設定只能是開啟或關閉。';
    } else if (key === 'sensitivity') {
      if (SENSITIVITIES.includes(item)) value[key] = item;
      else errors[key] = '靈敏度只能是嚴格、平衡或寬鬆。';
    } else if (key === 'backendUrl') {
      const result = validateBackendUrl(item);
      if (result.ok) value[key] = result.value;
      else errors[key] = result.error;
    } else {
      errors[key] = '未知的設定項目。';
    }
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, value };
}

/**
 * Reads the settings from a chrome.storage area.
 * @param {chrome.storage.StorageArea} area
 * @returns {Promise<typeof DEFAULT_SETTINGS>}
 */
export async function loadSettings(area) {
  const stored = await area.get(SETTINGS_KEY);
  return normalizeSettings(stored?.[SETTINGS_KEY]);
}

/**
 * Validates `patch`, merges it into the stored settings and writes the result.
 * @param {chrome.storage.StorageArea} area
 * @param {object} patch
 * @returns {Promise<typeof DEFAULT_SETTINGS>} the new settings
 * @throws {Error} with a zh-TW message (and `errors` per field) when the patch is invalid
 */
export async function saveSettings(area, patch) {
  const check = validateSettingsPatch(patch);
  if (!check.ok) {
    const error = new Error(Object.values(check.errors)[0]);
    error.errors = check.errors;
    throw error;
  }
  const next = { ...(await loadSettings(area)), ...check.value };
  await area.set({ [SETTINGS_KEY]: next });
  return next;
}

/**
 * Host-permission pattern that must be granted at runtime before the extension may call
 * `backendUrl`, or null when the manifest's host_permissions already cover it
 * (http://127.0.0.1, http://localhost, https://*.onrender.com).
 * @param {string} backendUrl a value accepted by validateBackendUrl
 * @returns {string | null}
 */
export function backendPermissionPattern(backendUrl) {
  const url = new URL(backendUrl);
  if (url.protocol === 'http:') return null;
  if (url.hostname === 'onrender.com' || url.hostname.endsWith('.onrender.com')) return null;
  return `https://${url.hostname}/*`;
}
