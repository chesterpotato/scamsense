/**
 * Options page: settings, backend URL (with runtime host permission), sensitivity,
 * permanent allowlist, local statistics (view, export, clear) and cache management.
 */
import { h } from '../shared/dom.js';
import { formatNumber } from '../shared/format.js';
import { errorText, sendMessage } from '../shared/messaging.js';
import { MSG } from '../shared/protocol.js';
import {
  SETTINGS_KEY,
  backendPermissionPattern,
  loadSettings,
  normalizeSettings,
  saveSettings,
  validateBackendUrl,
} from '../shared/settings.js';
import { exportFileName, renderAllowlist, renderBlocklistStatus, renderStats } from './view.js';

const byId = (id) => document.getElementById(id);
const setStatus = (id, text) => {
  byId(id).textContent = text;
};

let settings = normalizeSettings(null);
// Saves are read-modify-write on chrome.storage, so they run one after another.
let saving = Promise.resolve(true);

function renderSettings() {
  for (const input of document.querySelectorAll('input[data-setting]')) {
    input.checked = settings[input.dataset.setting] === true;
  }
  for (const radio of document.querySelectorAll('input[name="sensitivity"]')) {
    radio.checked = radio.value === settings.sensitivity;
  }
  byId('op-backend-url').value = settings.backendUrl;
}

function updateSettings(patch, statusId) {
  saving = saving.then(async () => {
    try {
      settings = await saveSettings(chrome.storage.local, patch);
      setStatus(statusId, '已儲存設定。');
      return true;
    } catch (error) {
      setStatus(statusId, error.message);
      renderSettings();
      return false;
    }
  });
  return saving;
}

async function refreshStatus() {
  const response = await sendMessage(MSG.GET_STATUS);
  if (response.error) {
    setStatus('op-backend-status', errorText(response));
    return;
  }
  renderBlocklistStatus(byId('op-blocklist'), response);
  byId('op-version').textContent = `擴充功能 ${response.extensionVersion}・偵測引擎 ${response.engineVersion}`;
}

async function saveBackend(event) {
  event.preventDefault();
  const result = validateBackendUrl(byId('op-backend-url').value);
  if (!result.ok) {
    setStatus('op-backend-status', result.error);
    return;
  }
  const pattern = backendPermissionPattern(result.value);
  if (pattern) {
    // Must be the first asynchronous step: Chrome only prompts during the user gesture.
    const granted = await chrome.permissions.request({ origins: [pattern] }).catch(() => false);
    if (!granted) {
      setStatus('op-backend-status', '沒有取得連線授權，服務網址維持不變。');
      return;
    }
  }
  const previousPattern = backendPermissionPattern(settings.backendUrl);
  if (await updateSettings({ backendUrl: result.value }, 'op-backend-status')) {
    if (previousPattern && previousPattern !== pattern) {
      await chrome.permissions.remove({ origins: [previousPattern] }).catch(() => false);
    }
  }
  await refreshStatus();
}

const SYNC_TEXT = Object.freeze({
  not_modified: '165 清單已是最新版本。',
  not_permitted: '尚未授權連線到信譽服務，請重新儲存服務網址。',
  error: '同步失敗，請確認信譽服務是否正在執行。',
});

async function syncNow() {
  const button = byId('op-sync');
  button.disabled = true;
  setStatus('op-backend-status', '正在同步 165 清單…');
  const response = await sendMessage(MSG.SYNC_BLOCKLIST);
  if (response.status === 'updated') {
    setStatus('op-backend-status', `同步完成，共 ${formatNumber(response.count)} 筆。`);
  } else {
    setStatus('op-backend-status', SYNC_TEXT[response.status] ?? errorText(response));
  }
  button.disabled = false;
  await refreshStatus();
}

async function resetBlocklist() {
  const response = await sendMessage(MSG.RESET_BLOCKLIST);
  setStatus('op-backend-status', response.ok ? '已清除同步清單，目前使用內建 165 主機清單。' : errorText(response));
  await refreshStatus();
}

async function removeAllowlisted(domain) {
  const response = await sendMessage(MSG.ALLOWLIST_REMOVE, { domain });
  if (response.error) {
    setStatus('op-allowlist-status', errorText(response));
    return;
  }
  setStatus('op-allowlist-status', `已從允許清單移除 ${domain}。`);
  renderAllowlist(byId('op-allowlist'), response.domains, removeAllowlisted);
}

async function refreshAllowlist() {
  const response = await sendMessage(MSG.GET_ALLOWLIST);
  if (response.error) setStatus('op-allowlist-status', errorText(response));
  else renderAllowlist(byId('op-allowlist'), response.domains, removeAllowlisted);
}

async function addAllowlisted(event) {
  event.preventDefault();
  const input = byId('op-allowlist-input');
  const response = await sendMessage(MSG.ALLOWLIST_ADD, { input: input.value });
  if (response.error) {
    setStatus('op-allowlist-status', errorText(response));
    return;
  }
  input.value = '';
  setStatus('op-allowlist-status', `已將 ${response.domain} 加入允許清單。`);
  renderAllowlist(byId('op-allowlist'), response.domains, removeAllowlisted);
}

async function refreshStats() {
  const response = await sendMessage(MSG.GET_STATS);
  if (response.error) setStatus('op-stats-status', errorText(response));
  else renderStats(byId('op-stats'), response.stats);
}

async function exportStats() {
  const data = await sendMessage(MSG.EXPORT_STATS);
  if (data.error) {
    setStatus('op-stats-status', errorText(data));
    return;
  }
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const link = h('a', { href: url, download: exportFileName(new Date()) });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  setStatus('op-stats-status', '已匯出統計檔案（只包含網域、風險等級與時間，不含完整網址）。');
}

async function clearStats() {
  if (!window.confirm('確定要清除所有本機統計資料嗎？此動作無法復原。')) return;
  const response = await sendMessage(MSG.CLEAR_STATS);
  setStatus('op-stats-status', response.ok ? '已清除統計資料。' : errorText(response));
  await refreshStats();
}

async function clearCaches() {
  if (!window.confirm('確定要清除快取嗎？')) return;
  const response = await sendMessage(MSG.CLEAR_CACHES);
  setStatus('op-data-status', response.ok ? '已清除快取。' : errorText(response));
  await refreshStatus();
}

async function main() {
  settings = await loadSettings(chrome.storage.local);
  renderSettings();
  for (const input of document.querySelectorAll('input[data-setting]')) {
    input.addEventListener('change', () => updateSettings({ [input.dataset.setting]: input.checked }, 'op-settings-status'));
  }
  for (const radio of document.querySelectorAll('input[name="sensitivity"]')) {
    radio.addEventListener('change', () => updateSettings({ sensitivity: radio.value }, 'op-settings-status'));
  }
  byId('op-backend-form').addEventListener('submit', saveBackend);
  byId('op-sync').addEventListener('click', syncNow);
  byId('op-reset-blocklist')?.addEventListener('click', resetBlocklist);
  byId('op-allowlist-form').addEventListener('submit', addAllowlisted);
  byId('op-export').addEventListener('click', exportStats);
  byId('op-clear-stats').addEventListener('click', clearStats);
  byId('op-clear-caches').addEventListener('click', clearCaches);
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[SETTINGS_KEY]) {
      settings = normalizeSettings(changes[SETTINGS_KEY].newValue);
      renderSettings();
    }
  });
  await Promise.all([refreshStatus(), refreshAllowlist(), refreshStats()]);
}

main();
