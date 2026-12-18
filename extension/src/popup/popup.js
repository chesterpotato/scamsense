/**
 * Toolbar popup: verdict for the current tab, protection toggle, reports and a manual
 * URL / domain check. All analysis happens in the service worker.
 */
import { errorText, sendMessage } from '../shared/messaging.js';
import { MAX_CHECK_INPUT_LENGTH, MSG } from '../shared/protocol.js';
import { loadSettings, saveSettings } from '../shared/settings.js';
import { renderCheckResult, renderTabVerdict } from './view.js';

const byId = (id) => document.getElementById(id);
let tabId = null;

async function refreshVerdict() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = Number.isInteger(tab?.id) ? tab.id : null;
  const response = tabId === null ? { verdict: null, skip: 'unavailable' } : await sendMessage(MSG.GET_TAB_VERDICT, { tabId });
  renderTabVerdict(byId('pp-verdict'), response, errorText(response));
  const reportable = tabId !== null && !response.error && response.skip !== 'not_http' && response.skip !== 'warning_page';
  byId('pp-report-scam').disabled = !reportable;
  byId('pp-report-fp').disabled = !reportable || !response.verdict || response.verdict.level === 'safe';
}

async function sendReport(kind, button) {
  button.disabled = true;
  const response = await sendMessage(MSG.REPORT, { kind, tabId });
  const status = byId('pp-report-status');
  if (!response.ok) {
    status.textContent = errorText(response);
    button.disabled = false;
  } else if (!response.recorded) {
    status.textContent = '感謝回報。本機統計已關閉，因此這次回報沒有被儲存。';
  } else {
    status.textContent = kind === 'missed_scam'
      ? '已記錄您的回報，謝謝！也歡迎到 165 全民防騙網檢舉這個網站。'
      : '已記錄您的誤判回報，謝謝！';
  }
}

async function checkUrl(event) {
  event.preventDefault();
  const input = byId('pp-check-input').value.slice(0, MAX_CHECK_INPUT_LENGTH);
  const button = byId('pp-check-button');
  button.disabled = true;
  const response = await sendMessage(MSG.CHECK_URL, { input });
  renderCheckResult(byId('pp-check-result'), response, errorText(response));
  button.disabled = false;
}

async function toggleProtection(event) {
  const toggle = event.target;
  try {
    await saveSettings(chrome.storage.local, { protectionEnabled: toggle.checked });
  } catch {
    toggle.checked = !toggle.checked;
  }
  await refreshVerdict();
}

async function main() {
  const settings = await loadSettings(chrome.storage.local);
  const toggle = byId('pp-protection');
  toggle.checked = settings.protectionEnabled;
  toggle.addEventListener('change', toggleProtection);
  byId('pp-report-scam').addEventListener('click', (event) => sendReport('missed_scam', event.currentTarget));
  byId('pp-report-fp').addEventListener('click', (event) => sendReport('false_positive', event.currentTarget));
  byId('pp-check-form').addEventListener('submit', checkUrl);
  byId('pp-options').addEventListener('click', () => chrome.runtime.openOptionsPage());
  await refreshVerdict();
}

main();
