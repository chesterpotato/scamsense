/**
 * Warning page controller. The page URL carries only a random token
 * (`warning.html#<token>`); the blocked URL and verdict are fetched from the service
 * worker, which checks that the request comes from this page in the same tab.
 */
import { errorText, sendMessage } from '../shared/messaging.js';
import { MSG, WARNING_TOKEN_PATTERN } from '../shared/protocol.js';
import { renderWarning, renderWarningError } from './view.js';

const token = location.hash.slice(1);
const byId = (id) => document.getElementById(id);

function setStatus(text) {
  byId('ss-status').textContent = text;
}

function isHttpUrl(value) {
  try {
    const { protocol } = new URL(value);
    return protocol === 'http:' || protocol === 'https:';
  } catch {
    return false;
  }
}

async function leave() {
  byId('ss-leave').disabled = true;
  const response = await sendMessage(MSG.LEAVE, { token });
  if (response.error) {
    byId('ss-leave').disabled = false;
    setStatus(errorText(response));
  }
}

async function report() {
  const button = byId('ss-report');
  button.disabled = true;
  const response = await sendMessage(MSG.REPORT, { kind: 'false_positive', token });
  if (response.ok) {
    setStatus(response.recorded
      ? '已記錄您的誤判回報，謝謝！回報只存在本機，匯出統計時才會提供給研究團隊。'
      : '感謝回報。本機統計已關閉，因此這次回報沒有被儲存。');
  } else {
    button.disabled = false;
    setStatus(errorText(response));
  }
}

async function proceed() {
  if (!byId('ss-understand').checked) return;
  byId('ss-proceed').disabled = true;
  const response = await sendMessage(MSG.PROCEED, { token });
  if (typeof response.url === 'string' && isHttpUrl(response.url)) {
    setStatus('正在前往網站，請務必小心。');
    location.replace(response.url);
    return;
  }
  setStatus(errorText(response));
}

async function main() {
  byId('ss-leave').addEventListener('click', leave);
  byId('ss-report').addEventListener('click', report);
  byId('ss-proceed').addEventListener('click', proceed);
  byId('ss-understand').addEventListener('change', (event) => {
    byId('ss-proceed').disabled = !event.target.checked;
  });
  byId('ss-leave').focus();

  if (!WARNING_TOKEN_PATTERN.test(token)) {
    renderWarningError(document, '這個警告頁的網址不完整，無法顯示詳細資訊。');
    return;
  }
  const response = await sendMessage(MSG.GET_WARNING, { token });
  if (response.error) {
    renderWarningError(document, errorText(response));
    return;
  }
  renderWarning(document, response);
}

main();
