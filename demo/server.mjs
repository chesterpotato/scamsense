#!/usr/bin/env node
/**
 * ScamSense demo server (npm run demo).
 *
 *   node demo/server.mjs [--port <port>]
 *
 * Serves the simulated scam pages and benign controls of demo/sites/ on 127.0.0.1
 * (default port 8787). Open http://demo.localhost:8787/ for the list of pages and turn
 * on "示範模式" (demo mode) in the extension's options page. See docs/demo-guide.md.
 * Node.js built-ins only.
 */
import { pathToFileURL } from 'node:url';

import { startDemoServer } from './lib/demo-server.mjs';
import { loadHostMap } from './lib/host-map.mjs';

const LEVEL_TEXT = Object.freeze({ safe: '安全', low: '低風險', medium: '中風險', high: '高風險' });

const USAGE = `用法：node demo/server.mjs [--port <埠號>]

  --port <埠號>   監聽的埠號（預設 8787；0 表示自動選擇空閒埠號）
  --help          顯示說明

伺服器只監聽 127.0.0.1。所有示範頁都是本機模擬網頁，表單不會送出任何資料。`;

/**
 * Parses the command line.
 * @param {string[]} argv arguments after the script name
 * @returns {{help: boolean, port?: number}}
 * @throws {Error} with a zh-TW message for invalid arguments
 */
export function parseArgs(argv) {
  const options = { help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg === '--port' || arg.startsWith('--port=')) {
      const value = arg === '--port' ? argv[++i] : arg.slice('--port='.length);
      if (value === undefined || !/^\d{1,5}$/.test(value) || Number(value) > 65535) {
        throw new Error(`埠號必須是 0 到 65535 的整數：${value ?? '（未提供）'}`);
      }
      options.port = Number(value);
    } else {
      throw new Error(`無法辨識的參數：${arg}`);
    }
  }
  return options;
}

/**
 * zh-TW start-up banner listing every demo page with its expected risk level.
 * @param {{port: number, hostMap: object}} started
 * @returns {string}
 */
export function bannerText({ port, hostMap }) {
  const lines = [
    `ScamSense 示範網站伺服器已啟動（只監聽 127.0.0.1:${port}）`,
    `入口頁：http://${hostMap.portal.hosts[0]}:${port}/`,
    '',
    '示範頁（預期結果需在擴充功能設定頁開啟「示範模式」）：',
  ];
  for (const site of hostMap.sites) {
    const level = LEVEL_TEXT[site.expectedLevel] ?? site.expectedLevel;
    lines.push(`  ${site.code}  ${level.padEnd(4, '　')} http://${site.host}:${port}/  ${site.scenario}`);
  }
  lines.push('', '每個要求記錄一行（時間 方法 主機 路徑 狀態碼，不含查詢字串）。按 Ctrl+C 結束。', '');
  return lines.join('\n');
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n\n${USAGE}\n`);
    process.exit(2);
  }
  if (options.help) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }
  const hostMap = loadHostMap();
  let started;
  try {
    started = await startDemoServer({ port: options.port, hostMap });
  } catch (error) {
    const hint = error.code === 'EADDRINUSE' ? '埠號已被占用，請用 --port 指定其他埠號。' : error.message;
    process.stderr.write(`示範伺服器無法啟動：${hint}\n`);
    process.exit(1);
  }
  process.stdout.write(bannerText(started));
  const stop = () => started.close().then(() => process.exit(0));
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
