/**
 * Starts Google Chrome with the unpacked ScamSense extension through puppeteer-core.
 *
 * - A fresh profile in a temporary directory, deleted again by close().
 * - Chrome may only reach this computer: every host name except localhost, *.localhost
 *   and 127.0.0.1 is mapped to "not found", so neither a test page nor Chrome itself
 *   can contact another site during the run (puppeteer's default flags already turn off
 *   background networking, component updates and sync).
 * - The extension id is read from the extension's service-worker target.
 * - The new tab page shows no shortcut tiles ("離開此網站" leads there, and tiles of the
 *   demo pages visited earlier would only clutter the screenshots).
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import puppeteer from 'puppeteer-core';

export const DEFAULT_CHROME_PATH = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
/** Viewport of every test page and of the screenshots in docs/images/. */
export const VIEWPORT = Object.freeze({ width: 1280, height: 800, deviceScaleFactor: 1 });
export const LOCAL_ONLY_HOST_RULES = 'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE *.localhost, EXCLUDE 127.0.0.1';
const SERVICE_WORKER_PATH = '/src/background/service-worker.js';
/** Profile preferences written before the first start ("shortcust" is Chrome's own spelling). */
const PROFILE_PREFERENCES = Object.freeze({ ntp: { shortcust_visible: false } });

/**
 * @param {object} options
 * @param {string} options.extensionDir absolute path of the unpacked extension
 * @param {string} [options.executablePath] defaults to $CHROME_PATH or the macOS location
 * @param {boolean} [options.headless]
 * @param {string} [options.profileRoot] parent directory of the temporary profile
 * @returns {Promise<{browser: import('puppeteer-core').Browser, extensionId: string, version: string, userDataDir: string, close: () => Promise<void>}>}
 */
export async function launchChrome({
  extensionDir,
  executablePath = process.env.CHROME_PATH || DEFAULT_CHROME_PATH,
  headless = true,
  profileRoot = os.tmpdir(),
}) {
  if (!existsSync(executablePath)) {
    throw new Error(`找不到 Chrome：${executablePath}（可用環境變數 CHROME_PATH 指定）`);
  }
  const userDataDir = await mkdtemp(path.join(profileRoot, 'scamsense-e2e-profile-'));
  await mkdir(path.join(userDataDir, 'Default'));
  await writeFile(path.join(userDataDir, 'Default', 'Preferences'), JSON.stringify(PROFILE_PREFERENCES));
  let browser = null;
  const close = async () => {
    await browser?.close().catch(() => {});
    browser = null;
    await rm(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  };
  try {
    browser = await puppeteer.launch({
      executablePath,
      headless,
      pipe: true,
      enableExtensions: [extensionDir],
      userDataDir,
      defaultViewport: null,
      args: [
        '--no-first-run',
        '--no-default-browser-check',
        '--use-mock-keychain',
        `--window-size=${VIEWPORT.width},${VIEWPORT.height}`,
        `--host-resolver-rules=${LOCAL_ONLY_HOST_RULES}`,
      ],
    });
    const target = await browser.waitForTarget(
      (candidate) => candidate.type() === 'service_worker' && candidate.url().endsWith(SERVICE_WORKER_PATH),
      { timeout: 20_000 },
    );
    const extensionId = new URL(target.url()).host;
    return { browser, extensionId, version: await browser.version(), userDataDir, close };
  } catch (error) {
    await close();
    throw error;
  }
}
