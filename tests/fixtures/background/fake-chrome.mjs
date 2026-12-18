/**
 * In-memory test double for the parts of the `chrome` extension API that the ScamSense
 * service worker uses. Storage values are JSON round-tripped like real chrome.storage,
 * events record their listeners, and every side effect (tab updates, badges, messages
 * to tabs, alarms) is recorded for assertions.
 */

export const EXTENSION_ID = 'abcdefghijklmnopabcdefghijklmnop';
export const EXTENSION_BASE = `chrome-extension://${EXTENSION_ID}/`;
export const WARNING_PAGE = `${EXTENSION_BASE}src/warning/warning.html`;
export const POPUP_PAGE = `${EXTENSION_BASE}src/popup/popup.html`;
export const OPTIONS_PAGE = `${EXTENSION_BASE}src/options/options.html`;

const roundTrip = (value) => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));

/** A chrome.events.Event lookalike; `dispatch` calls every listener. */
export function createEvent() {
  const listeners = [];
  return {
    listeners,
    addListener: (listener) => listeners.push(listener),
    removeListener: (listener) => {
      const index = listeners.indexOf(listener);
      if (index >= 0) listeners.splice(index, 1);
    },
    hasListener: (listener) => listeners.includes(listener),
    dispatch: (...args) => Promise.all(listeners.map((listener) => listener(...args))),
  };
}

function keyList(keys) {
  if (keys === null || keys === undefined) return null;
  if (typeof keys === 'string') return [keys];
  if (Array.isArray(keys)) return keys;
  return Object.keys(keys);
}

/**
 * A chrome.storage.StorageArea backed by a Map.
 * @param {string} areaName
 * @param {(changes: object, areaName: string) => void} notify
 */
export function createStorageArea(areaName, notify) {
  const data = new Map();
  return {
    data,
    async get(keys) {
      const list = keyList(keys);
      const out = {};
      if (list === null) {
        for (const [key, value] of data) out[key] = roundTrip(value);
        return out;
      }
      const defaults = keys && typeof keys === 'object' && !Array.isArray(keys) ? keys : {};
      for (const key of list) {
        if (data.has(key)) out[key] = roundTrip(data.get(key));
        else if (Object.hasOwn(defaults, key)) out[key] = defaults[key];
      }
      return out;
    },
    async set(items) {
      const changes = {};
      for (const [key, value] of Object.entries(items)) {
        if (value === undefined) continue;
        const newValue = roundTrip(value);
        changes[key] = { oldValue: roundTrip(data.get(key)), newValue };
        data.set(key, newValue);
      }
      notify(changes, areaName);
    },
    async remove(keys) {
      const changes = {};
      for (const key of keyList(keys) ?? []) {
        if (!data.has(key)) continue;
        changes[key] = { oldValue: roundTrip(data.get(key)) };
        data.delete(key);
      }
      if (Object.keys(changes).length > 0) notify(changes, areaName);
    },
    async clear() {
      const changes = {};
      for (const [key, value] of data) changes[key] = { oldValue: roundTrip(value) };
      data.clear();
      notify(changes, areaName);
    },
    /** Snapshot of the stored JSON (for privacy assertions). */
    dump: () => JSON.stringify(Object.fromEntries(data)),
  };
}

/**
 * Creates a fake `chrome`. Pass `storage` from an earlier fake to simulate a service
 * worker restart (chrome.storage survives, in-memory state does not).
 * @param {{storage?: {local: object, session: object, onChanged: object}}} [options]
 */
export function createFakeChrome({ storage } = {}) {
  /** tabId -> {url, documentId} of the top frame. */
  const frames = new Map();
  const badges = new Map();
  const tabUpdates = [];
  const tabMessages = [];
  const alarms = new Map();
  const grantedOrigins = new Set();
  const pendingNotifications = [];
  let documentCounter = 0;
  let sendMessageError = null;

  const onChanged = storage?.onChanged ?? createEvent();
  const notify = (changes, areaName) => {
    pendingNotifications.push(Promise.resolve().then(() => onChanged.dispatch(changes, areaName)));
  };
  const local = storage?.local ?? createStorageArea('local', notify);
  const session = storage?.session ?? createStorageArea('session', notify);

  const badgeOf = (tabId) => {
    if (!badges.has(tabId)) badges.set(tabId, { text: '', color: null, textColor: null, title: '' });
    return badges.get(tabId);
  };
  const newDocumentId = () => `doc-${++documentCounter}`;

  const chrome = {
    runtime: {
      id: EXTENSION_ID,
      getURL: (path) => `${EXTENSION_BASE}${String(path).replace(/^\//, '')}`,
      getManifest: () => ({ manifest_version: 3, version: '1.0.0' }),
      onMessage: createEvent(),
      onInstalled: createEvent(),
      onStartup: createEvent(),
    },
    storage: { local, session, onChanged },
    webNavigation: {
      async getFrame({ tabId, frameId }) {
        if (frameId !== 0 || !frames.has(tabId)) return null;
        return { frameId: 0, parentFrameId: -1, errorOccurred: false, ...frames.get(tabId) };
      },
      onBeforeNavigate: createEvent(),
      onCommitted: createEvent(),
      onHistoryStateUpdated: createEvent(),
    },
    tabs: {
      async update(tabId, properties) {
        tabUpdates.push({ tabId, ...properties });
        if (properties.url) frames.set(tabId, { url: properties.url, documentId: newDocumentId() });
        return { id: tabId };
      },
      async sendMessage(tabId, message, options) {
        tabMessages.push({ tabId, message, options });
        if (sendMessageError) throw sendMessageError;
        return undefined;
      },
      onRemoved: createEvent(),
    },
    action: {
      async setBadgeText({ tabId, text }) {
        badgeOf(tabId).text = text;
      },
      async setBadgeBackgroundColor({ tabId, color }) {
        badgeOf(tabId).color = color;
      },
      async setBadgeTextColor({ tabId, color }) {
        badgeOf(tabId).textColor = color;
      },
      async setTitle({ tabId, title }) {
        badgeOf(tabId).title = title;
      },
    },
    alarms: {
      async get(name) {
        return alarms.get(name);
      },
      async create(name, info) {
        alarms.set(name, { name, ...info });
      },
      onAlarm: createEvent(),
    },
    permissions: {
      async contains({ origins = [] }) {
        return origins.every((origin) => grantedOrigins.has(origin));
      },
    },
  };

  return {
    chrome,
    frames,
    badges,
    tabUpdates,
    tabMessages,
    alarms,
    grantedOrigins,
    storage: { local, session, onChanged },
    /** Puts a top-level document into a tab (what webNavigation.getFrame reports). */
    showPage(tabId, url) {
      const documentId = newDocumentId();
      frames.set(tabId, { url, documentId });
      return documentId;
    },
    /** Makes chrome.tabs.sendMessage reject (no content script in the tab). */
    failTabMessages(error) {
      sendMessageError = error;
    },
    /** Waits until queued storage.onChanged notifications have been handled. */
    async settle() {
      while (pendingNotifications.length > 0) await pendingNotifications.shift();
    },
  };
}

/** MessageSender of the top-frame content script in `tabId` showing `url`. */
export function contentSender(tabId, url, overrides = {}) {
  return { id: EXTENSION_ID, url, origin: new URL(url).origin, frameId: 0, documentId: undefined, tab: { id: tabId, url }, ...overrides };
}

/** MessageSender of an extension page (popup and options have no tab). */
export function pageSender(pageUrl, tabId = undefined) {
  return { id: EXTENSION_ID, url: pageUrl, origin: EXTENSION_BASE.slice(0, -1), ...(tabId === undefined ? {} : { tab: { id: tabId } }) };
}
