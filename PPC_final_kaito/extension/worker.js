importScripts("index.js", "vendor/tldts.js", "domain.js");

let ready;
async function load() {
  const [meta, file] = await Promise.all([
    fetch("data/165.json").then(r => r.json()),
    fetch("data/165.bin").then(r => r.arrayBuffer())
  ]);
  const {snapshot} = await chrome.storage.local.get("snapshot");
  if (snapshot && snapshot.latestMonth >= meta.latestMonth) {
    try {
      const bytes = Uint8Array.from(atob(snapshot.data), c => c.charCodeAt(0));
      const contains = await openIndex(bytes, snapshot);
      return {contains, month:snapshot.latestMonth, count:snapshot.count, checksum:snapshot.indexSHA256};
    } catch { /* Corrupt local copy: fall back to the packaged snapshot. */ }
  }
  return {contains: await openIndex(new Uint8Array(file), meta), month: meta.latestMonth,
    count:meta.count, checksum:meta.indexSHA256};
}

function post(path, body, timeout) {
  return fetch("http://127.0.0.1:18765/v1/" + path, {
    method:"POST", cache:"no-store", credentials:"omit", redirect:"error",
    headers:{"Content-Type":"application/json","X-ScamSense":"2"},
    body:JSON.stringify(body), signal:AbortSignal.timeout(timeout)
  });
}

async function age(host) {
  if (!(await chrome.storage.local.get("rdap")).rdap) return {status:"off"};
  const domain = ScamDomain.registrable(host);
  if (!domain) return {status:"skipped"};
  const response = await post("age", {domain}, 7500);
  if (!response.ok) throw Error("RDAP unavailable");
  const {status, ageDays, cached} = await response.json();
  if (status === "ok" && Number.isInteger(ageDays) && ageDays >= 0 && ageDays <= 100000)
    return {status, ageDays, cached:cached === true, domain};
  return {status:["unsupported","unknown"].includes(status) ? status : "unavailable"};
}

let updating;
async function update() {
  if (!(await chrome.storage.local.get("auto165")).auto165) return;
  await chrome.storage.local.set({syncState:"checking"});
  try {
    const current = await (ready ??= load());
    const response = await post("index", {checksum:current.checksum}, 26000);
    if (response.status === 200) {
      const latestMonth = response.headers.get("X-Month");
      const indexSHA256 = response.headers.get("X-Index-SHA256");
      const size = Number(response.headers.get("Content-Length"));
      if (!/^\d{3}(0[1-9]|1[0-2])$/.test(latestMonth) || latestMonth < current.month ||
          size < current.count * 16 * 0.9 || size % 16 || size > 6000000) throw Error("Invalid metadata");
      const bytes = new Uint8Array(await response.arrayBuffer());
      const count = size / 16;
      const contains = await openIndex(bytes, {count,indexSHA256});
      let raw = "";
      for (let i=0; i<size; i+=16384) raw += String.fromCharCode(...bytes.subarray(i,i+16384));
      if (!(await chrome.storage.local.get("auto165")).auto165) return;
      await chrome.storage.local.set({snapshot:{data:btoa(raw), latestMonth, indexSHA256, count}});
      ready = Promise.resolve({contains,month:latestMonth,count,checksum:indexSHA256});
      await chrome.storage.local.set({indexVersion:indexSHA256});
    } else if (response.status !== 204) throw Error("Update unavailable");
    await chrome.storage.local.set({syncState:"ok", syncedAt:Date.now()});
  } catch {
    await chrome.storage.local.set({syncState:"failed"});
  }
}

function sync() {
  updating ??= update().finally(() => { updating = undefined; });
  return updating;
}
async function schedule() {
  if ((await chrome.storage.local.get("auto165")).auto165) {
    await chrome.alarms.create("feed", {periodInMinutes: 360});
    await sync();
  } else await chrome.alarms.clear("feed");
}
chrome.runtime.onStartup.addListener(schedule);
chrome.runtime.onInstalled.addListener(schedule);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.auto165) schedule();
});
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === "feed") sync(); });

const tabSubframes = new Map();
chrome.tabs.onRemoved.addListener(tabId => tabSubframes.delete(tabId));

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === "sync" && sender.url === chrome.runtime.getURL("popup.html")) {
    sync().then(() => reply(true), () => reply(false));
    return true;
  }
  if (msg.type === "subframe" && sender.tab?.id != null && sender.frameId > 0 && sender.url) {
    let frameUrl;
    try { frameUrl = new URL(sender.url); } catch { return; }
    if (!/^https?:$/.test(frameUrl.protocol) || !frameUrl.hostname) return;
    const frameHost = frameUrl.hostname.toLowerCase().replace(/\.+$/, "");
    const tabId = sender.tab.id, frameId = sender.frameId;
    ready ??= load();
    ready.then(({contains}) => contains(frameHost)).catch(() => false).then(listed => {
      const record = {
        type: "subframe",
        frameId,
        frameHost,
        listed: listed === true,
        password: msg.password === true,
        card: msg.card === true,
        otp: msg.otp === true,
        action: msg.action === true,
        text: typeof msg.text === "string" ? msg.text.slice(0, 4000) : ""
      };
      let frames = tabSubframes.get(tabId);
      if (!frames) {
        if (tabSubframes.size >= 128) tabSubframes.delete(tabSubframes.keys().next().value);
        frames = new Map();
        tabSubframes.set(tabId, frames);
      }
      if (frames.size < 16 || frames.has(frameId)) frames.set(frameId, record);
      chrome.tabs.sendMessage(tabId, record, {frameId: 0}).catch(() => {});
    });
    return;
  }
  if (sender.tab?.id == null || sender.frameId !== 0 || !sender.url) return;
  if (msg.type === "links") {
    // Candidate hosts must never flow into age(), fetch(), or a navigation API.
    const hosts = msg.hosts;
    if (!Array.isArray(hosts) || hosts.length > 64 ||
        !hosts.every(h => typeof h === "string" && /^[a-z0-9.\-:\[\]]{1,253}$/i.test(h))) {
      reply(null);
      return;
    }
    ready ??= load();
    ready.then(({contains}) => Promise.all(hosts.map(contains))).then(reply, () => {
      ready = undefined;
      reply(null);
    });
    return true;
  }
  if (msg.type === "leave") {
    chrome.tabs.remove(sender.tab.id);
    return;
  }
  const host = new URL(sender.url).hostname;
  if (msg.type === "age") {
    age(host).then(reply, () => reply({status:"unavailable"}));
    return true;
  }
  if (msg.type !== "lookup") return;
  const tabId = sender.tab.id;
  ready ??= load();
  ready.then(async ({contains, month, count}) => {
    const frames = tabSubframes.get(tabId);
    const initialFrames = frames ? [...frames.values()] : [];
    tabSubframes.delete(tabId);
    reply({listed: await contains(host), month, count, subframes: initialFrames});
  }).catch(() => { ready = undefined; reply({listed: null}); });
  return true;
});
