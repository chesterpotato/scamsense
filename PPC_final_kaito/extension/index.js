// SHA-256 prefixes (16 bytes) sorted in byte order, fixed-width for binary search.
async function digest(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function openIndex(bytes, meta) {
  const checksum = Array.from(await digest(bytes), n => n.toString(16).padStart(2, "0")).join("");
  if (bytes.length !== meta.count * 16 || checksum !== meta.indexSHA256) {
    throw new Error("165 index integrity check failed");
  }
  return async function contains(host) {
    const key = await digest(new TextEncoder().encode(host.toLowerCase().replace(/\.+$/, "")));
    let left = 0;
    let right = meta.count;
    while (left < right) {
      const middle = Math.floor((left + right) / 2);
      let diff = 0;
      for (let i = 0; i < 16 && !diff; i++) diff = key[i] - bytes[middle * 16 + i];
      if (diff === 0) return true;
      if (diff < 0) right = middle;
      else left = middle + 1;
    }
    return false;
  };
}
if (typeof module !== "undefined") module.exports = {openIndex};
