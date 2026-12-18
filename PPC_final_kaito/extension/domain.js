(() => {
  const suffixes = typeof module !== "undefined" ? require("./vendor/tldts.js") : globalThis.tldts;
  function registrable(host) {
    const parsed = suffixes.parse(host, {allowPrivateDomains:true, extractHostname:false});
    if (!parsed.isIcann || parsed.isPrivate || parsed.isIp || !parsed.domain ||
        !/^[a-z0-9.-]+$/.test(parsed.domain) || parsed.domain === "home.arpa") return null;
    return parsed.domain;
  }
  if (typeof module !== "undefined") module.exports = {registrable};
  else globalThis.ScamDomain = {registrable};
})();
