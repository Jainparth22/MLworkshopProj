// The same checks as the Python package, run in the browser. Nothing is sent anywhere.
// tests/test_extension.py checks that both give the same answers.

const MAX_LENGTH = 2048;
const WARNING_TEXT = {
  userinfo: () => "Has '@' in the address. The real site is the part after it.",
  "ip-address": () => "Uses a bare IP number instead of a domain name.",
  punycode: () => "Uses encoded non-Latin characters that can imitate other letters.",
  "brand-name": (u, brand) => `Mentions '${brand}' but the site is '${u.domain}', which is not on our list of its domains.`,
  "look-alike": (u, detail) => `'${detail.word}' differs from '${detail.brand}' by one character.`,
  port: (u) => `Uses an unusual port (${u.port}).`,
  "many-subdomains": (u) => `Many subdomains. The actual site is '${u.domain}'.`,
  shortener: () => "Shortened link: the real destination is hidden.",
  "shared-hosting": (u) => `Hosted under '${u.suffix}', where anyone can create a site.`,
  "no-https": () => "Not encrypted (http).",
  redirect: () => "Carries another link inside it, which may redirect you.",
};
const VERDICTS = { high: "High risk", caution: "Be careful", low: "No strong signs of phishing" };

class InvalidURL extends Error {}

export function createChecker(model, suffixLists, popular = []) {
  const publicSuffixes = new Set(suffixLists.public);
  const privateSuffixes = new Set(suffixLists.private);
  const allSuffixes = new Set([...publicSuffixes, ...privateSuffixes]);
  const ranks = new Map();
  popular.forEach((site, i) => { if (!ranks.has(site)) ranks.set(site, i + 1); });
  const position = new Map(model.ngrams.map((gram, i) => [gram, i]));

  // Public Suffix List matching: longest rule wins; "!x" is an exception, "*.x" a wildcard.
  function splitHost(host) {
    const labels = host.split(".");
    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join(".");
      const parent = labels.slice(i + 1).join(".");
      let start = null;
      if (allSuffixes.has("!" + candidate)) start = i + 1;
      else if (allSuffixes.has(candidate) || (parent && allSuffixes.has("*." + parent))) start = i;
      if (start === null) continue;
      const suffix = labels.slice(start).join(".");
      const isPrivate = privateSuffixes.has(suffix) || privateSuffixes.has("*." + labels.slice(start + 1).join("."));
      if (start === 0) return { domain: host, subdomain: "", suffix, isPrivate };
      return { domain: labels.slice(start - 1).join("."), subdomain: labels.slice(0, start - 1).join("."), suffix, isPrivate };
    }
    return { domain: host, subdomain: labels.slice(0, -2).join("."), suffix: "", isPrivate: false };
  }

  function parse(raw) {
    const text = (raw || "").trim();
    if (!text) throw new InvalidURL("Enter a link to check.");
    if (text.length > MAX_LENGTH) throw new InvalidURL(`Links longer than ${MAX_LENGTH} characters are not supported.`);
    if (/[\s\x00-\x1f]/.test(text)) throw new InvalidURL("A link cannot contain spaces or control characters.");
    const typedScheme = text.includes("://");
    if (!typedScheme && /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(text)) throw new InvalidURL("Only http and https links can be checked.");
    let parts;
    try { parts = new URL(typedScheme ? text : "http://" + text); } catch { throw new InvalidURL("That is not a valid link."); }
    if (parts.protocol !== "http:" && parts.protocol !== "https:") throw new InvalidURL("Only http and https links can be checked.");

    let host = parts.hostname.replace(/\.+$/, "").toLowerCase();
    const isIp = host.startsWith("[") || /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    host = host.replace(/^\[|\]$/g, "");
    if (!isIp) {
      if (!host.includes(".") || !/^[a-z0-9._-]+$/.test(host)) throw new InvalidURL("That does not look like a web address.");
      if (host.startsWith("www.") && host.split(".").length >= 3) host = host.slice(4);
    }
    const found = isIp ? { domain: host, subdomain: "", suffix: "", isPrivate: false } : splitHost(host);
    const authority = (typedScheme ? text.split("://")[1] : text).split(/[/?#]/)[0];
    return {
      host, isIp, typedScheme, scheme: parts.protocol.slice(0, -1),
      port: parts.port ? Number(parts.port) : null,
      hasUserinfo: authority.includes("@"), query: parts.searchParams,
      domain: found.domain, subdomain: found.subdomain, suffix: found.suffix, sharedHosting: found.isPrivate,
    };
  }

  function numericValues(u) {
    const name = u.domain;
    const counts = {};
    for (const c of name) counts[c] = (counts[c] || 0) + 1;
    const entropy = -Object.values(counts).reduce((sum, c) => sum + (c / name.length) * Math.log2(c / name.length), 0);
    return [
      name.length,
      (name.match(/\d/g) || []).length / name.length,
      (name.match(/-/g) || []).length,
      entropy,
      Math.max(...name.split(".").map((label) => label.length)),
      Number(u.isIp),
      Number(name.includes("xn--")),
      Number(u.sharedHosting),
    ];
  }

  function score(u) {
    const text = `^${u.domain}$`;
    const counts = new Map();
    const [low, high] = model.ngram_range;
    for (let n = low; n <= high; n++) {
      for (let i = 0; i + n <= text.length; i++) {
        const index = position.get(text.slice(i, i + n));
        if (index !== undefined) counts.set(index, (counts.get(index) || 0) + 1);
      }
    }
    let norm = 0;
    let dot = 0;
    for (const [index, count] of counts) {
      const value = (1 + Math.log(count)) * model.idf[index];
      norm += value * value;
      dot += value * model.ngram_weights[index];
    }
    let z = model.intercept + (norm ? dot / Math.sqrt(norm) : 0);
    numericValues(u).forEach((v, i) => {
      z += ((v - model.numeric_mean[i]) / model.numeric_scale[i]) * model.numeric_weights[i];
    });
    return 1 / (1 + Math.exp(-z));
  }

  function editDistance(a, b) {
    let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const current = [i];
      for (let j = 1; j <= b.length; j++) {
        current.push(Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
      }
      previous = current;
    }
    return previous[b.length];
  }

  const isWellKnown = (u) => ranks.has(u.domain) || Object.values(model.brands).some((domains) => domains.includes(u.domain));

  function brandWarning(u) {
    if (u.isIp || isWellKnown(u)) return null;
    const words = new Set(u.host.replace(/-/g, ".").split("."));
    // The same order as Python reports them in.
    const brands = model.brand_order || Object.keys(model.brands);
    for (const brand of brands) if (words.has(brand)) return ["brand-name", brand];
    for (const brand of brands) {
      if (brand.length < 6) continue;
      for (const word of [...words].sort()) {
        if (word !== brand && editDistance(word, brand) === 1) return ["look-alike", { word, brand }];
      }
    }
    return null;
  }

  function warningsFor(u) {
    const found = [];
    const add = (code, strong, detail) => found.push({ code, strong, message: WARNING_TEXT[code](u, detail) });
    if (u.hasUserinfo) add("userinfo", true);
    if (u.isIp) add("ip-address", true);
    if (u.host.includes("xn--")) add("punycode", true);
    const brand = brandWarning(u);
    if (brand) add(brand[0], true, brand[1]);
    if (u.port !== null && u.port !== 80 && u.port !== 443) add("port", false);
    if (u.subdomain.split(".").length >= 3) add("many-subdomains", false);
    if (model.shorteners.includes(u.domain)) add("shortener", false);
    if (u.sharedHosting) add("shared-hosting", false);
    if (u.typedScheme && u.scheme === "http") add("no-https", false);
    if ([...u.query.values()].some((v) => /^(https?:\/\/|\/\/)/i.test(v))) add("redirect", false);
    return found;
  }

  return function check(raw) {
    const u = parse(raw);
    const modelScore = score(u);
    const warnings = warningsFor(u);
    const strong = warnings.some((w) => w.strong);
    const wellKnown = isWellKnown(u);
    const t = model.thresholds;
    let verdict;
    if (wellKnown) verdict = strong ? "caution" : "low";
    else if (modelScore >= t.high || (strong && modelScore >= t.caution)) verdict = "high";
    else if (modelScore >= t.caution || strong) verdict = "caution";
    else verdict = "low";
    return { host: u.host, site: u.domain, verdict, label: VERDICTS[verdict], modelScore, wellKnown,
             rank: ranks.get(u.domain) || null, warnings };
  };
}
