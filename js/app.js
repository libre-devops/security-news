// First the functions that only read their arguments, which the tests load in Node, then the code
// that draws the page. AI.md has the rules for text and URLs that come from the feeds.
(function () {
  "use strict";

  // An id from the data, the address or storage counts only when one of these lists has it.
  const LABELS = {
    kind: {
      all: "All",
      advisory: "Advisories",
      research: "Threat research",
      detection: "Detections",
      change: "Product changes",
      post: "Posts",
      exploited: "Known exploited",
    },
    range: { 1: "24 hours", 7: "7 days", 30: "30 days", 90: "90 days" },
    only: { new: "New only", saved: "Saved only", exploited: "Exploited only" },
    publisher: {
      microsoft: "Microsoft",
      splunk: "Splunk",
      aws: "AWS",
      "google-cloud": "Google Cloud",
      hashicorp: "HashiCorp",
      cisa: "CISA",
      ncsc: "NCSC",
      "research-blogs": "Research blogs",
      other: "Other",
    },
    // Microsoft products only.
    product: {
      "defender-xdr": "Defender XDR",
      sentinel: "Sentinel",
      entra: "Entra",
      "defender-endpoint": "Defender for Endpoint",
      "defender-identity": "Defender for Identity",
      "defender-office": "Defender for Office 365",
      "defender-cloud-apps": "Defender for Cloud Apps",
      "defender-cloud": "Defender for Cloud",
      "exposure-management": "Exposure Management",
      "security-copilot": "Security Copilot",
      purview: "Purview",
      intune: "Intune",
      "azure-network-security": "Azure Network Security",
    },
    display: { summaries: "Summaries" },
  };
  const KIND_WORDS = { advisory: "Advisory", research: "Research", detection: "Detection", change: "Change", post: "Post" };
  const TOGGLES = Object.keys(LABELS.only);
  const FEED_TYPES = { kind: "Kind", group: "Publisher", product: "Product", kev: "Known exploited" };
  const KEYS = {
    theme: "securitynews-theme",
    saved: "securitynews-bookmarks",
    savedMeta: "securitynews-saved-meta",
    seen: "securitynews-seen",
    base: "securitynews-base",
    shortcuts: "securitynews-shortcuts",
    summaries: "securitynews-summaries",
  };

  const HOUR = 3600000;
  const CVE_ID = /^CVE-\d{4}-\d{4,19}$/; // the limit of the CVE record format
  const DATE = /^\d{4}-\d{2}-\d{2}$/;
  const [LONG, FULL] = ["long", "full"].map((dateStyle) => new Intl.DateTimeFormat("en-GB", { dateStyle, timeZone: "UTC" }));

  const own = (object, key) => Object.hasOwn(object, key);
  const asList = (value) => (Array.isArray(value) ? value : []);
  const asObject = (value) => (value && typeof value === "object" ? value : {});
  const asText = (value) => (typeof value === "string" ? value : "");
  const asDay = (value) => (DATE.test(asText(value)) && Date.parse(value) ? value : "");
  const isCve = (value) => CVE_ID.test(asText(value));
  const asCount = (value) => (Number.isInteger(value) && value > 0 ? value : 0);

  // ----- Text, URLs and dates -----

  // Control characters, and the marks that turn text round and so disguise a title.
  const UNWANTED = /(?![\t\n\r])\p{Cc}|[\u202a-\u202e\u2066-\u2069]/gu;

  function cleanText(value, max) {
    if (typeof value !== "string") return "";
    // The cut can leave half a character.
    return value.replace(UNWANTED, "").trim().slice(0, max).replace(/[\ud800-\udbff]$/, "");
  }

  /** What the search compares: no case, no accents, and plain quotes and hyphens. */
  const fold = (text) => text.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, "\"").replace(/[\u2010-\u2014]/g, "-").toLowerCase();

  /** http or https, with no user name in it (https://bank.example@evil.example/). */
  function isSafeUrl(url) {
    try {
      const { protocol, username, password } = new URL(url);
      return typeof url === "string" && /^https?:$/.test(protocol) && !username && !password;
    } catch {
      return false;
    }
  }

  const two = (n) => String(n).padStart(2, "0");

  /** The reader's own day, as 2026-12-25. */
  function localDay(ms) {
    const d = new Date(ms);
    return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
  }

  /** "Wednesday 23 December 2026" from "2026-12-23". Some browsers put a comma in. */
  const longDate = (day, withWeekday) => (asDay(day) ? (withWeekday ? FULL : LONG).format(Date.parse(day)).replace(",", "") : "");

  const clock = (ms) => `${two(new Date(ms).getHours())}:${two(new Date(ms).getMinutes())}`;
  const localMoment = (ms) => `${longDate(localDay(ms))}, ${clock(ms)}`;

  function utcMoment(ms) {
    const iso = new Date(ms).toISOString();
    return `${longDate(iso.slice(0, 10))}, ${iso.slice(11, 16)} UTC`;
  }

  function ago(ms, now) {
    const format = new Intl.RelativeTimeFormat("en-GB", { numeric: "auto" });
    const hours = Math.min(0, ms - now) / HOUR; // never "in 5 minutes", for a reader whose clock is behind
    if (hours > -1) return format.format(Math.round(hours * 60), "minute");
    return hours > -36 ? format.format(Math.round(hours), "hour") : format.format(Math.round(hours / 24), "day");
  }

  const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

  /** Rounds down, so that 0.998 never reads as a certainty. */
  const shortScore = (score) => (Math.floor(score * 100) / 100).toFixed(2);

  // ----- Reading the data -----

  const cveUrl = (id) => `https://www.cve.org/CVERecord?id=${id}`;

  function buildItem(raw, oldShape) {
    const published = asText(raw.published);
    const when = Date.parse(published);
    // The file before December 2026 stamped a date with no time midnight or noon.
    const dateOnly = raw.date_only === true || Boolean(oldShape && /T(00|12):00:00(Z|\+00:00)$/.test(published));
    const updated = Date.parse(asText(raw.updated));
    const publisher = asText(raw.source_group).replace(/^Official /, "").replace("TechCommunity", "Microsoft");
    const item = {
      link: raw.link,
      title: cleanText(raw.title, 500),
      summary: cleanText(raw.summary, 300),
      body: cleanText(raw.body, 8000),
      source: cleanText(raw.source, 120),
      kind: own(KIND_WORDS, asText(raw.kind)) ? raw.kind : "post",
      publisher: Object.keys(LABELS.publisher).find((id) => LABELS.publisher[id] === publisher) || "other",
      products: Object.keys(LABELS.product).filter((id) => asList(raw.products).some((p) => p?.id === id)),
      when,
      dateOnly,
      day: Number.isNaN(when) ? "" : dateOnly ? asDay(published.slice(0, 10)) : localDay(when),
      updatedDay: Number.isNaN(updated) ? "" : dateOnly ? asDay(raw.updated.slice(0, 10)) : localDay(updated),
      firstSeen: Date.parse(asText(raw.first_seen)),
      entries: asCount(asObject(raw.counts).entries),
      // Opens for an admin of that tenant and nobody else.
      adminOnly: typeof raw.message_id === "string" || /^https:\/\/admin\.(cloud\.)?microsoft(\.com)?\//.test(raw.link),
      cves: [...new Set(asList(raw.cves).filter(isCve))].slice(0, 40),
      links: asList(raw.links).filter((l) => isSafeUrl(l?.url)).slice(0, 15)
        .map((l) => ({ url: l.url, label: cleanText(l.label, 200) || cleanText(l.url, 200) })),
      children: asList(raw.children).filter((c) => isSafeUrl(c?.link) && cleanText(c.title, 300)).slice(0, 40)
        .map((c) => ({ title: cleanText(c.title, 300), link: c.link, ref: isSafeUrl(c.ref) ? c.ref : "" })),
      exploited: false,
      epss: 0,
    };
    item.haystack = fold([
      item.title, item.summary, item.body, item.source, cleanText(raw.vendor, 120), LABELS.publisher[item.publisher],
      KIND_WORDS[item.kind], item.link, ...item.products.map((id) => LABELS.product[id]), ...item.cves,
      ...item.children.map((c) => c.title),
    ].join("\n"));
    return item;
  }

  function sanitiseArticle(raw, oldShape) {
    if (!isSafeUrl(raw?.link)) return null;
    const item = buildItem(raw, oldShape);
    return item.title && item.day ? item : null;
  }

  /** An addition to KEV as an item, so that one row and one filter serve both. */
  function kevItem(raw) {
    if (!isCve(raw?.id) || !asDay(raw.added)) return null;
    const name = cleanText(raw.name, 300) || `${cleanText(raw.vendor, 120)} ${cleanText(raw.product, 120)}`.trim();
    const { id, added } = raw;
    const item = buildItem({ link: cveUrl(id), title: `${id} ${name}`, published: added, date_only: true, cves: [id] });
    // Its own words only: it has no kind or publisher to find.
    const haystack = fold([item.title, cleanText(raw.vendor, 120), cleanText(raw.product, 120)].join("\n"));
    return Object.assign(item, { kind: "exploited", name, due: asDay(raw.due), haystack });
  }

  function sanitiseCves(raw) {
    return new Map(Object.entries(asObject(raw)).filter(([id]) => CVE_ID.test(id)).map(([id, value]) => {
      const { kev, due, ransomware, epss } = asObject(value);
      return [id, { kev: asDay(kev), due: asDay(due), ransomware: ransomware === true, epss: typeof epss === "number" && epss >= 0 && epss <= 1 ? epss : null }];
    }));
  }

  function sanitiseSources(raw) {
    return asList(raw).filter((s) => cleanText(s?.name, 120)).map((s) => ({
      name: cleanText(s.name, 120),
      home: s.home,
      terms: cleanText(s.terms, 120),
      termsUrl: s.terms_url,
      status: s.status,
      detail: cleanText(s.detail, 160),
      items: asCount(s.items),
      newest: asDay(asText(s.newest).slice(0, 10)),
      lastOk: Date.parse(asText(s.last_ok)),
    }));
  }

  /** An item with no time leads its day, as in a calendar. */
  function newestFirst(a, b) {
    if (a.day !== b.day) return a.day < b.day ? 1 : -1;
    return Number(b.dateOnly) - Number(a.dateOnly) || (a.dateOnly ? 0 : b.when - a.when);
  }

  /** The file before December 2026 has no schema and no kinds. */
  function readData(raw) {
    const file = asObject(raw);
    const oldShape = asCount(file.schema) < 2;
    const cves = sanitiseCves(file.cves);
    const items = new Map();
    const byCve = new Map();
    for (const article of asList(file.articles)) {
      const item = sanitiseArticle(article, oldShape);
      if (item && !items.has(item.link)) items.set(item.link, item);
    }
    const kev = asList(asObject(file.kev).recent).map(kevItem).filter(Boolean);
    for (const item of [...items.values(), ...kev]) {
      for (const id of item.cves) {
        const facts = cves.get(id);
        item.exploited ||= Boolean(facts?.kev);
        item.epss = Math.max(item.epss, facts?.epss || 0);
        if (item.kind !== "exploited") byCve.set(id, [...(byCve.get(id) || []), item]);
      }
    }
    return {
      oldShape,
      updated: Date.parse(asText(file.lastUpdated)) || null,
      items: [...items.values()].sort(newestFirst),
      kev: kev.sort(newestFirst),
      cves,
      byCve,
      kevVersion: cleanText(asObject(file.kev).version, 40),
      epssDate: asDay(asObject(file.epss).date),
      sources: sanitiseSources(file.sources),
    };
  }

  // ----- The view, and its form in the address bar -----

  const defaultRange = (mode) => (mode === "digest" ? 7 : 30);

  function newView({ mode = "list", ...changes } = {}) {
    return {
      mode, kind: "all", range: defaultRange(mode), publisher: new Set(), product: new Set(), query: "",
      new: false, saved: false, exploited: false, ...changes,
    };
  }

  /** The KEV view takes a range and a search. The other filters do nothing there, so they come off. */
  const forKev = (view) => (view.kind === "exploited" ? newView({ kind: view.kind, range: view.range, query: view.query }) : view);

  function readView(search) {
    const p = new URLSearchParams(search);
    const view = newView({ mode: p.get("view") === "digest" ? "digest" : "list", query: cleanText(p.get("q"), 200) });
    if (own(LABELS.kind, p.get("kind"))) view.kind = p.get("kind");
    if (view.mode === "digest" && view.kind === "exploited") view.kind = "all";
    if (own(LABELS.range, p.get("range"))) view.range = Number(p.get("range"));
    for (const group of ["publisher", "product"]) view[group] = new Set(p.getAll(group).filter((id) => own(LABELS[group], id)));
    for (const id of TOGGLES) view[id] = p.get(id) === "1";
    return forKev(view);
  }

  /** The filters that are on, as { group, id, label }. */
  function activeFilters(view) {
    const out = [];
    const add = (group, id) => out.push({ group, id: String(id), label: LABELS[group][id] });
    if (view.kind !== "all") add("kind", view.kind);
    if (view.range !== defaultRange(view.mode)) add("range", view.range);
    for (const group of ["publisher", "product"]) for (const id of view[group]) add(group, id);
    for (const id of TOGGLES) if (view[id]) add("only", id);
    if (view.query) out.push({ group: "query", id: "", label: `"${view.query}"` });
    return out;
  }

  function writeView(view) {
    const p = new URLSearchParams(view.mode === "digest" ? { view: "digest" } : {});
    for (const { group, id } of activeFilters(view)) {
      if (group === "query") p.set("q", view.query);
      else if (group === "only") p.set(id, "1");
      else p.append(group, id);
    }
    return p.size ? `?${p}` : "";
  }

  function withoutFilter(view, group, id) {
    if (group === "kind") return { ...view, kind: "all" };
    if (group === "range") return { ...view, range: defaultRange(view.mode) };
    if (group === "query") return { ...view, query: "" };
    if (group === "only") return { ...view, [id]: false };
    return { ...view, [group]: new Set([...view[group]].filter((other) => other !== id)) };
  }

  // ----- Filters and counts -----

  /** A date with no time is inside when any part of its day is. */
  function inRange(item, days, now) {
    const from = now - days * 24 * HOUR;
    return item.dateOnly ? item.day >= localDay(from) : item.when >= from;
  }

  /**
   * The items a view shows, and how many each filter value would show. An item counts for a filter
   * when it passes all the others, so one pass is enough.
   */
  function applyView(items, view, { now, isSaved, isNew }) {
    const terms = fold(view.query).split(/\s+/).filter(Boolean);
    const shown = [];
    const counts = { kind: {}, publisher: {}, product: {}, only: {}, older: 0 };
    const add = (group, id) => { counts[group][id] = (counts[group][id] || 0) + 1; };
    for (const item of items) {
      if (!terms.every((term) => item.haystack.includes(term))) continue;
      const fresh = isNew(item);
      const saved = isSaved(item);
      const failed = [
        // A saved item is wanted whatever its age.
        ["range", view.saved ? saved : !item.gone && inRange(item, view.range, now)],
        ["kind", view.kind === "all" || view.kind === item.kind],
        ["publisher", !view.publisher.size || view.publisher.has(item.publisher)],
        ["product", !view.product.size || item.products.some((id) => view.product.has(id))],
        ["new", !view.new || fresh],
        ["exploited", !view.exploited || item.exploited],
      ].filter(([, passed]) => !passed).map(([name]) => name);
      if (failed.length > 1) continue;
      const passesBut = (name) => !failed.length || failed[0] === name;
      if (passesBut("kind")) ["all", item.kind].forEach((id) => add("kind", id));
      if (passesBut("publisher")) add("publisher", item.publisher);
      if (passesBut("product")) item.products.forEach((id) => add("product", id));
      if (passesBut("range")) {
        if (saved) add("only", "saved");
        if (failed.length && !view.saved && !item.gone && inRange(item, 90, now)) counts.older += 1;
      }
      if (failed.length) continue;
      shown.push(item);
      if (fresh) add("only", "new");
      if (item.exploited) add("only", "exploited");
    }
    return { shown, counts };
  }

  /** [[day, items]] */
  function groupByDay(items) {
    const days = new Map();
    for (const item of items) days.set(item.day, [...(days.get(item.day) || []), item]);
    return [...days];
  }

  /** The digest: [[heading, items]], exploited first. */
  function groupByKind(items, oldShape) {
    const sorted = [...items].sort((a, b) => Number(b.exploited) - Number(a.exploited));
    if (oldShape) return sorted.length ? [["Items", sorted]] : [];
    return Object.keys(KIND_WORDS).map((id) => [LABELS.kind[id], sorted.filter((i) => i.kind === id)]).filter(([, of]) => of.length);
  }

  // ----- New since last visit -----

  /**
   * The moment "new" is counted from. `held` is what this tab remembers, `seen` the build of last
   * time. A visit lasts six hours: a reload keeps the marks, a tab left open overnight does not.
   */
  function visitBase({ held, seen, updated, now }) {
    if (held?.base > 0 && now - held.at < 6 * HOUR) return { base: held.base, at: held.at };
    return { base: seen < updated ? seen : updated, at: now };
  }

  // Storage throws when the reader blocks site data. The page then remembers until it is closed.
  const memory = new Map();

  function readStore(store, key) {
    if (memory.has(key)) return memory.get(key);
    try {
      return store().getItem(key);
    } catch {
      return null;
    }
  }

  function writeStore(store, key, value) {
    try {
      store().setItem(key, value);
      memory.delete(key);
      return true;
    } catch {
      memory.set(key, value);
      return false;
    }
  }

  function readJson(store, key) {
    try {
      return JSON.parse(readStore(store, key));
    } catch {
      return null;
    }
  }

  /**
   * A Map of link to what is known of it. The list of links is the one the page has always kept.
   * The second key holds titles, so that an item outlives the 90 days of data.
   */
  function readSaved(store) {
    const meta = asObject(readJson(store, KEYS.savedMeta));
    return new Map(asList(readJson(store, KEYS.saved)).filter(isSafeUrl).map((link) => [link, asObject(own(meta, link) && meta[link])]));
  }

  function writeSaved(store, saved) {
    writeStore(store, KEYS.savedMeta, JSON.stringify(Object.fromEntries(saved)));
    return writeStore(store, KEYS.saved, JSON.stringify([...saved.keys()]));
  }

  const savedMeta = ({ title, source, dateOnly, day, when, kind, publisher }) => ({
    title, source, published: dateOnly || !day ? day : new Date(when).toISOString(), kind, group: LABELS.publisher[publisher],
  });

  /** For a saved item that has left the data. */
  function savedItem(link, { title, source, published, kind, group }) {
    const item = buildItem({ link, title: cleanText(title, 500) || link, source, published, kind, source_group: group, date_only: Boolean(asDay(published)) });
    return Object.assign(item, { gone: true });
  }

  // ----- Text to copy -----

  function huntingQuery(ids) {
    const good = ids.filter((id) => CVE_ID.test(id)).slice(0, 20).map((id) => `"${id}"`);
    const one = good.length === 1;
    return [
      "DeviceTvmSoftwareVulnerabilities",
      `| where CveId ${one ? `== ${good[0]}` : `in (${good.join(", ")})`}`,
      `| summarize Devices = dcount(DeviceId) by ${one ? "" : "CveId, "}SoftwareVendor, SoftwareName, SoftwareVersion`,
      "| order by Devices desc",
    ].join("\n");
  }

  const about = (item) => [item.source, longDate(item.day)].filter(Boolean).join(", ");
  const markdown = (text) => text.replace(/\s+/g, " ").replace(/[\\`*_[\]<>#|~]/g, "\\$&");

  function digestMarkdown(heading, groups) {
    const lines = [`# ${markdown(heading)}`];
    for (const [title, items] of groups) {
      lines.push("", `## ${title}`, "");
      for (const item of items) {
        // A bracket or a space in the address would end the link early.
        const url = item.link.replace(/[()<>\s\\]/g, (c) => `%${c.charCodeAt(0).toString(16)}`);
        lines.push(`- ${item.exploited ? "**Exploited** " : ""}[${markdown(item.title)}](${url}) (${markdown(about(item))})`);
      }
    }
    return `${lines.join("\n")}\n`;
  }

  // ----- Feeds and sources -----

  function sanitiseFeeds(raw) {
    return asList(raw)
      .filter((f) => /^[a-z0-9][a-z0-9-]{0,60}\.xml$/.test(f?.file) && own(FEED_TYPES, f.type) && cleanText(f.title, 120))
      .map((f) => ({ path: `data/feeds/${f.file}`, title: cleanText(f.title, 120), type: f.type }));
  }

  function closestFeeds(view, feeds) {
    const names = activeFilters(view).map(({ group, id }) => (id === "exploited" ? "kev" : `${group === "publisher" ? "from" : group}-${id}`));
    return feeds.filter((f) => names.some((name) => f.path === `data/feeds/${name}.xml`));
  }

  const isFailed = ({ status }) => status === "error" || status === "empty";

  function sourceState(source) {
    if (source.status === "skipped") return "Not read in this build";
    if (!isFailed(source)) return source.items ? "OK" : "OK, nothing recent";
    const last = Number.isNaN(source.lastOk) ? "" : `, last read ${longDate(localDay(source.lastOk))}`;
    return `${source.status === "empty" ? "Empty" : "Failed"}${last}`;
  }

  if (typeof module !== "undefined") {
    module.exports = {
      LABELS, KEYS, cleanText, isSafeUrl, localDay, longDate, clock, utcMoment, ago, shortScore, plural,
      sanitiseArticle, readData, newView, readView, writeView, activeFilters, withoutFilter, inRange, applyView,
      groupByDay, groupByKind, visitBase, readSaved, writeSaved, savedMeta, savedItem, huntingQuery, digestMarkdown,
      sanitiseFeeds, closestFeeds, sourceState, isFailed,
    };
  }
  if (typeof document === "undefined") return;

  // ===== The page =====

  const $ = (id) => document.getElementById(id);
  const local = () => window.localStorage;
  const session = () => window.sessionStorage;
  const wide = window.matchMedia("(min-width: 64rem)");
  const systemLight = window.matchMedia("(prefers-color-scheme: light)");
  const root = document.documentElement;
  const listEl = $("list");
  const form = $("filters");
  const search = $("search-input");
  const rowTemplate = $("row-template").content.firstElementChild;
  const optionTemplate = $("option-template").content.firstElementChild;

  let data = null;
  let view = readView(location.search);
  let result = null;
  let base = null; // what "new" is counted from, null when there is nothing to compare with
  let saved = readSaved(local);
  let gone = []; // saved items that have left the data
  let options = []; // { group, id, input, label } for each filter value
  let allProducts = false;
  let feeds = [];
  let loadedAt = 0;
  let isOldCopy = false;
  const rows = new Map(); // item to <li>, so a filter change builds nothing again
  const itemOf = new WeakMap();

  /** A string becomes a text node, so nothing in it is read as HTML. */
  function el(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children);
    return node;
  }

  function link(url, text, className) {
    if (!isSafeUrl(url)) return el("span", className, text);
    return Object.assign(el("a", className, text), { href: url, target: "_blank", rel: "noopener noreferrer" });
  }

  function button(text, action, className = "button") {
    const b = el("button", className, text);
    b.type = "button";
    b.dataset.action = action;
    return b;
  }

  function dayTime(day, withWeekday) {
    return day ? Object.assign(el("time", "", longDate(day, withWeekday)), { dateTime: day }) : "";
  }

  function momentTime(ms, text) {
    return Object.assign(el("time", "", text), { dateTime: new Date(ms).toISOString(), title: utcMoment(ms) });
  }

  /** A cell with its column's name, for a phone, where the header row is gone. */
  function named(name, ...children) {
    const td = el("td", "", ...children);
    td.dataset.name = name;
    return td;
  }

  let toastTimer = 0;
  function toast(message) {
    $("toast").textContent = message;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $("toast").replaceChildren(), 3000);
  }

  async function copy(text, done) {
    try {
      await navigator.clipboard.writeText(text);
      toast(done);
    } catch {
      toast("Not copied: the browser did not allow it");
    }
  }

  // ----- Rows and details -----

  const isNew = (item) => base !== null && item.firstSeen > base;
  const isSaved = (item) => saved.has(item.link);
  /** False on a first visit and after "Mark all as seen". */
  const canCountNew = () => base < data.updated && data.items.some((i) => i.firstSeen);

  function rowFor(item) {
    if (!rows.has(item)) {
      rows.set(item, buildRow(item));
      itemOf.set(rows.get(item), item);
    }
    return rows.get(item);
  }

  function buildRow(item) {
    const row = rowTemplate.cloneNode(true);
    const [title, meta, toggle, save] = [".item-link", ".row-meta", ".row-toggle", ".row-save"].map((s) => row.querySelector(s));
    const isKev = item.kind === "exploited";
    // The space is for a line break, and for a screen reader.
    const lead = (node) => meta.before(node, " ");
    const add = (text, className) => meta.append(el("span", className, text), " ");

    title.textContent = item.title;
    title.href = item.link;
    row.classList.toggle("is-long", item.title.length > 80 || item.updatedDay !== ""); // for its height in the CSS
    if (isNew(item)) lead(el("span", "mark mark-new", "New"));
    if (!data.oldShape) {
      row.dataset.kind = item.kind;
      lead(el("span", "row-kind", KIND_WORDS[item.kind] || "Exploited"));
    }
    if (item.day && !item.dateOnly) lead(Object.assign(momentTime(item.when, clock(item.when)), { className: "row-time" }));
    if (isKev) {
      add(item.due ? `Due ${longDate(item.due)}` : "No due date");
      // CISA's own items name every entry.
      const others = asList(data.byCve.get(item.cves[0])).filter((o) => o.publisher !== "cisa").length;
      if (others) add(`Named in ${plural(others, "item")}`);
    }
    // Ahead of the source, so they stand in line from row to row.
    if (item.exploited && !isKev) add("Exploited", "mark mark-exploited");
    if (item.epss >= 0.1) add(`EPSS ${shortScore(item.epss)}`, "mark");
    if (!isKev) add(item.source || LABELS.publisher[item.publisher], "row-source");
    if (item.entries) add(plural(item.entries, "entry", "entries"));
    if (item.updatedDay && item.updatedDay !== item.day) add(`Updated ${longDate(item.updatedDay)}`);
    if (item.adminOnly) add("Admin sign-in needed");
    if (item.gone) add("No longer in the list");
    if (item.cves.length > 1) add(`${item.cves.length} CVEs`, "row-extra");
    else if (item.cves.length && !item.title.includes(item.cves[0])) add(item.cves[0], "row-extra");
    if (item.summary && !item.entries) add(item.summary.slice(0, 140), "row-extra row-summary");

    // A screen reader goes from title to title, and hears the kind and the marks with each.
    const told = [...row.querySelectorAll(".row-kind, .mark")];
    told.forEach((mark, i) => { mark.id = `row-${rows.size}-${i}`; });
    if (told.length) title.setAttribute("aria-describedby", told.map((mark) => mark.id).join(" "));

    toggle.setAttribute("aria-label", `Details: ${item.title}`);
    // "6 entries" is on the row already.
    if ((!item.summary || item.entries) && !item.body && !item.cves.length && !item.children.length) toggle.remove();
    save.setAttribute("aria-label", `Save: ${item.title}`);
    save.setAttribute("aria-pressed", isSaved(item));
    if (isKev) save.remove();
    return row;
  }

  function toggleDetails(row) {
    const toggle = row.querySelector(".row-toggle");
    if (!toggle) return;
    const open = toggle.getAttribute("aria-expanded") !== "true";
    if (!row.querySelector(".row-details")) row.append(details(itemOf.get(row)));
    const box = row.querySelector(".row-details");
    if (box.contains(document.activeElement)) toggle.focus(); // or the focus is lost with it
    box.hidden = !open;
    toggle.setAttribute("aria-expanded", open);
  }

  const linkList = (entries) => el("ul", "plain-list", ...entries.map((entry) => el("li", "", ...entry)));

  function details(item) {
    const box = el("div", "row-details");
    for (const text of (item.body || item.summary).split(/\n\s*\n/)) if (text.trim()) box.append(el("p", "", text.trim()));
    if (item.adminOnly) box.append(el("p", "note", "Opens in the Microsoft 365 admin center, for accounts with Message Center access."));
    // For a KEV day the CVE table says the same, and more.
    if (item.children.some((c) => !item.cves.some((id) => c.link === cveUrl(id)))) {
      box.append(linkList(item.children.map((c) => [link(c.link, c.title), c.ref ? link(c.ref, "Table reference", "ref") : ""])));
    }
    if (item.links.length) {
      // The label is the author's. The host is where it goes.
      box.append(el("h4", "", "Links"), linkList(item.links.map((l) => [link(l.url, l.label), el("span", "note", new URL(l.url).hostname)])));
    }
    if (item.cves.length) box.append(...cveBlock(item));
    return box;
  }

  function cveBlock(item) {
    const facts = (id) => data.cves.get(id) || {};
    const rank = (id) => (facts(id).kev ? 2 : 0) + (facts(id).epss || 0);
    const ids = [...item.cves].sort((a, b) => rank(b) - rank(a));
    const names = new Map(data.kev.map((k) => [k.cves[0], k.name]));

    const head = ["CVE", "Added to KEV", "CISA due date", "EPSS"].map((text) => Object.assign(el("th", "", text), { scope: "col" }));
    const table = el("table", `table stack cve-table${item.exploited ? "" : " no-kev"}`, el("thead", "", el("tr", "", ...head)), el("tbody", "", ...ids.map((id, i) => {
      const { kev, due, ransomware, epss } = facts(id);
      const name = item.kind === "exploited" ? "" : names.get(id) || "";
      const tr = el("tr", "",
        el("td", "", link(cveUrl(id), id), el("span", "note", name)),
        named("Added to KEV", dayTime(kev), ransomware ? el("span", "mark mark-exploited", " Ransomware") : ""),
        named("Due", dayTime(due)),
        named("EPSS", epss?.toFixed(4) ?? ""));
      tr.hidden = i >= 10;
      return tr;
    })));
    const out = [table];
    if (ids.length > 10) out.push(button(`Show ${ids.length - 10} more`, "more-cves", "text-button"));

    const query = button("Copy hunting query", "copy-query");
    query.dataset.ids = ids.slice(0, 20).join(" ");
    const dates = [item.exploited && data.kevVersion && `KEV catalogue ${data.kevVersion}`, data.epssDate && `EPSS scores of ${longDate(data.epssDate)}`];
    out.push(el("p", "note", dates.filter(Boolean).join(", ")), el("p", "", query, el("span", "note",
      `Defender XDR advanced hunting${ids.length > 20 ? `, first 20 of ${ids.length} CVEs` : ""}: `,
      link("https://libredevops.org/docs/documents/defender-xdr-sentinel-tables/#table-DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilities"))));

    const others = new Set(ids.flatMap((id) => data.byCve.get(id) || []));
    others.delete(item);
    if (others.size) out.push(el("h4", "", "Also in"), linkList([...others].slice(0, 10).map((o) => [link(o.link, o.title), el("span", "note", about(o))])));
    return out;
  }

  // ----- The list and the digest -----

  function drawDays(items) {
    return groupByDay(items).map(([day, of]) => el("section", "day",
      el("h2", "day-head", dayTime(day, true) || "Date not known", el("span", "count", plural(of.length, "item"))),
      el("ul", "", ...of.map(rowFor))));
  }

  function digestHeading() {
    const filters = activeFilters(view).filter((f) => f.group !== "range" && f.id !== "saved").map((f) => f.label);
    return `Security news: ${view.saved ? "saved items up" : LABELS.range[view.range]} to ${longDate(localDay(Date.now()))}${filters.length ? ` (${filters.join(", ")})` : ""}`;
  }

  function drawDigest(items) {
    return [
      el("div", "digest-head", el("h2", "", digestHeading()),
        el("div", "actions", button("Copy as Markdown", "copy-digest"), button("Print", "print"), button("Back to the list", "list"))),
      ...groupByKind(items, data.oldShape).flatMap(([title, of]) => [
        el("h3", "digest-kind", title, " ", el("span", "count", plural(of.length, "item"))),
        el("ul", "digest-list", ...of.map((item) => el("li", "",
          link(item.link, item.title, "item-link"),
          el("span", "note", ...(item.exploited ? [el("span", "mark mark-exploited", "Exploited"), ", "] : []), about(item))))),
      ]),
    ];
  }

  function emptyState(older) {
    const others = activeFilters(view).filter((f) => f.group !== "range" && f.group !== "query" && f.id !== "saved");
    const lines = [[
      view.saved ? "No saved items" : "No items",
      view.query && `match "${view.query}"`, // shows a slip in a CVE id
      !view.saved && `in ${LABELS.range[view.range]}`,
      others.length && "with these filters",
    ].filter(Boolean).join(" ") + "."];
    if (view.new && base && !view.saved && !view.query && others.length === 1) lines[0] = `Nothing new since ${localMoment(base)}.`;
    if (view.saved && !saved.size) lines.splice(0, 1, "Nothing saved.", "Use the ribbon on a row to save the item in this browser. Saved items stay here after they leave the list.");
    const actions = [
      older && button(`Show ${plural(older, "older item")}`, "show-older"),
      activeFilters(view).length && button("Clear filters", "clear-filters"),
    ].filter(Boolean);
    return el("div", "empty", ...lines.map((text) => el("p", "", text)), el("div", "actions", ...actions));
  }

  function draw() {
    // An address can ask for what an old copy does not have.
    if (data.oldShape) view = { ...view, kind: "all", new: false, exploited: false };
    const context = { now: Date.now(), isSaved, isNew };
    const inKev = view.kind === "exploited";
    const kev = applyView(data.kev, newView({ range: view.range, query: view.query }), context);
    result = applyView([...data.items, ...gone].sort(newestFirst), inKev ? { ...view, kind: "all" } : view, context);
    result.counts.kind.exploited = kev.shown.length;
    if (inKev) result.shown = kev.shown;
    const { shown } = result;
    const older = inKev ? kev.counts.older : result.counts.older;

    listEl.replaceChildren(...(view.mode === "digest" ? drawDigest(shown) : drawDays(shown)));
    if (!shown.length) listEl.append(emptyState(older));
    $("more").hidden = !shown.length || !older;
    $("more").replaceChildren(`${plural(older, "older item")} in the last 90 days. `, button("Show 90 days", "show-older", "text-button"));
    drawStatus();
    drawFilters();
  }

  function drawStatus() {
    const count = result.shown.length;
    const inKev = view.kind === "exploited";
    const text = view.saved && !inKev ? plural(count, "saved item") : `${inKev ? `${count} added to KEV` : plural(count, "item")} in ${LABELS.range[view.range]}`;
    // The same words again would be read out again.
    if ($("status").textContent !== text) $("status").textContent = text;

    const fresh = result.counts.only.new || 0;
    const total = data.items.filter(isNew).length;
    $("new-status").hidden = inKev || !canCountNew() || (total > 0 && !fresh);
    $("new-count").hidden = !fresh;
    $("mark-seen").hidden = inKev || !fresh;
    $("new-count").textContent = `${fresh} new`;
    if (base) $("new-since").textContent = `${fresh ? "since" : "Nothing new since"} ${localMoment(base)}`;
    document.title = `${total ? `(${total}) ` : ""}Security News`;

    $("kev-status").hidden = !data.kev.length || view.mode === "digest";
    $("kev-status").textContent = inKev ? "Back to all items" : `Known exploited: ${data.kev.filter((k) => inRange(k, 7, Date.now())).length} in 7 days`;
    $("digest-link").setAttribute("aria-current", view.mode === "digest" ? "page" : "false");
  }

  function drawUpdated() {
    if (!data.updated) return;
    const now = Date.now();
    $("updated").replaceChildren(isOldCopy ? "Not refreshed. Saved copy of " : "Updated ", momentTime(data.updated, localMoment(data.updated)), el("span", "wide-only", `, ${ago(data.updated, now)}`));
    // The build runs every few hours: a day and a half without one is a fault.
    $("updated").classList.toggle("is-stale", isOldCopy || now - data.updated > 36 * HOUR);

    const failed = data.sources.filter(isFailed).length;
    for (const id of ["sources-status", "sources-open", "credits"]) $(id).hidden = !data.sources.length;
    $("sources-open").disabled = false; // it only held its place
    $("sources-status").textContent = `${plural(data.sources.length, "source")}${failed ? `, ${failed} failed` : ""}`;
    $("sources-status").classList.toggle("is-stale", failed > 0);
    $("epss-date").textContent = data.epssDate ? `, ${longDate(data.epssDate)}` : "";
  }

  // ----- Filters -----

  const showSummaries = () => readStore(local, KEYS.summaries) !== "off";
  const shortcutsOn = () => readStore(local, KEYS.shortcuts) !== "off";

  /** The values that have items, whatever the other filters are, so nothing jumps. */
  function buildFilters() {
    const has = (test) => data.items.some(test);
    const isPresent = {
      kind: (id) => !data.oldShape && (id === "all" || (id === "exploited" ? data.kev.length > 0 : has((i) => i.kind === id))),
      range: () => true,
      only: (id) => id === "saved" || (id === "new" ? canCountNew() : has((i) => i.exploited)),
      publisher: (id) => has((i) => i.publisher === id),
      product: (id) => has((i) => i.products.includes(id)),
      display: () => true,
    };
    options = [];
    for (const [group, labels] of Object.entries(LABELS)) {
      $(`${group}-options`).replaceChildren();
      for (const [id, text] of Object.entries(labels)) {
        if (!isPresent[group](id)) continue;
        const label = optionTemplate.cloneNode(true);
        const input = label.querySelector("input");
        input.type = group === "kind" || group === "range" ? "radio" : "checkbox";
        input.name = group;
        input.value = id;
        label.querySelector(".option-text").textContent = text;
        if (group === "kind") label.dataset.kind = id;
        $(`${group}-options`).append(label);
        options.push({ group, id, input, label });
      }
    }
    form.hidden = false;
  }

  function drawFilters() {
    const active = activeFilters(view);
    const isOn = ({ group, id }) => (group === "display" ? showSummaries() : active.some((f) => f.group === group && f.id === id)
      || (group === "kind" && view.kind === id) || (group === "range" && view.range === Number(id)));
    for (const option of options) {
      const count = result.counts[option.group]?.[option.id] || 0;
      option.input.checked = isOn(option);
      if (!own(result.counts, option.group)) continue;
      option.label.querySelector(".count").textContent = count;
      option.label.classList.toggle("is-empty", !count);
    }
    // The KEV catalogue has no publisher, product or summary.
    for (const group of ["only", "publisher", "product", "kind"]) {
      $(`${group}-group`).hidden = (view.kind === "exploited" && group !== "kind") || !options.some((o) => o.group === group);
    }
    $("display-group").hidden = view.kind === "exploited";
    $("range-group").disabled = view.saved && view.kind !== "exploited";

    const extra = options.filter((o) => o.group === "product").slice(5);
    const open = allProducts || extra.some((o) => o.input.checked);
    for (const { label } of extra) label.hidden = !open;
    $("products-more").hidden = !extra.length;
    $("products-more").textContent = open ? "Show fewer" : `Show ${extra.length} more`;
    $("products-more").setAttribute("aria-expanded", open);

    const inForm = active.filter((f) => f.group !== "query").length;
    $("filters-badge").hidden = !inForm;
    $("filters-badge").textContent = inForm;
    $("rail-clear").hidden = !active.length;
    if ($("filter-sheet").open) $("sheet-status").textContent = $("status").textContent; // the open sheet silences the page
    $("sheet-done").textContent = `Show ${plural(result.shown.length, "item")}`;
    $("chips").replaceChildren(...active.map(({ group, id, label }) => {
      const chip = button(label, "remove-chip", "chip");
      chip.setAttribute("aria-label", `Remove filter: ${label}`);
      Object.assign(chip.dataset, { group, id });
      return el("li", "", chip);
    }));
    if (search.value.trim() !== view.query) search.value = view.query;
  }

  function readForm() {
    const f = new FormData(form);
    const only = f.getAll("only");
    const kind = f.get("kind") || "all";
    return forKev({
      ...view,
      // The digest has no KEV view.
      mode: kind === "exploited" ? "list" : view.mode,
      kind,
      // A disabled group is not in the form data.
      range: Number(f.get("range")) || view.range,
      publisher: new Set(f.getAll("publisher")),
      product: new Set(f.getAll("product")),
      ...Object.fromEntries(TOGGLES.map((id) => [id, only.includes(id)])),
    });
  }

  // ----- Changing the view -----

  /** `step` leaves one for the Back button. */
  function setView(next, step) {
    view = next;
    draw();
    if (step) window.scrollTo(0, 0);
    // Last, because Safari throws when the address changes too often.
    history[step ? "pushState" : "replaceState"](null, "", writeView(next) || "./");
  }

  /** For a control that goes away in use. Tab goes on to the first title. */
  const focusList = () => listEl.focus({ preventScroll: true });

  function markSeen() {
    base = data.updated;
    writeStore(session, KEYS.base, JSON.stringify({ base, at: Date.now() }));
    rows.clear();
    buildFilters();
    setView({ ...view, new: false });
    focusList();
  }

  function toggleSave(row) {
    const item = itemOf.get(row);
    if (item.kind === "exploited") return;
    // Another tab may have saved something since.
    saved = readSaved(local);
    const on = row.querySelector(".row-save").getAttribute("aria-pressed") !== "true"; // as the reader sees it
    if (on) saved.set(item.link, savedMeta(item));
    else saved.delete(item.link);
    const kept = writeSaved(local, saved);
    drawSaved();
    toast(!on ? "Removed from saved items" : kept ? "Saved in this browser" : "Not saved: the browser blocks site data");
  }

  /** The buttons and the count. The list stays as it is, so a slip can be put right. */
  function drawSaved() {
    for (const [item, row] of rows) row.querySelector(".row-save")?.setAttribute("aria-pressed", isSaved(item));
    result.counts.only.saved = applyView([...data.items, ...gone], view, { now: Date.now(), isSaved, isNew }).counts.only.saved;
    drawFilters();
  }

  function applyTheme() {
    const stored = readStore(local, KEYS.theme);
    const theme = stored === "light" || stored === "dark" ? stored : systemLight.matches ? "light" : "dark";
    root.dataset.theme = theme;
    $("theme-toggle").textContent = theme === "dark" ? "Light theme" : "Dark theme";
  }

  // ----- Dialogs -----

  function openDialog(id) {
    if (id === "sources-dialog") drawSources();
    if (id === "feeds-dialog") drawFeeds();
    $("keys-enabled").checked = shortcutsOn();
    $(id).append($("toast")); // outside an open dialog it is dimmed, and silent to a screen reader
    if (!$(id).open) $(id).showModal();
  }

  function drawSources() {
    const failed = data.sources.filter(isFailed);
    $("sources-summary").textContent = `${plural(data.sources.length, "source")} in the build of ${localMoment(data.updated)}. ${failed.length ? `${failed.length} failed: what the list already had from them stays until it ages out.` : "None failed."}`;
    $("sources-body").replaceChildren(...[...failed, ...data.sources.filter((s) => !isFailed(s))].map((s) => el("tr", "",
      el("td", "", link(s.home, s.name)),
      el("td", isFailed(s) ? "is-failed" : "", sourceState(s), el("span", "note", isFailed(s) ? s.detail : "")),
      Object.assign(named("Items", String(s.items)), { className: "number" }),
      named("Newest", dayTime(s.newest)),
      el("td", "", link(s.termsUrl, s.terms)))));
  }

  async function drawFeeds() {
    const all = [{ path: "data/feed.xml", title: "Everything" }];
    const show = () => {
      const groups = [["Closest to this view", closestFeeds(view, feeds)], ["All items", all],
        ...Object.entries(FEED_TYPES).map(([type, title]) => [title, feeds.filter((f) => f.type === type)])];
      $("feeds-list").replaceChildren(...groups.filter(([, of]) => of.length).flatMap(([title, of]) => [el("h3", "", title), el("ul", "", ...of.map(feedRow))]));
    };
    show();
    if (feeds.length) return;
    try {
      feeds = sanitiseFeeds(await (await fetch("data/feeds/index.json", { cache: "no-cache" })).json());
      show();
    } catch {
      // The feed of everything is on the list already.
    }
  }

  function feedRow(feed) {
    const copyButton = button("Copy address", "copy-feed");
    copyButton.dataset.path = feed.path;
    copyButton.setAttribute("aria-label", `Copy address: ${feed.title}`);
    return el("li", "feed", Object.assign(el("a", "", feed.title), { href: feed.path }), copyButton);
  }

  // ----- Keyboard -----

  const itemLinks = () => [...listEl.querySelectorAll(".item-link")];

  function focusItem(a) {
    a?.focus({ preventScroll: true });
    a?.closest("li").scrollIntoView({ block: "nearest" });
  }

  function moveFocus(step) {
    const links = itemLinks();
    const row = document.activeElement.closest(".row, .digest-list > li"); // not a list inside Details
    const at = links.findIndex((a) => row?.contains(a));
    // Nothing focused: the first item in view.
    focusItem(links[at < 0 ? links.findIndex((a) => a.getBoundingClientRect().top > 90) : at + step]);
  }

  function openSearch() {
    $("bar").classList.add("is-searching");
    search.focus();
  }

  function closeSearch() {
    $("bar").classList.remove("is-searching");
    if (wide.matches) search.blur();
    else $("search-open").focus();
  }

  function onKey(event) {
    const { key, target } = event;
    if (target === search && key === "Escape") {
      event.preventDefault();
      if (search.value) setView({ ...view, query: "" });
      else closeSearch();
      return;
    }
    if (event.ctrlKey || event.altKey || event.metaKey || !data || !shortcutsOn()) return;
    if (document.querySelector("dialog[open]") || target.matches("input:not([type=checkbox], [type=radio])")) return;
    const row = target.closest(".row");
    const keys = {
      j: () => moveFocus(1),
      k: () => moveFocus(-1),
      o: () => row && toggleDetails(row),
      s: () => row && toggleSave(row),
      "/": openSearch,
      "?": () => openDialog("keys-dialog"),
    };
    if (!own(keys, key)) return;
    event.preventDefault();
    keys[key]();
  }

  // ----- What each data-action does -----

  const CLICKS = {
    save: (b) => toggleSave(b.closest(".row")),
    details: (b) => toggleDetails(b.closest(".row")),
    "open-dialog": (b) => openDialog(b.dataset.dialog),
    "close-dialog": (b) => b.closest("dialog").close(),
    "copy-link": () => copy(location.origin + location.pathname + writeView(view), "Link to this view copied"),
    "copy-feed": (b) => copy(new URL(b.dataset.path, document.baseURI).href, "Feed address copied"),
    "copy-query": (b) => copy(huntingQuery(b.dataset.ids.split(" ")), "Hunting query copied"),
    "copy-digest": () => copy(digestMarkdown(digestHeading(), groupByKind(result.shown, data.oldShape)), "Digest copied as Markdown"),
    print: () => window.print(),
    digest: () => view.mode === "list" && setView({ ...view, mode: "digest", range: 7, kind: view.kind === "exploited" ? "all" : view.kind }, true),
    list: () => { setView({ ...view, mode: "list", range: 30 }, true); focusList(); },
    "show-kev": () => setView(view.kind === "exploited" ? newView() : newView({ kind: "exploited", range: 7 }), true),
    "show-new": () => { setView({ ...view, new: true }); focusList(); },
    "show-older": () => {
      const before = result.shown.length;
      setView({ ...view, range: 90 });
      focusList();
      if (view.mode === "list") focusItem(itemLinks()[before]); // the first of the older ones
    },
    "mark-seen": markSeen,
    "clear-filters": () => { setView(newView({ mode: view.mode })); focusList(); },
    "remove-chip": ({ dataset }) => {
      setView(withoutFilter(view, dataset.group, dataset.id));
      ($("chips").querySelector("button") || $("filters-open")).focus();
    },
    "more-products": () => { allProducts = $("products-more").getAttribute("aria-expanded") === "false"; drawFilters(); },
    "more-cves": (b) => {
      const more = [...b.previousElementSibling.querySelectorAll("[hidden]")];
      more.forEach((tr) => { tr.hidden = false; });
      more[0].querySelector("a").focus();
      b.remove();
    },
    "search-open": openSearch,
    "search-close": closeSearch,
    theme: () => { writeStore(local, KEYS.theme, root.dataset.theme === "dark" ? "light" : "dark"); applyTheme(); },
    reload: () => location.reload(),
  };

  function onClick(event) {
    const control = event.target.closest("[data-action]");
    const action = control?.dataset.action;
    if (!own(CLICKS, String(action))) return;
    if (control.matches("a")) {
      if (!data || event.ctrlKey || event.metaKey || event.shiftKey) return; // left to the browser
      event.preventDefault();
    }
    if (control.closest("#site-nav:popover-open")) $("site-nav").hidePopover();
    // Without the list, what does not need it works.
    if (data || /theme|reload|search|close|copy-/.test(action) || /feeds|keys/.test(control.dataset.dialog)) CLICKS[action](control);
  }

  /** One form: beside the list, or in the sheet on a phone. */
  function placeForm() {
    (wide.matches ? $("rail") : $("sheet-body")).append(form);
    $("filter-sheet").close();
  }

  function listen() {
    let searchTimer = 0;
    document.addEventListener("click", onClick);
    document.addEventListener("keydown", onKey);
    search.addEventListener("input", () => {
      // At once, so a filter or the list arriving before the timer keeps the words.
      view = { ...view, query: cleanText(search.value, 200) };
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => data && setView(view), 120);
    });
    $("search").addEventListener("submit", (event) => {
      event.preventDefault();
      focusList(); // and a phone's keyboard goes away
    });
    form.addEventListener("change", ({ target }) => {
      if (target.name === "display") {
        writeStore(local, KEYS.summaries, target.checked ? "on" : "off");
        root.classList.toggle("no-summaries", !target.checked);
      } else {
        setView(readForm());
      }
    });
    for (const dialog of document.querySelectorAll("dialog")) {
      let pressed = null;
      dialog.addEventListener("pointerdown", ({ target }) => { pressed = target; });
      // A click beside a dialog lands on the dialog itself, and so does one that ends a selection.
      dialog.addEventListener("click", ({ target }) => { if (target === dialog && pressed === dialog) dialog.close(); });
      dialog.addEventListener("close", () => document.body.append($("toast")));
    }
    $("keys-enabled").addEventListener("change", ({ target }) => writeStore(local, KEYS.shortcuts, target.checked ? "on" : "off"));
    window.addEventListener("popstate", () => {
      view = readView(location.search);
      if (data) draw();
    });
    window.addEventListener("storage", ({ key }) => {
      if (key !== KEYS.saved || !data) return;
      saved = readSaved(local); // another tab saved or removed something
      drawSaved();
    });
    wide.addEventListener("change", placeForm);
    systemLight.addEventListener("change", applyTheme);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || !data) return;
      drawUpdated();
      // Back after half an hour: a newer list, unless something is open.
      if (Date.now() - loadedAt > HOUR / 2 && !document.querySelector("dialog[open], [aria-expanded=true]")) load();
    });
  }

  // ----- Loading -----

  function showFailure(text) {
    if (data) return;
    $("status").textContent = "The list did not load";
    $("rail").firstElementChild.hidden = $("filters-open").hidden = $("sources-open").hidden = true;
    listEl.replaceChildren(el("div", "empty", el("p", "", text),
      el("div", "actions", button("Reload", "reload"), link("https://github.com/libre-devops/security-news/issues", "Report it on GitHub"))));
  }

  async function load() {
    const early = window.feedRequest; // started by the inline script in index.html
    window.feedRequest = null;
    const response = await (early || fetch("data/feeds.json", { cache: "no-cache" })).catch(() => null);
    if (!response) return showFailure("No connection and no saved copy of the list. Connect and reload.");
    if (!response.ok) return showFailure(`The server answered HTTP ${response.status}. Reload, or try again in a few minutes.`);
    const file = await response.json().then(readData).catch(() => null);
    if (!file) return showFailure("The file arrived incomplete. Reload, or try again in a few minutes.");
    loadedAt = Date.now();
    isOldCopy = response.headers.get("x-saved-copy") === "1";
    if (!data || file.updated !== data.updated) useData(file);
    drawUpdated();
  }

  function useData(file) {
    // A reader back from an article has the focus on its title, and keeps it in the new list.
    const held = document.activeElement.closest(".row, .digest-list > li")?.querySelector(".item-link").href;
    data = file;
    rows.clear();
    if (data.updated) {
      const seen = Date.parse(readStore(local, KEYS.seen));
      const visit = visitBase({ held: readJson(session, KEYS.base), seen, updated: data.updated, now: Date.now() });
      base = visit.base;
      writeStore(session, KEYS.base, JSON.stringify(visit));
      // An older copy must not turn the clock back.
      if (!(seen > data.updated)) writeStore(local, KEYS.seen, new Date(data.updated).toISOString());
    }
    // Items saved before titles were kept get theirs now.
    const untitled = data.items.filter((i) => isSaved(i) && !saved.get(i.link).title);
    for (const item of untitled) saved.set(item.link, savedMeta(item));
    if (untitled.length) writeSaved(local, saved);
    const links = new Set(data.items.map((i) => i.link));
    gone = [...saved].filter(([url]) => !links.has(url)).map(([url, meta]) => savedItem(url, meta));
    buildFilters();
    draw();
    focusItem(itemLinks().find((a) => a.href === held));
  }

  function registerWorker() {
    // The policy in index.html refuses a script URL from anywhere but here.
    const policy = window.trustedTypes?.createPolicy("securitynews", { createScriptURL: () => "sw.js" });
    // The page works without the worker, only not offline.
    navigator.serviceWorker?.register(policy ? policy.createScriptURL("") : "sw.js").catch(() => {});
  }

  applyTheme();
  root.classList.toggle("no-summaries", !showSummaries());
  placeForm();
  listen();
  load();
  window.addEventListener("load", registerWorker);
})();
