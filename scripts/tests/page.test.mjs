// The functions of js/app.js that only read their arguments: what the page takes from the data,
// what it shows, and what it copies.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

// The page shows the reader's own time, so the tests fix one.
process.env.TZ = "Europe/London";
const page = createRequire(import.meta.url)("../../js/app.js");
const sample = () => JSON.parse(readFileSync(new URL("fixtures/feeds.sample.json", import.meta.url), "utf8"));

const NOW = Date.parse("2026-12-25T08:14:00Z");
const LAST_VISIT = Date.parse("2026-12-24T08:10:00Z");
const article = (changes) => ({ title: "A title", link: "https://example.org/a", published: "2026-12-24T10:00:00+00:00", kind: "post", source_group: "Microsoft", ...changes });
const show = (data, view, { saved = [], base = null } = {}) => page.applyView(data.items, page.newView(view), {
  now: NOW,
  isSaved: (item) => saved.includes(item.link),
  isNew: (item) => base !== null && item.firstSeen > base,
});

test("only http and https URLs with no user name in them become links", () => {
  for (const good of ["https://example.org/a?b=c#d", "http://example.org"]) assert.equal(page.isSafeUrl(good), true, good);
  for (const bad of ["javascript:alert(1)", " JavaScript:alert(1)", "data:text/html,x", "blob:https://example.org/1", "/relative", "",
    "https://bank.example@evil.example/", "https://user:pass@example.org/", null, undefined, 7, {}, ["https://example.org"]]) {
    assert.equal(page.isSafeUrl(bad), false, String(bad));
  }
});

test("text loses control characters and the marks that reverse it, and is cut whole", () => {
  assert.equal(page.cleanText(" a\u0000b\u202ecod.exe\u2066 ", 50), "abcod.exe");
  assert.equal(page.cleanText("one\n\ntwo\tthree", 50), "one\n\ntwo\tthree");
  assert.equal(page.cleanText("ab\ud83d\ude80", 3), "ab");
  for (const other of [null, undefined, 5, {}, ["x"]]) assert.equal(page.cleanText(other, 5), "");
});

test("an article with no usable link, title or date is dropped", () => {
  assert.equal(page.sanitiseArticle(article()).title, "A title");
  for (const bad of [null, "text", [], article({ link: "javascript:alert(1)" }), article({ link: undefined }), article({ title: " " }),
    article({ title: ["x"] }), article({ published: "soon" }), article({ published: undefined })]) {
    assert.equal(page.sanitiseArticle(bad), null);
  }
});

test("ids that are not in the page's lists do not get through", () => {
  const item = page.sanitiseArticle(article({
    kind: "constructor", source_group: "__proto__", products: [{ id: "sentinel" }, { id: "x\" onclick" }, null, "entra", { id: "splunk" }],
    cves: ["CVE-2026-900001", "CVE-2026-900001", "cve-2026-1", "CVE-2026-1<b>", 5], children: [{ title: "a", link: "data:x" }, { title: "b", link: "https://example.org/b", ref: "javascript:x" }, null],
    links: [{ label: "bad", url: "javascript:x" }, { url: "https://example.org/c" }],
  }));
  assert.equal(item.kind, "post");
  assert.equal(item.publisher, "other");
  assert.deepEqual(item.products, ["sentinel"]);
  assert.deepEqual(item.cves, ["CVE-2026-900001"]);
  assert.deepEqual(item.children, [{ title: "b", link: "https://example.org/b", ref: "" }]);
  assert.deepEqual(item.links, [{ url: "https://example.org/c", label: "https://example.org/c" }]);
});

test("the sample file reads whole", () => {
  const raw = sample();
  const data = page.readData(raw);
  assert.equal(data.items.length, raw.articles.length);
  assert.equal(data.kev.length, raw.kev.recent.length);
  assert.equal(data.sources.length, raw.sources.length);
  assert.equal(data.oldShape, false);
  assert.ok(data.items.some((i) => i.title.includes("<script>")), "a title with markup stays the text it is");
  const waf = data.items.find((i) => i.title.startsWith("Addressing CVE-2026-900001"));
  assert.equal(waf.exploited, true);
  assert.equal(page.shortScore(waf.epss), "0.99");
  assert.ok(data.byCve.get("CVE-2026-900001").includes(waf));
});

test("a broken file gives an empty list, not an error", () => {
  for (const raw of [null, [], "x", {}, { schema: 2, articles: {}, kev: { recent: "x" }, sources: 5, cves: ["x"], epss: null }]) {
    assert.deepEqual(page.readData(raw).items, []);
  }
});

test("a link that is listed twice is shown once", () => {
  assert.equal(page.readData({ articles: [article(), article({ title: "Again" })] }).items.length, 1);
});

test("the file from before December 2026 still works", () => {
  const data = page.readData({
    lastUpdated: "2026-12-20T06:00:00+00:00",
    articles: [
      { title: "Bulletin", link: "https://example.org/1", published: "2026-12-19T12:00:00+00:00", source_group: "Official Google Cloud", products: [{ id: "gcp-security" }] },
      { title: "Post", link: "http://example.org/2", published: "2026-12-19T09:30:00+00:00", source_group: "TechCommunity", products: [{ id: "sentinel" }] },
    ],
  });
  assert.equal(data.oldShape, true);
  assert.deepEqual(data.items.map((i) => [i.title, i.publisher, i.dateOnly]), [["Bulletin", "google-cloud", true], ["Post", "microsoft", false]]);
  assert.deepEqual(page.groupByKind(data.items, true).map(([title, of]) => [title, of.length]), [["Items", 2]]);
  assert.deepEqual([data.kev, data.sources], [[], []]);
});

test("the list is newest first, and an item with no time leads its day", () => {
  const data = page.readData({ schema: 2, articles: [
    article({ link: "https://example.org/1", title: "early", published: "2026-12-24T01:00:00+00:00" }),
    article({ link: "https://example.org/2", title: "late", published: "2026-12-24T20:00:00+00:00" }),
    article({ link: "https://example.org/3", title: "all day", published: "2026-12-24T00:00:00+00:00", date_only: true }),
    article({ link: "https://example.org/4", title: "next day", published: "2026-12-25T00:10:00+00:00" }),
  ] });
  assert.deepEqual(data.items.map((i) => i.title), ["next day", "all day", "late", "early"]);
  assert.deepEqual(page.groupByDay(data.items).map(([day, of]) => [day, of.length]), [["2026-12-25", 1], ["2026-12-24", 3]]);
});

test("dates read as the house style has them", () => {
  assert.equal(page.longDate("2026-12-23", true), "Wednesday 23 December 2026");
  assert.equal(page.longDate("2026-12-03"), "3 December 2026");
  assert.equal(page.longDate("soon"), "");
  const summer = Date.parse("2026-07-01T23:30:00Z");
  assert.deepEqual([page.localDay(summer), page.clock(summer), page.utcMoment(summer)], ["2026-07-02", "00:30", "1 July 2026, 23:30 UTC"]);
  assert.equal(page.ago(NOW - 2 * 3600000, NOW), "2 hours ago");
  assert.equal(page.ago(NOW - 20 * 60000, NOW), "20 minutes ago");
  assert.equal(page.ago(NOW - 72 * 3600000, NOW), "3 days ago");
  assert.equal(page.ago(NOW + 3600000, NOW), "this minute", "a clock that is behind");
  assert.deepEqual([page.plural(1, "item"), page.plural(0, "item"), page.plural(2, "entry", "entries")], ["1 item", "0 items", "2 entries"]);
});

test("a score is rounded down on a row", () => {
  assert.deepEqual([0.9984, 0.1, 0.759].map(page.shortScore), ["0.99", "0.10", "0.75"]);
});

test("the search wants every word, in any of the texts an item has", () => {
  const data = page.readData(sample());
  const titles = (query) => show(data, { query, range: 90 }).shown.map((i) => i.title);
  assert.ok(titles("northwind GATEWAY").length > 1);
  assert.equal(titles("northwind zzz").length, 0);
  assert.ok(titles("cve-2026-900001").includes("Northwind Gateway exploitation"), "a CVE id that the title does not have");
  const batch = data.items.find((i) => i.children.length === 8);
  assert.deepEqual(titles(batch.children[7].title), [batch.title], "a title inside a group");
  const post = data.items.find((i) => i.body);
  assert.ok(titles(post.body.split("\n")[0]).includes(post.title), "the text under Details");
});

test("the range keeps a date with no time when any part of its day is inside", () => {
  const item = (published, dateOnly) => page.sanitiseArticle(article({ published, date_only: dateOnly }));
  assert.equal(page.inRange(item("2026-12-24T00:00:00+00:00", true), 1, NOW), true);
  assert.equal(page.inRange(item("2026-12-23T00:00:00+00:00", true), 1, NOW), false);
  assert.equal(page.inRange(item("2026-12-24T08:00:00+00:00"), 1, NOW), false);
  assert.equal(page.inRange(item("2026-12-24T09:00:00+00:00"), 1, NOW), true);
});

test("each count is what a tick on that value would show", () => {
  const data = page.readData(sample());
  const base = { range: 30, publisher: new Set(["microsoft"]), product: new Set(["sentinel", "entra"]), query: "sample" };
  const context = { base: LAST_VISIT, saved: [data.items[0].link, data.items.at(-1).link] };
  for (const extra of [{}, { kind: "change" }, { exploited: true }, { new: true }]) {
    const view = { ...base, ...extra };
    const { counts } = show(data, view, context);
    for (const kind of Object.keys(page.LABELS.kind).filter((id) => id !== "exploited")) {
      assert.equal(counts.kind[kind] || 0, show(data, { ...view, kind }, context).shown.length, `kind ${kind}`);
    }
    // Ticks in a group add up, so the count of one value is the view with only that one ticked.
    for (const group of ["publisher", "product"]) {
      for (const id of Object.keys(page.LABELS[group])) {
        assert.equal(counts[group][id] || 0, show(data, { ...view, [group]: new Set([id]) }, context).shown.length, `${group} ${id}`);
      }
    }
    for (const id of Object.keys(page.LABELS.only)) {
      assert.equal(counts.only[id] || 0, show(data, { ...view, [id]: true }, context).shown.length, `only ${id}`);
    }
  }
});

test("the line under the list counts what the range hides", () => {
  const data = page.readData(sample());
  const month = show(data, { kind: "advisory" });
  const quarter = show(data, { kind: "advisory", range: 90 });
  assert.ok(month.counts.older > 0);
  assert.equal(month.counts.older, quarter.shown.length - month.shown.length);
  assert.equal(quarter.counts.older, 0);
});

test("Saved only sets the range aside", () => {
  const data = page.readData(sample());
  const old = data.items.at(-1);
  assert.deepEqual(show(data, { range: 1, saved: true }, { saved: [old.link] }).shown, [old]);
});

test("a view goes into the address bar and comes back", () => {
  assert.equal(page.writeView(page.newView()), "");
  assert.equal(page.writeView(page.newView({ mode: "digest" })), "?view=digest");
  const view = page.newView({ kind: "advisory", range: 90, publisher: new Set(["splunk", "aws"]), product: new Set(["entra"]), query: "ruby & \"rails\"", new: true, exploited: true });
  assert.deepEqual(page.readView(page.writeView(view)), view);
  const digest = page.newView({ mode: "digest", range: 30 });
  assert.equal(page.writeView(digest), "?view=digest&range=30");
  assert.deepEqual(page.readView("?view=digest&range=30"), digest);
});

test("what the address bar asks for is checked against the lists", () => {
  assert.deepEqual(page.readView("?view=x&kind=constructor&range=toString&publisher=__proto__&publisher=<b>&product=sentinel2&new=yes&saved=0"), page.newView());
  assert.equal(page.readView("?view=digest&kind=exploited").kind, "all");
  assert.equal(page.readView(`?q=${"a".repeat(500)}`).query.length, 200);
});

test("each filter that is on has a name and comes off alone", () => {
  let view = page.readView("?kind=research&range=7&publisher=aws&publisher=cisa&product=entra&exploited=1&q=x");
  assert.deepEqual(page.activeFilters(view).map((f) => f.label), ["Threat research", "7 days", "AWS", "CISA", "Entra", "Exploited only", "\"x\""]);
  view = page.withoutFilter(view, "publisher", "aws");
  assert.deepEqual([...view.publisher], ["cisa"]);
  for (const { group, id } of page.activeFilters(view)) view = page.withoutFilter(view, group, id);
  assert.deepEqual(view, page.newView());
});

test("a visit keeps its starting point over a reload and not over a night", () => {
  const updated = Date.parse("2026-12-25T06:14:00Z");
  const first = page.visitBase({ held: null, seen: NaN, updated, now: NOW });
  assert.equal(first.base, updated, "a first visit has nothing new");
  const second = page.visitBase({ held: null, seen: LAST_VISIT, updated, now: NOW });
  assert.equal(second.base, LAST_VISIT);
  assert.deepEqual(page.visitBase({ held: second, seen: updated, updated, now: NOW + 3600000 }), second);
  const morning = { held: second, seen: updated, updated: updated + 86400000, now: NOW + 86400000 };
  assert.equal(page.visitBase(morning).base, updated);
  assert.equal(page.visitBase({ held: null, seen: updated + 1, updated, now: NOW }).base, updated, "an older copy of the file");
  assert.equal(page.visitBase({ held: { base: "x", at: "y" }, seen: LAST_VISIT, updated, now: NOW }).base, LAST_VISIT);
});

test("new counts the items first seen after the last visit", () => {
  const data = page.readData(sample());
  const expected = sample().articles.filter((a) => Date.parse(a.first_seen) > LAST_VISIT).length;
  assert.ok(expected > 0);
  assert.equal(show(data, { new: true, range: 90 }, { base: LAST_VISIT }).shown.length, expected);
  assert.equal(show(data, { new: true, range: 90 }).shown.length, 0);
});

/** Enough of localStorage for the page: what it holds outlives the code that wrote it. */
function fakeStore(entries = {}) {
  const held = new Map(Object.entries(entries));
  const storage = { getItem: (key) => held.get(key) ?? null, setItem: (key, value) => held.set(key, String(value)) };
  return () => storage;
}

test("saved items survive a reload", () => {
  const store = fakeStore();
  const item = page.readData(sample()).items[0];
  page.writeSaved(store, new Map([[item.link, page.savedMeta(item)]]));
  // A second copy of the script, as after a reload: the old one read the list before the
  // constants it needed were set, and lost it.
  const file = createRequire(import.meta.url).resolve("../../js/app.js");
  const fresh = {};
  new Function("module", readFileSync(file, "utf8"))(fresh);
  const saved = fresh.exports.readSaved(store);
  assert.deepEqual([...saved.keys()], [item.link]);
  assert.equal(saved.get(item.link).title, item.title);
});

test("the list the old page kept is read, and what is not a link is left out", () => {
  const store = fakeStore({ "securitynews-bookmarks": JSON.stringify(["https://example.org/a", "javascript:alert(1)", 5, "http://example.org/b"]) });
  assert.deepEqual([...page.readSaved(store).keys()], ["https://example.org/a", "http://example.org/b"]);
  for (const broken of ["{", "null", "5", "{}"]) assert.equal(page.readSaved(fakeStore({ "securitynews-bookmarks": broken })).size, 0);
});

test("a browser that blocks storage gets an empty list and a false, not an error", () => {
  const blocked = () => { throw new DOMException("denied", "SecurityError"); };
  assert.equal(page.readSaved(blocked).size, 0);
  assert.equal(page.writeSaved(blocked, new Map([["https://example.org/a", {}]])), false);
});

test("a saved item that has left the data is still a row", () => {
  const item = page.readData(sample()).items.find((i) => i.dateOnly);
  const back = page.savedItem(item.link, JSON.parse(JSON.stringify(page.savedMeta(item))));
  for (const key of ["title", "source", "day", "dateOnly", "kind", "publisher"]) assert.equal(back[key], item[key], key);
  assert.equal(back.gone, true);
  const bare = page.savedItem("https://example.org/a", {});
  assert.deepEqual([bare.title, bare.day], ["https://example.org/a", ""]);
  const counts = page.applyView([back], page.newView({ range: 90 }), { now: NOW, isSaved: () => true, isNew: () => false });
  assert.deepEqual([counts.shown.length, counts.counts.only.saved], [0, 1], "only Saved only shows it");
});

test("the hunting query names one id, or at most twenty", () => {
  assert.equal(page.huntingQuery(["CVE-2026-900001"]), [
    "DeviceTvmSoftwareVulnerabilities",
    "| where CveId == \"CVE-2026-900001\"",
    "| summarize Devices = dcount(DeviceId) by SoftwareVendor, SoftwareName, SoftwareVersion",
    "| order by Devices desc",
  ].join("\n"));
  const many = page.huntingQuery([...Array(30).keys()].map((n) => `CVE-2026-${1000 + n}`));
  assert.equal(many.match(/CVE-/g).length, 20);
  assert.match(many, /\| where CveId in \("CVE-2026-1000", /);
  assert.match(many, /by CveId, SoftwareVendor/);
  assert.doesNotMatch(page.huntingQuery(["CVE-2026-900001", "\") | take 1"]), /take/);
});

test("the digest leads with what is exploited and pastes as Markdown", () => {
  const data = page.readData(sample());
  const groups = page.groupByKind(show(data, { range: 7 }).shown);
  assert.deepEqual(groups.map(([title]) => title), ["Advisories", "Threat research", "Detections", "Product changes", "Posts"]);
  for (const [, items] of groups) assert.deepEqual(items.map((i) => i.exploited), items.map((i) => i.exploited).sort((a, b) => b - a));

  const item = page.sanitiseArticle(article({ title: "A [b] <c> *d*\n| e", link: "https://example.org/x_(y)", source: "Some_Blog" }));
  assert.equal(page.digestMarkdown("Security news: 7 days", [["Posts", [item, { ...item, exploited: true }]]]), [
    "# Security news: 7 days",
    "",
    "## Posts",
    "",
    "- [A \\[b\\] \\<c\\> \\*d\\* \\| e](https://example.org/x_%28y%29) (Some\\_Blog, 24 December 2026)",
    "- **Exploited** [A \\[b\\] \\<c\\> \\*d\\* \\| e](https://example.org/x_%28y%29) (Some\\_Blog, 24 December 2026)",
    "",
  ].join("\n"));
});

test("the feeds dialog takes only file names of its own form", () => {
  const index = JSON.parse(readFileSync(new URL("fixtures/feeds/index.json", import.meta.url), "utf8"));
  const feeds = page.sanitiseFeeds(index);
  assert.equal(feeds.length, index.length);
  for (const file of ["../feed.xml", "a/b.xml", "https://example.org/a.xml", "a.json", "A.xml", "", undefined]) {
    assert.deepEqual(page.sanitiseFeeds([{ ...index[0], file }]), [], String(file));
  }
  assert.deepEqual(page.sanitiseFeeds({ not: "a list" }), []);
  const closest = (query) => page.closestFeeds(page.readView(query), feeds).map((f) => f.path);
  assert.deepEqual(closest("?kind=advisory&publisher=splunk&product=sentinel"), ["data/feeds/kind-advisory.xml", "data/feeds/from-splunk.xml", "data/feeds/product-sentinel.xml"]);
  assert.deepEqual(closest("?exploited=1"), ["data/feeds/kev.xml"]);
  assert.deepEqual(closest(""), []);
});

test("every state of a source has words", () => {
  const { sources } = page.readData(sample());
  const state = (status) => page.sourceState({ status, items: 2, lastOk: Date.parse("2026-12-22T06:00:00Z") });
  assert.deepEqual(["ok", "skipped", "error", "empty"].map(state), ["OK", "Not read in this build", "Failed, last read 22 December 2026", "Empty, last read 22 December 2026"]);
  assert.equal(page.sourceState({ status: "ok", items: 0 }), "OK, nothing recent");
  assert.equal(page.sourceState({ status: "error", lastOk: NaN }), "Failed");
  assert.equal(sources.filter(page.isFailed).length, 2);
});
