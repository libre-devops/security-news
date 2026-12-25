// The rules of js/app.js that page.test.mjs leaves open, read by a visitor in New York.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

// West of UTC, where a date with no time read as a moment falls on the day before.
process.env.TZ = "America/New_York";
const page = createRequire(import.meta.url)("../../js/app.js");
const NOW = Date.parse("2026-12-25T18:00:00Z");
const article = (changes) => ({ title: "A title", link: "https://example.org/a", published: "2026-12-24T10:00:00+00:00", kind: "post", source_group: "Microsoft", ...changes });
const apply = (items, view, isSaved = () => false) => page.applyView(items, page.newView(view), { now: NOW, isSaved, isNew: () => false });

test("a date with no time keeps the day the source gave, east and west of UTC", () => {
  const day = page.sanitiseArticle(article({ published: "2026-12-24T00:00:00+00:00", date_only: true, updated: "2026-12-26T00:00:00+00:00" }));
  assert.deepEqual([day.day, day.updatedDay], ["2026-12-24", "2026-12-26"]);
  const moment = page.sanitiseArticle(article({ published: "2026-12-24T00:00:00+00:00", updated: "2026-12-25T00:00:00+00:00" }));
  assert.deepEqual([moment.dateOnly, moment.day, moment.updatedDay], [false, "2026-12-23", "2026-12-24"], "midnight can be a real time in the new file");
  for (const published of ["2026-12-24T00:00:00Z", "2026-12-24T12:00:00+00:00"]) assert.equal(page.sanitiseArticle(article({ published }), true).day, "2026-12-24", published);
});

test("exploited means a KEV date, and the highest EPSS of an item counts", () => {
  const data = page.readData({
    schema: 2,
    cves: { "CVE-2026-1001": { epss: 0.4 }, "CVE-2026-1002": { kev: "2026-12-20", due: "soon", ransomware: "no", epss: 0.2 }, "CVE-2026-1003": { kev: "yes", epss: 7 }, bad: {} },
    kev: { version: "2026.12.23", recent: [
      { id: "CVE-2026-1003", name: "Old", vendor: "V", product: "P", added: "2026-12-01", due: "x" },
      { id: "CVE-2026-1002", vendor: "Acme", product: "Gate (AG)", added: "2026-12-20", due: "2026-12-23" },
      { id: "nope", added: "2026-12-20" }, { id: "CVE-2026-1004", added: "soon" }] },
    epss: { date: "2026-12-24" },
    articles: [article({ link: "https://example.org/1", cves: ["CVE-2026-1001"] }), article({ link: "https://example.org/2", cves: ["CVE-2026-1001", "CVE-2026-1002"] }), article({ link: "https://example.org/3", cves: ["CVE-2026-1003"] })],
  });
  assert.deepEqual(data.items.map((i) => [i.exploited, i.epss]), [[false, 0.4], [true, 0.4], [false, 0]]);
  assert.deepEqual([...data.cves], [
    ["CVE-2026-1001", { kev: "", due: "", ransomware: false, epss: 0.4 }],
    ["CVE-2026-1002", { kev: "2026-12-20", due: "", ransomware: false, epss: 0.2 }],
    ["CVE-2026-1003", { kev: "", due: "", ransomware: false, epss: null }],
  ]);
  assert.deepEqual(data.kev.map((k) => [k.title, k.kind, k.due]), [["CVE-2026-1002 Acme Gate (AG)", "exploited", "2026-12-23"], ["CVE-2026-1003 Old", "exploited", ""]]);
  assert.deepEqual(data.byCve.get("CVE-2026-1002").map((i) => i.link), ["https://example.org/2"], "a KEV row is not an item that names the id");
  assert.deepEqual([data.kevVersion, data.epssDate], ["2026.12.23", "2026-12-24"]);
  const kev = (query) => apply(data.kev, { query }).shown.length;
  assert.deepEqual([kev("acme"), kev("(ag)"), kev("post"), kev("other")], [1, 1, 0, 0], "a KEV row is found by its own words only");
});

test("the search reads each text of an item, and typographic marks and accents do not matter", () => {
  const item = page.sanitiseArticle(article({ title: "What\u2019s new", summary: "Z\u00fcrich", source: "Some feed", vendor: "Acme", source_group: "AWS", kind: "detection", products: [{ id: "entra" }], cves: ["CVE-2026-1001"] }));
  for (const query of ["what's", "what\u2019s", "zurich", "ZÜRICH", "some feed", "acme", "aws", "detection", "entra", "cve-2026-1001"]) assert.equal(apply([item], { query }).shown.length, 1, query);
});

test("what the page takes from an item", () => {
  const read = (changes) => page.sanitiseArticle(article(changes));
  assert.equal(read({ message_id: "MC1" }).adminOnly, true);
  assert.equal(read({ link: "https://admin.microsoft.com/#/MessageCenter/:/messages/MC1" }).adminOnly, true);
  assert.equal(read({ link: "https://admin.microsoft.com.example/" }).adminOnly, false);
  assert.deepEqual([read({ counts: { entries: 6 } }).entries, read({ counts: { entries: "6" } }).entries], [6, 0]);
  assert.equal(read({ cves: [...Array(60).keys()].map((n) => `CVE-2026-${1000 + n}`) }).cves.length, 40);
  assert.equal(read({ links: Array(30).fill({ url: "https://example.org/" }) }).links.length, 15);
  assert.equal(page.isSafeUrl("https://:secret@example.org/"), false);
  assert.equal(page.cleanText("a\u0085b\u009bc\u007f\n", 9), "abc", "the control characters after ASCII too");
  assert.deepEqual(read({ cves: [`CVE-2026-${"1".repeat(19)}`, `CVE-2026-${"1".repeat(20)}`] }).cves, [`CVE-2026-${"1".repeat(19)}`], "an id as long as the record format allows, and no longer");
  const [short, long] = read({ links: [{ url: "https://example.org/\u202egnp.exe" }, { url: `https://example.org/${"a".repeat(900)}` }] }).links;
  assert.deepEqual([short.label, long.label.length], ["https://example.org/gnp.exe", 200], "an address shown as text is cleaned like any other");
});

test("a value of the wrong type costs its own field, never the list", () => {
  // Every conversion to a string or a number throws on this one.
  const bad = { toString: null, valueOf: null };
  const read = (changes) => page.readData({ schema: 2, articles: [article(changes)] }).items;
  for (const wrong of [bad, ["2026-12-20"], 5, true, null]) {
    for (const key of ["updated", "first_seen", "source_group", "kind", "cves", "products", "children", "links", "counts", "body", "vendor", "source", "summary"]) assert.equal(read({ [key]: wrong }).length, 1, key);
    for (const key of ["cves", "products", "children", "links"]) assert.equal(read({ [key]: [wrong] }).length, 1, `${key}, inside`);
    for (const key of ["published", "title", "link"]) assert.equal(read({ [key]: wrong }).length, 0, key);
    const file = page.readData({
      schema: 2, lastUpdated: wrong, articles: [article({ cves: ["CVE-2026-1001"] })], cves: { "CVE-2026-1001": { kev: wrong, due: wrong, epss: wrong } },
      kev: { version: wrong, recent: [{ id: "CVE-2026-1001", name: "Named", added: "2026-12-20", due: wrong }, { id: wrong, added: wrong }] },
      epss: { date: wrong }, sources: [{ name: "Feed", home: wrong, status: wrong, items: wrong, newest: wrong, last_ok: wrong }],
    });
    assert.deepEqual([file.items.length, file.updated, file.kev.length, file.kev[0].due, file.epssDate], [1, null, 1, "", ""]);
    assert.deepEqual(file.cves.get("CVE-2026-1001"), { kev: "", due: "", ransomware: false, epss: null });
    assert.equal(file.sources[0].newest, "");
    assert.match(page.sourceState(file.sources[0]), /^OK/);
    assert.equal(page.readData({ schema: wrong, articles: [article()] }).items.length, 1);
    const saved = page.savedItem("https://example.org/gone", { title: wrong, source: wrong, published: wrong, kind: wrong, group: wrong });
    assert.deepEqual([saved.title, saved.day], ["https://example.org/gone", ""]);
  }
  assert.equal(page.longDate("2026-13-45"), "", "a date that is not one");
});

test("the newest item of a source is a day, whatever comes after it", () => {
  const [source] = page.readData({ schema: 2, sources: [{ name: "Feed", newest: "2026-12-11T09:00:00+00:00", items: 3, status: "ok" }] }).sources;
  assert.equal(source.newest, "2026-12-11");
});

test("a browser that blocks storage keeps what the reader chose until the page is closed", () => {
  const blocked = () => { throw new DOMException("denied", "SecurityError"); };
  const link = "https://example.org/a";
  assert.equal(page.writeSaved(blocked, new Map([[link, { title: "A" }]])), false, "the reader is told it is not kept");
  assert.equal(page.readSaved(blocked).get(link).title, "A");
  const held = new Map();
  const open = () => ({ getItem: (key) => held.get(key) ?? null, setItem: (key, value) => held.set(key, value) });
  assert.equal(page.writeSaved(open, new Map()), true);
  assert.equal(page.readSaved(open).size, 0, "storage that works again is what counts");
});

test("the line that offers older items counts what 90 days would add", () => {
  const items = ["2026-12-20", "2026-10-20", "2026-08-01"].map((day) => page.sanitiseArticle(article({ link: `https://example.org/${day}`, published: day, date_only: true })));
  const gone = page.savedItem("https://example.org/gone", { title: "Gone", published: "2026-10-01" });
  assert.equal(apply([...items, gone], {}, (i) => i === gone).counts.older, 1);
  assert.equal(apply([...items, gone], { saved: true }, (i) => i === gone).counts.older, 0);
});

test("a visit lasts six hours", () => {
  const at = NOW;
  const base = (hours) => page.visitBase({ held: { base: 1000, at }, seen: 2000, updated: 3000, now: at + hours * 3600000 }).base;
  assert.deepEqual([base(5.9), base(6.1)], [1000, 2000]);
});

test("one switch comes off alone, the digest goes back to its own range, and the KEV view keeps no filter it cannot use", () => {
  const view = page.readView("?new=1&saved=1&exploited=1");
  assert.equal(page.writeView(view), "?new=1&saved=1&exploited=1");
  assert.equal(page.writeView(page.withoutFilter(view, "only", "saved")), "?new=1&exploited=1");
  assert.equal(page.withoutFilter(page.readView("?view=digest&range=90"), "range", "90").range, 7);
  assert.equal(page.writeView(page.readView("?kind=exploited&publisher=splunk&product=entra&saved=1&range=90&q=x")), "?kind=exploited&range=90&q=x");
});

test("a saved item keeps its time, and the digest leaves out a kind with nothing in it", () => {
  const item = page.sanitiseArticle(article());
  assert.equal(page.savedItem(item.link, page.savedMeta(item)).when, item.when);
  assert.deepEqual(page.groupByKind([item], false).map(([title]) => title), ["Posts"]);
  assert.deepEqual(page.groupByKind([], true), []);
  assert.match(page.digestMarkdown("x", [["Posts", [{ ...item, link: "https://example.org/a b" }]]]), /\(https:\/\/example\.org\/a%20b\)/);
  assert.deepEqual(page.sanitiseFeeds([{ file: "a.xml", title: "A", type: "constructor" }, { file: "a.xml", title: " ", type: "kind" }]), []);
  assert.equal(page.ago(NOW - 30 * 3600000, NOW), "30 hours ago");
});
