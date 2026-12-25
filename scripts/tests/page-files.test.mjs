// The files of the page against each other: the hashes in index.html, the ids the script looks
// for, the policy, and the lines of the deploy that rewrite them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const root = new URL("../../", import.meta.url);
const read = (path) => readFileSync(new URL(path, root), "utf8");
const hash = (kind, text) => `${kind}-${createHash(kind).update(text).digest("base64")}`;
const html = read("index.html");
const script = read("js/app.js");
const styles = read("css/styles.css");
const worker = read("sw.js");
const manifest = JSON.parse(read("manifest.json"));

test("the integrity in index.html is the hash of js/app.js", () => {
  const found = [...html.matchAll(/integrity="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(found, [hash("sha384", script)], "new value: openssl dgst -sha384 -binary js/app.js | openssl base64 -A");
});

test("the policy allows the one inline script by its hash", () => {
  const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  assert.equal(inline.length, 1);
  assert.doesNotMatch(inline[0], /\n/, "the deploy reads it with a grep, a line at a time");
  assert.deepEqual(html.match(/'sha256-[^']*'/g), [`'${hash("sha256", inline[0])}'`]);
});

test("the policy stays closed, and no markup needs it open", () => {
  for (const line of ["default-src 'self'", "style-src 'self'", "object-src 'none'", "base-uri 'none'", "require-trusted-types-for 'script'"]) assert.ok(html.includes(line), line);
  assert.doesNotMatch(html, /unsafe-|\sstyle=|<style|\son[a-z]+=/i);
  assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|setAttribute\("(style|on)/);
});

test("the download of the list starts before the stylesheet, which would hold the inline script back", () => {
  const [inline, sheet, app] = ["<script>", "rel=\"stylesheet\"", "src=\"js/app.js\""].map((part) => html.indexOf(part));
  assert.ok(inline > 0 && inline < sheet && sheet < app);
});

test("every colour has the contrast it needs in both themes, and paper gets the light one", () => {
  const colours = (block) => Object.fromEntries([...block.matchAll(/--([a-z-]+): (#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
  const light = colours(styles.match(/^:root \{([^}]*)\}/m)[1]);
  const dark = colours(styles.match(/@media screen \{\s*\[data-theme="dark"\] \{([^}]*)\}/)[1]);
  assert.deepEqual(Object.keys(light).sort(), Object.keys(dark).sort());
  const luminance = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const contrast = (a, b) => { const [low, high] = [luminance(a), luminance(b)].sort((x, y) => x - y); return (high + 0.05) / (low + 0.05); };
  for (const [name, theme] of Object.entries({ light, dark })) {
    for (const under of ["bg", "bg-raised", "bg-sunken"]) {
      for (const text of ["text", "text-soft", "text-muted", "link", "danger", "warn", "advisory", "research", "detection", "change"]) assert.ok(contrast(theme[text], theme[under]) >= 4.5, `${name}: ${text} on ${under}`);
      assert.ok(contrast(theme.control, theme[under]) >= 3, `${name}: control on ${under}`);
    }
    assert.ok(contrast(theme.control, theme.selected) >= 3, `${name}: the edge of a chosen filter`);
  }
});

test("the page takes nothing from another site", () => {
  for (const [, url] of html.matchAll(/<(?:script|img|link)\b[^>]*\s(?:src|href)="([^"]*)"/g)) {
    if (url !== "https://security.libredevops.org/") assert.doesNotMatch(url, /^(https?:)?\/\//, url);
  }
  assert.doesNotMatch(styles, /url\(|@import/);
});

test("the patterns of the deploy still find what they replace", () => {
  const steps = read(".github/workflows/fetch-feeds.yml");
  assert.ok(steps.includes('s|securitynews-v[^\\"]*|'), "the workflow has changed: look at this test again");
  assert.equal(worker.match(/securitynews-v[^"]*/g).length, 1);
  assert.doesNotMatch(worker.match(/DATA_CACHE = "([^"]*)"/)[1], /^securitynews-v/);
});

test("every file the page, the worker and the manifest name exists and is deployed", () => {
  const precached = [...worker.match(/STATIC_ASSETS = \[([^\]]*)\]/)[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  const named = [
    ...[...html.matchAll(/(?:src|href)="([^":?#]+)"/g)].map((m) => m[1]),
    ...precached.map((path) => path.slice(1) || "index.html"),
    ...manifest.icons.map((icon) => icon.src),
    "sw.js",
  ].filter((path) => path !== "./" && !path.startsWith("data/"));
  const copied = read(".github/workflows/fetch-feeds.yml").match(/^\s*cp index\.html.*_site\/$/m)[0];
  for (const path of new Set(named)) {
    assert.ok(existsSync(new URL(path, root)), `${path} exists`);
    assert.ok(/^(css|js|icons)\//.test(path) || copied.includes(` ${path} `), `${path} is staged`);
  }
  assert.doesNotMatch(html + worker + copied, /security-libre-devops-white/, "the 1.2 MB logo stays off the page");
});

test("every id and template part that app.js looks for is in index.html", () => {
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, "ids are unique");
  for (const [, id] of script.matchAll(/\$\("([a-z-]+)"\)/g)) assert.ok(ids.includes(id), id);
  for (const group of ["kind", "range", "only", "publisher", "product", "display"]) assert.ok(ids.includes(`${group}-options`) && ids.includes(`${group}-group`), group);
});

test("every data-action has something that answers it, and the other way round", () => {
  const answers = [...script.match(/const CLICKS = \{([\s\S]*?)\n  \};/)[1].matchAll(/^ {4}"?([a-z-]+)"?:/gm)].map((m) => m[1]);
  const asked = [...html.matchAll(/data-action="([^"]+)"/g)].map((m) => m[1]);
  for (const name of asked) assert.ok(answers.includes(name), `${name} does something`);
  // The rest are on buttons the script makes: button("Print", "print").
  for (const name of answers) assert.ok(asked.includes(name) || script.includes(`, "${name}"`), `${name} has a button`);
});

test("every dialog a button opens exists and has a name", () => {
  for (const [, id] of html.matchAll(/data-dialog="([^"]+)"/g)) assert.match(html, new RegExp(`<dialog [^>]*id="${id}" aria-labelledby="[^"]+"`));
});

test("the page's files have LF line endings", () => {
  for (const [name, text] of Object.entries({ html, script, styles, worker })) assert.doesNotMatch(text, /\r/, name);
});

test("the first load stays inside its budget", () => {
  const files = ["index.html", "css/styles.css", "js/app.js", "icons/logo-mark.png"].map((path) => readFileSync(new URL(path, root)));
  const sum = (numbers) => numbers.reduce((a, b) => a + b, 0);
  assert.ok(sum(files.map((f) => f.length)) <= 110000, "110,000 bytes");
  // Level 5 is what GitHub Pages sends. Node packs a little tighter than its servers do.
  assert.ok(sum(files.map((f) => gzipSync(f, { level: 5 }).length)) <= 29850, "30,000 bytes with gzip");
});
