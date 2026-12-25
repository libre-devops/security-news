// The service worker, run in Node with caches made of Maps: what a deploy deletes, and what the
// reader gets with no connection.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, webcrypto } from "node:crypto";
import vm from "node:vm";

const source = readFileSync(new URL("../../sw.js", import.meta.url), "utf8");
const ORIGIN = "https://security.libredevops.org";
const pathOf = (request) => new URL(request.url || request, ORIGIN).pathname;
const json = (text) => new Response(JSON.stringify({ articles: [text] }), { headers: { "content-type": "application/json" } });

function start({ network, stores = new Map(), code = source }) {
  const handlers = {};
  const open = async (name) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const held = stores.get(name);
    const cache = {
      match: async (request) => held.get(pathOf(request))?.clone(),
      put: async (request, response) => { held.set(pathOf(request), response); },
      add: async (request) => {
        const response = await network(pathOf(request));
        if (!response.ok) throw new TypeError("not ok");
        held.set(pathOf(request), response);
      },
      addAll: async (requests) => { for (const request of requests) await cache.add(request); },
    };
    return cache;
  };
  vm.runInNewContext(code, {
    self: { addEventListener: (type, handler) => { handlers[type] = handler; }, skipWaiting: async () => {}, clients: { claim: async () => {} }, location: { origin: ORIGIN } },
    caches: { open, keys: async () => [...stores.keys()], delete: async (name) => stores.delete(name), match: async (path, { cacheName }) => (await open(cacheName)).match(path) },
    fetch: async (request) => network(pathOf(request)),
    Request: class { constructor(url) { this.url = url; } },
    Response, Headers, URL, Promise, Uint8Array, btoa, crypto: webcrypto,
    setTimeout: (done) => setTimeout(done, 5), // the five seconds, sooner
  });
  return {
    stores,
    async run(type) {
      const waits = [];
      handlers[type]({ waitUntil: (p) => waits.push(p) });
      await Promise.all(waits);
    },
    async get(path, method = "GET") {
      const waits = [];
      let answer;
      handlers.fetch({ request: { method, url: new URL(path, ORIGIN).href }, waitUntil: (p) => waits.push(p), respondWith: (p) => { answer = p; } });
      const response = await answer;
      await Promise.race([Promise.all(waits), new Promise((done) => setTimeout(done, 20))]);
      return response;
    },
  };
}

const sri = `sha384-${createHash("sha384").update("file /js/app.js").digest("base64")}`;
const online = async (path) => (path.startsWith("/data/") ? json(`list ${path}`) : new Response(`file ${path}${path === "/" ? ` ${sri}` : ""}`));
const textOf = async (response) => (await response.json()).articles[0];
const offline = async () => { throw new TypeError("Failed to fetch"); };

test("a deploy replaces the page's files and keeps the list", async () => {
  const first = start({ network: online });
  await first.run("install");
  await first.run("activate");
  const next = start({ network: async (path) => (path.startsWith("/data/") ? offline() : online(path)), stores: first.stores, code: source.replace(/securitynews-v[^"]*/, "securitynews-abc1234") });
  await next.run("install");
  await next.run("activate");
  assert.deepEqual([...next.stores.keys()].sort(), ["securitynews-abc1234", "securitynews-data"]);
  assert.ok(next.stores.get("securitynews-data").has("/data/feeds.json"));
});

test("an install that misses a file fails whole", async () => {
  const worker = start({ network: async (path) => (path === "/js/app.js" ? new Response("", { status: 404 }) : online(path)) });
  await assert.rejects(worker.run("install"));
});

test("an install that gets index.html and app.js from two deploys fails whole", async () => {
  for (const stale of ["/", "/js/app.js"]) {
    const worker = start({ network: async (path) => (path === stale ? new Response("older") : online(path)) });
    await assert.rejects(worker.run("install"), /different deploys/, stale);
    assert.equal(worker.stores.size, 0, "nothing of it is kept");
  }
});

test("with no connection the reader gets the page and the last list, marked as a copy", async () => {
  const before = start({ network: online });
  await before.run("install");
  const worker = start({ network: offline, stores: before.stores });
  for (const path of ["/?kind=advisory", "/index.html"]) assert.equal(await (await worker.get(path)).text(), `file / ${sri}`, path);
  const list = await worker.get("/data/feeds.json");
  assert.equal(list.headers.get("x-saved-copy"), "1");
  assert.equal(await textOf(list), "list /data/feeds.json");
  await assert.rejects(worker.get("/data/feeds/kev.xml"), "nothing was saved of this one");
});

test("a newer list replaces the saved one", async () => {
  const stores = new Map([["securitynews-data", new Map([["/data/feeds.json", json("old")]])]]);
  const worker = start({ network: async () => json("new"), stores });
  const response = await worker.get("/data/feeds.json");
  assert.equal(await textOf(response), "new");
  assert.equal(response.headers.get("x-saved-copy"), null);
  assert.equal(await stores.get("securitynews-data").get("/data/feeds.json").clone().json().then((f) => f.articles[0]), "new");
});

test("an error, a page of HTML or silence gives the saved list and does not replace it", async () => {
  const answers = {
    error: async () => new Response("no", { status: 503 }),
    empty: async () => new Response("", { headers: { "content-type": "application/json" } }),
    half: async () => new Response('{"articles":[', { headers: { "content-type": "application/json" } }),
    cut: async () => new Response(new ReadableStream({ start: (c) => { c.enqueue(new TextEncoder().encode("{")); } }), { headers: { "content-type": "application/json" } }),
    portal: async () => new Response("<html>", { headers: { "content-type": "text/html" } }),
    silence: () => new Promise(() => {}),
  };
  for (const [name, network] of Object.entries(answers)) {
    const stores = new Map([["securitynews-data", new Map([["/data/feeds.json", json("saved")]])]]);
    const response = await start({ network, stores }).get("/data/feeds.json");
    assert.equal(await textOf(response), "saved", name);
    assert.equal(await stores.get("securitynews-data").get("/data/feeds.json").clone().json().then((f) => f.articles[0]), "saved", name);
  }
});

test("a feed is kept when it is one, and the list only when it has items", async () => {
  const kept = async (path, text) => {
    const worker = start({ network: async () => new Response(text) });
    await worker.get(path);
    return worker.stores.get("securitynews-data").has(path);
  };
  assert.equal(await kept("/data/feed.xml", "<?xml version=\"1.0\"?><rss/>"), true);
  assert.equal(await kept("/data/feed.xml", "<!DOCTYPE html><html>"), false);
  assert.equal(await kept("/data/feeds/index.json", "[]"), true);
  for (const text of ["{}", "[]", "null", "{\"articles\":[]}", "<html>"]) assert.equal(await kept("/data/feeds.json", text), false, text);
});

test("the worker leaves everything else to the browser", async () => {
  const worker = start({ network: online });
  assert.equal(await worker.get("https://example.org/js/app.js"), undefined);
  assert.equal(await worker.get("/js/app.js", "POST"), undefined);
  assert.equal(await worker.get("/icons/social-card.png"), undefined);
});
