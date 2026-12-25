"use strict";

// The page works offline from two caches. The first holds the page itself and is replaced by each
// deploy, which writes the commit hash into its name. The second holds the lists and is kept, so
// a deploy between two visits does not take the last list away.
const CACHE_NAME = "securitynews-v7";
const DATA_CACHE = "securitynews-data";

const STATIC_ASSETS = [
  "/",
  "/css/styles.css",
  "/js/app.js",
  "/manifest.json",
  "/favicon.ico",
  "/icons/logo-mark.png",
];

// A connection that is there and answers nothing would keep the reader waiting for a list that
// is in the cache.
const PATIENCE_MS = 5000;

self.addEventListener("install", (event) => {
  event.waitUntil(install());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(activate());
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;

  const path = url.pathname === "/index.html" ? "/" : url.pathname; // one page, so one copy
  if (path.startsWith("/data/")) event.respondWith(networkFirst(event, path));
  else if (STATIC_ASSETS.includes(path)) event.respondWith(cacheFirst(event, path));
});

async function install() {
  const cache = await caches.open(CACHE_NAME);
  // All or nothing. "no-cache" asks the server, because GitHub Pages lets a browser keep a file 10
  // minutes.
  await cache.addAll(STATIC_ASSETS.map((path) => new Request(path, { cache: "no-cache" })));
  // For a while after a deploy a server can still have a file of the last one. Kept, such a pair is
  // a page that refuses its own script on every visit. The browser tries again later.
  if (!(await isOneDeploy(cache))) {
    await caches.delete(CACHE_NAME);
    throw new Error("index.html and js/app.js are from different deploys");
  }
  try {
    // The first visit has read the list already. This keeps a copy for the second one.
    await (await caches.open(DATA_CACHE)).add("/data/feeds.json");
  } catch {
    // The page is what has to be complete. The list comes with the next visit.
  }
  await self.skipWaiting();
}

/** True when the page names the hash of the script beside it. */
async function isOneDeploy(cache) {
  const script = await (await cache.match("/js/app.js")).arrayBuffer();
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-384", script));
  const page = await (await cache.match("/")).text();
  return page.includes(`sha384-${btoa(String.fromCharCode(...hash))}`);
}

async function activate() {
  const names = await caches.keys();
  await Promise.all(names.filter((name) => name !== CACHE_NAME && name !== DATA_CACHE).map((name) => caches.delete(name)));
  await self.clients.claim();
}

/** The page's own files, from the cache. The query string is the reader's view and stays out of it. */
async function cacheFirst(event, path) {
  return (await caches.match(path, { cacheName: CACHE_NAME })) || fetch(event.request);
}

/** The lists, from the network. The saved copy goes out when that fails, takes too long or sends something else. */
async function networkFirst(event, path) {
  const cache = await caches.open(DATA_CACHE);
  const cached = await cache.match(path);
  const network = fetch(path, { cache: "no-cache" });
  // The whole body, because a phone that loses its signal can have the headers and half a list.
  const list = network.then(async (response) => {
    const copy = response.clone();
    return isList(path, response, await response.clone().text()) ? { response, copy } : null;
  });
  event.waitUntil(list.then((good) => good && cache.put(path, good.copy)).catch(() => {}));
  if (!cached) return network;

  const patience = new Promise((resolve) => setTimeout(resolve, PATIENCE_MS));
  const good = await Promise.race([list, patience]).catch(() => null);
  return good ? good.response : marked(cached);
}

/** False for an error, an empty or cut answer, and the page that a captive portal answers with. */
function isList(path, response, text) {
  if (!response.ok) return false;
  if (!path.endsWith(".json")) return /^\s*<(\?xml|rss)/.test(text);
  try {
    const file = JSON.parse(text);
    return path !== "/data/feeds.json" || file.articles.length > 0;
  } catch {
    return false;
  }
}

/** The saved copy with a header that app.js reads, so the page can say what it is. */
function marked(response) {
  const headers = new Headers(response.headers);
  headers.set("X-Saved-Copy", "1");
  return new Response(response.body, { status: response.status, headers });
}
