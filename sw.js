// The loader's service worker: it serves the loader's own files from its cache, and leaves
// every other request alone (the rendezvous, the boards' channels: never cached). A new
// release changes VERSION here, so the browser installs the new files all at once.
const VERSION = "2.1.0";
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "manifest.webmanifest", "icon.svg"];
const base = new URL("./", self.location).href;
self.addEventListener("install", e => e.waitUntil(caches.open(VERSION)
  .then(c => c.addAll(FILES.map(f => new Request(base + f, { cache: "reload" })))).then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil(caches.keys()
  .then(ks => Promise.all(ks.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.search || !u.href.startsWith(base)) return;
  const name = u.href.slice(base.length).split("#")[0] || "index.html";
  if (!FILES.includes(name)) return;
  e.respondWith(caches.open(VERSION).then(c => c.match(base + name)).then(r => r || fetch(e.request)));
});
