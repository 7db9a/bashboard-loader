// The loader's service worker: it serves the loader's own files from its cache, serves
// ephemeral in-memory PDFs at ./artifact/<32-hex> (never cached, never forwarded to the
// network), and leaves every other request alone (the rendezvous, the boards' channels:
// never cached). A new release changes VERSION here, so the browser installs the new
// files all at once.
const VERSION = "3.0.0";
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "manifest.webmanifest", "icon.svg"];
const MAX_ARTIFACT = 5 * 1024 * 1024, ART_TTL = 5 * 60 * 1000, MAX_ARTIFACTS = 8;
const artifacts = new Map();
const base = new URL("./", self.location).href;
const artPrefix = base + "artifact/";
function safePdfName(raw) {
  if (typeof raw !== "string") return "document.pdf";
  let n = raw.replace(/\\/g, "/").split("/").pop() || "";
  n = n.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "").trim().replace(/^\.+/, "");
  return (n || "document.pdf").slice(0, 120);
}
function pdfDisposition(name) {
  const ascii = Array.from(name, ch => { const c = ch.charCodeAt(0); return c >= 32 && c < 127 && !'"\\;\r\n'.includes(ch) ? ch : "_"; }).join("");
  return `inline; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}
function isPdfBytes(b) {
  return b && b.byteLength >= 5 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46 && b[4] === 0x2d;
}
function pruneArtifacts() {
  const now = Date.now();
  for (const [k, v] of artifacts) if (v.exp <= now) artifacts.delete(k);
  while (artifacts.size > MAX_ARTIFACTS) artifacts.delete(artifacts.keys().next().value);
}
self.addEventListener("install", e => e.waitUntil(caches.open(VERSION)
  .then(c => c.addAll(FILES.map(f => new Request(base + f, { cache: "reload" })))).then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil(caches.keys()
  .then(ks => Promise.all(ks.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("message", e => {
  const d = e.data, port = e.ports && e.ports[0];
  if (!d || typeof d !== "object") return;
  if (d.t === "put-artifact") {
    const reply = o => port && port.postMessage(o);
    if (typeof d.token !== "string" || !/^[0-9a-f]{32}$/.test(d.token)) return reply({ ok: false, error: "bad-token" });
    let bytes = null;
    if (d.bytes instanceof Uint8Array) bytes = d.bytes;
    else if (d.bytes instanceof ArrayBuffer) bytes = new Uint8Array(d.bytes);
    if (!bytes || bytes.byteLength < 1 || bytes.byteLength > MAX_ARTIFACT || !isPdfBytes(bytes))
      return reply({ ok: false, error: "not-pdf" });
    pruneArtifacts();
    artifacts.set(d.token, { bytes, name: safePdfName(d.name), exp: Date.now() + ART_TTL });
    pruneArtifacts();
    return reply({ ok: true });
  }
  if (d.t === "del-artifact") {
    if (typeof d.token === "string") artifacts.delete(d.token);
    if (port) port.postMessage({ ok: true });
  }
});
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (u.href.startsWith(artPrefix)) {
    if (e.request.method !== "GET") {
      e.respondWith(new Response("Method not allowed", { status: 405, headers: { "Cache-Control": "no-store" } }));
      return;
    }
    const token = u.search ? "" : u.href.slice(artPrefix.length).split("#")[0];
    const entry = /^[0-9a-f]{32}$/.test(token) ? artifacts.get(token) : null;
    if (!entry || entry.exp <= Date.now()) {
      if (entry) artifacts.delete(token);
      e.respondWith(new Response("Not found", { status: 404, headers: { "Cache-Control": "no-store" } }));
      return;
    }
    e.respondWith(new Response(entry.bytes, {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": pdfDisposition(entry.name),
        "Cache-Control": "no-store",
      },
    }));
    return;
  }
  if (e.request.method !== "GET" || u.search || !u.href.startsWith(base)) return;
  const name = u.href.slice(base.length).split("#")[0] || "index.html";
  if (!FILES.includes(name)) return;
  e.respondWith(caches.open(VERSION).then(c => c.match(base + name)).then(r => r || fetch(e.request)));
});
