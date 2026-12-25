// The loader's service worker: it caches the loader's own files under a versioned cache
// name, verifies every file's SHA-256 on install and before serving from cache, waits for
// the active page to verify a signed release manifest before activating an update (no
// automatic skipWaiting()), serves ephemeral in-memory PDFs at ./artifact/<32-hex> (never
// cached, never forwarded to the network), and leaves every other request alone.
const VERSION = "3.4.1";
const CACHE_NAME = "bashboard-loader-" + VERSION;
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "manifest.webmanifest", "icon.svg"];
const FILE_HASHES = {"frame.html": "97ccb0122cad843a288bc463c7d9f575fa32cabf6920d68a223da1798f6e684a", "icon.svg": "ae01b16b79ec050b5f69f2f5ada469048007149a9f80050e6f34289d16d953b9", "index.html": "06f20baab9cbfc6ba7cccecc9b89850f980467121256edc5963bdb993d62d682", "loader.css": "48491e356ef2d66a75250b38d1a6cd81064b616c909489ca9213b149669237e3", "loader.js": "275ce7ba504f1bb4539b0a6cdb8c4014e999a9966903f9bc961ac0792a5d4edf", "manifest.webmanifest": "0297eb03091548bd11c4f4b7775a8c8a114118dc490c3dfc7f27b464f7ae3992"};
const MAX_ARTIFACT = 5 * 1024 * 1024, ART_TTL = 5 * 60 * 1000, MAX_ARTIFACTS = 8;
const artifacts = new Map();
const base = new URL("./", self.location).href;
const artPrefix = base + "artifact/";
const HEX64_RE = /^[0-9a-f]{64}$/;

async function sha256Hex(buf) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  let out = "";
  for (let i = 0; i < digest.length; i++) out += digest[i].toString(16).padStart(2, "0");
  return out;
}

async function verifyAssetBytes(name, buf) {
  const want = FILE_HASHES[name];
  if (typeof want !== "string" || !HEX64_RE.test(want)) return false;
  return (await sha256Hex(buf)) === want;
}

async function notifyIntegrityError(file) {
  try {
    const clients = await self.clients.matchAll({ type: "window" });
    for (const client of clients) client.postMessage({ t: "cache-integrity-error", file });
  } catch {}
}

function cloneHeaders(src) {
  const hdrs = new Headers();
  src.forEach((v, k) => hdrs.append(k, v));
  return hdrs;
}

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

// Install verifies every cached file's SHA-256 before writing to CACHE_NAME, and does NOT
// call self.skipWaiting(): a returning visitor's active page must verify the signed release
// manifest before sending { t: "activate-update", version } to promote this waiting worker.
self.addEventListener("install", e => e.waitUntil((async () => {
  const verified = [];
  for (const f of FILES) {
    const res = await fetch(new Request(base + f, { cache: "reload" }));
    if (!res.ok) throw new Error("install fetch failed: " + f + " HTTP " + res.status);
    const buf = await res.arrayBuffer();
    if (!(await verifyAssetBytes(f, buf))) throw new Error("install integrity mismatch: " + f);
    verified.push([base + f, buf, res.status, res.statusText, cloneHeaders(res.headers)]);
  }
  const cache = await caches.open(CACHE_NAME);
  for (const [url, buf, status, statusText, headers] of verified) {
    await cache.put(url, new Response(buf, { status, statusText, headers }));
  }
})()));

self.addEventListener("activate", e => e.waitUntil(caches.keys()
  .then(ks => Promise.all(ks.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))).then(() => self.clients.claim())));

self.addEventListener("message", e => {
  const d = e.data, port = e.ports && e.ports[0];
  if (!d || typeof d !== "object") return;
  if (d.t === "activate-update") {
    const reply = o => port && port.postMessage(o);
    if (!e.source || e.source.type !== "window" || typeof e.source.url !== "string") {
      return reply({ ok: false, error: "bad-source" });
    }
    try {
      if (new URL(e.source.url).origin !== self.location.origin) return reply({ ok: false, error: "bad-origin" });
    } catch {
      return reply({ ok: false, error: "bad-origin" });
    }
    if (typeof d.version !== "string" || d.version !== VERSION) {
      return reply({ ok: false, error: "version-mismatch" });
    }
    reply({ ok: true });
    e.waitUntil(self.skipWaiting());
    return;
  }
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
  e.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(base + name);
    const res = cached || await fetch(e.request);
    if (!res.ok) return res;
    const buf = await res.arrayBuffer();
    if (!(await verifyAssetBytes(name, buf))) {
      try { await cache.delete(base + name); } catch {}
      await notifyIntegrityError(name);
      return new Response("Loader integrity check failed", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    return new Response(buf, { status: res.status, statusText: res.statusText, headers: cloneHeaders(res.headers) });
  })());
});
