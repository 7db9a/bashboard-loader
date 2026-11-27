// The Bashboard loader. It signs you in to the rendezvous, keeps this browser's device key,
// connects to an owner's machine over WebRTC, checks that machine's pinned key, and runs
// the owner's board in a sandboxed frame. README.md says what it trusts and how to audit it.
"use strict";
const VERSION = "1.2.0";
const DASH = "https://dash.bashboard.org"; // the rendezvous; a test serves a copy with this rewritten
const PREFER_ED25519 = true; // a test's copy turns this off to use the P-256 fallback
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "sw.js", "manifest.webmanifest", "icon.svg"];
const MAX_FRAME = 16384, MAX_BODY = 8 << 20, IN_FLIGHT = 8;

// ---------------------------------------------------------------- bytes and crypto
const enc = new TextEncoder();
const join = (...a) => a.join("\n");
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const group = (s, n) => s.match(new RegExp(`.{1,${n}}`, "g")).join(" ");
function b64(b) { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s); }
function unb64(s) { // only standard padded base64, and only its one spelling of the bytes
  if (typeof s !== "string" || s.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("bad base64");
  const b = Uint8Array.from(atob(s), c => c.charCodeAt(0));
  if (b64(b) !== s) throw new Error("bad base64");
  return b;
}
const sha256 = async x => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof x === "string" ? enc.encode(x) : x));
const KEYGEN = { ed25519: { name: "Ed25519" }, p256: { name: "ECDSA", namedCurve: "P-256" } };
const SIGN = { ed25519: { name: "Ed25519" }, p256: { name: "ECDSA", hash: "SHA-256" } };
const KEYLEN = { ed25519: 32, p256: 65 };

async function newDeviceKey() { // non-extractable: this page can sign with it, nothing can read it out
  for (const alg of PREFER_ED25519 ? ["ed25519", "p256"] : ["p256"]) {
    try {
      const k = await crypto.subtle.generateKey(KEYGEN[alg], false, ["sign", "verify"]);
      return { alg, key: b64(new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey))), priv: k.privateKey };
    } catch {}
  }
  throw new Error("This browser can't make a device key.");
}
const sign = async (dev, msg) => b64(new Uint8Array(await crypto.subtle.sign(SIGN[dev.alg], dev.priv, enc.encode(msg))));
async function verifyOwner(key, sig, msg) { // the owner always signs with Ed25519
  try {
    const raw = unb64(key), s = unb64(sig);
    if (raw.length !== 32 || s.length !== 64) return false;
    const k = await crypto.subtle.importKey("raw", raw, KEYGEN.ed25519, false, ["verify"]);
    return await crypto.subtle.verify(SIGN.ed25519, k, s, enc.encode(msg));
  } catch { return false; }
}
const bindMessage = (role, owner, user, project, ownFP, peerFP, peerNonce) =>
  join("dash-bind-v1", role, owner, user, project, ownFP, peerFP, peerNonce);
const deviceMessage = (ownerNonce, user, alg, key, label) => join("dash-device-v1", ownerNonce, user, alg, key, label);
async function safetyCode(ownerKey, alg, key) {
  const d = await sha256(join("dash-safety-v1", ownerKey, alg, key));
  return (BigInt("0x" + hex(d.slice(0, 8))) % 1000000000000n).toString().padStart(12, "0");
}
const deviceId = async (alg, key) => hex((await sha256(join(alg, key))).slice(0, 8));
const ownerFingerprint = async key => group(hex((await sha256(unb64(key))).slice(0, 16)), 4);
function sdpFingerprint(sdp) { // the sha-256 a=fingerprint line, as "sha-256 AB:CD:…"
  for (const line of String(sdp || "").split(/\r?\n/)) {
    const m = /^a=fingerprint:(\S+) (\S+)\s*$/.exec(line);
    if (m && m[1].toLowerCase() === "sha-256" && /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(m[2].toUpperCase())) return "sha-256 " + m[2].toUpperCase();
  }
  return null;
}
const validLabel = s => typeof s === "string" && s.isWellFormed() && s === s.trim() &&
  !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(s) && [...s].length >= 1 && [...s].length <= 40;

// The add-device code: one line a new device shows and an old one pastes in.
async function addCode(alg, key, label) {
  return `dash-add-v1 ${alg} ${key} ${hex((await sha256(join("dash-add-v1", alg, key, label))).slice(0, 4))} ${label}`;
}
async function parseAddCode(text) {
  const m = /^dash-add-v1 (ed25519|p256) (\S+) ([0-9a-f]{8}) (.+)$/.exec(String(text).trim());
  if (!m) return null;
  const [, alg, key, , label] = m;
  try { if (unb64(key).length !== KEYLEN[alg]) return null; } catch { return null; }
  return validLabel(label) && (await addCode(alg, key, label)) === m[0] ? { alg, key, label } : null;
}

// Which requests a board may send: link/PROTOCOL.md "Paths", for its own project only.
function allowed(project, method, path) {
  if (typeof path !== "string" || /[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return false;
  const p = path === "/" ? [] : path.slice(1).split("/");
  if (p.some(s => s === "" || s === "." || s === "..")) return false;
  const is = (...w) => p.length === w.length && w.every((x, i) => x === "*" ? /^[A-Za-z0-9_-]{1,64}$/.test(p[i]) : p[i] === x);
  if (method === "GET") return !p.length || is("index.html") || is("p", project) || is("api", "projects") || is("api", "p", project, "state") || is("api", "p", project, "chat", "*");
  if (method === "POST") return is("api", "p", project, "notes") || is("api", "p", project, "notes", "*") || is("api", "p", project, "chat");
  return method === "DELETE" && is("api", "p", project, "notes", "*");
}

// A frame with a body, split so each encoded piece fits MAX_FRAME, cut between characters.
function pieces(head, body) {
  const whole = JSON.stringify(body === undefined ? head : { ...head, body });
  if (enc.encode(whole).length <= MAX_FRAME) return [whole];
  const out = [], room = f => MAX_FRAME - enc.encode(JSON.stringify({ ...f, body: "" })).length;
  let f = { ...head, more: true }, left = room(f), cur = "";
  for (const ch of body) {
    const n = ch >= " " && ch < "\x7f" && ch !== '"' && ch !== "\\" ? 1 : enc.encode(JSON.stringify(ch)).length - 2;
    if (n > left) { out.push(JSON.stringify({ ...f, body: cur })); f = { t: "cont", id: head.id, more: true }; left = room(f); cur = ""; }
    cur += ch; left -= n;
  }
  delete f.more;
  return [...out, JSON.stringify({ ...f, body: cur })];
}

// ---------------------------------------------------------------- storage (IndexedDB)
let dbp;
function idb(store, mode, f) {
  dbp ||= new Promise((ok, no) => {
    const r = indexedDB.open("bashboard-loader", 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("kv"); r.result.createObjectStore("pins"); };
    r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
  });
  return dbp.then(db => new Promise((ok, no) => {
    const t = db.transaction(store, mode), r = f(t.objectStore(store));
    t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => no(t.error);
  }));
}
const dbGet = (s, k) => idb(s, "readonly", o => o.get(k));
const dbPut = (s, k, v) => idb(s, "readwrite", o => o.put(v, k));
const dbDel = (s, k) => idb(s, "readwrite", o => o.delete(k));
const dbAll = s => idb(s, "readonly", o => o.getAll());

let session = null, device = null; // {user, token}; {alg, key, priv, label, id} for this user on this browser
async function loadDevice(user) {
  device = await dbGet("kv", "device:" + user);
  if (!device) { device = { ...(await newDeviceKey()), label: defaultLabel() }; await dbPut("kv", "device:" + user, device); }
  device.id = await deviceId(device.alg, device.key);
}
function defaultLabel() {
  const ua = navigator.userAgent, os = /Android|iPhone|iPad|Mac|Windows|CrOS|Linux/.exec(ua), br = /Firefox|Edg|Chrome|Safari/.exec(ua);
  return [os && os[0].replace("CrOS", "Chromebook"), br && br[0].replace("Edg", "Edge")].filter(Boolean).join(" ") || "Browser";
}
async function certificate() { // a stable DTLS certificate, renewed before it runs out
  let c = await dbGet("kv", "cert");
  if (!c || c.expires < Date.now() + 864e5) {
    c = await RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256", expires: 300 * 864e5 });
    await dbPut("kv", "cert", c);
  }
  return c;
}
const pinKey = owner => session.user + " " + owner;

// ---------------------------------------------------------------- the rendezvous
class Failure extends Error { constructor(code, rv) { super(code); this.code = code; this.rv = rv; } } // rv: the rendezvous' refusal
async function rv(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (session) headers.Authorization = "Bearer " + session.token;
  let r;
  try { r = await fetch(DASH + path, { method, headers, body: body && JSON.stringify(body), credentials: "omit", cache: "no-store" }); }
  catch { throw new Failure("network"); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && j.error === "unauthorized" && session) signedOut();
  if (!r.ok) throw new Failure(j.error || "http-" + r.status, true);
  return j;
}

let ws = null, wsReady = null, wsWait = 1000, wsNext = 0, offerSeq = 0;
const calls = new Map(), offers = new Map(), late = new Set();
// The one signaling socket, signed in as a guest. After it drops, a new one waits out the
// backoff (wsNext), however many ask for it meanwhile: they all wait on that one.
function signal() {
  const mine = session;
  wsReady ||= new Promise(ok => setTimeout(ok, Math.max(0, wsNext - Date.now())))
    .then(() => mine && session === mine ? socket() : Promise.reject(new Failure("network")));
  return wsReady;
}
function socket() {
  return new Promise((ok, no) => {
    const s = ws = new WebSocket(DASH.replace(/^http/, "ws") + "/v1/ws");
    let full = false;
    s.onopen = () => s.send(JSON.stringify({ type: "hello", v: 1, token: session.token, as: "guest" }));
    s.onmessage = e => {
      let m; try { m = JSON.parse(e.data); } catch { return; }
      if (m.type === "ready") { wsWait = 1000; lineUp(true); ok(s); showInvites(); queue.pump(); } // invites sent while the line was down show now
      else if (m.type === "invite" || m.type === "routing-removed") showInvites();
      else if (m.type === "offer-sent" && offers.has(m.id)) offers.get(m.id).ok(m.call);
      else if (m.type === "offer-sent" && late.delete(m.id)) s.send(JSON.stringify({ type: "bye", call: m.call, reason: "hangup" })); // given up on: end it
      else if (m.type === "error" && offers.has(m.id)) offers.get(m.id).no(new Failure(m.code, true));
      else if (m.type === "error" && m.code === "too-many-sockets") full = true;
      else if (calls.has(m.call)) calls.get(m.call).signaled(m);
    };
    s.onclose = e => {
      if (ws !== s) return no(new Failure("network"));
      ws = wsReady = null;
      no(new Failure("network"));
      if ([4001, 4003].includes(e.code)) return signedOut();
      if (!session) return;
      // The rendezvous forgot this socket's calls. A board whose channel is open keeps it; one
      // still setting up ends and waits its turn again; nothing else on screen changes.
      lineUp(false);
      for (const o of offers.values()) o.no(new Failure("signaling"));
      for (const ch of [...calls.values()]) ch.lineDropped();
      wsWait = Math.min(wsWait * 2, 60000);
      if (full) wsWait = Math.max(wsWait, 30000); // a ninth socket for this account: back off
      wsNext = Date.now() + wsWait;
      signal().catch(() => {});
    };
  });
}
const sendSignal = m => ws && ws.readyState === 1 && ws.send(JSON.stringify(m));

// ---------------------------------------------------------------- one channel to an owner
const KNOWN = new Set(["hello", "bind", "ready", "pending", "error", "res", "cont", "device-added"]);
// How far set-up got says what failed when the connection ends without a word: the offer
// never reached the owner (the signaling line went), no answer, no route (ICE, TURN), the
// handshake (DTLS, hello and bind), or a connection that was up and dropped.
const LOST = { rendezvous: "signaling", answer: "no-answer", route: "no-route", handshake: "handshake", up: "dropped" };
const ENDS = new Set(["removed", "hangup", "too-many-calls"]); // bye reasons that end an open channel too
class Channel {
  constructor(board) {
    Object.assign(this, { board, next: 1, wait: new Map(), queue: [], parts: new Map(), early: [], ice: [], chain: Promise.resolve(), phase: "rendezvous" });
    this.settled = new Promise(ok => this.settle = ok); // set-up is over: the owner answered (pending, ready), or the channel ended
  }
  async open() {
    const { owner, project } = this.board;
    const [s, turn, cert] = await Promise.all([signal(), rv("POST", "/v1/turn", { owner, project }), certificate()]);
    if (this.over) return;
    const pc = this.pc = new RTCPeerConnection({ iceServers: turn.ice_servers, certificates: [cert] });
    const dc = this.dc = pc.createDataChannel("dash-v1");
    this.nonce = b64(crypto.getRandomValues(new Uint8Array(32)));
    pc.onicecandidate = e => this.sig({ type: "ice", candidate: e.candidate ? e.candidate.toJSON() : null });
    pc.oniceconnectionstatechange = () => /connected|completed/.test(pc.iceConnectionState) && this.phase === "route" && (this.phase = "handshake");
    pc.onconnectionstatechange = () => pc.connectionState === "failed" && this.lost();
    pc.ondatachannel = e => { e.channel.close(); this.end("bad-frame", true); };
    dc.onopen = () => { this.dcOpen = true; this.hello(); };
    // frames are handled in order, and an ending error queued before the close still counts
    const then = f => { this.chain = this.chain.then(f).catch(() => this.end("bad-frame", true)); };
    dc.onclose = () => then(() => this.lost());
    dc.onmessage = e => then(() => this.frame(e.data));
    this.later = then;
    await pc.setLocalDescription(await pc.createOffer());
    if (this.over) return;
    if (s.readyState !== 1) throw new Failure("signaling"); // the line went while this set up
    const id = "o" + ++offerSeq;
    try {
      this.call = await new Promise((ok, no) => {
        offers.set(id, { ok, no }); setTimeout(() => { if (offers.has(id)) { late.add(id); no(new Failure("signaling")); } }, 15000);
        s.send(JSON.stringify({ type: "offer", id, owner, project, sdp: pc.localDescription.toJSON() }));
      });
    } finally { offers.delete(id); }
    if (this.over) return sendSignal({ type: "bye", call: this.call, reason: "hangup" });
    calls.set(this.call, this);
    this.phase = "answer";
    this.early.splice(0).forEach(m => this.sig(m));
    this.timer = setTimeout(() => this.state || this.lost(), 45000);
  }
  sig(m) { if (this.call) this.forgot || sendSignal({ ...m, call: this.call }); else this.early.push(m); }
  lost() { this.end(LOST[this.phase]); }
  forget() { calls.delete(this.call); this.forgot = true; } // the rendezvous no longer knows the call
  lineDropped() { this.forget(); if (!this.dcOpen) this.end("signaling"); }
  async signaled(m) {
    if (m.type === "answer" && !this.pc.remoteDescription) {
      this.phase = "route";
      await this.pc.setRemoteDescription(m.sdp).catch(() => this.end("handshake"));
      this.ice.splice(0).forEach(c => this.pc.addIceCandidate(c).catch(() => {}));
    } else if (m.type === "ice" && m.candidate) {
      if (this.pc.remoteDescription) this.pc.addIceCandidate(m.candidate).catch(() => {}); else this.ice.push(m.candidate);
    } else if (m.type === "bye") {
      this.forget();
      if (this.dcOpen && !ENDS.has(m.reason)) return; // peer-gone, expired: the rendezvous' bookkeeping, not the channel's end
      const code = ["removed", "too-many-calls"].includes(m.reason) ? m.reason : this.dcOpen ? "dropped"
        : m.reason === "peer-gone" ? "owner-gone" : m.reason === "hangup" ? "owner-refused" : LOST[this.phase];
      setTimeout(() => this.later(() => this.end(code)), 1000); // the owner's own reason may still be on its way
    } else if (m.type === "error" && !this.dcOpen) this.end(m.code, false, true);
  }
  send(f) { if (this.dc && this.dc.readyState === "open") this.dc.send(typeof f === "string" ? f : JSON.stringify(f)); }
  hello() { if (!this.said) { this.said = true; this.send({ t: "hello", v: 1, nonce: this.nonce }); } }
  async frame(data) {
    if (this.over) return;
    let f = null;
    if (typeof data === "string" && enc.encode(data).length <= MAX_FRAME) try { f = JSON.parse(data); } catch {}
    if (!f || typeof f !== "object" || Array.isArray(f) || !KNOWN.has(f.t)) return this.end("bad-frame", true);
    const { owner, project } = this.board, user = session.user;
    if (f.t === "hello") {
      if (this.ownerNonce) return this.end("bad-frame", true);
      if (f.v !== 1) return this.end("version", true);
      if (typeof f.nonce !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(f.nonce)) return this.end("bad-frame", true);
      this.ownerNonce = f.nonce;
      this.hello();
      const own = sdpFingerprint(this.pc.currentLocalDescription?.sdp), peer = sdpFingerprint(this.pc.currentRemoteDescription?.sdp);
      if (!own || !peer) return this.end("owner-key");
      this.fps = [own, peer];
      this.send({ t: "bind", user, alg: device.alg, key: device.key, label: device.label,
        sig: await sign(device, bindMessage("guest", owner, user, project, own, peer, f.nonce)) });
    } else if (f.t === "bind") { // the owner's key must be the one we pinned, signing over our fingerprints and nonce
      if (!this.fps || this.bound) return this.end("bad-frame", true);
      const pin = await dbGet("pins", pinKey(owner));
      this.board.seen = f.key;
      if (!pin || f.key !== pin.key || !await verifyOwner(f.key, f.sig, bindMessage("owner", owner, user, project, this.fps[1], this.fps[0], this.nonce)))
        return this.end("owner-key");
      this.bound = true;
    } else if (!this.bound) { // the owner binds before it checks ours: an error before that isn't its word
      if (f.t !== "error") return this.end("bad-frame", true);
      return this.end(f.code === "version" ? "version" : "unproven");
    }
    else if (f.t === "pending" || f.t === "ready") {
      this.state = f.t; this.phase = "up"; clearTimeout(this.timer); this.settle();
      this.board.update();
      this.pump();
    } else if (f.t === "error" && f.id === undefined) this.end(f.code);
    else if (f.t === "res" || f.t === "cont") this.piece(f);
    else this.deliver(f.id, f); // device-added, or an error answering one id
  }
  piece(f) {
    let p = this.parts.get(f.id);
    if (f.t === "res") { if (p || !this.wait.has(f.id)) return this.end("bad-frame", true); p = { head: f, body: "" }; }
    else if (!p) return this.end("bad-frame", true);
    if (typeof f.body === "string") p.body += f.body;
    if (p.body.length > MAX_BODY) return this.end("bad-frame", true);
    if (f.more === true) return void this.parts.set(f.id, p);
    this.parts.delete(f.id);
    this.deliver(f.id, { ...p.head, body: p.body });
  }
  deliver(id, f) {
    const q = this.wait.get(id);
    if (!q) return this.end("bad-frame", true);
    this.wait.delete(id); q.ok(f); this.pump();
  }
  ask(f, body) { // on a channel already over, refused at once: nothing would ever answer it
    if (this.over) return Promise.reject(new Failure(this.code));
    return new Promise((ok, no) => { this.queue.push({ f, body, ok, no }); this.pump(); });
  }
  pump() { // at most IN_FLIGHT requests out at once; the rest wait here
    while (this.state && !this.over && this.wait.size < IN_FLIGHT && this.queue.length) {
      const q = this.queue.shift(), id = this.next++;
      this.wait.set(id, q);
      pieces({ ...q.f, id }, q.body).forEach(p => this.send(p));
    }
  }
  request(method, path, body) { // an error frame answering a request reads as a 502
    return this.ask({ t: "req", method, path }, body).then(f => f.t === "error"
      ? { status: 502, type: "application/json", body: JSON.stringify({ error: String(f.code) }) } : f);
  }
  async addDevice(d) {
    const sig = await sign(device, deviceMessage(this.ownerNonce, session.user, d.alg, d.key, d.label));
    return this.ask({ t: "add-device", alg: d.alg, key: d.key, label: d.label, sig });
  }
  end(code, tell, rv) {
    if (this.over) return;
    this.over = true; this.code = code; clearTimeout(this.timer);
    if (tell) this.send({ t: "error", code, message: "" });
    if (this.call && !this.forgot) { calls.delete(this.call); sendSignal({ type: "bye", call: this.call, reason: "hangup" }); }
    setTimeout(() => this.pc && this.pc.close(), tell ? 300 : 0);
    [...this.wait.values(), ...this.queue].forEach(q => q.no(new Failure(code)));
    this.settle();
    this.board.gone(code, rv);
  }
}

// ---------------------------------------------------------------- the page, in plain words
const $ = s => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
function icon(name) { // one of index.html's symbols
  const s = document.createElementNS(SVG, "svg"), u = document.createElementNS(SVG, "use");
  s.setAttribute("class", "ic"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true");
  u.setAttribute("href", "#i-" + name); s.append(u); return s;
}
function h(tag, props, ...kids) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...kids.flat().filter(k => k != null && k !== false));
  return el;
}
const SAY = {
  network: "Can't reach the rendezvous. Check your connection and try again.",
  taken: "That username is taken.", "bad-login": "Wrong username or password.",
  "bad-username": "A username is 3 to 32 characters: a–z, 0–9, _ and -.", "bad-password": "A password is 10 to 256 characters.",
  "rate-limited": "Too many tries. Wait a minute, then try again.", busy: "The rendezvous is busy. Try again in a second.",
  full: "The rendezvous takes no new accounts right now.", unauthorized: "You were signed out. Sign in again.",
  store: "The rendezvous had a problem. Try again later.", "bad-origin": "The rendezvous doesn't take requests from this page.",
  "owner-offline": "@'s machine is offline. Try again when it's on.", "not-allowed": "You're not (or no longer) invited to this board.",
  "not-found": "That invite is gone.", "no-owner-key": "@ hasn't set up guest sharing yet.", "too-many-calls": "Too many connections to @'s machine at once.",
  removed: "@ removed you from this board.", "device-removed": "@ removed this device.",
  "pending-timeout": "@ didn't confirm the code within 10 minutes. Reconnect to see the same code again.",
  "unknown-device": "@'s machine doesn't know this browser yet. Add it from one of your devices it knows: under This device → This browser, copy its add-device code there.",
  "too-many-devices": "You have the most devices @ allows (8). Ask @ to remove an old one.",
  "wrong-user": "This browser's key belongs to another account on @'s machine.",
  "bad-bind": "@'s machine refused this device's signature.", version: "@'s machine speaks another version of the guest channel.",
  "bind-timeout": "The connection to @'s machine was too slow to start. Reconnect.", unavailable: "@'s machine can't read its guest list right now.",
  "bad-frame": "The connection broke down (a message it couldn't read).", internal: "@'s machine had a problem.",
  shutdown: "@'s machine stopped sharing for now. Reconnect when it's back.",
  dropped: "The connection to @'s machine dropped.",
  "no-page": "@'s machine didn't send the board within 30 seconds. Reconnect; if it keeps happening, tell @.",
  signaling: "The line to the rendezvous dropped while connecting to @'s machine.",
  "no-answer": "@'s machine didn't answer: it may be asleep, or offline without the rendezvous knowing yet.",
  "no-route": "No route to @'s machine: neither a direct path nor the relay (TURN) got through. The network here, or @'s, may block it.",
  handshake: "The secure handshake with @'s machine failed. Reconnect; if it keeps failing, tell @.",
  "owner-gone": "@'s machine went offline while connecting.",
  "owner-refused": "@'s machine turned the connection down: it may have too many open, or no longer share this board with you.",
  "too-many-sockets": "This account has too many loaders open. Close one, then Reconnect.",
  unproven: "The connection ended before @'s machine proved itself. Reconnect; if this keeps happening, someone may be tampering with the connection: tell @.",
  "owner-key": "Stop: @'s key changed, or someone tampered with the connection. The board will not load. Tell @ (by phone or in person) before you do anything else.",
};
const say = (code, owner = "") => (SAY[code] || `Something went wrong (${code}).`).replaceAll("@", owner);
const boards = new Map();
let current = null, invites = [];

// ---------------------------------------------------------------- one board sets up at a time
// Several boards setting up at once fill the owner's call limit (four per guest), so they take
// turns: one connection in set-up at a time. A board whose connection was refused, or ended by
// itself, goes back in line; each such end backs the line off (2 s, doubling up to a minute),
// up to TRIES times in a row, then waits for Reconnect. A success lets the next start at once.
// Never again on its own after anything final: the alarm, removed, a closed board, sign-out.
const AGAIN = new Set(["dropped", "network", "signaling", "handshake", "no-route", "no-answer", "owner-gone", "owner-refused",
  "owner-offline", "shutdown", "too-many-calls", "rate-limited", "busy", "too-many-sockets", "bind-timeout", "unavailable", "store"]);
const TRIES = 6;
class Queue { // of boards: b.attempt() resolves with the code its set-up ended on, or null
  constructor(base = 2000) { Object.assign(this, { base, list: [], busy: null, wait: 0, timer: null }); }
  has(b) { return this.busy === b || this.list.includes(b); }
  drop(b) { this.list = this.list.filter(x => x !== b); }
  clear() { this.list = []; clearTimeout(this.timer); this.timer = null; }
  add(b, first) { // first: the guest asked for it, so no waiting out the backoff
    if (this.busy === b) return;
    this.drop(b);
    if (first) { this.list.unshift(b); clearTimeout(this.timer); this.timer = null; } else this.list.push(b);
    this.pump();
  }
  async pump() {
    if (this.busy || this.timer || !this.list.length) return;
    const b = this.busy = this.list.shift();
    const code = await b.attempt().catch(e => e.code || "network");
    this.busy = null;
    let pause = 0;
    if (!code) this.wait = b.tries = 0;
    else if (AGAIN.has(code) && !b.closed) {
      pause = this.wait = Math.min(Math.max(this.wait * 2, this.base), 30 * this.base);
      if ((b.tries = (b.tries || 0) + 1) < TRIES) { this.list.push(b); b.retrying(pause); } else b.stuck();
    }
    this.timer = setTimeout(() => { this.timer = null; this.pump(); }, pause);
  }
}
const queue = new Queue();

class Board {
  constructor(owner, project) {
    Object.assign(this, { owner, project, key: owner + "/" + project });
    this.status = h("p", { className: "status" });
    this.box = h("div", { className: "codebox" });
    this.el = h("section", { className: "board", hidden: true }, this.status, this.box);
    $("#boards").append(this.el);
    boards.set(this.key, this); saveOpen();
  }
  reconnect(first) { // into the line; the guest's own click goes first and starts counting again
    if (first) this.tries = 0;
    if (!this.html && !queue.has(this)) { this.box.replaceChildren(); this.status.textContent = `Waiting to connect to ${this.owner}'s machine…`; }
    queue.add(this, first); renderBoards();
  }
  async attempt() { // one connection set-up, the queue's turn
    if (this.closed) return null;
    if (!this.html) { this.box.replaceChildren(); this.el.classList.remove("alarm"); this.status.textContent = `Connecting to ${this.owner}'s machine…`; }
    renderBoards();
    this.pin = await dbGet("pins", pinKey(this.owner));
    if (!this.pin) {
      try { await pinOwner(this.owner, (await rv("GET", `/v1/owners/${this.owner}/key`)).owner_key); } catch (e) { this.gone(e.code, e.rv); return e.code; }
      this.pin = await dbGet("pins", pinKey(this.owner));
    }
    const ch = this.ch = new Channel(this);
    ch.open().catch(e => ch.end(e.code || "network", false, e.rv));
    await ch.settled;
    return ch.over ? ch.code : null;
  }
  async update() { // pending or ready: the code until the guest has tapped, then the board
    const ch = this.ch;
    renderBoards();
    if (ch.state === "ready" && this.pin.matched) return this.load();
    this.frameDrop(); this.html = null;
    this.status.textContent = ch.state === "pending" && this.pin.matched ? `Waiting for ${this.owner} to confirm the code on their machine.` : "";
    if (this.pin.matched) return;
    const code = await safetyCode(this.pin.key, device.alg, device.key), fp = await ownerFingerprint(this.pin.key);
    this.box.replaceChildren(
      h("h3", {}, `Compare this code with ${this.owner}`),
      h("p", { className: "code" }, group(code, 4)),
      h("p", {}, `${this.owner} sees a code on their machine when this device is new. Compare the two in person or by phone, not by a message the rendezvous could carry. If ${this.owner} already knows another of your devices, compare this owner key fingerprint with the one under Owners pinned on that device instead:`),
      h("p", { className: "fp" }, fp),
      h("button", { className: "primary", onclick: () => this.matched() }, "Codes match"),
      kept ? null : h("p", { className: "hint" }, "This browser may not keep its storage: if it forgets this device, you compare the code again."),
      h("p", { className: "hint" }, "If they don't match, don't tap: close this board and tell " + this.owner + "."));
  }
  async matched() {
    this.pin.matched = true; await dbPut("pins", pinKey(this.owner), this.pin);
    this.box.replaceChildren(); this.update();
  }
  // The board's page, once per channel. 30 s: the page is about 170 KB, which a slow phone on a
  // bad link (or the relay) still sends in well under that; past it, something is wrong, not slow.
  async load(wait = 30000) {
    if (this.html) { this.status.textContent = ""; return renderBoards(); } // reconnected: the frame kept its place
    this.status.textContent = "Loading the board…";
    const ch = this.ch;
    let timer;
    const late = new Promise((_, no) => timer = setTimeout(() => no(new Failure("no-page")), wait));
    // any failure ends the channel, and its end says so (gone): never a blank board or a lasting "Loading"
    const r = await Promise.race([ch.request("GET", "/"), late]).catch(e => { ch.end(e.code || "no-page"); return null; }).finally(() => clearTimeout(timer));
    if (!r || ch.over) return;
    if (r.status !== 200 || !/^text\/html/.test(r.type || "")) return ch.end("internal");
    this.html = r.body; this.status.textContent = ""; this.box.replaceChildren(); this.frame(); renderBoards();
  }
  frame() { // the owner's page: an opaque origin with its own policy (frame.html), talking only through its port
    this.frameDrop();
    this.boots = (this.boots || 0) + 1;
    if (this.boots > 20) return this.ch.end("internal");
    this.iframe = h("iframe", { title: `${this.owner}'s board ${this.project}` });
    this.iframe.setAttribute("sandbox", "allow-scripts");
    this.iframe.setAttribute("allow", "clipboard-write");
    this.iframe.src = "frame.html";
    this.el.append(this.iframe);
  }
  frameDrop() { if (this.port) this.port.close(); if (this.iframe) this.iframe.remove(); this.port = this.iframe = null; this.band = false; if (current === this) root.classList.remove("band"); }
  booted(e) {
    if (this.port) return this.frame(); // the page reloaded or navigated itself: a fresh frame, same channel
    const mc = new MessageChannel();
    this.port = mc.port1;
    this.port.onmessage = m => this.fromPage(m.data);
    e.source.postMessage({ v: 1, t: "page", owner: this.owner, project: this.project, user: session.user, html: this.html }, "*", [mc.port2]);
  }
  // The page says it draws its own top band, with room at its left for the loader's round
  // opener: the board then gets the whole window. It is told the look and whether the rail is
  // open (it needs no room for the opener then), now and on every change. Only the look of
  // things: a page that never says so (an older dashboard) gets the loader's band instead.
  tell() { if (this.port && this.band) this.port.postMessage({ v: 1, t: "ui", look: lookNow(), rail: paneOpen() && !isPhone() }); }
  fromPage(d) { // over whichever channel is up now: a reconnected board keeps its frame and port
    const port = this.port, ch = this.ch;
    if (d && d.v === 1 && d.t === "band") { this.band = true; if (current === this) root.classList.add("band"); return this.tell(); }
    if (!d || d.v !== 1 || d.t !== "req" || !Number.isInteger(d.id)) return;
    const reply = r => port.postMessage({ v: 1, t: "res", id: d.id, status: r.status, type: r.type, body: r.body });
    if (!allowed(this.project, d.method, d.path) || (d.body !== undefined && typeof d.body !== "string"))
      return reply({ status: 403, type: "application/json", body: '{"error":"not-allowed"}' });
    if (!ch || ch.over || ch.state !== "ready") return port.postMessage({ v: 1, t: "gone", id: d.id, code: (ch && ch.code) || "reconnecting" });
    ch.request(d.method, d.path, d.body).then(reply, e => port.postMessage({ v: 1, t: "gone", id: d.id, code: e.code }));
  }
  gone(code, rv) { // the channel ended: quietly back in line if it may, else said in plain words
    this.boots = 0; this.code = code; this.rv = rv && code !== "network";
    if (this.closed) return this.frameDrop();
    const again = AGAIN.has(code);
    if (again && this.html) this.status.textContent = `${say(code, this.owner)} Reconnecting…`; // one quiet line over the board
    else if (!again || queue.busy !== this) this.say(); // a set-up that may go again: the line says what next
    if (again && !queue.has(this)) queue.add(this); // a channel that ended by itself; one in set-up is the line's to retry
    renderBoards();
  }
  retrying(ms) { // a quiet line while the line tries again; the plain error, with Reconnect, once it gives up
    const s = Math.round(ms / 1000), full = ["too-many-calls", "owner-refused"].includes(this.code); // its calls from before still count, about 30 s
    if (!this.html) { this.frameDrop(); this.box.replaceChildren(); this.el.classList.remove("alarm"); }
    this.status.textContent = full ? `Waiting for ${this.owner}'s machine to free a slot… (trying again in ${s} s)` : `${say(this.code, this.owner)} Trying again in ${s} s.`;
    renderBoards();
  }
  stuck() { this.say(); renderBoards(); }
  say() {
    const code = this.code, alarm = code === "owner-key";
    this.frameDrop(); this.html = null;
    this.status.textContent = "";
    this.el.classList.toggle("alarm", alarm);
    this.box.replaceChildren(h("p", { className: alarm ? "loud" : "error" }, say(code, this.owner)),
      this.rv ? h("p", { className: "hint" }, "The rendezvous refused the connection: ", h("code", {}, code), ".") : null,
      alarm && this.seen ? h("p", { className: "hint" }, "This device pinned ", h("span", { className: "fp", id: "pinned-fp" }), "; the machine answering says ", h("span", { className: "fp", id: "seen-fp" }), ".") : null,
      h("button", { onclick: () => this.reconnect(true) }, "Reconnect"));
    if (alarm && this.seen) { ownerFingerprint(this.pin.key).then(f => this.box.querySelector("#pinned-fp").textContent = f); ownerFingerprint(this.seen).then(f => this.box.querySelector("#seen-fp").textContent = f).catch(() => {}); }
  }
  close() {
    this.closed = true; queue.drop(this);
    if (this.ch) this.ch.end("closed");
    this.frameDrop(); this.el.remove(); boards.delete(this.key); saveOpen();
    if (current === this) show([...boards.values()][0] || null); else renderBoards();
  }
  get word() { // its state, in a word, for the list
    const ch = this.ch, up = ch && !ch.over;
    if (this.html) return up && ch.state === "ready" ? ["on", "open"] : ["", "reconnecting"];
    if (up) return ch.state ? ["you", this.pin && this.pin.matched ? "waiting on " + this.owner : "compare the code"] : ["", "connecting"];
    if (queue.has(this)) return ["", "waiting"];
    return this.code ? ["bad", this.code === "owner-key" ? "stop" : "not connected"] : ["", ""];
  }
}
function show(b) {
  current = b;
  for (const x of boards.values()) x.el.hidden = x !== b;
  $("#title").textContent = b ? `${b.project} · ${b.owner}` : "Bashboard";
  $("#empty").hidden = !!b || !session;
  root.classList.toggle("board-open", !!b); root.classList.toggle("band", !!(b && b.band));
  renderBoards();
}
function openBoard(owner, project, look = true) {
  const b = boards.get(owner + "/" + project) || new Board(owner, project);
  if (look) show(b);
  if (!b.ch || b.ch.over) b.reconnect(look);
  return b;
}
const saveOpen = () => session && dbPut("kv", "open:" + session.user, [...boards.values()].map(b => [b.owner, b.project]));
addEventListener("message", e => { // only a board's own frame can boot, and only by its first message
  for (const b of boards.values()) if (b.iframe && e.source === b.iframe.contentWindow && e.data && e.data.t === "boot") return b.booted(e);
});
// Back from the background (a phone suspends the page), or online again: a channel that died
// meanwhile reconnects, through the line like every other.
function checkBoards() {
  if (!session) return;
  if (!wsReady) signal().catch(() => {});
  for (const b of boards.values()) {
    const ch = b.ch;
    if (ch && !ch.over && ch.pc && (["failed", "closed"].includes(ch.pc.connectionState) || (ch.dcOpen && ch.dc.readyState !== "open"))) ch.lost();
    else if ((!ch || ch.over) && AGAIN.has(b.code) && !queue.has(b)) b.reconnect();
  }
}
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && checkBoards());
addEventListener("pageshow", e => e.persisted && checkBoards());
addEventListener("online", checkBoards);

async function pinOwner(owner, key) { // the first key we hear for an owner is pinned; a different one never replaces it
  const old = await dbGet("pins", pinKey(owner));
  if (!old) return dbPut("pins", pinKey(owner), { owner, user: session.user, key, matched: false, at: new Date().toISOString() });
  if (old.key !== key) note(`The rendezvous handed out a different key for ${owner} than the one this device pinned. The pinned key stays; if ${owner} really changed it, see About.`, true);
}
function note(text, loud) { $("#note").textContent = text; $("#note").className = loud ? "loud" : "error"; $("#note").hidden = !text; }
const lineUp = up => document.querySelectorAll(".line").forEach(e => e.hidden = up);

// ---------------------------------------------------------------- your boards and invites (the pane)
let invSeq = 0;
async function showInvites() { // the newest answer wins: a push and a reconnect may ask at once
  const n = ++invSeq;
  let j; try { j = await rv("GET", "/v1/invites"); } catch (e) { return note(say(e.code)); }
  if (n !== invSeq || !session) return;
  invites = j.received; renderBoards();
}
function renderBoards() { // every board you're a guest of, the open ones, then the invites waiting
  if (!session) return;
  const act = (label, f, primary) => h("button", { className: primary ? "primary" : "", onclick: () => f().catch(e => note(say(e.code, ""))) }, label);
  const rows = new Map();
  for (const i of invites) if (i.state !== "pending") rows.set(i.owner + "/" + i.project, i);
  for (const b of boards.values()) if (!rows.has(b.key)) rows.set(b.key, { owner: b.owner, project: b.project, local: true });
  const pend = invites.filter(i => i.state === "pending");
  const line = (i, b) => { const [cls, word] = b ? b.word : ["", ""]; return h("span", { className: "bline" }, h("span", { className: "bowner" }, i.owner + "'s"), word ? h("span", { className: "chip " + cls }, word) : null); };
  const pick = i => () => { openBoard(i.owner, i.project); if (isPhone()) closePane(); };
  $("#blist").replaceChildren(...[...rows.values()].map(i => {
    const b = boards.get(i.owner + "/" + i.project), cur = !!b && b === current;
    return h("li", { className: cur ? "current" : "" },
      h("button", { className: "brow", ariaCurrent: cur ? "page" : null, onclick: pick(i) }, icon("board"), h("span", { className: "bname" }, i.project), line(i, b)));
  }), ...(rows.size || pend.length ? [] : [h("li", { className: "hint" }, "No boards yet. An owner invites you by your username: ", h("b", {}, session.user), ".")]));
  // no board open, on a phone: the same rows as a list of their own
  $("#elist").replaceChildren(...[...rows.values()].map(i => h("li", {}, h("button", { className: "brow", onclick: pick(i) },
    h("span", { className: "tile" }, icon("board")), h("span", { className: "bname" }, i.project), line(i, boards.get(i.owner + "/" + i.project)), icon("chev")))),
    ...(rows.size ? [] : [h("li", { className: "hint" }, pend.length ? "An invite waits for you in ☰." : "No boards yet. An owner invites you by your username: ", pend.length ? null : h("b", {}, session.user))]));
  $("#eline").textContent = `Signed in as ${session.user} · Sign out is in ☰`;
  // this board: close it here, or leave it for good (an invite you accepted)
  const cur = current, inv = cur && rows.get(cur.key);
  $("#thisboard").hidden = !cur; $("#leaveIt").hidden = !inv || !!inv.local;
  $("#invites-h").hidden = !pend.length;
  $("#invites").replaceChildren(...pend.map(i => h("li", {},
    h("span", {}, h("b", {}, i.owner), " invites you to ", h("b", {}, i.project)),
    h("div", { className: "bacts" },
      act("Accept", async () => { const r = await rv("POST", "/v1/invites/accept", { owner: i.owner, project: i.project }); await pinOwner(i.owner, r.owner_key); showInvites(); openBoard(i.owner, i.project); if (isPhone()) closePane(); }, true),
      act("Decline", async () => { await rv("POST", "/v1/invites/remove", { owner: i.owner, project: i.project, guest: session.user }); boards.get(i.owner + "/" + i.project)?.close(); showInvites(); })))));
}

// ---------------------------------------------------------------- the pane: a rail on a laptop, a drawer on a phone
// Like the dashboard's own: on a laptop a rail beside the board, folded to its ☰ or open as
// this browser left it; on a phone a drawer over the board, closed by ✕, a tap on the strip of
// board beside it, Esc, back or a swipe to the left.
const root = document.documentElement, PHONE = matchMedia("(max-width: 799px)");
const isPhone = () => PHONE.matches;
const paneOpen = () => isPhone() ? root.classList.contains("drawer") : !root.classList.contains("fold");
function setPane(open) {
  if (isPhone()) {
    root.classList.toggle("drawer", open);
    if (open && !(history.state && history.state.pane)) history.pushState({ pane: true }, ""); // back closes it
  } else { root.classList.toggle("fold", !open); try { localStorage.setItem("loader-pane", open ? "1" : "0"); } catch {} }
  paneShown();
}
function closePane() {
  if (!paneOpen()) return;
  if (isPhone() && history.state && history.state.pane) history.back(); else setPane(false);
}
function paneShown() {
  const open = paneOpen();
  $("#pane").inert = isPhone() && !open;
  $("#shade").hidden = !(isPhone() && open);
  for (const b of [$("#menu"), $("#fold")]) b.ariaExpanded = String(open);
  for (const b of boards.values()) b.tell();
}
// The look: Light, Dark, or Auto (as the device is set), remembered in this browser; the boards
// are told it (their frames keep no storage of their own).
const LOOKS = ["light", "dark", "auto"];
function lookNow() { try { const v = localStorage.getItem("loader-look"); return LOOKS.includes(v) ? v : "auto"; } catch { return "auto"; } }
function applyLook(v) {
  if (v === "auto") delete root.dataset.theme; else root.dataset.theme = v;
  for (const b of document.querySelectorAll("#look [data-look]")) b.ariaPressed = String(b.dataset.look === v);
  for (const b of boards.values()) b.tell();
}

// ---------------------------------------------------------------- account, device, about
async function storageKept(ask) { // whether this browser promised to keep this page's storage; asked for at sign-in
  try { return (ask && await navigator.storage.persist()) || await navigator.storage.persisted(); } catch { return false; }
}
const FORGETS = "This browser may forget this device when the page closes (a private window, or storage it clears): a vouch or a code match done here could be lost.";
async function signIn(how) {
  const user = $("#user").value.trim().toLowerCase(), password = $("#password").value;
  storageKept(true); // while the click still counts as the guest's
  try {
    const r = await rv("POST", how === "signup" ? "/v1/signup" : "/v1/login", { username: user, password });
    session = { user: r.username, token: r.token };
    await dbPut("kv", "session", session);
    $("#password").value = "";
    await home();
  } catch (e) { $("#signin-error").textContent = say(e.code); }
}
async function signOut() {
  try { await rv("POST", "/v1/logout"); } catch {}
  signedOut();
}
function signedOut() {
  if (!session) return;
  queue.clear();
  for (const b of [...boards.values()]) { b.closed = true; b.ch && b.ch.end("closed"); b.frameDrop(); b.el.remove(); }
  boards.clear(); session = null; device = null; invites = []; current = null;
  const s = ws; ws = wsReady = null; wsWait = 1000; wsNext = 0;
  if (s) s.close();
  dbDel("kv", "session");
  root.classList.remove("in", "drawer", "board-open", "band"); paneShown(); lineUp(true);
  $("#account").hidden = false; $("#empty").hidden = true; $("#who").textContent = ""; $("#title").textContent = "Bashboard";
}
let kept = true;
async function keptHint() { kept = await storageKept(); $("#keep-code").hidden = kept; $("#keep").textContent = kept ? "This browser has promised to keep this page's storage." : FORGETS; }
async function home() {
  root.classList.add("in"); paneShown();
  $("#account").hidden = true; $("#who").textContent = $("#whoOut").textContent = session.user; note("");
  await loadDevice(session.user);
  $("#device-id").textContent = device.id; $("#deviceLine").textContent = device.label;
  ownersCount();
  $("#label").value = device.label;
  $("#my-code").value = await addCode(device.alg, device.key, device.label);
  keptHint();
  signal().catch(() => {});
  showInvites();
  for (const [o, p] of (await dbGet("kv", "open:" + session.user)) || []) openBoard(o, p, false); // one at a time, in the line
  show(current || [...boards.values()][0] || null);
}
async function saveLabel() {
  const v = $("#label").value.trim();
  if (!validLabel(v)) return $("#label-error").textContent = "A label is 1 to 40 characters.";
  $("#label-error").textContent = "";
  device.label = v; await dbPut("kv", "device:" + session.user, device); $("#deviceLine").textContent = v;
  $("#my-code").value = await addCode(device.alg, device.key, v);
}
async function addDevice() {
  const out = $("#add-result"), d = await parseAddCode($("#add-code").value);
  if (!d) return out.textContent = "That isn't an add-device code, or it has a typo. Copy it again from the new device.";
  const b = [...boards.values()].find(x => x.ch && x.ch.state === "ready" && !x.ch.over);
  if (!b) return out.textContent = "Open one of your boards first: the new device is added over its connection.";
  const id = await deviceId(d.alg, d.key);
  out.replaceChildren(`Add “${d.label}”, device ${id}, to your account on ${b.owner}'s machine? Only for a device of yours that shows this id. `,
    h("button", { className: "primary", id: "add-yes", onclick: () => addConfirmed(b, d) }, "Yes, add it"));
}
async function addConfirmed(b, d) {
  const out = $("#add-result"), r = await b.ch.addDevice(d).catch(e => ({ t: "error", code: e.code }));
  const why = { "bad-signature": "the signature didn't check out", "bad-key": "the key isn't valid", "bad-label": "the label isn't valid",
    known: "that device is known already", "too-many-devices": "you have 8 devices already", pending: "this device isn't confirmed yet" };
  out.textContent = r.t === "device-added" ? `Added ${r.device}. It can connect now, to every board of ${b.owner}'s you're a guest of.`
    : `Not added: ${why[r.code] || say(r.code, b.owner)}.`;
  if (r.t === "device-added") $("#add-code").value = "";
}
async function about() {
  const rows = await Promise.all(FILES.map(async f => {
    try { return [f, hex(await sha256(new Uint8Array(await (await fetch(f)).arrayBuffer())))]; } catch { return [f, "can't read"]; }
  }));
  $("#hashes").replaceChildren(...rows.map(([f, x]) => h("tr", {}, h("td", {}, f), h("td", { className: "mono" }, x))));
  const pins = (await dbAll("pins")).filter(p => p.user === session.user);
  $("#ownersN").textContent = String(pins.length);
  $("#owners").replaceChildren(...(pins.length ? await Promise.all(pins.map(async p => {
    const typed = h("input", { placeholder: `type ${p.owner} to forget`, autocomplete: "off" });
    const forget = h("button", { disabled: true, onclick: async () => { await dbDel("pins", pinKey(p.owner)); about(); } }, "Forget this key");
    typed.oninput = () => forget.disabled = typed.value !== p.owner;
    return h("li", {}, h("b", {}, p.owner), " ", h("span", { className: "fp" }, await ownerFingerprint(p.key)),
      p.matched ? " (codes compared)" : " (codes not compared yet)", h("div", { className: "forget" }, typed, forget));
  })) : [h("li", { className: "hint" }, "None yet.")]));
}

async function ownersCount() { $("#ownersN").textContent = String((await dbAll("pins").catch(() => [])).filter(p => p.user === session.user).length); }
async function start() {
  if (top !== self) { document.body.textContent = "The loader doesn't run inside another page."; return; }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  $("#version").textContent = VERSION;
  $("#signin").onsubmit = e => { e.preventDefault(); signIn(e.submitter && e.submitter.value); };
  $("#signout").onclick = signOut;
  try { if (localStorage.getItem("loader-pane") === "0") root.classList.add("fold"); } catch {}
  $("#menu").onclick = () => setPane(!paneOpen());
  $("#fold").onclick = () => setPane(!paneOpen());
  const toggler = () => isPhone() ? $("#menu") : $("#fold");
  $("#paneClose").onclick = () => { closePane(); toggler().focus(); };
  $("#shade").onclick = closePane;
  $("#emptyOpen").onclick = () => setPane(true);
  applyLook(lookNow());
  $("#look").onclick = e => { const b = e.target.closest("[data-look]"); if (!b) return; try { localStorage.setItem("loader-look", b.dataset.look); } catch {} applyLook(b.dataset.look); };
  $("#closeIt").onclick = () => { if (current) current.close(); };
  $("#leaveIt").onclick = async () => {
    const b = current; if (!b) return;
    if (!confirm(`Leave ${b.owner}'s board ${b.project}? ${b.owner} would have to invite you again.`)) return;
    try { await rv("POST", "/v1/invites/remove", { owner: b.owner, project: b.project, guest: session.user }); } catch (e) { return note(say(e.code, "")); }
    b.close(); showInvites();
  };
  PHONE.onchange = () => { root.classList.remove("drawer"); if (history.state && history.state.pane) history.replaceState(null, ""); paneShown(); };
  addEventListener("popstate", () => isPhone() && root.classList.contains("drawer") && !(history.state && history.state.pane) && setPane(false));
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && paneOpen() && (isPhone() || $("#pane").contains(document.activeElement))) { e.preventDefault(); closePane(); toggler().focus(); }
  });
  let sw = null; // a swipe to the left closes the drawer
  $("#pane").addEventListener("touchstart", e => { sw = isPhone() && e.touches.length === 1 && !e.target.closest("input, textarea") ? [e.touches[0].clientX, e.touches[0].clientY] : null; }, { passive: true });
  $("#pane").addEventListener("touchmove", e => {
    if (!sw) return;
    const dx = e.touches[0].clientX - sw[0], dy = e.touches[0].clientY - sw[1];
    if (dx < -60 && Math.abs(dx) > 2 * Math.abs(dy)) { sw = null; closePane(); }
  }, { passive: true });
  paneShown();
  $("#label").onchange = saveLabel;
  $("#copy").onclick = () => navigator.clipboard.writeText($("#my-code").value).then(() => $("#copy").textContent = "Copied", () => $("#my-code").select());
  $("#add").onclick = addDevice;
  $("#about").ontoggle = () => $("#about").open && about();
  $("#owners-panel").ontoggle = () => $("#owners-panel").open && about();
  try { session = await dbGet("kv", "session"); } catch { return note("This browser keeps no storage for this page (a private window?), so the loader can't keep your keys.", true); }
  if (session) home(); else $("#account").hidden = false;
}
if (document.getElementById("app")) start();
