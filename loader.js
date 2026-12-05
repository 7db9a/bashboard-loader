// The Bashboard loader, version 3: a guest's key is her account, an invite is a code she
// sends, and an owner's board arrives sealed with the code's secret. There are no
// usernames and no passwords. README.md says what it trusts and how to audit it.
"use strict";
const VERSION = "2.6.1";
const DASH = "https://dash.bashboard.org"; // the rendezvous; a test serves a copy with this rewritten
const PREFER_ED25519 = true; // a test's copy turns this off to use the P-256 fallback
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "sw.js", "manifest.webmanifest", "icon.svg"];
const MAX_FRAME = 16384, MAX_BODY = 8 << 20, IN_FLIGHT = 8, MAX_DOWNLOAD = 5 * 1024 * 1024;
const HIGH_WATER = 1024 * 1024, LOW_WATER = 256 * 1024;
// One of five accent palettes, picked per page load and never persisted: the brackets and
// cursor of the [bash:board] wordmark.
document.documentElement.dataset.brand = ["blue", "green", "amber", "teal", "violet"][Math.floor(Math.random() * 5)];
const BRAND_HTML = '<span class="brand" aria-label="Bashboard"><span class="br" aria-hidden="true">[</span><span class="a">bash</span><span class="co" aria-hidden="true">:</span><span class="b">board</span><span class="br" aria-hidden="true">]</span><span class="cur" aria-hidden="true"></span></span>';

// ---------------------------------------------------------------- bytes and crypto
const enc = new TextEncoder(), dec = new TextDecoder("utf-8", { fatal: true });
const join = (...a) => a.join("\n");
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const group = (s, n) => (s.match(new RegExp(`.{1,${n}}`, "g")) || []).join(" ");
const concat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let at = 0; for (const x of a) { out.set(x, at); at += x.length; } return out; };
function b64(b) { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s); }
function unb64(s) { // only standard padded base64, and only its one spelling of the bytes
  if (typeof s !== "string" || s.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("bad base64");
  const b = Uint8Array.from(atob(s), c => c.charCodeAt(0));
  if (b64(b) !== s) throw new Error("bad base64");
  return b;
}
const b64u = b => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function unb64u(s) { // the page and the server speak base64url, no padding
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("bad base64url");
  const p = s.replace(/-/g, "+").replace(/_/g, "/");
  return unb64(p + "=".repeat((4 - p.length % 4) % 4));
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
const accountID = async (alg, key) => hex((await sha256(alg + "\n" + key)).slice(0, 16));
const shortID = id => String(id || "").slice(0, 16);

// ---------------------------------------------------------------- the URL fragment
// Two kinds arrive after '#' and are wiped before the first await: a guest invite
// (0x01 in person, 0x02 copied link; 65 bytes) and a passkey enrollment (0x03; 56 bytes).
// The fragment is never sent to a server; parsing here only checks lengths and tags.
const QR_CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
let fragmentInvite = null;
function parseFragmentInvite(hash) {
  const s = String(hash || "").replace(/^#/, "");
  if (!s) return null;
  const raw = unb64u(s);
  if (raw.length === 65 && (raw[0] === 1 || raw[0] === 2)) {
    return { type: raw[0] === 1 ? "qr" : "link", tag: raw[0], projectID: hex(raw.slice(1, 17)),
      secret: b64(raw.slice(17, 33)), ownerKey: b64(raw.slice(33, 65)) };
  }
  if (raw.length === 56 && raw[0] === 3) {
    let v = 0n;
    for (const b of raw.slice(49, 56)) v = (v << 8n) | BigInt(b);
    if (v >> 50n) throw new Error("the enrollment code has its high bits set");
    let code = "";
    for (let i = 9; i >= 0; i--) code += QR_CROCK[Number((v >> BigInt(i * 5)) & 31n)];
    return { type: "enroll", tag: 3, ownerID: hex(raw.slice(1, 17)), projectID: hex(raw.slice(17, 33)),
      accountID: hex(raw.slice(33, 49)), code };
  }
  throw new Error("this invite link is damaged");
}
function wipeFragment() {
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
}
try {
  fragmentInvite = parseFragmentInvite(location.hash);
  if (fragmentInvite) wipeFragment();
} catch (e) {
  fragmentInvite = { type: "bad", error: String(e && e.message || e) };
  wipeFragment();
}
addEventListener("hashchange", () => {
  try {
    const f = parseFragmentInvite(location.hash);
    if (f) { fragmentInvite = f; wipeFragment(); maybeRouteFragment(); }
  } catch (e) {
    fragmentInvite = { type: "bad", error: String(e && e.message || e) };
    wipeFragment();
    note("This invite link is damaged. Ask for a new one.", true);
  }
});
addEventListener("pageshow", () => {
  if (location.hash) {
    try { const f = parseFragmentInvite(location.hash); if (f) { fragmentInvite = f; wipeFragment(); maybeRouteFragment(); } } catch {}
  }
});
const bindMessage = (role, owner, guest, project, ownFP, peerFP, peerNonce) =>
  join("bashboard-bind-v3", role, owner, guest, project, ownFP, peerFP, peerNonce);
const spentMessage = (owner, guest, project, hash) => join("bashboard-spent-v3", owner, guest, project, hash);
const deviceMessage = (ownerNonce, owner, oldGuest, alg, key, label, hash) =>
  join("bashboard-device-v3", ownerNonce, owner, oldGuest, alg, key, label, hash);
async function safetyCode(ownerKey, alg, key) {
  const d = await sha256(join("bashboard-safety-v3", ownerKey, alg, key));
  return (BigInt("0x" + hex(d.slice(0, 8))) % 1000000000000n).toString().padStart(12, "0");
}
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

// ---------------------------------------------------------------- the BB1 code
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function base32(bytes) {
  let out = "", buf = 0, bits = 0;
  for (const b of bytes) {
    buf = (buf << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += CROCK[(buf >> bits) & 31]; }
    buf &= (1 << bits) - 1;
  }
  if (bits) out += CROCK[(buf << (5 - bits)) & 31];
  return out;
}
function base32Decode(s) {
  let norm = "";
  for (let ch of s.toUpperCase()) {
    if ("- \t\n\r".includes(ch)) continue;
    if (ch === "I" || ch === "L") ch = "1";
    if (ch === "O") ch = "0";
    if (!CROCK.includes(ch)) throw new Error("bad code character");
    norm += ch;
  }
  const out = []; let buf = 0, bits = 0;
  for (const ch of norm) {
    buf = (buf << 5) | CROCK.indexOf(ch); bits += 5;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); buf &= (1 << bits) - 1; }
  }
  if (bits && buf) throw new Error("bad code tail");
  if (base32(Uint8Array.from(out)) !== norm) throw new Error("bad code spelling");
  return Uint8Array.from(out);
}
function truncateName(name) {
  if (typeof name !== "string" || !name.isWellFormed()) throw new Error("bad name");
  for (const ch of name) { const c = ch.codePointAt(0); if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0)) throw new Error("bad name"); }
  const b = enc.encode(name);
  if (b.length <= 24) return b;
  let n = 24; while (n > 0 && (b[n] & 0xc0) === 0x80) n--;
  return b.slice(0, n);
}
async function encodeCode(guestID, secret, name) {
  const nb = truncateName(name);
  const payload = concat(hexBytes(guestID), secret, Uint8Array.of(nb.length), nb);
  const sum = (await sha256(concat(enc.encode("bashboard-code-check-v3\n"), payload))).slice(0, 2);
  return "BB1-" + base32(concat(payload, sum)).match(/.{1,4}/g).join("-");
}
async function decodeCode(text) {
  const s = String(text || "").trim(), up = s.toUpperCase();
  if (!up.startsWith("BB1")) throw new Error("not a BB1 code");
  const raw = base32Decode(up.slice(3).replace(/^-/, ""));
  if (raw.length < 16 + 16 + 1 + 2) throw new Error("code too short");
  const nameLen = raw[32];
  if (nameLen > 24) throw new Error("name too long");
  if (raw.length !== 16 + 16 + 1 + nameLen + 2) throw new Error("bad code length");
  const payload = raw.slice(0, raw.length - 2);
  const sum = (await sha256(concat(enc.encode("bashboard-code-check-v3\n"), payload))).slice(0, 2);
  if (raw[raw.length - 2] !== sum[0] || raw[raw.length - 1] !== sum[1]) throw new Error("checksum");
  let name; try { name = dec.decode(payload.slice(33)); } catch { throw new Error("bad name"); }
  for (const ch of name) { const c = ch.codePointAt(0); if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0)) throw new Error("bad name"); }
  return { guestID: hex(payload.slice(0, 16)), secret: payload.slice(16, 32), name };
}
const codeHash = async secret => hex(await sha256(concat(enc.encode("bashboard-code-hash-v3\n"), secret)));

// Whether a board needs the 12-digit comparison before it may be accepted. The code was
// copied or sent (shared), so even a qr or vouch invite must be compared: a downgrade
// cannot make the loader skip it.
function needsCompare({ via, shared, twice, sameName }) {
  if (via === "vouch" && !shared && !twice && !sameName) return false;
  return via === "code" || !!shared || !!twice || !!sameName;
}
// What a board on an already-spent code is: an exact replay (ignore), another vouch on a
// vouch code (allowed), the board that spent it (first), a second one (spend and flag), or
// one already flagged (flag).
function spentDecision({ vouch, shared, via, exactReplay, first, twice }) {
  if (exactReplay) return "ignore";
  if (vouch && !shared && via === "vouch") return "vouch";
  if (first) return "first";
  return twice ? "flag" : "spend";
}

// ---------------------------------------------------------------- the sealed invite
async function inviteAAD(guestID, ownerID, projectID) {
  const label = enc.encode("bashboard-invite-seal-v3\n");
  return concat(label, Uint8Array.of(1), hexBytes(guestID), hexBytes(ownerID), hexBytes(projectID));
}
function hexBytes(s) {
  if (!/^[0-9a-f]{32}$/.test(s)) throw new Error("bad id");
  return Uint8Array.from(s.match(/../g), x => parseInt(x, 16));
}
async function sealKey(secret) {
  const k = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode("bashboard-invite-seal-v3"), info: enc.encode("bashboard-invite-seal-v3") },
    k, 256));
}
async function sealInvite(secret, seal, nonce) {
  nonce = nonce || crypto.getRandomValues(new Uint8Array(12));
  const aad = await inviteAAD(seal.guestID, seal.ownerID, seal.projectID);
  const plain = { v: 3, owner_id: seal.ownerID, owner_key: seal.ownerKey, owner_name: seal.ownerName,
    project_id: seal.projectID, project_name: seal.projectName, nonce: seal.nonce, via: seal.via };
  if (seal.vouchFrom) plain.vouch_from = seal.vouchFrom;
  const k = await crypto.subtle.importKey("raw", await sealKey(secret), "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, enc.encode(JSON.stringify(plain))));
  return b64(concat(nonce, ct));
}
async function openInvite(secret, blob, guestID, ownerID, projectID) {
  try {
    const raw = unb64(blob);
    if (raw.length < 12 + 16) return null;
    const aad = await inviteAAD(guestID, ownerID, projectID);
    const k = await crypto.subtle.importKey("raw", await sealKey(secret), "AES-GCM", false, ["decrypt"]);
    const plain = dec.decode(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: aad, tagLength: 128 }, k, raw.slice(12))));
    const s = JSON.parse(plain);
    if (!s || s.v !== 3 || s.owner_id !== ownerID || s.project_id !== projectID) return null;
    if (typeof s.owner_key !== "string" || await accountID("ed25519", s.owner_key) !== ownerID) return null;
    if (typeof s.owner_name !== "string" || !s.owner_name || typeof s.project_name !== "string" || !s.project_name) return null;
    if (typeof s.nonce !== "string" || unb64(s.nonce).length !== 16) return null;
    if (!["code", "qr", "vouch"].includes(s.via)) return null;
    if (s.via !== "vouch" && s.vouch_from) return null;
    return { ...s, guest_id: guestID };
  } catch { return null; }
}

// ---------------------------------------------------------------- QR (byte mode, ECC M, versions 1–10)
const QR_BLOCKS = { 1: [26, 10, 1, 16, 0, 0], 2: [44, 16, 1, 28, 0, 0], 3: [70, 26, 1, 44, 0, 0], 4: [100, 18, 2, 32, 0, 0],
  5: [134, 24, 2, 43, 0, 0], 6: [172, 16, 4, 27, 0, 0], 7: [196, 18, 4, 31, 0, 0], 8: [242, 22, 2, 38, 2, 39],
  9: [292, 22, 3, 36, 2, 37], 10: [346, 26, 4, 43, 1, 44] };
const QR_ALIGN = { 1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50] };
function gfMul(a, b) { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((b >>> i) & 1) * a; } return z & 255; }
function rsGen(deg) { let g = [1]; for (let i = 0; i < deg; i++) { const ng = new Array(g.length + 1).fill(0); for (let j = 0; j < g.length; j++) { ng[j] ^= gfMul(g[j], 1); ng[j + 1] ^= gfMul(g[j], gfPow(2, i)); } g = ng; } return g; }
function gfPow(a, n) { let z = 1; for (let i = 0; i < n; i++) z = gfMul(z, a); return z; }
function rsRemainder(data, deg) { const gen = rsGen(deg), rem = new Array(deg).fill(0); for (const b of data) { const f = b ^ rem[0]; rem.shift(); rem.push(0); for (let j = 0; j < deg; j++) rem[j] ^= gfMul(gen[j + 1], f); } return rem; }
function qrSvg(text) {
  const bytes = enc.encode(text);
  let ver = 1;
  for (; ver <= 10; ver++) if (bytes.length <= QR_BLOCKS[ver][3] * QR_BLOCKS[ver][2] + QR_BLOCKS[ver][5] * QR_BLOCKS[ver][4] - (ver >= 10 ? 3 : 2)) break;
  if (ver > 10) throw new Error("QR too long");
  const [total, ecLen, b1, d1, b2, d2] = QR_BLOCKS[ver];
  const size = 17 + 4 * ver, mod = Array.from({ length: size }, () => Array(size).fill(false));
  const fn = Array.from({ length: size }, () => Array(size).fill(false));
  const set = (x, y, v) => { if (x >= 0 && y >= 0 && x < size && y < size) { mod[y][x] = !!v; fn[y][x] = true; } };
  const finder = (x, y) => { for (let dy = -1; dy <= 7; dy++) for (let dx = -1; dx <= 7; dx++) {
    const d = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
    set(x + dx, y + dy, d !== 2 && d !== 4);
  } };
  finder(0, 0); finder(size - 7, 0); finder(0, size - 7);
  for (let i = 8; i < size - 8; i++) { set(i, 6, i % 2 === 0); set(6, i, i % 2 === 0); }
  for (const ax of QR_ALIGN[ver]) for (const ay of QR_ALIGN[ver]) {
    if ((ax === 6 && ay === 6) || (ax === 6 && ay === size - 7) || (ax === size - 7 && ay === 6)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  set(8, size - 8, true);
  const reserveFormat = () => {
    for (let i = 0; i < 9; i++) {
      if (i !== 6) { set(8, i, false); set(i, 8, false); }
    }
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, false);
    for (let i = 0; i < 7; i++) set(8, size - 1 - i, false);
    set(8, 8, false);
  };
  reserveFormat();
  if (ver >= 7) for (let i = 0; i < 18; i++) { set(size - 11 + i % 3, Math.floor(i / 3), false); set(Math.floor(i / 3), size - 11 + i % 3, false); }
  // data codewords
  const bits = [];
  const push = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1); };
  push(4, 4); push(bytes.length, ver >= 10 ? 16 : 8); for (const b of bytes) push(b, 8);
  const cap = d1 * b1 + d2 * b2;
  for (let i = 0; i < 4 && bits.length < cap * 8; i++) bits.push(0);
  while (bits.length % 8) bits.push(0);
  const data = []; for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let i = 0; data.length < cap; i++) data.push(i % 2 ? 0x11 : 0xec);
  const blocks = [], eccs = [];
  let at = 0;
  for (let i = 0; i < b1; i++) { blocks.push(data.slice(at, at + d1)); at += d1; }
  for (let i = 0; i < b2; i++) { blocks.push(data.slice(at, at + d2)); at += d2; }
  for (const b of blocks) eccs.push(rsRemainder(b, ecLen));
  const cw = [];
  for (let i = 0; i < Math.max(...blocks.map(b => b.length)); i++) for (const b of blocks) if (i < b.length) cw.push(b[i]);
  for (let i = 0; i < ecLen; i++) for (const e of eccs) cw.push(e[i]);
  const dataBits = []; for (const b of cw) for (let i = 7; i >= 0; i--) dataBits.push((b >> i) & 1);
  // placement
  let bi = 0, up = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const y = up ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        if (!fn[y][x] && bi < dataBits.length) { mod[y][x] = !!dataBits[bi++]; }
      }
    }
    up = !up;
  }
  const masks = [
    (x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0, (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
    (x, y) => (x * y) % 2 + (x * y) % 3 === 0, (x, y) => ((x * y) % 2 + (x * y) % 3) % 2 === 0,
    (x, y) => ((x + y) % 2 + (x * y) % 3) % 2 === 0];
  const apply = mask => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fn[y][x] && masks[mask](x, y)) mod[y][x] = !mod[y][x]; };
  const format = mask => {
    const data = (0 << 3) | mask; // ECC M
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
    const f = ((data << 10) | rem) ^ 0x5412;
    for (let i = 0; i < 15; i++) {
      const b = ((f >> i) & 1) === 1;
      if (i < 6) set(8, i, b); else if (i < 8) set(8, i + 1, b); else if (i === 8) set(7, 8, b); else set(14 - i, 8, b);
      if (i < 8) set(size - 1 - i, 8, b); else set(8, size - 15 + i, b);
    }
  };
  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const v = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) { const b = ((v >> i) & 1) === 1, a = size - 11 + i % 3, c = Math.floor(i / 3); set(a, c, b); set(c, a, b); }
  }
  const penalty = () => {
    let p = 0;
    for (let y = 0; y < size; y++) { let run = 1; for (let x = 1; x < size; x++) { if (mod[y][x] === mod[y][x - 1]) run++; else { if (run >= 5) p += 3 + run - 5; run = 1; } } if (run >= 5) p += 3 + run - 5; }
    for (let x = 0; x < size; x++) { let run = 1; for (let y = 1; y < size; y++) { if (mod[y][x] === mod[y - 1][x]) run++; else { if (run >= 5) p += 3 + run - 5; run = 1; } } if (run >= 5) p += 3 + run - 5; }
    for (let y = 0; y < size - 1; y++) for (let x = 0; x < size - 1; x++) if (mod[y][x] === mod[y][x + 1] && mod[y][x] === mod[y + 1][x] && mod[y][x] === mod[y + 1][x + 1]) p += 3;
    const pat = [true, false, true, true, true, false, true, false, false, false, false];
    const find = arr => { let n = 0; for (let i = 0; i + 11 <= arr.length; i++) if (pat.every((v, j) => arr[i + j] === v)) n++; return n; };
    for (let y = 0; y < size; y++) p += 40 * find(mod[y]);
    for (let x = 0; x < size; x++) p += 40 * find(mod.map(r => r[x]));
    let dark = 0; for (const r of mod) for (const v of r) dark += v ? 1 : 0;
    p += 10 * Math.floor(Math.abs(dark * 100 / (size * size) - 50) / 5);
    return p;
  };
  let best = 0, bestP = Infinity;
  for (let m = 0; m < 8; m++) { apply(m); format(m); const p = penalty(); if (p < bestP) { bestP = p; best = m; } apply(m); }
  apply(best); format(best);
  const q = 4, n = size + q * 2;
  let svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" role="img" aria-label="QR code">`;
  for (let y = 0; y < size; y++) {
    let x = 0;
    while (x < size) {
      if (!mod[y][x]) { x++; continue; }
      let w = 1; while (x + w < size && mod[y][x + w]) w++;
      svg += `<rect x="${x + q}" y="${y + q}" width="${w}" height="1"/>`;
      x += w;
    }
  }
  return svg + "</svg>";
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

let session = null, device = null, name = ""; // session {id, token, expires}; device {alg,key,priv,label,id}
let activeCode = null, spentCodes = [], freshLine = "";
async function loadDevice() {
  device = await dbGet("kv", "device");
  if (!device) { device = { ...(await newDeviceKey()), label: defaultLabel() }; await dbPut("kv", "device", device); }
  device.id = await accountID(device.alg, device.key);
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
const pinKey = ownerID => ownerID;
async function newCode(shared = false) {
  return { secret: b64(crypto.getRandomValues(new Uint8Array(16))), shared, createdAt: new Date().toISOString() };
}
async function ensureCode() {
  activeCode = await dbGet("kv", "activeCode");
  if (!activeCode) { activeCode = await newCode(); await dbPut("kv", "activeCode", activeCode); }
  spentCodes = (await dbGet("kv", "spentCodes")) || [];
  return activeCode;
}
async function rotateCode(ownerName, firstOwnerID, firstProjectID, vouch = false) {
  if (!activeCode) await ensureCode();
  const entry = { secret: activeCode.secret, shared: activeCode.shared, firstOwnerID, firstProjectID,
    accepted: [], twice: false, vouch, createdAt: new Date().toISOString() };
  spentCodes = [entry, ...spentCodes].slice(0, 20);
  await dbPut("kv", "spentCodes", spentCodes);
  activeCode = await newCode();
  await dbPut("kv", "activeCode", activeCode);
  freshLine = `Your last code was used by ${ownerName}. This one is new, for the next person.`;
}
async function markAccepted(secret, ownerID, projectID) {
  const s = spentCodes.find(x => x.secret === secret);
  if (s && !s.accepted.some(([o, p]) => o === ownerID && p === projectID)) { s.accepted.push([ownerID, projectID]); await dbPut("kv", "spentCodes", spentCodes); }
}
async function markTwice(secret) {
  const s = spentCodes.find(x => x.secret === secret);
  if (s && !s.twice) { s.twice = true; await dbPut("kv", "spentCodes", spentCodes); }
}
async function rememberBoard(x) {
  const k = x.invite.owner_id + "/" + x.invite.project_id;
  const prev = accepted[k];
  const isAll = !!(x.all || x.seal.project_name === "All boards");
  accepted[k] = { ownerID: x.invite.owner_id, projectID: x.invite.project_id, owner: x.seal.owner_name,
    project: x.seal.project_name, via: x.seal.via, vouchFrom: x.seal.vouch_from || "",
    all: isAll, accessTier: isAll ? "all_lease" : ((prev && prev.accessTier) || "guest") };
  await dbPut("kv", "acceptedBoards", accepted);
  await syncDirectory();
}

// ---------------------------------------------------------------- multi-host directory & LRU channel pool (2.6.0)
// The outer loader shell maintains a unified directory of servers & boards in IndexedDB
// ("directory" in kv) and an LRU pool of up to POOL_MAX = 3 warm WebRTC DataChannels
// (idle TTL = 5 minutes). Each server's board page runs in its own sandboxed frame and
// receives only a strictly redacted snapshot via DASH_LOADER.plane().
const POOL_MAX = 3, POOL_IDLE_MS = 5 * 60 * 1000;
let directory = { version: 1, servers: [], boards: [] };
const discoveredProjects = new Map(); // ownerID -> string[]

class ChannelPool {
  constructor(max = POOL_MAX, idleMs = POOL_IDLE_MS) {
    this.max = max; this.idleMs = idleMs; this.entries = new Map();
  }
  get size() { return this.entries.size; }
  has(key) { return this.entries.has(key); }
  keys() { return [...this.entries.keys()]; }
  clear() { this.entries.clear(); }
  remove(key) { this.entries.delete(key); }
  touch(key, now = Date.now()) {
    if (!key) return;
    if (this.entries.has(key)) this.entries.delete(key);
    this.entries.set(key, now);
  }
  admit(key, activeKey, now = Date.now()) {
    this.touch(key, now);
    const evicted = [];
    while (this.entries.size > this.max) {
      let victim = null;
      for (const k of this.entries.keys()) {
        if (k !== key && k !== activeKey) { victim = k; break; }
      }
      if (!victim) break;
      this.entries.delete(victim);
      evicted.push(victim);
    }
    return evicted;
  }
  pruneIdle(activeKey, now = Date.now()) {
    const expired = [];
    for (const [k, last] of [...this.entries.entries()]) {
      if (k !== activeKey && now - last >= this.idleMs) {
        this.entries.delete(k);
        expired.push(k);
      }
    }
    return expired;
  }
}
const channelPool = new ChannelPool(POOL_MAX, POOL_IDLE_MS);

function normalizeDirectory(raw) {
  const servers = Array.isArray(raw && raw.servers) ? raw.servers.filter(s => s && typeof s.owner_id === "string") : [];
  const boardsArr = Array.isArray(raw && raw.boards) ? raw.boards.filter(b => b && typeof b.owner_id === "string" && typeof b.project_id === "string") : [];
  return { version: 1, servers, boards: boardsArr };
}

function syncDirectoryFromState(prevDir, { accepted: accMap, pins, boardsMap, discovered, rendezvousUrl, now }) {
  const prev = normalizeDirectory(prevDir);
  const nowIso = typeof now === "string" ? now : new Date(now || Date.now()).toISOString();
  const prevServers = new Map(prev.servers.map(s => [s.owner_id, s]));
  const prevBoards = new Map(prev.boards.map(b => [b.owner_id + "/" + b.project_id + "/" + (b.remote_project || ""), b]));
  const pinMap = new Map((pins || []).filter(p => p && p.ownerID).map(p => [p.ownerID, p]));

  const srvMap = new Map();
  const brdMap = new Map();
  const ensureServer = (ownerID, label, lastSeen) => {
    const old = prevServers.get(ownerID);
    const pin = pinMap.get(ownerID);
    let s = srvMap.get(ownerID);
    if (!s) {
      s = {
        owner_id: ownerID,
        owner_key: (pin && pin.key) || (old && old.owner_key) || "",
        label: label || (pin && pin.ownerName) || (old && old.label) || shortID(ownerID),
        rendezvous_url: (old && old.rendezvous_url) || rendezvousUrl || DASH,
        has_all_lease: false,
        all_project_id: null,
        last_seen: lastSeen || (old && old.last_seen) || nowIso,
      };
      srvMap.set(ownerID, s);
    } else {
      if (label && (!s.label || s.label === shortID(ownerID))) s.label = label;
      if (lastSeen && (!s.last_seen || lastSeen > s.last_seen)) s.last_seen = lastSeen;
    }
    return s;
  };

  const sources = [];
  for (const [k, a] of Object.entries(accMap || {})) {
    if (!a || !a.ownerID || !a.projectID) continue;
    sources.push({ key: k, ownerID: a.ownerID, projectID: a.projectID, owner: a.owner, project: a.project,
      all: !!(a.all || a.project === "All boards"), accessTier: a.accessTier || (a.all ? "all_lease" : "guest") });
  }
  for (const b of (boardsMap ? boardsMap.values() : [])) {
    if (!b || b.closed) continue;
    const idx = sources.findIndex(x => x.key === b.key);
    const entry = { key: b.key, ownerID: b.ownerID, projectID: b.projectID, owner: b.owner, project: b.project,
      all: !!b.all, accessTier: b.all ? "all_lease" : (b.accessTier || "guest"), lastSeen: b.lastSeen || null };
    if (idx >= 0) sources[idx] = { ...sources[idx], ...entry };
    else sources.push(entry);
  }

  for (const src of sources) {
    const s = ensureServer(src.ownerID, src.owner, src.lastSeen);
    if (src.all) {
      s.has_all_lease = true;
      s.all_project_id = src.projectID;
      const projs = (discovered && discovered.get(src.ownerID)) || [];
      if (projs.length) {
        for (const pName of projs) {
          if (typeof pName !== "string" || !pName) continue;
          const bk = src.ownerID + "/" + src.projectID + "/" + pName;
          const oldB = prevBoards.get(bk);
          brdMap.set(bk, {
            owner_id: src.ownerID,
            project_id: src.projectID,
            remote_project: pName,
            label: pName,
            access_tier: "all_lease",
            last_seen: src.lastSeen || (oldB && oldB.last_seen) || nowIso,
          });
        }
      } else {
        // Carry forward previously known all_lease boards for this server while offline/cold.
        for (const pb of prev.boards) {
          if (pb.owner_id === src.ownerID && pb.access_tier === "all_lease" && pb.remote_project) {
            const bk = src.ownerID + "/" + src.projectID + "/" + pb.remote_project;
            brdMap.set(bk, { ...pb, project_id: src.projectID });
          }
        }
      }
    } else {
      const bk = src.ownerID + "/" + src.projectID + "/" + src.project;
      const oldB = prevBoards.get(bk);
      const tier = src.accessTier === "board_lease" || (oldB && oldB.access_tier === "board_lease") ? "board_lease" : "guest";
      brdMap.set(bk, {
        owner_id: src.ownerID,
        project_id: src.projectID,
        remote_project: src.project,
        label: src.project,
        access_tier: tier,
        last_seen: src.lastSeen || (oldB && oldB.last_seen) || nowIso,
      });
    }
  }

  return { version: 1, servers: [...srvMap.values()], boards: [...brdMap.values()] };
}

function boardLiveStatus(b, pool) {
  if (!b) return { status: "idle", connected: false, warm: false };
  const ch = b.ch, up = ch && !ch.over;
  if (up && ch.state === "ready") return { status: "online", connected: true, warm: pool.has(b.key) };
  if (up || queue.has(b)) return { status: "connecting", connected: false, warm: pool.has(b.key) };
  if (b.hibernated) return { status: "idle", connected: false, warm: false };
  if (b.code === "owner-offline" || b.code === "no-answer" || b.code === "owner-gone" || b.code === "shutdown")
    return { status: "offline", connected: false, warm: false };
  if (b.code) return { status: "error", connected: false, warm: false };
  return { status: "idle", connected: false, warm: false };
}

function redactPlaneDirectory(dir, { boardsMap, pool, activeBoard }) {
  const norm = normalizeDirectory(dir);
  const bMap = boardsMap || new Map();
  const servers = norm.servers.map(s => {
    const ownedBoards = norm.boards.filter(b => b.owner_id === s.owner_id);
    const liveList = [...bMap.values()].filter(b => b.ownerID === s.owner_id && !b.closed);
    const allBoard = liveList.find(b => b.all) || null;
    const primary = allBoard || liveList.find(b => b.ch && !b.ch.over && b.ch.state === "ready") || liveList[0] || null;
    const st = boardLiveStatus(primary, pool);
    const hasBoardLease = ownedBoards.some(b => b.access_tier === "board_lease");
    const hasGuest = ownedBoards.some(b => b.access_tier === "guest");
    const access_tier = s.has_all_lease ? "all_lease" : (hasBoardLease && hasGuest ? "mixed" : hasBoardLease ? "board_lease" : "guest");
    // STRICT REDACTION: never expose owner_key, rendezvous_url, all_project_id, tokens, or keys.
    return {
      owner_id: s.owner_id,
      label: s.label,
      has_all_lease: !!s.has_all_lease,
      access_tier,
      status: st.status,
      connected: st.connected,
      warm: liveList.some(b => pool.has(b.key)),
      last_seen: s.last_seen || null,
    };
  });
  const boardsOut = norm.boards.map(b => {
    const live = bMap.get(b.owner_id + "/" + b.project_id) || null;
    const st = boardLiveStatus(live, pool);
    return {
      owner_id: b.owner_id,
      project_id: b.access_tier === "all_lease" ? null : b.project_id,
      remote_project: b.remote_project,
      label: b.label || b.remote_project,
      access_tier: b.access_tier,
      status: st.status,
      connected: st.connected,
      last_seen: b.last_seen || null,
    };
  });
  const active = activeBoard ? {
    owner_id: activeBoard.ownerID,
    project_id: activeBoard.all ? null : activeBoard.projectID,
    project: activeBoard.all ? activeBoard.pageProject : activeBoard.project,
    path: activeBoard.path || "/",
    all: !!activeBoard.all,
  } : null;
  return { version: 1, active, servers, boards: boardsOut, pool: { max: pool.max, active: pool.size } };
}

function validateSwitchTarget(dir, accMap, boardsMap, ownerId, target) {
  if (typeof ownerId !== "string" || !/^[0-9a-f]{32}$/.test(ownerId)) return { ok: false, error: "bad-owner" };
  const norm = normalizeDirectory(dir);
  const srv = norm.servers.find(s => s.owner_id === ownerId);
  if (!srv) return { ok: false, error: "unknown-server" };

  let raw = "";
  if (target !== undefined && target !== null) {
    if (typeof target !== "string") return { ok: false, error: "bad-target" };
    raw = target.trim();
  }
  if (raw.length > 128 || /[\u0000-\u001f\u007f-\u009f:?#%\\]/.test(raw) || raw.includes("..") || raw.includes("//"))
    return { ok: false, error: "bad-target" };

  const findAcceptedOrLive = projectID => {
    const k = ownerId + "/" + projectID;
    return (boardsMap && boardsMap.has(k)) || (accMap && !!accMap[k]);
  };

  // 1) Home / root target ("", "/"): requires All-boards lease on this server.
  if (raw === "" || raw === "/") {
    if (!srv.has_all_lease || !srv.all_project_id || !findAcceptedOrLive(srv.all_project_id))
      return { ok: false, error: "no-all-lease" };
    return { ok: true, ownerID: ownerId, projectID: srv.all_project_id, boardKey: ownerId + "/" + srv.all_project_id, path: "/", all: true };
  }

  // 2) Path "/p/<project>" or plain project name "<project>".
  const pMatch = /^\/p\/([A-Za-z0-9_-]{1,64})$/.exec(raw);
  if (pMatch || /^[A-Za-z0-9_-]{1,64}$/.test(raw)) {
    // Check if raw is an exact 32-hex project_id in the directory/accepted map first.
    if (!pMatch && /^[0-9a-f]{32}$/.test(raw) && findAcceptedOrLive(raw)) {
      const isAll = !!(srv.has_all_lease && srv.all_project_id === raw);
      return { ok: true, ownerID: ownerId, projectID: raw, boardKey: ownerId + "/" + raw, path: "/", all: isAll };
    }
    const projName = pMatch ? pMatch[1] : raw;
    if (srv.has_all_lease && srv.all_project_id && findAcceptedOrLive(srv.all_project_id)) {
      return { ok: true, ownerID: ownerId, projectID: srv.all_project_id, boardKey: ownerId + "/" + srv.all_project_id, path: "/p/" + projName, all: true };
    }
    const bEntry = norm.boards.find(b => b.owner_id === ownerId && b.remote_project === projName);
    if (bEntry && findAcceptedOrLive(bEntry.project_id)) {
      return { ok: true, ownerID: ownerId, projectID: bEntry.project_id, boardKey: ownerId + "/" + bEntry.project_id, path: "/", all: false };
    }
    return { ok: false, error: "not-found" };
  }

  return { ok: false, error: "bad-target" };
}

async function loadDirectory() {
  directory = normalizeDirectory(await dbGet("kv", "directory").catch(() => null));
  return directory;
}

async function syncDirectory() {
  const pins = (await dbAll("pins").catch(() => [])).filter(p => p && p.ownerID);
  directory = syncDirectoryFromState(directory, {
    accepted, pins, boardsMap: boards, discovered: discoveredProjects, rendezvousUrl: DASH,
  });
  try { await dbPut("kv", "directory", directory); } catch {}
  notifyPlane();
  return directory;
}

function buildPlaneSnapshot(activeBoard) {
  return redactPlaneDirectory(directory, { boardsMap: boards, pool: channelPool, activeBoard: activeBoard || current });
}

function notifyPlane() {
  if (current && current.port && !current.closed) current.notifyPlane();
}

function sweepIdleChannels() {
  const expired = channelPool.pruneIdle(current ? current.key : null);
  for (const k of expired) {
    const b = boards.get(k);
    if (b && b !== current) b.hibernate();
  }
}

async function switchServerFromFrame(ownerId, target) {
  const v = validateSwitchTarget(directory, accepted, boards, ownerId, target);
  if (!v.ok) throw new Failure(v.error);
  let b = boards.get(v.boardKey);
  if (!b) {
    const a = accepted[v.boardKey];
    if (!a) throw new Failure("not-found");
    b = new Board({
      owner_id: a.ownerID, project_id: a.projectID, shared: true, twice: false, all: !!a.all,
      seal: { owner_id: a.ownerID, project_id: a.projectID, owner_name: a.owner, project_name: a.project, via: a.via || "code", vouch_from: a.vouchFrom || undefined },
    });
    if (a.accessTier) b.accessTier = a.accessTier;
  }
  const sameLoaded = b.all ? (b.path === v.path && !!b.html && !!b.iframe) : (!!b.html && !!b.iframe);
  const ready = !!(b.ch && !b.ch.over && b.ch.state === "ready");
  if (b === current && b.all && ready) {
    if (!sameLoaded) {
      const ok = await b.go(v.path);
      if (!ok) throw new Failure("not-found");
    }
    return;
  }
  b.hibernated = false;
  if (!ready && b.all) {
    b.path = v.path;
    b.pageProject = v.path === "/" ? "" : v.path.slice(3);
  }
  show(b);
  if (!b.ch || b.ch.over) {
    b.html = null;
    b.reconnect(true);
  } else if (b.all && ready) {
    if (!sameLoaded) {
      const ok = await b.go(v.path);
      if (!ok) throw new Failure("not-found");
    }
  } else if (!b.html && ready) {
    b.load();
  }
  if (isPhone()) closePane();
}

// ---------------------------------------------------------------- QR / one-time-link invites
// A QR/link invite is not a BB1 code: its secret S is per invite and single use, and the
// reply is the ordinary sealed board invite. Pending invites live in IndexedDB until they
// are spent, cancelled or expire (10 minutes). The fragment that made one is already wiped
// (top of this file); nothing here is written to a URL or a log.
const QR_TTL_MS = 10 * 60 * 1000;
let qrPending = [], pendingEnroll = null;
function clearPendingEnroll(pe) {
  if (pe && pendingEnroll !== pe) return;
  const cur = pendingEnroll;
  if (!cur) return;
  pendingEnroll = null;
  if (cur.hintTimer) clearTimeout(cur.hintTimer);
  if (cur.expireTimer) clearTimeout(cur.expireTimer);
}

async function loadQrInvites() {
  qrPending = ((await dbGet("kv", "qrInvites")) || []).filter(p => p && p.inviteID &&
    p.expires > Date.now() && p.state !== "done");
  return qrPending;
}
async function saveQrInvites() { await dbPut("kv", "qrInvites", qrPending); }
function qrFind(id) { return qrPending.find(p => p.inviteID === id) || null; }
async function qrInviteID(secretB64) {
  return hex((await sha256(concat(enc.encode("bashboard-guest-qr-id-v3\n"), unb64(secretB64)))).slice(0, 16));
}
async function qrSealClaim(secretB64, aad, plain, nonceB64) {
  const raw = unb64(secretB64);
  const hk = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
  const key = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode("bashboard-guest-qr-v3"), info: enc.encode("claim") }, hk, 256));
  const ck = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const nonce = unb64(nonceB64);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: enc.encode(aad), tagLength: 128 }, ck, enc.encode(JSON.stringify(plain))));
  return b64(concat(nonce, ct));
}
function maybeRouteFragment() {
  if (!fragmentInvite) return;
  if (fragmentInvite.type === "bad") { note("This invite link is damaged. Ask for a new one.", true); fragmentInvite = null; return; }
  if (!session || !device) return;  // the welcome runs first; home() calls this again
  const f = fragmentInvite; fragmentInvite = null;
  routeFragment(f).catch(e => note(say(e.code || "network"), true));
}
async function routeFragment(f) {
  if (f.type === "enroll") return handleEnroll(f);
  return handleGuestQR(f);
}
async function handleGuestQR(f) {
  const ownerID = await accountID("ed25519", f.ownerKey);
  const pin = await dbGet("pins", pinKey(ownerID));
  if (pin && pin.key !== f.ownerKey) { note(say("key-changed", pin.ownerName || ""), true); return; }
  const key = ownerID + "/" + f.projectID;
  const a = accepted[key];
  if (a) {
    openBoard({ owner_id: ownerID, project_id: f.projectID, shared: true, twice: false, all: !!a.all,
      seal: { owner_id: ownerID, project_id: f.projectID, owner_name: a.owner, project_name: a.project, via: a.via || "code", vouch_from: a.vouchFrom } }, true);
    note(`You are already a guest of ${a.project}.`, false);
    return;
  }
  const id = await qrInviteID(f.secret);
  let p = qrFind(id);
  if (!p) {
    p = { inviteID: id, mode: f.type, ownerID, projectID: f.projectID, ownerKey: f.ownerKey,
      secret: f.secret, created: Date.now(), expires: Date.now() + QR_TTL_MS, state: "asking", sentAt: 0 };
    qrPending.push(p);
  }
  if (!p.code12) {
    // Shown while the owner still has the claim: they compare the same digits before
    // they tap Let in, for a copied link.
    p.code12 = await safetyCode(f.ownerKey, device.alg, device.key);
  }
  await saveQrInvites();
  if (!p.reply) note("A board invite is waiting. Asking to join…", false);
  renderBoards();
  await qrSendClaim(id);
}
async function qrSendClaim(id) {
  const p = qrFind(id);
  if (!p || !session || !device || (p.state !== "asking" && p.state !== "asked")) return;
  if (!validLabel(name)) { note("Pick a name without control characters before joining.", true); return; }
  if (p.sentAt && Date.now() - p.sentAt < 20000) return;
  p.sentAt = Date.now();
  try {
    const nonce = b64(crypto.getRandomValues(new Uint8Array(12)));
    const msg = join("bashboard-guest-qr-claim-v3", p.mode, p.ownerID, p.projectID, p.inviteID,
      session.id, device.alg, device.key, name, device.label);
    const sig = await sign(device, msg);
    const plain = { v: 1, mode: p.mode, owner_id: p.ownerID, project_id: p.projectID, invite_id: p.inviteID,
      guest_id: session.id, alg: device.alg, key: device.key, name, label: device.label, nonce, sig };
    const aad = join("bashboard-guest-qr-v3\nclaim", p.mode, p.ownerID, p.projectID, p.inviteID, session.id);
    const blob = await qrSealClaim(p.secret, aad, plain, nonce);
    await rv("POST", "/v2/invites", { owner_id: session.id, project_id: p.inviteID, guest_id: p.ownerID, blob });
    p.state = "asked"; p.error = "";
  } catch (e) {
    p.error = e.code || "network";
    note("Can't ask to join yet: " + say(p.error), false);
  }
  await saveQrInvites();
  renderBoards();
}
async function qrTakeReply(p, inv, seal) {
  if (!p.ownerKey || seal.owner_key !== p.ownerKey) {
    note(say("key-changed", seal.owner_name), true);
    p.state = "done"; await saveQrInvites(); renderBoards(); return;
  }
  const pin = await dbGet("pins", pinKey(p.ownerID));
  if (pin && pin.key !== seal.owner_key) {
    note(say("key-changed", pin.ownerName || seal.owner_name), true);
    p.state = "done"; await saveQrInvites(); renderBoards(); return;
  }
  if (pin) { await qrAccept(p, inv, seal); return; }
  const pins = (await dbAll("pins")).filter(x => x.ownerID);
  const other = pins.find(x => x.ownerName && x.ownerName.toLowerCase() === seal.owner_name.toLowerCase());
  p.reply = { invite: { owner_id: inv.owner_id, project_id: inv.project_id }, seal };
  p.code12 = await safetyCode(seal.owner_key, device.alg, device.key);
  p.warn = other ? (p.mode === "qr"
    ? `This is a different “${seal.owner_name}” than the one you already have. Only open if you scanned their screen in person.`
    : `This is a different “${seal.owner_name}” than the one you already have. Compare the digits before opening.`) : "";
  p.state = "confirm";
  await saveQrInvites();
  renderBoards();
}
async function qrAccept(p, inv0, seal0) {
  const inv = inv0 || (p.reply && p.reply.invite), seal = seal0 || (p.reply && p.reply.seal);
  if (!inv || !seal) return;
  try {
    await rv("POST", "/v2/invites/accept", { owner_id: inv.owner_id, project_id: inv.project_id });
    await pinOwner(seal);
    await rememberBoard({ invite: { owner_id: inv.owner_id, project_id: inv.project_id }, seal, shared: false, twice: false });
    qrPending = qrPending.filter(x => x !== p);
    await saveQrInvites();
    openBoard({ owner_id: inv.owner_id, project_id: inv.project_id, seal, shared: false, twice: false });
    note("");
  } catch (e) { note(say(e.code || "network", seal.owner_name), true); }
  renderBoards();
}
async function qrForget(p) {
  qrPending = qrPending.filter(x => x !== p);
  await saveQrInvites();
  if (session) {
    try { await rv("POST", "/v2/invites/remove", { owner_id: session.id, project_id: p.inviteID, guest_id: p.ownerID }); } catch {}
    if (p.reply) try { await rv("POST", "/v2/invites/remove", { owner_id: p.reply.invite.owner_id, project_id: p.reply.invite.project_id, guest_id: session.id }); } catch {}
  }
  note("Withdrawn.", false);
  renderBoards();
}
function qrNoteSignal(m) {
  if (m.type !== "routing-removed" || !session) return;
  const p = qrPending.find(x => x.inviteID === m.project_id);
  // Only our own claim envelope's removal counts here (the other direction's ids), and
  // only while we are waiting; a reply already turned it into a confirm/replied card.
  if (p && m.owner_id === session.id && m.guest_id === p.ownerID &&
      (p.state === "asking" || p.state === "asked")) p.removedAt = p.removedAt || Date.now();
}
async function qrTick() {
  if (!session) return;
  let changed = false;
  for (const p of [...qrPending]) {
    if (p.expires && Date.now() > p.expires) {
      qrPending = qrPending.filter(x => x !== p); changed = true;
      note("That invite expired. Ask for a new one.", false); continue;
    }
    if (p.state === "confirm" || p.state === "replied") continue;
    if (p.removedAt && Date.now() - p.removedAt > 15000) {
      qrPending = qrPending.filter(x => x !== p); changed = true;
      note("That invite ended, or someone else used it.", false); continue;
    }
    if ((p.state === "asking" || p.state === "asked") && !p.removedAt &&
        (!p.sentAt || Date.now() - p.sentAt > 25000)) qrSendClaim(p.inviteID);
  }
  if (changed) { await saveQrInvites(); renderBoards(); }
}
// The reply is the ordinary sealed board invite, opened with the pending invite's S. This
// runs before the BB1 code/spent loops, so a QR reply never spends or rotates a BB1 code.
async function qrHandleReceived(received) {
  const keys = new Set();
  if (!session || !device) return keys;
  for (const inv of received || []) {
    if (inv.state !== "pending") continue;
    const p = qrPending.find(x => x.ownerID === inv.owner_id && x.projectID === inv.project_id &&
      (x.state === "asking" || x.state === "asked"));
    if (!p) continue;
    const seal = await openInvite(unb64(p.secret), inv.blob, session.id, inv.owner_id, inv.project_id);
    if (!seal) continue;
    keys.add(inv.owner_id + "/" + inv.project_id);
    p.state = "replied"; p.sentAt = 0; p.removedAt = 0;
    await saveQrInvites();
    await qrTakeReply(p, inv, seal);
  }
  return keys;
}
async function handleEnroll(f) {
  if (!session || !device) { note("Sign in on the leased device to add this passkey.", true); return; }
  if (session.id !== f.accountID) { note("This passkey link is for another device. Open it on the leased device.", true); return; }
  const key = f.ownerID + "/" + f.projectID, a = accepted[key];
  if (!a) { note("This browser isn't a guest of that board, so it can't add the passkey.", true); return; }
  clearPendingEnroll();
  const b = openBoard({ owner_id: f.ownerID, project_id: f.projectID, shared: true, twice: false, all: !!a.all,
    seal: { owner_id: f.ownerID, project_id: f.projectID, owner_name: a.owner, project_name: a.project, via: a.via || "code", vouch_from: a.vouchFrom } }, true);
  const pe = pendingEnroll = { key, code: f.code, hintTimer: 0, expireTimer: 0 };
  if (b.sendEnroll()) return;
  note("Opening the board to add your passkey…", false);
  pe.hintTimer = setTimeout(() => {
    if (pendingEnroll === pe) note(`Still opening the board… Or add a passkey under Owner setup; the code is ${f.code}.`, false);
  }, 8000);
  pe.expireTimer = setTimeout(() => {
    if (pendingEnroll === pe) {
      clearPendingEnroll(pe);
      note(`Add a passkey under Owner setup; the code is ${f.code}.`, false);
    }
  }, 30000);
}

// ---------------------------------------------------------------- the rendezvous
class Failure extends Error { constructor(code, rv) { super(code); this.code = code; this.rv = rv; } }
async function refreshSession() {
  if (!session) throw new Failure("unauthorized");
  const ch = await fetch(DASH + "/v2/auth/challenge", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: session.id }), credentials: "omit", cache: "no-store" });
  const j = await ch.json().catch(() => ({}));
  if (!ch.ok || !j.challenge) throw new Failure(j.error || "network");
  const sig = await sign(device, join("bashboard-signin-v3", session.id, j.challenge));
  const r = await fetch(DASH + "/v2/auth", { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "omit", cache: "no-store",
    body: JSON.stringify({ id: session.id, alg: device.alg, key: device.key, challenge: j.challenge, sig }) });
  const out = await r.json().catch(() => ({}));
  if (!r.ok || !out.token) throw new Failure(out.error || "unauthorized");
  session = { id: out.id, token: out.token, expires: out.expires };
  await dbPut("kv", "session", session);
}
async function rv(method, path, body, retry = true) {
  const headers = { "Content-Type": "application/json" };
  if (session) headers.Authorization = "Bearer " + session.token;
  let r;
  try { r = await fetch(DASH + path, { method, headers, body: body && JSON.stringify(body), credentials: "omit", cache: "no-store" }); }
  catch { throw new Failure("network"); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && retry && session) {
    try { await refreshSession(); } catch { signedOut(); throw new Failure("unauthorized"); }
    return rv(method, path, body, false);
  }
  if (r.status === 401 && j.error === "unauthorized" && session) signedOut();
  if (!r.ok) throw new Failure(j.error || "http-" + r.status, true);
  return j;
}

let ws = null, wsReady = null, wsWait = 1000, wsNext = 0, offerSeq = 0;
const calls = new Map(), offers = new Map(), late = new Set();
function signal() {
  const mine = session;
  wsReady ||= new Promise(ok => setTimeout(ok, Math.max(0, wsNext - Date.now())))
    .then(() => mine && session === mine ? socket() : Promise.reject(new Failure("network")));
  return wsReady;
}
function socket() {
  return new Promise((ok, no) => {
    const s = ws = new WebSocket(DASH.replace(/^http/, "ws") + "/v2/ws");
    let full = false;
    s.onopen = () => s.send(JSON.stringify({ type: "hello", v: 2, token: session.token, role: "guest" }));
    s.onmessage = e => {
      let m; try { m = JSON.parse(e.data); } catch { return; }
      if (m.type === "ready") { wsWait = 1000; lineUp(true); ok(s); showInvites(); queue.pump(); }
      else if (m.type === "invite" || m.type === "routing-removed") { qrNoteSignal(m); showInvites(); }
      else if (m.type === "offer-sent" && offers.has(m.id)) offers.get(m.id).ok(m.call);
      else if (m.type === "offer-sent" && late.delete(m.id)) s.send(JSON.stringify({ type: "bye", call: m.call, reason: "hangup" }));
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
      lineUp(false);
      for (const o of offers.values()) o.no(new Failure("signaling"));
      for (const ch of [...calls.values()]) ch.lineDropped();
      wsWait = Math.min(wsWait * 2, 60000);
      if (full) wsWait = Math.max(wsWait, 30000);
      wsNext = Date.now() + wsWait;
      signal().catch(() => {});
    };
  });
}
const sendSignal = m => ws && ws.readyState === 1 && ws.send(JSON.stringify(m));

// ---------------------------------------------------------------- one channel to an owner
const KNOWN = new Set(["hello", "bind", "ready", "pending", "error", "res", "cont", "device-added", "all"]);
const LOST = { rendezvous: "signaling", answer: "no-answer", route: "no-route", handshake: "handshake", up: "dropped" };
const ENDS = new Set(["removed", "hangup", "too-many-calls"]);
class Channel {
  constructor(board) {
    Object.assign(this, { board, next: 1, wait: new Map(), queue: [], out: [], parts: new Map(), early: [], ice: [], chain: Promise.resolve(), phase: "rendezvous" });
    this.settled = new Promise(ok => this.settle = ok);
  }
  async open() {
    const { ownerID, projectID } = this.board;
    const [s, turn, cert] = await Promise.all([signal(), rv("POST", "/v2/turn", { owner_id: ownerID, project_id: projectID }), certificate()]);
    if (this.over) return;
    const pc = this.pc = new RTCPeerConnection({ iceServers: turn.ice_servers, certificates: [cert] });
    const dc = this.dc = pc.createDataChannel("bashboard-v3");
    this.nonce = b64(crypto.getRandomValues(new Uint8Array(32)));
    pc.onicecandidate = e => this.sig({ type: "ice", candidate: e.candidate ? e.candidate.toJSON() : null });
    pc.oniceconnectionstatechange = () => /connected|completed/.test(pc.iceConnectionState) && this.phase === "route" && (this.phase = "handshake");
    pc.onconnectionstatechange = () => pc.connectionState === "failed" && this.lost();
    pc.ondatachannel = e => { e.channel.close(); this.end("bad-frame", true); };
    dc.bufferedAmountLowThreshold = LOW_WATER;
    dc.onbufferedamountlow = () => this.flush();
    dc.onopen = () => { this.dcOpen = true; this.hello(); this.flush(); };
    const then = f => { this.chain = this.chain.then(f).catch(() => this.end("bad-frame", true)); };
    dc.onclose = () => then(() => this.lost());
    dc.onmessage = e => then(() => this.frame(e.data));
    this.later = then;
    await pc.setLocalDescription(await pc.createOffer());
    if (this.over) return;
    if (s.readyState !== 1) throw new Failure("signaling");
    const id = "o" + ++offerSeq;
    try {
      this.call = await new Promise((ok, no) => {
        offers.set(id, { ok, no }); setTimeout(() => { if (offers.has(id)) { late.add(id); no(new Failure("signaling")); } }, 15000);
        s.send(JSON.stringify({ type: "offer", id, owner_id: ownerID, project_id: projectID, sdp: pc.localDescription.toJSON() }));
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
  forget() { calls.delete(this.call); this.forgot = true; }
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
      if (this.dcOpen && !ENDS.has(m.reason)) return;
      const code = ["removed", "too-many-calls"].includes(m.reason) ? m.reason : this.dcOpen ? "dropped"
        : m.reason === "peer-gone" ? "owner-gone" : m.reason === "hangup" ? "owner-refused" : LOST[this.phase];
      setTimeout(() => this.later(() => this.end(code)), 1000);
    } else if (m.type === "error" && !this.dcOpen) this.end(m.code, false, true);
  }
  send(f) {
    if (this.over) return;
    this.out.push(typeof f === "string" ? f : JSON.stringify(f));
    this.flush();
  }
  flush() {
    while (this.out.length && this.dc && this.dc.readyState === "open" && !this.over && this.dc.bufferedAmount <= HIGH_WATER) {
      try { this.dc.send(this.out[0]); this.out.shift(); } catch { break; }
    }
  }
  hello() { if (!this.said) { this.said = true; this.send({ t: "hello", v: 3, nonce: this.nonce }); } }
  async frame(data) {
    if (this.over) return;
    let f = null;
    if (typeof data === "string" && enc.encode(data).length <= MAX_FRAME) try { f = JSON.parse(data); } catch {}
    if (!f || typeof f !== "object" || Array.isArray(f) || !KNOWN.has(f.t)) return this.end("bad-frame", true);
    const { ownerID, projectID } = this.board;
    if (f.t === "hello") {
      if (this.ownerNonce) return this.end("bad-frame", true);
      if (f.v !== 3) return this.end("version", true);
      if (typeof f.nonce !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(f.nonce)) return this.end("bad-frame", true);
      this.ownerNonce = f.nonce;
      this.hello();
      const own = sdpFingerprint(this.pc.currentLocalDescription?.sdp), peer = sdpFingerprint(this.pc.currentRemoteDescription?.sdp);
      if (!own || !peer) return this.end("owner-key");
      this.fps = [own, peer];
      this.send({ t: "bind", id: device.id, alg: device.alg, key: device.key, label: device.label,
        sig: await sign(device, bindMessage("guest", ownerID, device.id, projectID, own, peer, f.nonce)) });
    } else if (f.t === "bind") {
      if (!this.fps || this.bound) return this.end("bad-frame", true);
      const pin = await dbGet("pins", pinKey(ownerID));
      this.board.seen = f.key;
      if (!pin || f.key !== pin.key || await accountID("ed25519", f.key) !== ownerID || !await verifyOwner(f.key, f.sig, bindMessage("owner", ownerID, device.id, projectID, this.fps[1], this.fps[0], this.nonce)))
        return this.end("key-changed", true);
      this.bound = true;
    } else if (!this.bound) {
      if (f.t !== "error") return this.end("bad-frame", true);
      return this.end(f.code === "version" ? "version" : "unproven");
    } else if (f.t === "pending" || f.t === "ready") {
      this.state = f.t; this.phase = "up"; clearTimeout(this.timer); this.settle();
      this.board.update(); this.pump();
    } else if (f.t === "all" && typeof f.project_id === "string" && /^[0-9a-f]{32}$/.test(f.project_id)) {
      this.board.upgradeToAll(f.project_id, typeof f.owner_name === "string" && f.owner_name ? f.owner_name : this.board.owner);
    } else if (f.t === "error" && f.id === undefined) this.end(f.code);
    else if (f.t === "res" || f.t === "cont") this.piece(f);
    else this.deliver(f.id, f);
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
  ask(f, body) {
    if (this.over) return Promise.reject(new Failure(this.code));
    return new Promise((ok, no) => { this.queue.push({ f, body, ok, no }); this.pump(); });
  }
  pump() {
    while (this.state && !this.over && this.wait.size < IN_FLIGHT && this.queue.length) {
      const q = this.queue.shift(), id = this.next++;
      this.wait.set(id, q);
      this.out.push(...pieces({ ...q.f, id }, q.body));
      this.flush();
    }
  }
  request(method, path, body) {
    return this.ask({ t: "req", method, path }, body).then(f => f.t === "error"
      ? { status: 502, type: "application/json", body: JSON.stringify({ error: String(f.code) }) } : f);
  }
  async addDevice(d, hash) {
    const sig = await sign(device, deviceMessage(this.ownerNonce, this.board.ownerID, device.id, d.alg, d.key, d.label, hash));
    return this.ask({ t: "add-device", alg: d.alg, key: d.key, label: d.label, sig, secret: d.secret });
  }
  end(code, tell, rv) {
    if (this.over) return;
    this.over = true; this.code = code; clearTimeout(this.timer);
    this.out = [];
    if (tell && this.dc && this.dc.readyState === "open") {
      try { this.dc.send(JSON.stringify({ t: "error", code, message: "" })); } catch {}
    }
    if (this.call && !this.forgot) { calls.delete(this.call); sendSignal({ type: "bye", call: this.call, reason: "hangup" }); }
    setTimeout(() => this.pc && this.pc.close(), tell ? 300 : 0);
    [...this.wait.values(), ...this.queue].forEach(q => q.no(new Failure(code)));
    this.settle();
    this.board.gone(code, rv);
  }
}

// ---------------------------------------------------------------- frames with a body, split
function pieces(head, body) {
  if (body === undefined) return [JSON.stringify(head)];
  if (body.length <= MAX_FRAME) {
    const whole = JSON.stringify({ ...head, body });
    if (enc.encode(whole).length <= MAX_FRAME) return [whole];
  }
  const out = [], room = f => MAX_FRAME - enc.encode(JSON.stringify({ ...f, body: "" })).length;
  let f = { ...head, more: true }, pos = 0;
  const len = body.length;
  while (pos < len) {
    const left = room(f);
    let end = Math.min(len, pos + left);
    if (end < len && body.charCodeAt(end - 1) >= 0xd800 && body.charCodeAt(end - 1) <= 0xdbff) end--;
    let chunk = body.slice(pos, end);
    if (enc.encode(JSON.stringify(chunk)).length - 2 > left) {
      let lo = 0, hi = end - pos;
      while (lo < hi) {
        let mid = (lo + hi + 1) >> 1;
        if (pos + mid < len && body.charCodeAt(pos + mid - 1) >= 0xd800 && body.charCodeAt(pos + mid - 1) <= 0xdbff) {
          if (mid < hi) mid++;
          else mid--;
        }
        if (mid <= lo) break;
        if (enc.encode(JSON.stringify(body.slice(pos, pos + mid))).length - 2 <= left) lo = mid;
        else hi = mid - 1;
      }
      end = pos + lo;
      chunk = body.slice(pos, end);
    }
    pos = end;
    if (pos >= len) {
      delete f.more;
      out.push(JSON.stringify({ ...f, body: chunk }));
    } else {
      out.push(JSON.stringify({ ...f, body: chunk }));
      f = { t: "cont", id: head.id, more: true };
    }
  }
  return out;
}

// ---------------------------------------------------------------- the page, in plain words
const $ = s => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
function icon(n) {
  const s = document.createElementNS(SVG, "svg"), u = document.createElementNS(SVG, "use");
  s.setAttribute("class", "ic"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true");
  u.setAttribute("href", "#i-" + n); s.append(u); return s;
}
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "className") el.className = v;
    else if (k === "ariaCurrent") el.setAttribute("aria-current", String(v));
    else if (k.startsWith("on")) el[k] = v;
    else if (k.startsWith("data-") || k.startsWith("aria-") || k === "role") el.setAttribute(k, v === true ? "" : String(v));
    else el[k] = v;
  }
  el.append(...kids.flat().filter(k => k != null && k !== false));
  return el;
}
const SAY = {
  network: "Can't reach the rendezvous. Check your connection and try again.",
  taken: "That key is already registered. Signing in instead…", "bad-id": "The rendezvous didn't take this key.",
  "rate-limited": "Too many tries. Wait a minute, then try again.", busy: "The rendezvous is busy. Try again in a second.",
  full: "The rendezvous takes no new accounts right now.", unauthorized: "You were signed out. Make a new code.",
  store: "The rendezvous had a problem. Try again later.", "bad-origin": "The rendezvous doesn't take requests from this page.",
  "owner-offline": "@'s machine is offline. Try again when it's on.", "not-allowed": "You're not (or no longer) invited to this board.",
  "not-found": "That invite is gone.", "too-many-calls": "Too many connections to @'s machine at once.",
  removed: "@ removed you from this board.", "device-removed": "@ removed this device.",
  "pending-timeout": "@ didn't confirm the code within 10 minutes. Reconnect to see the same code again.",
  "unknown-device": "@'s machine doesn't know this browser yet. Add it from one of your devices it knows: under This device → Add a device, paste its code there.",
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
  "owner-refused": "@'s machine refused this connection: access to this board may have changed, been upgraded, or been removed.",
  "too-many-sockets": "This account has too many loaders open. Close one, then Reconnect.",
  unproven: "The connection ended before @'s machine proved itself. Reconnect; if this keeps happening, someone may be tampering with the connection: tell @.",
  "owner-key": "Stop: @'s key changed, or someone tampered with the connection. The board will not load. Tell @ (by phone or in person) before you do anything else.",
  "key-changed": "Stop: @'s key changed, or someone tampered with the connection. The board will not load. Tell @ (by phone or in person) before you do anything else.",
};
const say = (code, owner = "") => (SAY[code] || `Something went wrong (${code}).`).replaceAll("@", owner);
const boards = new Map();
let current = null, invites = [], accepted = {}, lastRefusedInvites = 0;

// ---------------------------------------------------------------- the owner ceremony (top level)
// The board's frame has an opaque origin, so it cannot run WebAuthn. It asks the loader (this
// top-level page, at the loader's own origin) for a ceremony and gets the credential back;
// server.py issued the challenge and verifies the result. A click on the dialog's button is
// the user activation the browser wants, and the browser asks for the fingerprint/PIN.
let ownerPending = null;

function ownerResult(board, id, ok, value) {
  const p = ownerPending;
  if (!p || p.board !== board || p.id !== id) return;
  ownerPending = null;
  const dlg = $("#ownerDialog");
  if (dlg && dlg.open) dlg.close();
  if (board.port) board.port.postMessage(ok
    ? { v: 1, t: "owner-result", id, ok: true, credential: value }
    : { v: 1, t: "owner-result", id, ok: false, error: value.error, message: value.message });
}

function ownerCancel(board, id) {
  ownerResult(board, id, false, { error: "cancelled", message: "The confirmation was closed." });
}

function ownerGetOptions(o) {
  return {
    challenge: unb64u(o.challenge), rpId: o.rpId,
    allowCredentials: (Array.isArray(o.allowCredentials) ? o.allowCredentials : [])
      .map(c => ({ type: "public-key", id: unb64u(c && c.id) })),
    userVerification: "required", timeout: Number(o.timeout) || 60000,
  };
}

function ownerCreateOptions(o) {
  const user = o.user && typeof o.user === "object" ? o.user : {};
  return {
    rp: { id: o.rpId, name: "Bashboard" },
    user: { id: unb64u(user.id), name: String(user.name || "device"),
            displayName: String(user.displayName || user.name || "device") },
    challenge: unb64u(o.challenge),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 / P-256 only
    authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
    attestation: "none", timeout: Number(o.timeout) || 60000,
    excludeCredentials: (Array.isArray(o.excludeCredentials) ? o.excludeCredentials : [])
      .map(c => ({ type: "public-key", id: unb64u(c && c.id) })),
  };
}

function ownerCredential(cred, kind) {
  const raw = b64u(new Uint8Array(cred.rawId)), r = cred.response;
  const out = { id: raw, rawId: raw, type: "public-key",
                response: { clientDataJSON: b64u(new Uint8Array(r.clientDataJSON)) } };
  if (kind === "create") out.response.attestationObject = b64u(new Uint8Array(r.attestationObject));
  else {
    out.response.authenticatorData = b64u(new Uint8Array(r.authenticatorData));
    out.response.signature = b64u(new Uint8Array(r.signature));
    out.response.userHandle = r.userHandle ? b64u(new Uint8Array(r.userHandle)) : null;
  }
  return out;
}

function ownerCeremony(board, d) {
  const reply = (ok, value) => {
    if (board.port) board.port.postMessage(ok
      ? { v: 1, t: "owner-result", id: d.id, ok: true, credential: value }
      : { v: 1, t: "owner-result", id: d.id, ok: false, error: value.error, message: value.message });
  };
  if (!Number.isInteger(d.id) || !["get", "create"].includes(d.kind) ||
      !d.options || typeof d.options !== "object")
    return reply(false, { error: "bad-request", message: "bad ceremony" });
  if (current !== board || !board.ch || board.ch.over || board.ch.state !== "ready")
    return reply(false, { error: "bad-request", message: "this board isn't open" });
  if (ownerPending) return reply(false, { error: "busy", message: "another confirmation is open" });
  if (d.options.rpId !== location.hostname)
    return reply(false, { error: "bad-request", message: "the ceremony is for another origin" });
  if (!navigator.credentials || !window.PublicKeyCredential)
    return reply(false, { error: "unsupported", message: "This browser can't use a passkey." });
  const dlg = $("#ownerDialog"), title = $("#ownerTitle"), body = $("#ownerBody"), go = $("#ownerGo");
  if (!dlg || !title || !body || !go)
    return reply(false, { error: "unsupported", message: "The loader has no confirmation dialog." });
  ownerPending = { board, id: d.id, reply };
  title.textContent = d.kind === "create" ? "Add a passkey" : "Confirm it's you";
  const scopeLabel = board.all ? `All boards · Owner (${board.owner})` : `${board.project} · ${board.owner}`;
  body.replaceChildren(
    h("p", {}, d.kind === "create"
      ? `Add a passkey to this browser for ${scopeLabel}.`
      : `Act as the owner of ${scopeLabel} for this action.`),
    h("p", { className: "hint" }, "Your browser will ask for your fingerprint, face or PIN."));
  go.textContent = d.kind === "create" ? "Create passkey" : "Use passkey";
  go.disabled = false;
  const close = () => ownerCancel(board, d.id);
  const closeBtn = $("#ownerClose"), cancelBtn = $("#ownerCancel");
  if (closeBtn) closeBtn.onclick = close;
  if (cancelBtn) cancelBtn.onclick = close;
  dlg.oncancel = e => { e.preventDefault(); close(); };
  go.onclick = async () => {
    go.disabled = true;
    try {
      const cred = d.kind === "create"
        ? await navigator.credentials.create({ publicKey: ownerCreateOptions(d.options) })
        : await navigator.credentials.get({ publicKey: ownerGetOptions(d.options) });
      if (!cred) throw Object.assign(new Error("The browser returned no credential."), { code: "failed" });
      ownerResult(board, d.id, true, ownerCredential(cred, d.kind));
    } catch (e) {
      const code = e && e.name === "NotAllowedError" ? "cancelled"
        : e && e.name === "NotSupportedError" ? "unsupported" : "failed";
      if (!dlg.open) return;
      body.append(h("p", { className: "error" }, code === "cancelled"
        ? "That didn't work. Try again, or Cancel."
        : say(code, board.owner)));
      go.disabled = false;
    }
  };
  dlg.showModal();
}

// ---------------------------------------------------------------- one board sets up at a time
const AGAIN = new Set(["dropped", "network", "signaling", "handshake", "no-route", "no-answer", "owner-gone", "owner-refused",
  "owner-offline", "shutdown", "too-many-calls", "rate-limited", "busy", "too-many-sockets", "bind-timeout", "unavailable", "store"]);
const TRIES = 6;
class Queue {
  constructor(base = 2000) { Object.assign(this, { base, list: [], busy: null, wait: 0, timer: null }); }
  has(b) { return this.busy === b || this.list.includes(b); }
  drop(b) { this.list = this.list.filter(x => x !== b); }
  clear() { this.list = []; clearTimeout(this.timer); this.timer = null; }
  add(b, first) {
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
  constructor(invite) {
    Object.assign(this, { ownerID: invite.owner_id, projectID: invite.project_id, owner: invite.seal.owner_name,
      project: invite.seal.project_name, via: invite.seal.via, shared: invite.shared, vouchFrom: invite.seal.vouch_from || "", twice: invite.twice });
    this.all = !!(invite.all || invite.seal.project_name === "All boards");
    this.accessTier = this.all ? "all_lease" : ((accepted[invite.owner_id + "/" + invite.project_id] && accepted[invite.owner_id + "/" + invite.project_id].accessTier) || "guest");
    this.hibernated = false;
    this.lastSeen = null;
    this.path = "/";
    this.pageProject = this.all ? "" : this.project;
    this.key = this.ownerID + "/" + this.projectID;
    this.status = h("p", { className: "status" });
    this.box = h("div", { className: "codebox" });
    this.el = h("section", { className: "board", hidden: true }, this.status, this.box);
    $("#boards").append(this.el);
    boards.set(this.key, this); saveOpen();
  }
  reconnect(first) {
    if (first) this.tries = 0;
    if (!this.html && !queue.has(this)) { this.box.replaceChildren(); this.status.textContent = `Waiting to connect to ${this.owner}'s machine…`; }
    queue.add(this, first); renderBoards();
  }
  async attempt() {
    if (this.closed) return null;
    if (this !== current && channelPool.size >= channelPool.max && !channelPool.has(this.key)) {
      this.hibernate();
      return null;
    }
    this.hibernated = false;
    const evicted = channelPool.admit(this.key, current ? current.key : this.key);
    for (const ek of evicted) {
      const eb = boards.get(ek);
      if (eb && eb !== this && eb !== current) eb.hibernate();
    }
    if (!this.html) { this.box.replaceChildren(); this.el.classList.remove("alarm"); this.status.textContent = `Connecting to ${this.owner}'s machine…`; }
    renderBoards();
    this.pin = await dbGet("pins", pinKey(this.ownerID));
    if (!this.pin) { this.gone("owner-key"); return "owner-key"; }
    const ch = this.ch = new Channel(this);
    ch.open().catch(e => ch.end(e.code || "network", false, e.rv));
    await ch.settled;
    return ch.over ? ch.code : null;
  }
  async update() {
    const ch = this.ch;
    renderBoards();
    if (ch.state === "ready") {
      channelPool.touch(this.key);
      this.lastSeen = new Date().toISOString();
      if (!this.pin.matched) { this.pin.matched = true; await dbPut("pins", pinKey(this.ownerID), this.pin); }
      syncDirectory().catch(() => {});
      retryVouches(this);
      return this.load();
    }
    if (ch.state === "pending") {
      this.frameDrop(); this.html = null;
      const code = await safetyCode(this.pin.key, device.alg, device.key);
      this.status.textContent = "";
      this.box.replaceChildren(
        h("h3", {}, `Compare this code with ${this.owner}`),
        h("p", { className: "code" }, group(code, 4)),
        h("p", { className: "small hint" }, `${this.owner} sees the same code on their machine. Waiting for them to tap Codes match…`),
        h("p", { className: "hint" }, `If they don't match, close this board and tell ${this.owner}.`));
      return;
    }
    this.frameDrop(); this.html = null;
    this.status.textContent = "";
  }
  async matched() {
    this.pin.matched = true; await dbPut("pins", pinKey(this.ownerID), this.pin);
    this.box.replaceChildren(); this.update();
  }
  async load(wait = 30000) {
    if (this.html) { this.status.textContent = ""; notifyPlane(); return renderBoards(); }
    this.status.textContent = "Loading the board…";
    const ch = this.ch;
    let timer;
    const late = new Promise((_, no) => timer = setTimeout(() => no(new Failure("no-page")), wait));
    const loadPath = this.all && this.path && this.path !== "/" ? this.path : "/";
    const r = await Promise.race([ch.request("GET", loadPath), late]).catch(e => { ch.end(e.code || "no-page"); return null; }).finally(() => clearTimeout(timer));
    if (!r || ch.over) return;
    if (r.status !== 200 || !/^text\/html/.test(r.type || "")) return ch.end("internal");
    this.html = r.body; this.status.textContent = ""; this.box.replaceChildren(); this.frame(); renderBoards();
    if (this.all) this.discoverProjects();
  }
  async discoverProjects() {
    const ch = this.ch;
    if (!this.all || !ch || ch.over || ch.state !== "ready") return;
    const r = await ch.request("GET", "/api/projects?counts=1").catch(() => null);
    if (!r || r.status !== 200 || !r.body) return;
    try {
      const j = JSON.parse(r.body);
      if (j && Array.isArray(j.projects)) {
        const names = j.projects.map(p => p && typeof p.name === "string" ? p.name : "").filter(Boolean);
        discoveredProjects.set(this.ownerID, names);
        await syncDirectory();
      }
    } catch {}
  }
  hibernate() {
    this.hibernated = true;
    queue.drop(this);
    channelPool.remove(this.key);
    if (this.ch && !this.ch.over) {
      this.ch.end("idle");
    } else {
      this.ch = null;
      this.frameDrop();
      this.html = null;
      renderBoards();
      notifyPlane();
    }
  }
  frame() {
    this.frameDrop();
    this.boots = (this.boots || 0) + 1;
    if (this.boots > 20) return this.ch.end("internal");
    this.iframe = h("iframe", { title: `${this.owner}'s board ${this.project}` });
    this.iframe.setAttribute("sandbox", "allow-scripts");
    this.iframe.setAttribute("allow", "clipboard-write");
    this.iframe.src = "frame.html";
    this.el.append(this.iframe);
  }
  frameDrop() { if (ownerPending && ownerPending.board === this) ownerCancel(this, ownerPending.id); if (artState && artState.board === this) closeArtifact(); if (this.port) { this.port.onmessage = null; this.port.close(); } if (this.iframe) this.iframe.remove(); this.port = this.iframe = null; this.band = false; if (current === this) root.classList.remove("band"); }
  booted(e) {
    if (this.port) return this.frame();
    const mc = new MessageChannel();
    const port = this.port = mc.port1;
    port.onmessage = m => {
      if (this.port !== port || this.closed) return;
      this.fromPage(m.data, port);
    };
    e.source.postMessage({
      v: 1, t: "page", owner: this.owner,
      project: this.all ? this.pageProject : this.project,
      all: this.all, path: this.path || "/",
      user: name, html: this.html,
      plane: buildPlaneSnapshot(this),
    }, "*", [mc.port2]);
  }
  notifyPlane() {
    if (this.port && !this.closed) {
      try { this.port.postMessage({ v: 1, t: "plane", plane: buildPlaneSnapshot(this) }); } catch {}
    }
  }
  async go(path) {
    if (!this.all || typeof path !== "string") return false;
    if (path !== "/" && !/^\/p\/[A-Za-z0-9_-]{1,64}$/.test(path)) return false;
    const ch = this.ch;
    if (!ch || ch.over || ch.state !== "ready") return false;
    const r = await ch.request("GET", path).catch(() => null);
    if (!r || ch.over || r.status !== 200 || !/^text\/html/.test(r.type || "")) return false;
    this.path = path;
    this.pageProject = path === "/" ? "" : path.slice(3);
    this.html = r.body;
    this.boots = 0;
    this.frame();
    renderBoards();
    return true;
  }
  async upgradeToAll(projectID, ownerName) {
    const wasCurrent = current === this;
    const owner = ownerName || this.owner;
    const key = this.ownerID + "/" + projectID;
    await rv("POST", "/v2/invites/accept", { owner_id: this.ownerID, project_id: projectID }).catch(() => {});
    accepted[key] = {
      ownerID: this.ownerID, projectID, owner,
      project: "All boards", via: "upgrade", vouchFrom: "", all: true, accessTier: "all_lease",
    };
    try { await dbPut("kv", "acceptedBoards", accepted); } catch {}
    await syncDirectory();
    const existing = boards.get(key);
    const b = existing || new Board({
      owner_id: this.ownerID, project_id: projectID, shared: true, twice: false, all: true,
      seal: { owner_id: this.ownerID, project_id: projectID, owner_name: owner, project_name: "All boards", via: "upgrade" },
    });
    if (!existing) b.reconnect(true);
    if (wasCurrent || !current) show(b);
    await this.forget();
  }
  tell() { if (this.port && this.band) this.port.postMessage({ v: 1, t: "ui", look: lookNow(), rail: paneOpen() && !isPhone() }); }
  sendEnroll() {
    if (current !== this || !this.port || !this.band || !pendingEnroll || pendingEnroll.key !== this.key) return false;
    const code = pendingEnroll.code;
    clearPendingEnroll(pendingEnroll);
    note("");
    this.port.postMessage({ v: 1, t: "enroll", code });
    return true;
  }
  fromPage(d, port) {
    if (this.port !== port || this.closed) return;
    const ch = this.ch;
    if (d && d.v === 1 && d.t === "band") { this.band = true; if (current === this) root.classList.add("band"); this.tell(); this.sendEnroll(); return; }
    if (d && d.v === 1 && d.t === "owner") return ownerCeremony(this, d);
    if (d && d.v === 1 && d.t === "go" && this.all) { if (this !== current) return; return this.go(d.path); }
    if (d && d.v === 1 && d.t === "switch-server" && Number.isInteger(d.id)) {
      const done = (ok, error) => this.port === port && port.postMessage(ok
        ? { v: 1, t: "switch-server-result", id: d.id, ok: true }
        : { v: 1, t: "switch-server-result", id: d.id, ok: false, error });
      if (this !== current) return done(false, "not-active");
      switchServerFromFrame(d.ownerId, d.target).then(
        () => done(true),
        e => done(false, (e && e.code) || (e && e.message) || "failed")
      );
      return;
    }
    if (d && d.v === 1 && d.t === "download" && Number.isInteger(d.id)) {
      const done = (ok, error) => this.port === port && !this.closed && port.postMessage(ok ? { v: 1, t: "download-result", id: d.id, ok: true } : { v: 1, t: "download-result", id: d.id, ok: false, error });
      if (this !== current) return done(false, "not-active");
      const bytes = d.bytes instanceof Uint8Array ? d.bytes : d.bytes instanceof ArrayBuffer ? new Uint8Array(d.bytes) : null;
      if (!bytes || bytes.byteLength < 1) return done(false, "bad-bytes");
      if (bytes.byteLength > MAX_DOWNLOAD) return done(false, "too-large");
      try { triggerDownload(safeDownloadName(d.name), bytes); done(true); } catch { done(false, "download-failed"); }
      return;
    }
    if (d && d.v === 1 && d.t === "view-pdf" && Number.isInteger(d.id)) {
      const done = (ok, error) => this.port === port && !this.closed && port.postMessage(ok ? { v: 1, t: "view-pdf-result", id: d.id, ok: true } : { v: 1, t: "view-pdf-result", id: d.id, ok: false, error });
      if (this !== current) return done(false, "not-active");
      const bytes = d.bytes instanceof Uint8Array ? d.bytes : d.bytes instanceof ArrayBuffer ? new Uint8Array(d.bytes) : null;
      if (!bytes || bytes.byteLength < 1) return done(false, "bad-bytes");
      if (bytes.byteLength > MAX_DOWNLOAD) return done(false, "too-large");
      if (!isPdfBytes(bytes)) return done(false, "not-pdf");
      openPdfArtifact(this, safeDownloadName(d.name), bytes).then(() => done(true), e => done(false, (e && e.message) || "pdf-failed"));
      return;
    }
    if (d && d.v === 1 && d.t === "open-html" && Number.isInteger(d.id)) {
      const done = (ok, error) => this.port === port && !this.closed && port.postMessage(ok ? { v: 1, t: "open-html-result", id: d.id, ok: true } : { v: 1, t: "open-html-result", id: d.id, ok: false, error });
      if (this !== current) return done(false, "not-active");
      if (typeof d.text !== "string") return done(false, "bad-html");
      const bytes = new TextEncoder().encode(d.text);
      if (bytes.byteLength < 1) return done(false, "bad-html");
      if (bytes.byteLength > MAX_DOWNLOAD) return done(false, "too-large");
      openHtmlArtifact(this, safeDownloadName(d.name), d.text, bytes).then(() => done(true), e => done(false, (e && e.message) || "html-failed"));
      return;
    }
    if (!d || d.v !== 1 || d.t !== "req" || !Number.isInteger(d.id)) return;
    const reply = r => {
      if (this.port !== port || this.closed) return;
      if (r && r.status === 200 && typeof r.body === "string") {
        if (!this.all && d.method === "GET" && d.path === "/api/p/" + this.project + "/state") {
          try {
            const st = JSON.parse(r.body);
            const tier = st && st.viewer && st.viewer.leased ? "board_lease" : "guest";
            if (this.accessTier !== tier) {
              this.accessTier = tier;
              if (accepted[this.key]) { accepted[this.key].accessTier = tier; dbPut("kv", "acceptedBoards", accepted).catch(() => {}); }
              syncDirectory().catch(() => {});
            }
          } catch {}
        } else if (this.all && d.method === "GET" && (d.path === "/api/projects?counts=1" || d.path === "/api/projects")) {
          try {
            const j = JSON.parse(r.body);
            if (j && Array.isArray(j.projects)) {
              const names = j.projects.map(p => p && typeof p.name === "string" ? p.name : "").filter(Boolean);
              const prev = discoveredProjects.get(this.ownerID) || [];
              if (names.join("\0") !== prev.join("\0")) {
                discoveredProjects.set(this.ownerID, names);
                syncDirectory().catch(() => {});
              }
            }
          } catch {}
        }
      }
      port.postMessage({ v: 1, t: "res", id: d.id, status: r.status, type: r.type, body: r.body });
    };
    const okPath = this.all ? allowedAll(d.method, d.path) : allowed(this.project, d.method, d.path);
    if (!okPath || (d.body !== undefined && typeof d.body !== "string"))
      return reply({ status: 403, type: "application/json", body: '{"error":"not-allowed"}' });
    if (!ch || ch.over || ch.state !== "ready") return port.postMessage({ v: 1, t: "gone", id: d.id, code: (ch && ch.code) || "reconnecting" });
    channelPool.touch(this.key);
    ch.request(d.method, d.path, d.body).then(reply, e => this.port === port && !this.closed && port.postMessage({ v: 1, t: "gone", id: d.id, code: e.code }));
  }
  gone(code, rv) {
    channelPool.remove(this.key);
    this.boots = 0; this.code = code; this.rv = rv && code !== "network";
    if (code === "idle") {
      this.ch = null;
      this.frameDrop();
      this.html = null;
      this.status.textContent = "";
      this.box.replaceChildren();
      renderBoards();
      notifyPlane();
      return;
    }
    if (code === "removed" || code === "device-removed" || code === "upgraded") return this.forget();
    if (this.closed) return this.frameDrop();
    if (code === "owner-refused" && Date.now() - lastRefusedInvites > 15000) {
      lastRefusedInvites = Date.now();
      showInvites();
    }
    const again = AGAIN.has(code);
    if (again && this.html) this.status.textContent = `${say(code, this.owner)} Reconnecting…`;
    else if (!again || queue.busy !== this) this.say();
    if (again && !queue.has(this)) queue.add(this);
    renderBoards();
    notifyPlane();
  }
  retrying(ms) {
    const s = Math.round(ms / 1000), full = this.code === "too-many-calls";
    if (!this.html) { this.frameDrop(); this.box.replaceChildren(); this.el.classList.remove("alarm"); }
    this.status.textContent = full ? `Waiting for ${this.owner}'s machine to free a slot… (trying again in ${s} s)` : `${say(this.code, this.owner)} Trying again in ${s} s.`;
    renderBoards();
  }
  stuck() { this.say(); renderBoards(); }
  say() {
    const code = this.code, alarm = code === "owner-key" || code === "key-changed";
    this.frameDrop(); this.html = null;
    this.status.textContent = "";
    this.el.classList.toggle("alarm", alarm);
    this.box.replaceChildren(h("p", { className: alarm ? "loud" : "error" }, say(code, this.owner)),
      this.rv ? h("p", { className: "hint" }, "The rendezvous refused the connection: ", h("code", {}, code), ".") : null,
      alarm && this.seen ? h("p", { className: "hint" }, "This device pinned ", h("span", { className: "fp", id: "pinned-fp" }), "; the machine answering says ", h("span", { className: "fp", id: "seen-fp" }), ".") : null,
      h("button", { onclick: () => this.reconnect(true) }, "Reconnect"));
    if (alarm && this.seen) { ownerFingerprint(this.pin.key).then(f => { const e = this.box.querySelector("#pinned-fp"); if (e) e.textContent = f; }); ownerFingerprint(this.seen).then(f => { const e = this.box.querySelector("#seen-fp"); if (e) e.textContent = f; }).catch(() => {}); }
  }
  async forget() {
    delete accepted[this.key];
    try { await dbPut("kv", "acceptedBoards", accepted); } catch {}
    this.close();
    await syncDirectory();
  }
  close() {
    this.closed = true; queue.drop(this); channelPool.remove(this.key);
    if (this.ch) this.ch.end("closed");
    this.frameDrop(); this.el.remove(); boards.delete(this.key); saveOpen();
    if (current === this) show([...boards.values()][0] || null); else { renderBoards(); notifyPlane(); }
  }
  get word() {
    const ch = this.ch, up = ch && !ch.over;
    if (this.html) return up && ch.state === "ready" ? ["on", "open"] : ["", "reconnecting"];
    if (up) return ch.state ? ["you", this.pin && this.pin.matched ? "waiting on " + this.owner : "compare the code"] : ["", "connecting"];
    if (this.hibernated) return ["", "idle"];
    if (queue.has(this)) return ["", "waiting"];
    return this.code ? ["bad", this.code === "owner-key" || this.code === "key-changed" ? "stop" : "not connected"] : ["", ""];
  }
}
function show(b) {
  if (ownerPending && ownerPending.board !== b) ownerCancel(ownerPending.board, ownerPending.id);
  if (artState && artState.board !== b) closeArtifact();
  if (pendingEnroll && (!b || pendingEnroll.key !== b.key)) clearPendingEnroll();
  current = b;
  if (b && ((b.ch && !b.ch.over) || channelPool.has(b.key))) channelPool.touch(b.key);
  for (const x of boards.values()) x.el.hidden = x !== b;
  if (b) $("#title").textContent = `${b.project} · ${b.owner}`; else $("#title").innerHTML = BRAND_HTML;
  $("#empty").hidden = !!b || !session;
  root.classList.toggle("board-open", !!b); root.classList.toggle("band", !!(b && b.band));
  renderBoards();
  if (b) b.notifyPlane();
}
function openBoard(invite, look = true) {
  const b = boards.get(invite.owner_id + "/" + invite.project_id) || new Board(invite);
  if (look) show(b);
  if (!b.ch || b.ch.over) b.reconnect(look);
  return b;
}
const saveOpen = () => session && dbPut("kv", "open", [...boards.values()].map(b => [b.ownerID, b.projectID, b.owner, b.project, b.via, b.vouchFrom]));
addEventListener("message", e => {
  if (artState && artState.frame && e.source === artState.frame.contentWindow && e.data && e.data.t === "boot" && !artState.sent) {
    artState.sent = true;
    artState.frame.contentWindow.postMessage({ v: 1, t: "preview", html: injectHtmlCsp(artState.text) }, "*");
    return;
  }
  for (const b of boards.values()) if (b.iframe && e.source === b.iframe.contentWindow && e.data && e.data.t === "boot") return b.booted(e);
});
function checkBoards() {
  if (!session) return;
  sweepIdleChannels();
  if (!wsReady) signal().catch(() => {});
  for (const b of boards.values()) {
    if (b.hibernated) continue;
    const ch = b.ch;
    if (ch && !ch.over && ch.pc && (["failed", "closed"].includes(ch.pc.connectionState) || (ch.dcOpen && ch.dc.readyState !== "open"))) ch.lost();
    else if ((!ch || ch.over) && AGAIN.has(b.code) && !queue.has(b)) b.reconnect();
  }
}
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && checkBoards());
addEventListener("pageshow", e => e.persisted && checkBoards());
addEventListener("online", checkBoards);

async function pinOwner(seal) {
  const old = await dbGet("pins", pinKey(seal.owner_id));
  if (!old) return dbPut("pins", pinKey(seal.owner_id), { ownerID: seal.owner_id, ownerName: seal.owner_name, key: seal.owner_key, matched: true, at: new Date().toISOString() });
  if (old.key !== seal.owner_key) { note(`The rendezvous handed out a different key for ${old.ownerName} than the one this device pinned. The pinned key stays; if ${old.ownerName} really changed it, see About.`, true); return old; }
  if (!old.matched || old.ownerName !== seal.owner_name) { old.matched = true; old.ownerName = seal.owner_name; await dbPut("pins", pinKey(seal.owner_id), old); }
  return old;
}
function note(text, loud) { $("#note").textContent = text; $("#note").className = loud ? "loud" : "error"; $("#note").hidden = !text; }
const lineUp = up => document.querySelectorAll(".line").forEach(e => e.hidden = up);

// ---------------------------------------------------------------- invites and the code
let invSeq = 0;
function codeCard() {
  const card = h("section", { className: "card invite" });
  card.append(
    h("h2", {}, "Your invite code"),
    h("p", { className: "small fresh", hidden: true, "data-code-fresh": "" }, freshLine),
    h("p", { className: "hint" }, "Send this code to the person who wants to share a board with you, by text or email. It works once: when their board arrives, a new code shows here."),
    h("div", { className: "codetext", "data-code-text": "" }, ""),
    h("div", { className: "acts" }, h("button", { className: "pill primary", "data-code-copy": "" }, "Copy"),
      navigator.share ? h("button", { className: "pill", "data-code-send": "" }, "Send…") : null),
    h("div", { className: "codebreak" }),
    h("p", { className: "small" }, h("b", {}, "Or, if you're with them, let their phone scan this."), " ", h("span", { className: "hint" }, "Safest: nothing is sent.")),
    h("div", { className: "qr", "data-code-qr": "" }),
    h("p", { className: "small hint", "data-safari": "", hidden: true }, ""));
  return card;
}
async function renderCode() {
  await ensureCode();
  const code = await encodeCode(session.id, unb64(activeCode.secret), name);
  for (const e of document.querySelectorAll("[data-code-text]")) e.textContent = code;
  for (const e of document.querySelectorAll("[data-code-fresh]")) { e.textContent = freshLine; e.hidden = !freshLine; }
  for (const e of document.querySelectorAll("[data-code-qr]")) { try { e.innerHTML = qrSvg(code); } catch { e.textContent = "QR too long"; } }
  const safari = SAFARI && !kept;
  for (const e of document.querySelectorAll("[data-safari]")) { e.textContent = safari ? SAFARI_HINT : ""; e.hidden = !safari; }
  $("#my-code").value = code;
}
async function copyCode() {
  const code = $("#my-code").value;
  try { await navigator.clipboard.writeText(code); note("Copied. This code is marked as shared: compare the 12 digits before accepting a board."); } catch { note("Copy it by hand from the code above."); }
  activeCode.shared = true; await dbPut("kv", "activeCode", activeCode);
}
async function shareCode() {
  const code = $("#my-code").value;
  try { await navigator.share({ title: "My Bashboard code", text: code }); } catch { return; }
  activeCode.shared = true; await dbPut("kv", "activeCode", activeCode);
  note("Sent. This code is marked as shared: compare the 12 digits before accepting a board.");
}

async function showInvites() {
  if (!session) return;
  const n = ++invSeq;
  let j; try { j = await rv("GET", "/v2/invites"); } catch (e) { return note(say(e.code)); }
  if (n !== invSeq || !session) return;
  accepted = (await dbGet("kv", "acceptedBoards")) || {};
  const qrKeys = await qrHandleReceived(j.received || []);
  const acceptedNow = (j.received || []).filter(i => i.state === "accepted");
  let changed = false;
  for (const k of Object.keys(accepted)) if (!accepted[k]?.all && !acceptedNow.some(i => i.owner_id + "/" + i.project_id === k)) { delete accepted[k]; changed = true; }
  if (changed) { await dbPut("kv", "acceptedBoards", accepted); await syncDirectory(); }
  await ensureCode();
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  const out = [];
  for (const inv of j.received || []) {
    if (inv.state !== "pending") continue;
    if (qrKeys.has(inv.owner_id + "/" + inv.project_id)) continue;
    let hit = null;
    const s = await openInvite(unb64(activeCode.secret), inv.blob, session.id, inv.owner_id, inv.project_id);
    if (s) hit = { seal: s, secret: activeCode.secret, active: true, shared: activeCode.shared, spent: null };
    if (!hit) for (const sp of spentCodes) {
      const o = await openInvite(unb64(sp.secret), inv.blob, session.id, inv.owner_id, inv.project_id);
      if (o) { hit = { seal: o, secret: sp.secret, active: false, shared: sp.shared, spent: sp }; break; }
    }
    if (!hit) continue; // fail closed: no board, no pin, no spend
    if (hit.spent && hit.spent.accepted.some(([o, p]) => o === inv.owner_id && p === inv.project_id)) continue; // exact replay
    const sameName = pins.find(p => p.ownerID !== inv.owner_id && p.ownerName && p.ownerName.toLowerCase() === hit.seal.owner_name.toLowerCase());
    let twice = !!(hit.spent && hit.spent.twice);
    let requiresCompare = needsCompare({ via: hit.seal.via, shared: hit.shared, twice, sameName: !!sameName });
    out.push({ invite: inv, seal: hit.seal, secret: hit.secret, active: hit.active, shared: hit.shared, spent: hit.spent,
      twice, requiresCompare, sameName: !!sameName });
  }
  // A code is spent when its first board arrives; two different boards on one code are flagged.
  const activeOnes = out.filter(x => x.active);
  const groups = new Map();
  for (const x of activeOnes) { const k = x.invite.owner_id + "/" + x.invite.project_id; groups.set(k, (groups.get(k) || []).concat(x)); }
  if (groups.size) {
    const first = [...groups.values()][0][0];
    const oldSecret = activeCode.secret;
    const allVouch = activeOnes.every(x => x.seal.via === "vouch" && !x.shared);
    await rotateCode(first.seal.owner_name, first.invite.owner_id, first.invite.project_id, first.seal.via === "vouch");
    for (const x of out) if (x.active) { x.active = false; x.spent = spentCodes[0]; }
    if (!allVouch && groups.size > 1) {
      for (const x of activeOnes) x.twice = x.requiresCompare = true;
      for (const x of activeOnes) await sendSpent(x);
      await markTwice(oldSecret);
      for (const x of out) if (x.spent && x.spent.secret === oldSecret) x.spent.twice = true;
    }
  }
  for (const x of out) if (x.spent && x.spent.twice) x.twice = x.requiresCompare = true;
  for (const x of out) {
    if (!x.spent || x.active) continue;
    const exactReplay = x.spent.accepted.some(([o, p]) => o === x.invite.owner_id && p === x.invite.project_id);
    const first = x.spent.firstOwnerID === x.invite.owner_id && x.spent.firstProjectID === x.invite.project_id;
    const decision = spentDecision({ vouch: x.spent.vouch, shared: x.shared, via: x.seal.via, exactReplay, first, twice: x.spent.twice });
    if (decision === "ignore" || decision === "vouch" || decision === "first") continue;
    if (decision === "flag") { x.twice = x.requiresCompare = true; continue; }
    await sendSpent(x); await markTwice(x.secret);
    x.twice = x.requiresCompare = true;
  }
  // Marking one invite twice marks the first board on that code too, in this same render.
  for (const x of out) if (x.spent && x.spent.twice) x.twice = x.requiresCompare = true;
  for (const x of out) if (x.requiresCompare) x.code = group(await safetyCode(x.seal.owner_key, device.alg, device.key), 4);
  const auto = out.filter(x => x.seal.via === "vouch" && !x.shared && !x.twice && !x.sameName);
  for (const x of auto) await autoAccept(x);
  invites = out.filter(x => !auto.includes(x));
  renderBoards();
}
async function sendSpent(x) {
  try {
    const hash = await codeHash(unb64(x.secret));
    const sig = await sign(device, spentMessage(x.invite.owner_id, session.id, x.invite.project_id, hash));
    await rv("POST", "/v2/invites/spent", { owner_id: x.invite.owner_id, project_id: x.invite.project_id, guest_id: session.id, code_hash: hash, sig });
  } catch {}
}
async function acceptInvite(x) {
  try {
    const old = await dbGet("pins", pinKey(x.invite.owner_id));
    if (old && old.key !== x.seal.owner_key) { note(say("key-changed", old.ownerName || x.seal.owner_name), true); return; }
    await rv("POST", "/v2/invites/accept", { owner_id: x.invite.owner_id, project_id: x.invite.project_id });
    await pinOwner(x.seal);
    await markAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
    await rememberBoard(x);
    invites = invites.filter(i => i !== x);
    openBoard({ owner_id: x.invite.owner_id, project_id: x.invite.project_id, seal: x.seal, shared: x.shared, twice: x.twice });
    if (isPhone()) closePane();
    showInvites();
  } catch (e) { note(say(e.code, x.seal.owner_name)); }
}
async function declineInvite(x) {
  try { await rv("POST", "/v2/invites/remove", { owner_id: x.invite.owner_id, project_id: x.invite.project_id, guest_id: session.id }); } catch (e) { return note(say(e.code, "")); }
  invites = invites.filter(i => i !== x); renderBoards(); showInvites();
}
async function autoAccept(x) {
  try {
    await rv("POST", "/v2/invites/accept", { owner_id: x.invite.owner_id, project_id: x.invite.project_id });
    await pinOwner(x.seal);
    await markAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
    await rememberBoard(x);
    openBoard({ owner_id: x.invite.owner_id, project_id: x.invite.project_id, seal: x.seal, shared: x.shared, twice: x.twice });
  } catch (e) { note(say(e.code, x.seal.owner_name)); }
}

function inviteCard(x) {
  return h("div", { className: "inv" + (x.twice ? " flag" : "") },
    h("div", { className: "bname" }, x.seal.project_name),
    h("div", { className: "bline" }, x.seal.owner_name + " · wants to share this board with you"),
    x.twice ? h("div", { className: "flagline" }, "Two boards came for one code") : null,
    x.sameName ? h("div", { className: "flagline" }, `Different key than the ${x.seal.owner_name} you already have — compare the 12 digits before accepting`) : null,
    x.seal.via === "vouch" && x.seal.vouch_from ? h("div", { className: "chip on" }, `added by your ${x.seal.vouch_from}`) : null,
    x.seal.via === "vouch" && x.shared ? h("p", { className: "small hint" }, `This says your ${x.seal.vouch_from || "other device"} added this board — only accept if you pasted this code into your own device; otherwise someone read your code.`) : null,
    x.requiresCompare ? h("div", { className: "cmp" }, h("p", { className: "small hint" }, `Compare this code with ${x.seal.owner_name} before accepting:`), h("div", { className: "code" }, x.code || "")) : null,
    h("div", { className: "bacts" }, h("button", { className: "primary", onclick: () => acceptInvite(x) }, "Accept"), h("button", { onclick: () => declineInvite(x) }, "Decline")));
}
function qrWaitingCard(p) {
  if (p.mode !== "link" || (p.state !== "asking" && p.state !== "asked")) return null;
  return h("div", { className: "inv" },
    h("div", { className: "bname" }, "A board invite"),
    h("div", { className: "bline" }, "Waiting for the owner to let you in"),
    h("div", { className: "cmp" }, h("p", { className: "small hint" }, "Compare these 12 digits with the owner:"),
      h("div", { className: "code" }, group(p.code12 || "", 4))),
    h("div", { className: "bacts" }, h("button", { onclick: () => qrForget(p) }, "Cancel")));
}
function qrCard(p) {
  const s = p.reply && p.reply.seal;
  if (!s) return null;
  // An in-person scan carried the owner's key and S from their screen to the camera, and
  // their laptop admits it without showing the 12 digits; the one-tap confirmation is the
  // proof. A copied link's owner approves by hand and both sides compare the digits.
  return h("div", { className: "inv" + (p.warn ? " flag" : "") },
    h("div", { className: "bname" }, s.project_name),
    h("div", { className: "bline" }, s.owner_name + (p.mode === "qr" ? " · you scanned this in person" : " · let you in")),
    p.warn ? h("div", { className: "flagline" }, p.warn) : null,
    p.mode === "qr"
      ? h("p", { className: "small hint" }, `You scanned this from ${s.owner_name}'s screen in person?`)
      : h("div", { className: "cmp" }, h("p", { className: "small hint" }, `The owner let you in. Compare these digits with ${s.owner_name}:`),
        h("div", { className: "code" }, group(p.code12 || "", 4))),
    h("div", { className: "bacts" }, h("button", { className: "primary", onclick: () => qrAccept(p) },
      p.mode === "qr" ? "Open board" : "Accept"), h("button", { onclick: () => qrForget(p) }, "Not now")));
}
function renderBoards() {
  if (!session) return;
  const qrRows = qrPending.filter(p => p.state !== "done");
  // A DOM element has one parent: make a fresh card for each container (#elist on a phone
  // with no boards, and #invites in the pane) instead of moving the same nodes.
  const qrCardsFor = () => [
    ...qrRows.map(qrWaitingCard).filter(Boolean),
    ...qrRows.filter(p => p.state === "confirm" && p.reply).map(qrCard).filter(Boolean),
  ];
  const hasQrCards = qrRows.some(p => (p.mode === "link" && (p.state === "asking" || p.state === "asked")) ||
    (p.state === "confirm" && !!p.reply));
  const rows = new Map();
  for (const [k, a] of Object.entries(accepted)) rows.set(k, { ownerID: a.ownerID, projectID: a.projectID, owner: a.owner, project: a.project, accepted: true });
  for (const b of boards.values()) rows.set(b.key, { ownerID: b.ownerID, projectID: b.projectID, owner: b.owner, project: b.project, local: true });
  for (const x of invites) rows.set(x.invite.owner_id + "/" + x.invite.project_id, { ownerID: x.invite.owner_id, projectID: x.invite.project_id, owner: x.seal.owner_name, project: x.seal.project_name });
  const line = (o, p, b) => { const [cls, word] = b ? b.word : ["", ""]; return h("span", { className: "bline" }, h("span", { className: "bowner" }, o + "'s"), b && b.vouchFrom ? h("span", { className: "chip on" }, `added by your ${b.vouchFrom}`) : null, word ? h("span", { className: "chip " + cls }, word) : null); };
  const pick = (o, p) => () => {
    const x = invites.find(i => i.invite.owner_id === o && i.invite.project_id === p);
    if (x) return;
    const b = boards.get(o + "/" + p);
    if (b) { show(b); if (!b.ch || b.ch.over) b.reconnect(true); if (isPhone()) closePane(); return; }
    const a = accepted[o + "/" + p];
    if (a) {
      openBoard({ owner_id: a.ownerID, project_id: a.projectID, shared: true, twice: false,
        seal: { owner_id: a.ownerID, project_id: a.projectID, owner_name: a.owner, project_name: a.project, via: a.via, vouch_from: a.vouchFrom || undefined } });
      if (isPhone()) closePane();
    }
  };
  $("#blist").replaceChildren(...[...rows.values()].map(i => {
    const b = boards.get(i.ownerID + "/" + i.projectID), cur = !!b && b === current;
    return h("li", { className: cur ? "current" : "" }, h("button", { className: "brow", ariaCurrent: cur ? "page" : null, onclick: pick(i.ownerID, i.projectID) },
      icon("board"), h("span", { className: "bname" }, i.project), line(i.owner, i.project, b)));
  }), ...qrRows.map(p => h("li", {}, h("div", { className: "brow" }, icon("board"),
    h("span", { className: "bname" }, p.reply ? p.reply.seal.project_name : "A board invite"),
    h("span", { className: "bline" }, p.state === "confirm" ? "ready to open" : "asking to join…")))),
    ...(rows.size || invites.length || qrRows.length ? [] : [h("li", { className: "hint" }, "No boards yet. Send your code to someone who wants to share a board with you.")]));
  $("#elist").replaceChildren(...[...rows.values()].map(i => h("li", {}, h("button", { className: "brow", onclick: pick(i.ownerID, i.projectID) },
    h("span", { className: "tile" }, icon("board")), h("span", { className: "bname" }, i.project), line(i.owner, i.project, boards.get(i.ownerID + "/" + i.projectID)), icon("chev")))),
    ...qrRows.map(p => h("li", {}, h("div", { className: "brow" }, h("span", { className: "tile" }, icon("board")),
      h("span", { className: "bname" }, p.reply ? p.reply.seal.project_name : "A board invite"),
      h("span", { className: "bline" }, p.state === "confirm" ? (p.mode === "qr" ? "ready to open" : "compare the digits") : "asking to join…")))),
    ...qrCardsFor().map(card => h("li", {}, card)),
    ...invites.map(x => h("li", {}, inviteCard(x))),
    ...(rows.size || invites.length || qrRows.length ? [] : [h("li", { className: "hint" }, "No boards yet. Send your code to someone who wants to share a board with you.")]));
  $("#eline").textContent = `Signed in as ${name} · Sign out is in ☰`;
  const cur = current;
  $("#thisboard").hidden = !cur;
  $("#leaveIt").hidden = !cur;
  $("#invites-h").hidden = !(invites.length || hasQrCards);
  $("#invites").replaceChildren(...qrCardsFor(), ...invites.map(inviteCard));
  $("#homeCode").replaceChildren(codeCard());
  const dlg = $("#codeDialogCard"); if (dlg) dlg.replaceChildren(codeCard());
  renderCode().catch(() => {});
}

// ---------------------------------------------------------------- the pane
const root = document.documentElement, PHONE = matchMedia("(max-width: 799px)");
const isPhone = () => PHONE.matches;
const paneOpen = () => isPhone() ? root.classList.contains("drawer") : !root.classList.contains("fold");
function setPane(open) {
  if (isPhone()) { root.classList.toggle("drawer", open); if (open && !(history.state && history.state.pane)) history.pushState({ pane: true }, ""); }
  else { root.classList.toggle("fold", !open); try { localStorage.setItem("loader-pane", open ? "1" : "0"); } catch {} }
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
const LOOKS = ["light", "dark", "auto"];
function lookNow() { try { const v = localStorage.getItem("loader-look"); return LOOKS.includes(v) ? v : "auto"; } catch { return "auto"; } }
function applyLook(v) {
  if (v === "auto") delete root.dataset.theme; else root.dataset.theme = v;
  for (const b of document.querySelectorAll("#look [data-look]")) b.ariaPressed = String(b.dataset.look === v);
  for (const b of boards.values()) b.tell();
}

// ---------------------------------------------------------------- account, device, about
async function storageKept(ask) { try { return (ask && await navigator.storage.persist()) || await navigator.storage.persisted(); } catch { return false; } }
const FORGETS = "This browser may forget this device when the page closes (a private window, or storage it clears): a vouch or a code match done here could be lost.";
async function makeAccount() {
  const typed = $("#name").value.trim();
  if (!typed) { $("#signin-error").textContent = "Pick a name first: it goes in your code."; return; }
  let nb; try { nb = truncateName(typed); } catch { $("#signin-error").textContent = "That name has characters a code can't carry."; return; }
  name = typed.slice(0, 40);
  await storageKept(true);
  try {
    await loadDevice();
    const ch = await rv("POST", "/v2/auth/challenge", { id: device.id });
    const challenge = ch.challenge;
    let sig = await sign(device, join("bashboard-register-v3", device.id, challenge));
    let r;
    try { r = await rv("POST", "/v2/accounts", { id: device.id, alg: device.alg, key: device.key, challenge, sig }); }
    catch (e) {
      if (e.code !== "taken") throw e;
      const ch2 = await rv("POST", "/v2/auth/challenge", { id: device.id });
      sig = await sign(device, join("bashboard-signin-v3", device.id, ch2.challenge));
      r = await rv("POST", "/v2/auth", { id: device.id, alg: device.alg, key: device.key, challenge: ch2.challenge, sig });
    }
    session = { id: r.id, token: r.token, expires: r.expires };
    await dbPut("kv", "session", session);
    await dbPut("kv", "name", name);
    await ensureCode();
    $("#name").value = "";
    await home();
  } catch (e) { $("#signin-error").textContent = say(e.code); }
}
async function signOut() {
  try { await rv("POST", "/v2/logout"); } catch {}
  signedOut();
}
function signedOut() {
  if (!session) { showWelcome(); return; }
  queue.clear(); channelPool.clear(); discoveredProjects.clear();
  for (const b of [...boards.values()]) { b.closed = true; b.ch && b.ch.end("closed"); b.frameDrop(); b.el.remove(); }
  boards.clear(); session = null; invites = []; current = null;
  qrPending = []; clearPendingEnroll(); dbDel("kv", "qrInvites");
  const s = ws; ws = wsReady = null; wsWait = 1000; wsNext = 0;
  if (s) s.close();
  dbDel("kv", "session");
  root.classList.remove("in", "drawer", "board-open", "band"); paneShown(); lineUp(true);
  $("#account").hidden = false; $("#empty").hidden = true; $("#who").textContent = ""; $("#title").innerHTML = BRAND_HTML;
  showWelcome();
}
let kept = true;
const SAFARI = /^((?!chrome|android|crios|fxios|edg).)*safari/i.test(navigator.userAgent);
const SAFARI_HINT = "Safari may forget this site, and you with it, if you use Safari for a week or so without opening it. To keep it: Share → Add to Home Screen, and open your boards from there.";
async function keptHint() {
  kept = await storageKept();
  $("#keep-code").hidden = kept;
  $("#keep").textContent = kept ? "This browser has promised to keep this page's storage." : SAFARI ? SAFARI_HINT : FORGETS;
  $("#keep-code").textContent = SAFARI ? SAFARI_HINT : "If this browser forgets this device, the vouch for this code is lost with it.";
}
async function showWelcome() {
  $("#account").hidden = false; $("#empty").hidden = true; $("#boards").hidden = true;
  const pins = await dbAll("pins").catch(() => []);
  const gone = pins.length > 0 || ((await dbGet("kv", "spentCodes").catch(() => [])) || []).length > 0;
  $("#gone").hidden = !gone;
  const saved = await dbGet("kv", "name").catch(() => "");
  if (saved) $("#name").value = saved;
}
async function home() {
  root.classList.add("in"); paneShown();
  $("#account").hidden = true; $("#who").textContent = $("#whoOut").textContent = name; note("");
  await loadDevice();
  accepted = (await dbGet("kv", "acceptedBoards")) || {};
  await loadDirectory();
  await syncDirectory();
  await loadQrInvites();
  $("#device-id").textContent = shortID(device.id); $("#deviceLine").textContent = device.label;
  ownersCount();
  $("#label").value = device.label;
  await ensureCode();
  $("#empty").hidden = !!current;
  $("#boards").hidden = false;
  await renderCode();
  keptHint().then(() => renderCode()).catch(() => {});
  signal().catch(() => {});
  showInvites();
  let restored = 0;
  for (const s of (await dbGet("kv", "open")) || []) {
    if (!Array.isArray(s) || s.length < 4) continue;
    const [o, p, on, pn, via, vf] = s;
    if (boards.has(o + "/" + p)) continue;
    const inv = { owner_id: o, project_id: p, shared: true, twice: false, all: !!(accepted[o + "/" + p] && accepted[o + "/" + p].all),
      seal: { owner_id: o, project_id: p, owner_name: on, project_name: pn, via: via || "code", vouch_from: vf || undefined } };
    if (restored < POOL_MAX) { openBoard(inv, false); restored++; }
    else { const b = new Board(inv); b.hibernated = true; }
  }
  await syncDirectory();
  show(current || [...boards.values()][0] || null);
  if (!current) { $("#empty").hidden = false; $("#homeCode").replaceChildren(codeCard()); renderCode(); }
  maybeRouteFragment();
}
async function saveLabel() {
  const v = $("#label").value.trim();
  if (!validLabel(v)) return $("#label-error").textContent = "A label is 1 to 40 characters.";
  $("#label-error").textContent = "";
  device.label = v; await dbPut("kv", "device", device); $("#deviceLine").textContent = v;
}
async function addDevice() {
  const out = $("#add-result");
  let d; try { d = await decodeCode($("#add-code").value); } catch { return out.textContent = "That isn't a BB1 code, or it has a typo. Copy it again from the new device."; }
  let key; try { key = await rv("GET", "/v2/accounts/" + d.guestID + "/key"); } catch (e) { return out.textContent = say(e.code); }
  if (await accountID(key.alg, key.key) !== d.guestID) return out.textContent = "That key doesn't check out: don't add this device.";
  const hash = await codeHash(d.secret);
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  if (!pins.length) return out.textContent = "Open one of your boards first: the new device is added over its connection.";
  out.replaceChildren(`Add “${d.name}”, device ${shortID(d.guestID)}, to every owner's machine you have boards with? Only for a device of yours that shows this code.`);
  const go = h("button", { className: "primary", onclick: async () => { await addConfirmed(d, key, hash, pins); } }, "Yes, add it");
  out.append(go);
}
async function addConfirmed(d, key, hash, pins) {
  const out = $("#add-result");
  out.replaceChildren();
  for (const pin of pins) {
    const b = [...boards.values()].find(x => x.ownerID === pin.ownerID && x.ch && x.ch.state === "ready" && !x.ch.over);
    if (!b) {
      await dbPut("kv", "vouch:" + pin.ownerID, { ownerID: pin.ownerID, alg: key.alg, key: key.key, label: d.name, secret: b64(d.secret), hash });
      out.append(h("p", {}, `… ${pin.ownerName}'s machine isn't reachable now. This device adds it there the next time you open ${pin.ownerName}'s board.`));
      continue;
    }
    const r = await b.ch.addDevice({ alg: key.alg, key: key.key, label: d.name, secret: b64(d.secret) }, hash).catch(e => ({ t: "error", code: e.code }));
    out.append(h("p", { className: r.t === "device-added" ? "okline" : "error" }, r.t === "device-added"
      ? `✓ ${pin.ownerName}'s machine: added.` : `${pin.ownerName}'s machine: ${say(r.code, pin.ownerName)}`));
  }
  out.append(h("button", { className: "pill", onclick: () => { $("#add-code").value = ""; } }, "Done"));
}
async function retryVouches(b) {
  const v = await dbGet("kv", "vouch:" + b.ownerID);
  if (!v || !b.ch || b.ch.state !== "ready" || b.ch.over) return;
  const r = await b.ch.addDevice({ alg: v.alg, key: v.key, label: v.label, secret: v.secret }, v.hash).catch(e => ({ t: "error", code: e.code }));
  if (r.t === "device-added") await dbDel("kv", "vouch:" + b.ownerID);
}
async function about() {
  const rows = await Promise.all(FILES.map(async f => {
    try { return [f, hex(await sha256(new Uint8Array(await (await fetch(f)).arrayBuffer())))]; } catch { return [f, "can't read"]; }
  }));
  $("#hashes").replaceChildren(...rows.map(([f, x]) => h("tr", {}, h("td", {}, f), h("td", { className: "mono" }, x))));
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  $("#ownersN").textContent = String(pins.length);
  $("#owners").replaceChildren(...(pins.length ? await Promise.all(pins.map(async p => {
    const typed = h("input", { placeholder: `type ${p.ownerName} to forget`, autocomplete: "off" });
    const forget = h("button", { disabled: true, onclick: async () => { await dbDel("pins", pinKey(p.ownerID)); about(); } }, "Forget this key");
    typed.oninput = () => forget.disabled = typed.value !== p.ownerName;
    return h("li", {}, h("b", {}, p.ownerName), " ", h("span", { className: "fp" }, await ownerFingerprint(p.key)),
      p.matched ? " (codes compared)" : " (codes not compared yet)", h("div", { className: "forget" }, typed, forget));
  })) : [h("li", { className: "hint" }, "None yet.")]));
}
async function ownersCount() { $("#ownersN").textContent = String((await dbAll("pins").catch(() => [])).filter(p => p.ownerID).length); }

function isPdfBytes(b) {
  return b && b.byteLength >= 5 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46 && b[4] === 0x2d;
}
function triggerDownload(name, bytes) {
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.download = name; a.href = url; a.rel = "noopener"; a.style.display = "none";
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
let artState = null, artSeq = 0;
function swArtifact(msg) {
  const ctl = navigator.serviceWorker && navigator.serviceWorker.controller;
  if (!ctl) return Promise.resolve(false);
  return new Promise(ok => {
    const mc = new MessageChannel();
    const t = setTimeout(() => ok(false), 3000);
    mc.port1.onmessage = e => { clearTimeout(t); ok(!!(e.data && e.data.ok)); };
    try { ctl.postMessage(msg, [mc.port2]); } catch { clearTimeout(t); ok(false); }
  });
}
const HTML_PREVIEW_CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'";
const HTML_PREVIEW_META = `<meta http-equiv="Content-Security-Policy" content="${HTML_PREVIEW_CSP}">`;
function injectHtmlCsp(raw) {
  const text = String(raw || "").replace(/^\uFEFF/, "");
  const doctype = /^\s*<!doctype\s+html\s*>/i.exec(text);
  if (doctype) return doctype[0] + HTML_PREVIEW_META + text.slice(doctype[0].length);
  return HTML_PREVIEW_META + text;
}
function teardownArtifactFrames() {
  const body = $("#artBody");
  if (!body) return;
  for (const ifr of body.querySelectorAll("iframe")) {
    try { ifr.removeAttribute("srcdoc"); ifr.src = "about:blank"; ifr.remove(); } catch {}
  }
}
function closeArtifact() {
  artSeq++;
  const st = artState;
  artState = null;
  if (st) {
    if (st.token) swArtifact({ t: "del-artifact", token: st.token });
    if (st.blobUrl) URL.revokeObjectURL(st.blobUrl);
  }
  teardownArtifactFrames();
  const body = $("#artBody");
  if (body) body.replaceChildren();
  const badge = $("#artBadge"), toggle = $("#artToggle");
  if (badge) badge.hidden = true;
  if (toggle) toggle.hidden = true;
  const dlg = $("#artDialog");
  if (dlg && dlg.open) dlg.close();
}
async function openPdfArtifact(board, name, bytes) {
  closeArtifact();
  const seq = ++artSeq;
  const token = hex(crypto.getRandomValues(new Uint8Array(16)));
  let src = "", usedToken = null, blobUrl = null;
  if (await swArtifact({ t: "put-artifact", token, name, bytes })) {
    src = "artifact/" + token;
    usedToken = token;
  } else {
    blobUrl = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
    src = blobUrl;
  }
  if (seq !== artSeq || board !== current || board.closed) {
    if (usedToken) swArtifact({ t: "del-artifact", token: usedToken });
    if (blobUrl) URL.revokeObjectURL(blobUrl);
    throw new Error(seq !== artSeq ? "cancelled" : "not-active");
  }
  artState = { board, kind: "pdf", token: usedToken, blobUrl, name, bytes };
  const dlg = $("#artDialog");
  $("#artTitle").textContent = name;
  $("#artBadge").hidden = true;
  $("#artToggle").hidden = true;
  $("#artBody").replaceChildren(h("iframe", { className: "art-pdf", src, title: name }));
  if (!dlg.open) dlg.showModal();
}
function renderHtmlArtifact() {
  if (!artState || artState.kind !== "html") return;
  teardownArtifactFrames();
  artState.frame = null;
  artState.sent = false;
  const body = $("#artBody"), toggle = $("#artToggle");
  if (artState.rendered) {
    if (toggle) toggle.textContent = "View source";
    const ifr = document.createElement("iframe");
    ifr.className = "art-frame";
    ifr.setAttribute("sandbox", "allow-scripts");
    ifr.setAttribute("referrerpolicy", "no-referrer");
    ifr.title = artState.name;
    ifr.src = "frame.html";
    artState.frame = ifr;
    body.replaceChildren(ifr);
  } else {
    if (toggle) toggle.textContent = "Rendered";
    const code = document.createElement("code");
    code.textContent = artState.text;
    const pre = document.createElement("pre");
    pre.className = "art-code";
    pre.append(code);
    body.replaceChildren(pre);
  }
}
async function openHtmlArtifact(board, name, text, bytes) {
  closeArtifact();
  if (board !== current || board.closed) throw new Error("not-active");
  artState = { board, kind: "html", token: null, blobUrl: null, name, bytes, text, rendered: true, frame: null, sent: false };
  const dlg = $("#artDialog");
  $("#artTitle").textContent = name;
  $("#artBadge").hidden = false;
  $("#artToggle").hidden = false;
  renderHtmlArtifact();
  if (!dlg.open) dlg.showModal();
}
function safeDownloadName(raw) {
  if (typeof raw !== "string") return "attachment";
  let n = raw.replace(/\\/g, "/").split("/").pop() || "";
  n = n.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "").trim().replace(/^\.+/, "");
  if (!n) return "attachment";
  if (n.length > 120) {
    const dot = n.lastIndexOf(".");
    const ext = dot > 0 ? n.slice(dot) : "";
    n = ext && ext.length <= 16 && ext.length + 1 < 120 ? n.slice(0, 120 - ext.length) + ext : n.slice(0, 120);
  }
  return n || "attachment";
}

// The board's requests: link/PROTOCOL.md v3, for its own project only.
function allowed(project, method, path) {
  if (typeof path !== "string" || /[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return false;
  const p = path === "/" ? [] : path.slice(1).split("/");
  if (p.some(s => s === "" || s === "." || s === "..")) return false;
  const is = (...w) => p.length === w.length && w.every((x, i) => x === "*" ? /^[A-Za-z0-9_-]{1,64}$/.test(p[i]) : p[i] === x);
  if (method === "GET") return !p.length || is("index.html") || is("p", project) || is("api", "projects") || is("api", "p", project, "state") || is("api", "p", project, "chat", "*") || is("api", "p", project, "chat", "*", "files", "*", "b64") || is("api", "p", project, "changes", "*");
  if (method === "POST") return is("api", "p", project, "notes") || is("api", "p", project, "notes", "*") || is("api", "p", project, "chat")
    || is("api", "p", project, "kickoff") || is("api", "p", project, "land") || is("api", "p", project, "merge")
    || is("api", "p", project, "manager") || is("api", "p", project, "lander") || is("api", "p", project, "skip")
    || is("api", "p", project, "pause") || is("api", "p", project, "continue")
    || is("api", "p", project, "owner", "challenge") || is("api", "p", project, "owner", "stepup")
    || is("api", "p", project, "owner", "enroll", "challenge") || is("api", "p", project, "owner", "enroll");
  return method === "DELETE" && is("api", "p", project, "notes", "*");
}

// All-boards owner channel allowlist: separate from allowed() so board channels stay one-board.
function allowedAll(method, path) {
  if (typeof path !== "string") return false;
  if (path === "/api/projects?counts=1") path = "/api/projects";
  else if (/[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return false;
  const p = path === "/" ? [] : path.slice(1).split("/");
  if (p.some(s => s === "" || s === "." || s === "..")) return false;
  const is = (...w) => p.length === w.length && w.every((x, i) => x === "*" ? /^[A-Za-z0-9_-]{1,64}$/.test(p[i]) : p[i] === x);
  if (method === "GET") return !p.length || is("index.html") || is("p", "*") || is("api", "projects")
    || is("api", "all", "state") || is("api", "all", "chat") || is("api", "all", "chat", "files", "*", "b64")
    || is("api", "p", "*", "state") || is("api", "p", "*", "chat", "*") || is("api", "p", "*", "chat", "*", "files", "*", "b64") || is("api", "p", "*", "changes", "*")
    || is("api", "plane") || is("api", "plane", "drafts")
    || is("api", "plane", "servers", "*", "all", "state") || is("api", "plane", "servers", "*", "all", "chat")
    || is("api", "plane", "boards", "*", "state") || is("api", "plane", "boards", "*", "chat", "*");
  if (method === "POST") return is("api", "all", "chat") || is("api", "all", "manager")
    || is("api", "all", "owner", "challenge") || is("api", "all", "owner", "stepup")
    || is("api", "all", "owner", "enroll") || is("api", "all", "owner", "enroll", "challenge")
    || is("api", "p", "*", "notes") || is("api", "p", "*", "notes", "*") || is("api", "p", "*", "chat")
    || is("api", "p", "*", "kickoff") || is("api", "p", "*", "land") || is("api", "p", "*", "merge")
    || is("api", "p", "*", "manager") || is("api", "p", "*", "lander") || is("api", "p", "*", "skip")
    || is("api", "p", "*", "pause") || is("api", "p", "*", "continue")
    || is("api", "p", "*", "owner", "challenge") || is("api", "p", "*", "owner", "stepup")
    || is("api", "plane", "drafts", "*", "approve")
    || is("api", "plane", "servers", "*", "all", "chat") || is("api", "plane", "boards", "*", "chat")
    || is("api", "plane", "servers", "*", "all", "owner", "stepup") || is("api", "plane", "boards", "*", "owner", "stepup");
  return method === "DELETE" && (is("api", "p", "*", "notes", "*") || is("api", "plane", "drafts", "*"));
}

async function start() {
  if (top !== self) { document.body.textContent = "The loader doesn't run inside another page."; return; }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  $("#version").textContent = VERSION;
  $("#make").onclick = makeAccount;
  $("#signout").onclick = signOut;
  try { if (localStorage.getItem("loader-pane") === "0") root.classList.add("fold"); } catch {}
  $("#menu").onclick = () => setPane(!paneOpen());
  $("#fold").onclick = () => setPane(!paneOpen());
  const toggler = () => isPhone() ? $("#menu") : $("#fold");
  $("#paneClose").onclick = () => { closePane(); toggler().focus(); };
  $("#shade").onclick = closePane;
  $("#emptyOpen").onclick = () => setPane(true);
  $("#showCode").onclick = () => { const d = $("#codeDialog"); if (d && d.showModal) d.showModal(); else setPane(true); };
  $("#codeClose").onclick = () => $("#codeDialog").close();
  $("#artClose").onclick = closeArtifact;
  $("#artToggle").onclick = () => { if (artState && artState.kind === "html") { artState.rendered = !artState.rendered; renderHtmlArtifact(); } };
  $("#artDl").onclick = () => { if (artState) triggerDownload(artState.name, artState.bytes); };
  $("#artDialog").addEventListener("close", () => { if (!$("#artDialog").open) closeArtifact(); });
  $("#artDialog").addEventListener("click", e => { if (e.target === $("#artDialog")) closeArtifact(); });
  applyLook(lookNow());
  $("#look").onclick = e => { const b = e.target.closest("[data-look]"); if (!b) return; try { localStorage.setItem("loader-look", b.dataset.look); } catch {} applyLook(b.dataset.look); };
  $("#closeIt").onclick = () => { if (current) current.close(); };
  $("#leaveIt").onclick = async () => {
    const b = current; if (!b) return;
    if (!confirm(`Leave ${b.owner}'s board ${b.project}? ${b.owner} would have to invite you again.`)) return;
    try { await rv("POST", "/v2/invites/remove", { owner_id: b.ownerID, project_id: b.projectID, guest_id: session.id }); } catch (e) { return note(say(e.code, "")); }
    b.close(); showInvites();
  };
  document.addEventListener("click", e => {
    if (e.target.closest("[data-code-copy]")) { e.preventDefault(); copyCode(); }
    if (e.target.closest("[data-code-send]")) { e.preventDefault(); shareCode(); }
  });
  PHONE.onchange = () => { root.classList.remove("drawer"); if (history.state && history.state.pane) history.replaceState(null, ""); paneShown(); };
  addEventListener("popstate", () => isPhone() && root.classList.contains("drawer") && !(history.state && history.state.pane) && setPane(false));
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && paneOpen() && (isPhone() || $("#pane").contains(document.activeElement))) { e.preventDefault(); closePane(); toggler().focus(); }
  });
  let sw = null;
  $("#pane").addEventListener("touchstart", e => { sw = isPhone() && e.touches.length === 1 && !e.target.closest("input, textarea") ? [e.touches[0].clientX, e.touches[0].clientY] : null; }, { passive: true });
  $("#pane").addEventListener("touchmove", e => {
    if (!sw) return;
    const dx = e.touches[0].clientX - sw[0], dy = e.touches[0].clientY - sw[1];
    if (dx < -60 && Math.abs(dx) > 2 * Math.abs(dy)) { sw = null; closePane(); }
  }, { passive: true });
  paneShown();
  $("#label").onchange = saveLabel;
  $("#copy").onclick = copyCode;
  $("#add").onclick = addDevice;
  $("#about").ontoggle = () => $("#about").open && about();
  $("#owners-panel").ontoggle = () => $("#owners-panel").open && about();
  try { session = await dbGet("kv", "session"); name = (await dbGet("kv", "name")) || ""; } catch { return note("This browser keeps no storage for this page (a private window?), so the loader can't keep your keys.", true); }
  if (session) {
    try { if (!session.expires || Date.parse(session.expires) < Date.now() + 60000) { await loadDevice(); await refreshSession(); } } catch { session = null; }
  }
  if (fragmentInvite && fragmentInvite.type === "bad") { note("This invite link is damaged. Ask for a new one.", true); fragmentInvite = null; }
  else if (fragmentInvite && !session) note(fragmentInvite.type === "enroll"
    ? "Sign in on the leased device to add this passkey."
    : "A board invite is waiting. Pick a name to join.", false);
  setInterval(() => qrTick().catch(() => {}), 15000);
  setInterval(() => sweepIdleChannels(), 30000);
  addEventListener("online", () => { qrTick().catch(() => {}); });
  if (session) home().catch(e => { session = null; showWelcome(); note(say(e.code || "network"), true); });
  else { $("#account").hidden = false; showWelcome(); }
}
if (document.getElementById("app")) start();
