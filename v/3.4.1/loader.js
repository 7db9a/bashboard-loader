// The Bashboard loader, version 3 (Unified FSR-v4 Mode 1): a guest's key is her account,
// an invite carries a 256-bit post-quantum PSK secret S, and post-hello DataChannel frames
// are encrypted with AES-256-GCM + decoupled Layer A/B ratcheting (zero external deps).
// There are no usernames and no passwords. README.md says what it trusts and how to audit it.
"use strict";
const VERSION = "3.4.1";
const DASH = "https://dash.bashboard.org"; // the rendezvous; a test serves a copy with this rewritten
const PREFER_SLHDSA = true; // new browser device keys default to stateless NIST FIPS 205 SLH-DSA-SHA2-128f
const PREFER_ED25519 = true; // legacy fallback preference when PREFER_SLHDSA is false
const RELEASE_ED25519_PUBKEYS = ["KY9htkmX+a2Aq1586sUKk8UrgZD1mLcQeSudAtr9Ejw="]; // pinned offline Ed25519 release signing pubkeys (base64 raw 32B)
const FILES = ["index.html", "loader.js", "loader.css", "frame.html", "sw.js", "manifest.webmanifest", "icon.svg"];
const MAX_FRAME = 16384, MAX_SIGNED_FRAME = 65536, MAX_BODY = 8 << 20, IN_FLIGHT = 8, MAX_DOWNLOAD = 5 * 1024 * 1024;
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
// ---------------------------------------------------------------- Pure-JS FIPS 205 SLH-DSA-SHA2 (128f / 192s / 256s)
// Zero external dependencies; matches NIST FIPS 205 §10.2 pure context encoding ("bashboard-id-v1"),
// §11.2.1 Category 1 SHA-256 (128f) and §11.2.2 Category 3/5 SHA-256+SHA-512 (192s/256s).
const SLH_ID_CTX = "bashboard-id-v1";
const SLH_PARAMS = {
  "slh-dsa-sha2-128f": { n: 16, m: 34, h: 66, d: 22, hp: 3, a: 6, k: 33, len1: 32, len: 35, mdLen: 25, treeBytes: 8, leafBytes: 1, treeMask: (1n << 63n) - 1n, leafMask: 7, pkLen: 32, skLen: 64, sigLen: 17088, sha512: false },
  "slh-dsa-sha2-192s": { n: 24, m: 39, h: 63, d: 7, hp: 9, a: 14, k: 17, len1: 48, len: 51, mdLen: 30, treeBytes: 7, leafBytes: 2, treeMask: (1n << 54n) - 1n, leafMask: 511, pkLen: 48, skLen: 96, sigLen: 16224, sha512: true },
  "slh-dsa-sha2-256s": { n: 32, m: 47, h: 64, d: 8, hp: 8, a: 14, k: 22, len1: 64, len: 67, mdLen: 39, treeBytes: 7, leafBytes: 1, treeMask: (1n << 56n) - 1n, leafMask: 255, pkLen: 64, skLen: 128, sigLen: 29792, sha512: true },
};
const _SLH_SHA256_IV = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const _SLH_SHA256_K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const _SLH_W256 = new Int32Array(64), _SLH_S256 = new Int32Array(8), _SLH_B256 = new Uint8Array(64);
function _slhSha256Compress(s, blk, off) {
  const W = _SLH_W256, K = _SLH_SHA256_K;
  for (let i = 0; i < 16; i++) {
    const j = off + (i << 2);
    W[i] = (blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3];
  }
  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15], w2 = W[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  s[0] = (s[0] + a) | 0; s[1] = (s[1] + b) | 0; s[2] = (s[2] + c) | 0; s[3] = (s[3] + d) | 0;
  s[4] = (s[4] + e) | 0; s[5] = (s[5] + f) | 0; s[6] = (s[6] + g) | 0; s[7] = (s[7] + h) | 0;
}
function _slhSha256Fin(s, buf, len, totalBytes, out, outOff, take) {
  let off = 0;
  while (off + 64 <= len) { _slhSha256Compress(s, buf, off); off += 64; }
  const rem = len - off, blk = _SLH_B256;
  for (let i = 0; i < rem; i++) blk[i] = buf[off + i];
  blk[rem] = 0x80;
  if (rem >= 56) { blk.fill(0, rem + 1, 64); _slhSha256Compress(s, blk, 0); blk.fill(0, 0, 56); }
  else blk.fill(0, rem + 1, 56);
  const bitHi = Math.floor(totalBytes / 0x20000000) >>> 0, bitLo = (totalBytes << 3) >>> 0;
  blk[56] = bitHi >>> 24; blk[57] = (bitHi >>> 16) & 255; blk[58] = (bitHi >>> 8) & 255; blk[59] = bitHi & 255;
  blk[60] = bitLo >>> 24; blk[61] = (bitLo >>> 16) & 255; blk[62] = (bitLo >>> 8) & 255; blk[63] = bitLo & 255;
  _slhSha256Compress(s, blk, 0);
  for (let i = 0; i < take; i++) out[outOff + i] = (s[i >> 2] >>> (24 - ((i & 3) << 3))) & 255;
}
function _slhSha256(data) {
  const s = _SLH_S256; s.set(_SLH_SHA256_IV);
  const out = new Uint8Array(32);
  _slhSha256Fin(s, data, data.length, data.length, out, 0, 32);
  return out;
}
function _slhHmacSha256(key, msg) {
  const k = key.length > 64 ? _slhSha256(key) : key;
  const ipad = new Uint8Array(64 + msg.length), opad = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { const b = i < k.length ? k[i] : 0; ipad[i] = b ^ 0x36; opad[i] = b ^ 0x5c; }
  ipad.set(msg, 64); opad.set(_slhSha256(ipad), 64);
  const res = _slhSha256(opad); ipad.fill(0); opad.fill(0);
  return res;
}
const _SLH_SHA512_IV_H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const _SLH_SHA512_IV_L = new Uint32Array([0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1, 0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179]);
const _SLH_SHA512_KH = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  0xca273ece, 0xd186b8c7, 0xeada7dd6, 0xf57d4f7f, 0x06f067aa, 0x0a637dc5, 0x113f9804, 0x1b710b35,
  0x28db77f5, 0x32caab7b, 0x3c9ebe0a, 0x431d67c4, 0x4cc5d4be, 0x597f299c, 0x5fcb6fab, 0x6c44198c,
]);
const _SLH_SHA512_KL = new Uint32Array([
  0xd728ae22, 0x23ef65cd, 0xec4d3b2f, 0x8189dbbc, 0xf348b538, 0xb605d019, 0xaf194f9b, 0xda6d8118,
  0xa3030242, 0x45706fbe, 0x4ee4b28c, 0xd5ffb4e2, 0xf27b896f, 0x3b1696b1, 0x25c71235, 0xcf692694,
  0x9ef14ad2, 0x384f25e3, 0x8b8cd5b5, 0x77ac9c65, 0x592b0275, 0x6ea6e483, 0xbd41fbd4, 0x831153b5,
  0xee66dfab, 0x2db43210, 0x98fb213f, 0xbeef0ee4, 0x3da88fc2, 0x930aa725, 0xe003826f, 0x0a0e6e70,
  0x46d22ffc, 0x5c26c926, 0x5ac42aed, 0x9d95b3df, 0x8baf63de, 0x3c77b2a8, 0x47edaee6, 0x1482353b,
  0x4cf10364, 0xbc423001, 0xd0f89791, 0x0654be30, 0xd6ef5218, 0x5565a910, 0x5771202a, 0x32bbd1b8,
  0xb8d2d0c8, 0x5141ab53, 0xdf8eeb99, 0xe19b48a8, 0xc5c95a63, 0xe3418acb, 0x7763e373, 0xd6b2b8a3,
  0x5defb2fc, 0x43172f60, 0xa1f0ab72, 0x1a6439ec, 0x23631e28, 0xde82bde9, 0xb2c67915, 0xe372532b,
  0xea26619c, 0x21c0c207, 0xcde0eb1e, 0xee6ed178, 0x72176fba, 0xa2c898a6, 0xbef90dae, 0x131c471b,
  0x23047d84, 0x40c72493, 0x15c9bebc, 0x9c100d4c, 0xcb3e42b6, 0xfc657e2a, 0x3ad6faec, 0x4a475817,
]);
const _SLH_W512H = new Uint32Array(80), _SLH_W512L = new Uint32Array(80);
const _SLH_S512H = new Uint32Array(8), _SLH_S512L = new Uint32Array(8), _SLH_B512 = new Uint8Array(128);
function _slhSha512Compress(sh, sl, blk, off) {
  const WH = _SLH_W512H, WL = _SLH_W512L, KH = _SLH_SHA512_KH, KL = _SLH_SHA512_KL;
  for (let i = 0; i < 16; i++) {
    const j = off + (i << 3);
    WH[i] = ((blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3]) >>> 0;
    WL[i] = ((blk[j + 4] << 24) | (blk[j + 5] << 16) | (blk[j + 6] << 8) | blk[j + 7]) >>> 0;
  }
  for (let i = 16; i < 80; i++) {
    const h15 = WH[i - 15], l15 = WL[i - 15], h2 = WH[i - 2], l2 = WL[i - 2];
    const s0h = ((h15 >>> 1) | (l15 << 31)) ^ ((h15 >>> 8) | (l15 << 24)) ^ (h15 >>> 7);
    const s0l = ((l15 >>> 1) | (h15 << 31)) ^ ((l15 >>> 8) | (h15 << 24)) ^ ((l15 >>> 7) | (h15 << 25));
    const s1h = ((h2 >>> 19) | (l2 << 13)) ^ ((l2 >>> 29) | (h2 << 3)) ^ (h2 >>> 6);
    const s1l = ((l2 >>> 19) | (h2 << 13)) ^ ((h2 >>> 29) | (l2 << 3)) ^ ((l2 >>> 6) | (h2 << 26));
    const lo = (WL[i - 16] >>> 0) + (s0l >>> 0) + (WL[i - 7] >>> 0) + (s1l >>> 0);
    WL[i] = lo >>> 0;
    WH[i] = ((WH[i - 16] >>> 0) + (s0h >>> 0) + (WH[i - 7] >>> 0) + (s1h >>> 0) + Math.floor(lo / 0x100000000)) >>> 0;
  }
  let ah = sh[0], al = sl[0], bh = sh[1], bl = sl[1], ch = sh[2], cl = sl[2], dh = sh[3], dl = sl[3];
  let eh = sh[4], el = sl[4], fh = sh[5], fl = sl[5], gh = sh[6], gl = sl[6], hh = sh[7], hl = sl[7];
  for (let i = 0; i < 80; i++) {
    const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
    const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
    const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
    const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (KL[i] >>> 0) + (WL[i] >>> 0);
    const t1h = ((hh >>> 0) + (S1h >>> 0) + (chh >>> 0) + (KH[i] >>> 0) + (WH[i] >>> 0) + Math.floor(t1l / 0x100000000)) >>> 0;
    const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
    const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
    const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch), majl = (al & bl) ^ (al & cl) ^ (bl & cl);
    const t2l = (S0l >>> 0) + (majl >>> 0);
    const t2h = ((S0h >>> 0) + (majh >>> 0) + (t2l >= 0x100000000 ? 1 : 0)) >>> 0;
    hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
    const nel = (dl >>> 0) + (t1l >>> 0);
    el = nel >>> 0; eh = ((dh >>> 0) + t1h + (nel >= 0x100000000 ? 1 : 0)) >>> 0;
    dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
    const nal = (t1l >>> 0) + (t2l >>> 0);
    al = nal >>> 0; ah = (t1h + t2h + (nal >= 0x100000000 ? 1 : 0)) >>> 0;
  }
  const add = (i, vh, vl) => { const lo = (sl[i] >>> 0) + (vl >>> 0); sl[i] = lo >>> 0; sh[i] = ((sh[i] >>> 0) + (vh >>> 0) + (lo >= 0x100000000 ? 1 : 0)) >>> 0; };
  add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl);
  add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, hh, hl);
}
function _slhSha512Fin(sh, sl, buf, len, totalBytes, out, outOff, take) {
  let off = 0;
  while (off + 128 <= len) { _slhSha512Compress(sh, sl, buf, off); off += 128; }
  const rem = len - off, blk = _SLH_B512;
  for (let i = 0; i < rem; i++) blk[i] = buf[off + i];
  blk[rem] = 0x80;
  if (rem >= 112) { blk.fill(0, rem + 1, 128); _slhSha512Compress(sh, sl, blk, 0); blk.fill(0, 0, 120); }
  else blk.fill(0, rem + 1, 120);
  const bitHi = Math.floor(totalBytes / 0x20000000) >>> 0, bitLo = (totalBytes << 3) >>> 0;
  blk[120] = bitHi >>> 24; blk[121] = (bitHi >>> 16) & 255; blk[122] = (bitHi >>> 8) & 255; blk[123] = bitHi & 255;
  blk[124] = bitLo >>> 24; blk[125] = (bitLo >>> 16) & 255; blk[126] = (bitLo >>> 8) & 255; blk[127] = bitLo & 255;
  _slhSha512Compress(sh, sl, blk, 0);
  for (let i = 0; i < take; i++) {
    const w = i >> 3, b = i & 7;
    out[outOff + i] = ((b < 4 ? sh[w] : sl[w]) >>> (24 - ((b & 3) << 3))) & 255;
  }
}
function _slhSha512(data) {
  const sh = _SLH_S512H, sl = _SLH_S512L; sh.set(_SLH_SHA512_IV_H); sl.set(_SLH_SHA512_IV_L);
  const out = new Uint8Array(64);
  _slhSha512Fin(sh, sl, data, data.length, data.length, out, 0, 64);
  return out;
}
function _slhHmacSha512(key, msg) {
  const k = key.length > 128 ? _slhSha512(key) : key;
  const ipad = new Uint8Array(128 + msg.length), opad = new Uint8Array(192);
  for (let i = 0; i < 128; i++) { const b = i < k.length ? k[i] : 0; ipad[i] = b ^ 0x36; opad[i] = b ^ 0x5c; }
  ipad.set(msg, 128); opad.set(_slhSha512(ipad), 128);
  const res = _slhSha512(opad); ipad.fill(0); opad.fill(0);
  return res;
}
function _slhSuite(sp, pkSeed) {
  const n = sp.n;
  const mid256 = new Int32Array(_SLH_SHA256_IV), p256 = new Uint8Array(64);
  p256.set(pkSeed.subarray(0, n), 0);
  _slhSha256Compress(mid256, p256, 0);
  let mid512H = null, mid512L = null;
  if (sp.sha512) {
    mid512H = new Uint32Array(_SLH_SHA512_IV_H); mid512L = new Uint32Array(_SLH_SHA512_IV_L);
    const p512 = new Uint8Array(128); p512.set(pkSeed.subarray(0, n), 0);
    _slhSha512Compress(mid512H, mid512L, p512, 0);
  }
  const tBuf = new Uint8Array(22 + sp.len * n), hBuf = new Uint8Array(22 + 2 * n);
  const h256Mid = (adrs, data, dataOff, dataLen, out, outOff) => {
    const s = _SLH_S256; s.set(mid256); hBuf.set(adrs, 0);
    for (let i = 0; i < dataLen; i++) hBuf[22 + i] = data[dataOff + i];
    _slhSha256Fin(s, hBuf, 22 + dataLen, 64 + 22 + dataLen, out, outOff, n);
  };
  const h512Mid = (adrs, buf, len, out, outOff) => {
    const sh = _SLH_S512H, sl = _SLH_S512L; sh.set(mid512H); sl.set(mid512L); buf.set(adrs, 0);
    _slhSha512Fin(sh, sl, buf, len, 128 + len, out, outOff, n);
  };
  const F = (adrs, src, srcOff, out, outOff) => h256Mid(adrs, src, srcOff, n, out, outOff);
  const PRF = (skSeed, adrs, out, outOff) => { h256Mid(adrs, skSeed, 0, n, out, outOff); hBuf.fill(0, 22, 22 + n); };
  const H = (adrs, l, lOff, r, rOff, out, outOff) => {
    for (let i = 0; i < n; i++) { hBuf[22 + i] = l[lOff + i]; hBuf[22 + n + i] = r[rOff + i]; }
    if (!sp.sha512) { const s = _SLH_S256; s.set(mid256); hBuf.set(adrs, 0); _slhSha256Fin(s, hBuf, 22 + 2 * n, 64 + 22 + 2 * n, out, outOff, n); }
    else h512Mid(adrs, hBuf, 22 + 2 * n, out, outOff);
  };
  const TL = (adrs, items, count, out, outOff) => {
    const bl = count * n; tBuf.set(adrs, 0); tBuf.set(items.subarray(0, bl), 22);
    if (!sp.sha512) { const s = _SLH_S256; s.set(mid256); _slhSha256Fin(s, tBuf, 22 + bl, 64 + 22 + bl, out, outOff, n); }
    else h512Mid(adrs, tBuf, 22 + bl, out, outOff);
  };
  const putU32 = (a, off, v) => { a[off] = (v >>> 24) & 255; a[off + 1] = (v >>> 16) & 255; a[off + 2] = (v >>> 8) & 255; a[off + 3] = v & 255; };
  const getU32 = (a, off) => ((a[off] << 24) | (a[off + 1] << 16) | (a[off + 2] << 8) | a[off + 3]) >>> 0;
  const setTree = (a, t) => { putU32(a, 1, Number((t >> 32n) & 0xffffffffn)); putU32(a, 5, Number(t & 0xffffffffn)); };
  const setTypeClear = (a, typ) => { a[9] = typ; a.fill(0, 10, 22); };
  const base2b = (x, b, out, count) => {
    let bits = 0, idx = 0, total = 0; const mask = (1 << b) - 1;
    for (let i = 0; i < count; i++) {
      while (bits < b) { total = (total << 8) | x[idx++]; bits += 8; }
      bits -= b; out[i] = (total >>> bits) & mask; total &= (1 << bits) - 1;
    }
  };
  const wotsTmp = new Uint8Array(sp.len * n), wotsBuf = new Uint8Array(n), wotsIdx = new Uint16Array(sp.len);
  const wotsMsg = (m, out) => {
    base2b(m, 4, out, sp.len1);
    let csum = 0; for (let i = 0; i < sp.len1; i++) csum += 15 - out[i];
    csum <<= 4;
    base2b(Uint8Array.of((csum >>> 8) & 255, csum & 255), 4, out.subarray(sp.len1), 3);
  };
  const wotsChain = (buf, off, start, steps, adrs) => {
    for (let j = start; j < start + steps; j++) { putU32(adrs, 18, j); F(adrs, buf, off, buf, off); }
  };
  const wotsPKGen = (skSeed, adrs, out, outOff) => {
    const kp = getU32(adrs, 10), skAdrs = new Uint8Array(adrs), a = new Uint8Array(adrs);
    setTypeClear(skAdrs, 5); putU32(skAdrs, 10, kp);
    for (let i = 0; i < sp.len; i++) {
      putU32(skAdrs, 14, i); putU32(a, 14, i);
      PRF(skSeed, skAdrs, wotsTmp, i * n);
      wotsChain(wotsTmp, i * n, 0, 15, a);
    }
    const pkAdrs = new Uint8Array(adrs); setTypeClear(pkAdrs, 1); putU32(pkAdrs, 10, kp);
    TL(pkAdrs, wotsTmp, sp.len, out, outOff);
  };
  const wotsSign = (dst, dstOff, m, skSeed, adrs) => {
    wotsMsg(m, wotsIdx);
    const kp = getU32(adrs, 10), skAdrs = new Uint8Array(adrs), a = new Uint8Array(adrs);
    setTypeClear(skAdrs, 5); putU32(skAdrs, 10, kp);
    for (let i = 0; i < sp.len; i++) {
      putU32(skAdrs, 14, i); putU32(a, 14, i);
      PRF(skSeed, skAdrs, wotsBuf, 0);
      wotsChain(wotsBuf, 0, 0, wotsIdx[i], a);
      dst.set(wotsBuf, dstOff + i * n); wotsBuf.fill(0);
    }
  };
  const wotsPKFromSig = (sig, sigOff, m, adrs, out, outOff) => {
    wotsMsg(m, wotsIdx);
    const kp = getU32(adrs, 10), a = new Uint8Array(adrs);
    for (let i = 0; i < sp.len; i++) {
      putU32(a, 14, i); const mi = wotsIdx[i];
      wotsTmp.set(sig.subarray(sigOff + i * n, sigOff + (i + 1) * n), i * n);
      wotsChain(wotsTmp, i * n, mi, 15 - mi, a);
    }
    const pkAdrs = new Uint8Array(adrs); setTypeClear(pkAdrs, 1); putU32(pkAdrs, 10, kp);
    TL(pkAdrs, wotsTmp, sp.len, out, outOff);
  };
  const xmssNode = (skSeed, node, height, adrs, out, outOff) => {
    if (height === 0) { const a = new Uint8Array(adrs); putU32(a, 10, node); wotsPKGen(skSeed, a, out, outOff); return; }
    const l = new Uint8Array(n), r = new Uint8Array(n);
    xmssNode(skSeed, node * 2, height - 1, adrs, l, 0);
    xmssNode(skSeed, node * 2 + 1, height - 1, adrs, r, 0);
    const ta = new Uint8Array(adrs); setTypeClear(ta, 2); putU32(ta, 14, height); putU32(ta, 18, node);
    H(ta, l, 0, r, 0, out, outOff);
  };
  const xmssSign = (dst, dstOff, m, skSeed, idx, adrs) => {
    const a = new Uint8Array(adrs); putU32(a, 10, idx);
    const wb = sp.len * n; wotsSign(dst, dstOff, m, skSeed, a);
    let cur = idx;
    for (let j = 0; j < sp.hp; j++) { xmssNode(skSeed, cur ^ 1, j, adrs, dst, dstOff + wb + j * n); cur >>>= 1; }
  };
  const xmssPKFromSig = (idx, sig, sigOff, m, adrs, out, outOff) => {
    const a = new Uint8Array(adrs); putU32(a, 10, idx);
    const wb = sp.len * n, node = new Uint8Array(n);
    wotsPKFromSig(sig, sigOff, m, a, node, 0);
    const ta = new Uint8Array(adrs); setTypeClear(ta, 2);
    let cur = idx;
    for (let j = 0; j < sp.hp; j++) {
      putU32(ta, 14, j + 1); const rem = cur & 1; cur >>>= 1; putU32(ta, 18, cur);
      const aOff = sigOff + wb + j * n;
      if (rem === 0) H(ta, node, 0, sig, aOff, node, 0); else H(ta, sig, aOff, node, 0, node, 0);
    }
    out.set(node, outOff);
  };
  const forsSKGen = (skSeed, adrs, idx, out, outOff) => {
    const kp = getU32(adrs, 10), pa = new Uint8Array(adrs);
    setTypeClear(pa, 6); putU32(pa, 10, kp); putU32(pa, 18, idx);
    PRF(skSeed, pa, out, outOff);
  };
  const forsNode = (skSeed, i, z, adrs, out, outOff) => {
    if (z === 0) {
      const sk = new Uint8Array(n); forsSKGen(skSeed, adrs, i, sk, 0);
      const a = new Uint8Array(adrs); putU32(a, 14, 0); putU32(a, 18, i);
      F(a, sk, 0, out, outOff); sk.fill(0); return;
    }
    const l = new Uint8Array(n), r = new Uint8Array(n);
    forsNode(skSeed, i * 2, z - 1, adrs, l, 0); forsNode(skSeed, i * 2 + 1, z - 1, adrs, r, 0);
    const a = new Uint8Array(adrs); putU32(a, 14, z); putU32(a, 18, i);
    H(a, l, 0, r, 0, out, outOff);
  };
  const forsIndices = new Uint16Array(sp.k), forsRoots = new Uint8Array(sp.k * n);
  const forsSign = (dst, dstOff, md, skSeed, adrs) => {
    base2b(md, sp.a, forsIndices, sp.k);
    const step = (sp.a + 1) * n;
    for (let i = 0; i < sp.k; i++) {
      const base = dstOff + i * step, idx = (i << sp.a) + forsIndices[i];
      forsSKGen(skSeed, adrs, idx, dst, base);
      for (let j = 0; j < sp.a; j++) {
        const sib = (forsIndices[i] >>> j) ^ 1;
        forsNode(skSeed, (i << (sp.a - j)) + sib, j, adrs, dst, base + (j + 1) * n);
      }
    }
  };
  const forsPKFromSig = (sig, sigOff, md, adrs, out, outOff) => {
    base2b(md, sp.a, forsIndices, sp.k);
    const step = (sp.a + 1) * n, node = new Uint8Array(n), a = new Uint8Array(adrs);
    for (let i = 0; i < sp.k; i++) {
      const base = sigOff + i * step; let ti = (i << sp.a) + forsIndices[i];
      putU32(a, 14, 0); putU32(a, 18, ti); F(a, sig, base, node, 0);
      for (let j = 0; j < sp.a; j++) {
        putU32(a, 14, j + 1); ti >>>= 1; putU32(a, 18, ti);
        const aOff = base + (j + 1) * n;
        if (((forsIndices[i] >>> j) & 1) === 0) H(a, node, 0, sig, aOff, node, 0); else H(a, sig, aOff, node, 0, node, 0);
      }
      forsRoots.set(node, i * n);
    }
    const kp = getU32(adrs, 10), ra = new Uint8Array(adrs);
    setTypeClear(ra, 4); putU32(ra, 10, kp);
    TL(ra, forsRoots, sp.k, out, outOff);
  };
  const prfMsg = (skPrf, optRand, mp) => {
    const inp = new Uint8Array(optRand.length + mp.length);
    inp.set(optRand, 0); inp.set(mp, optRand.length);
    const mac = sp.sha512 ? _slhHmacSha512(skPrf, inp) : _slhHmacSha256(skPrf, inp);
    const out = mac.slice(0, n); mac.fill(0); inp.fill(0);
    return out;
  };
  const hMsg = (R, pkSeed2, pkRoot, mp) => {
    const inp = new Uint8Array(3 * n + mp.length);
    inp.set(R, 0); inp.set(pkSeed2, n); inp.set(pkRoot, 2 * n); inp.set(mp, 3 * n);
    const inner = sp.sha512 ? _slhSha512(inp) : _slhSha256(inp);
    const hLen = inner.length, seed = new Uint8Array(2 * n + hLen + 4);
    seed.set(R, 0); seed.set(pkSeed2, n); seed.set(inner, 2 * n);
    const out = new Uint8Array(sp.m);
    for (let off = 0, ctr = 0; off < sp.m; off += hLen, ctr++) {
      putU32(seed, seed.length - 4, ctr);
      const blk = sp.sha512 ? _slhSha512(seed) : _slhSha256(seed);
      out.set(blk.subarray(0, Math.min(hLen, sp.m - off)), off);
    }
    return out;
  };
  const splitDigest = digest => {
    const md = digest.subarray(0, sp.mdLen);
    let idxTree = 0n; for (let i = 0; i < sp.treeBytes; i++) idxTree = (idxTree << 8n) | BigInt(digest[sp.mdLen + i]);
    idxTree &= sp.treeMask;
    let idxLeaf = 0; for (let i = 0; i < sp.leafBytes; i++) idxLeaf = (idxLeaf << 8) | digest[sp.mdLen + sp.treeBytes + i];
    idxLeaf &= sp.leafMask;
    return { md, idxTree, idxLeaf };
  };
  return { xmssNode, xmssSign, xmssPKFromSig, forsSign, forsPKFromSig, prfMsg, hMsg, splitDigest, setTree, setTypeClear, putU32 };
}
function _slhPureMsg(msg, ctx) {
  const ctxB = typeof ctx === "string" ? enc.encode(ctx) : (ctx || new Uint8Array(0));
  if (ctxB.length > 255) throw new Error("slh-dsa context > 255 bytes");
  const msgB = typeof msg === "string" ? enc.encode(msg) : msg;
  const out = new Uint8Array(2 + ctxB.length + msgB.length);
  out[0] = 0x00; out[1] = ctxB.length; out.set(ctxB, 2); out.set(msgB, 2 + ctxB.length);
  return out;
}
// These workspaces are reused synchronously. SHA initialization vectors and
// round constants are immutable and never contain key material.
const slhScratch = [_SLH_W256, _SLH_S256, _SLH_B256, _SLH_W512H, _SLH_W512L,
  _SLH_S512H, _SLH_S512L, _SLH_B512];
function wipeSlhScratch() { for (const a of slhScratch) a.fill(0); }
function slhRoot(sp, skSeed, pkSeed) {
  const adrs = new Uint8Array(22), root = new Uint8Array(sp.n);
  adrs[0] = sp.d - 1;
  _slhSuite(sp, pkSeed).xmssNode(skSeed, 0, sp.hp, adrs, root, 0);
  return root;
}
function slhKeygen(alg, seed = null) {
  try { return _slhKeygen(alg, seed); } finally { wipeSlhScratch(); }
}
function _slhKeygen(alg, seed) {
  const sp = SLH_PARAMS[alg];
  if (!sp) throw new Error("unsupported slh-dsa alg");
  const n = sp.n, s = seed || crypto.getRandomValues(new Uint8Array(3 * n));
  if (s.length !== 3 * n) throw new Error("bad slh-dsa seed length");
  const skSeed = s.subarray(0, n), skPrf = s.subarray(n, 2 * n), pkSeed = s.subarray(2 * n, 3 * n);
  const pkRoot = slhRoot(sp, skSeed, pkSeed);
  const pk = new Uint8Array(2 * n); pk.set(pkSeed, 0); pk.set(pkRoot, n);
  const sk = new Uint8Array(4 * n); sk.set(skSeed, 0); sk.set(skPrf, n); sk.set(pkSeed, 2 * n); sk.set(pkRoot, 3 * n);
  return { alg, pk, sk };
}
function slhSign(alg, sk, msg, ctx = SLH_ID_CTX, optRand = null) {
  try { return _slhSign(alg, sk, msg, ctx, optRand); } finally { wipeSlhScratch(); }
}
function _slhSign(alg, sk, msg, ctx, optRand) {
  const sp = SLH_PARAMS[alg];
  if (!sp || !(sk instanceof Uint8Array) || sk.length !== sp.skLen) throw new Error("bad slh-dsa sk");
  const n = sp.n;
  const skSeed = sk.subarray(0, n), skPrf = sk.subarray(n, 2 * n), pkSeed = sk.subarray(2 * n, 3 * n), pkRoot = sk.subarray(3 * n, 4 * n);
  const randOpt = optRand || crypto.getRandomValues(new Uint8Array(n));
  if (randOpt.length !== n) throw new Error("bad optRand length");
  const suite = _slhSuite(sp, pkSeed), mp = _slhPureMsg(msg, ctx);
  const R = suite.prfMsg(skPrf, randOpt, mp), digest = suite.hMsg(R, pkSeed, pkRoot, mp);
  const { md, idxTree, idxLeaf } = suite.splitDigest(digest);
  const sig = new Uint8Array(sp.sigLen); sig.set(R, 0);
  const forsAdrs = new Uint8Array(22); suite.setTree(forsAdrs, idxTree); suite.setTypeClear(forsAdrs, 3); suite.putU32(forsAdrs, 10, idxLeaf);
  const forsLen = sp.k * (sp.a + 1) * n;
  suite.forsSign(sig, n, md, skSeed, forsAdrs);
  const forsPK = new Uint8Array(n); suite.forsPKFromSig(sig, n, md, forsAdrs, forsPK, 0);
  const htOff = n + forsLen, xmssSize = (sp.len + sp.hp) * n, adrs = new Uint8Array(22);
  let curTree = idxTree, curLeaf = idxLeaf; suite.setTree(adrs, curTree);
  suite.xmssSign(sig, htOff, forsPK, skSeed, curLeaf, adrs);
  const root = new Uint8Array(n); suite.xmssPKFromSig(curLeaf, sig, htOff, forsPK, adrs, root, 0);
  const hpBig = BigInt(sp.hp);
  for (let j = 1; j < sp.d; j++) {
    curLeaf = Number(curTree & BigInt(sp.leafMask)); curTree >>= hpBig;
    adrs[0] = j; suite.setTree(adrs, curTree);
    const off = htOff + j * xmssSize;
    suite.xmssSign(sig, off, root, skSeed, curLeaf, adrs);
    if (j !== sp.d - 1) suite.xmssPKFromSig(curLeaf, sig, off, root, adrs, root, 0);
  }
  return sig;
}
function slhVerify(alg, pk, sig, msg, ctx = SLH_ID_CTX) {
  const sp = SLH_PARAMS[alg];
  if (!sp || !(pk instanceof Uint8Array) || pk.length !== sp.pkLen || !(sig instanceof Uint8Array) || sig.length !== sp.sigLen) return false;
  const n = sp.n, pkSeed = pk.subarray(0, n), pkRoot = pk.subarray(n, 2 * n);
  const suite = _slhSuite(sp, pkSeed), mp = _slhPureMsg(msg, ctx);
  const R = sig.subarray(0, n), forsLen = sp.k * (sp.a + 1) * n;
  const digest = suite.hMsg(R, pkSeed, pkRoot, mp), { md, idxTree, idxLeaf } = suite.splitDigest(digest);
  const forsAdrs = new Uint8Array(22); suite.setTree(forsAdrs, idxTree); suite.setTypeClear(forsAdrs, 3); suite.putU32(forsAdrs, 10, idxLeaf);
  const forsPK = new Uint8Array(n); suite.forsPKFromSig(sig, n, md, forsAdrs, forsPK, 0);
  const htOff = n + forsLen, xmssSize = (sp.len + sp.hp) * n, adrs = new Uint8Array(22);
  let curTree = idxTree, curLeaf = idxLeaf; suite.setTree(adrs, curTree);
  const root = new Uint8Array(n); suite.xmssPKFromSig(curLeaf, sig, htOff, forsPK, adrs, root, 0);
  const hpBig = BigInt(sp.hp);
  for (let j = 1; j < sp.d; j++) {
    curLeaf = Number(curTree & BigInt(sp.leafMask)); curTree >>= hpBig;
    adrs[0] = j; suite.setTree(adrs, curTree);
    suite.xmssPKFromSig(curLeaf, sig, htOff + j * xmssSize, root, adrs, root, 0);
  }
  let diff = 0; for (let i = 0; i < n; i++) diff |= root[i] ^ pkRoot[i];
  return diff === 0;
}
const isSLHDSAAlg = alg => typeof alg === "string" && Object.hasOwn(SLH_PARAMS, alg);
const normalizeOwnerAlg = alg => alg === undefined || alg === "" ? "ed25519" : alg;

const sha256 = async x => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof x === "string" ? enc.encode(x) : x));
const KEYGEN = { ed25519: { name: "Ed25519" }, p256: { name: "ECDSA", namedCurve: "P-256" } };
const SIGN = { ed25519: { name: "Ed25519" }, p256: { name: "ECDSA", hash: "SHA-256" } };
const KEYLEN = { ed25519: 32, p256: 65, "slh-dsa-sha2-128f": 32, "slh-dsa-sha2-192s": 48, "slh-dsa-sha2-256s": 64 };
const V4_ALG_TO_BYTE = { ed25519: 0x01, p256: 0x02, "slh-dsa-sha2-128f": 0x11, "slh-dsa-sha2-192s": 0x12, "slh-dsa-sha2-256s": 0x13 };
const V4_BYTE_TO_ALG = { 0x01: "ed25519", 0x02: "p256", 0x11: "slh-dsa-sha2-128f", 0x12: "slh-dsa-sha2-192s", 0x13: "slh-dsa-sha2-256s" };
const V4_PQ_OWNER_BYTE_TO_ALG = { 0x11: "slh-dsa-sha2-128f", 0x12: "slh-dsa-sha2-192s", 0x13: "slh-dsa-sha2-256s" };

async function newDeviceKey() { // stateless PQ SLH-DSA-SHA2-128f by default; legacy WebCrypto fallback when PREFER_SLHDSA=false
  if (PREFER_SLHDSA) {
    const { pk, sk } = slhKeygen("slh-dsa-sha2-128f");
    return { alg: "slh-dsa-sha2-128f", key: b64(pk), sk };
  }
  for (const alg of PREFER_ED25519 ? ["ed25519", "p256"] : ["p256"]) {
    try {
      const k = await crypto.subtle.generateKey(KEYGEN[alg], false, ["sign", "verify"]);
      return { alg, key: b64(new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey))), priv: k.privateKey };
    } catch {}
  }
  throw new Error("This browser can't make a device key.");
}
const sign = async (dev, msg) => {
  if (isSLHDSAAlg(dev.alg)) {
    const sk = dev.sk instanceof Uint8Array ? dev.sk : unb64(dev.sk);
    return b64(slhSign(dev.alg, sk, msg, SLH_ID_CTX));
  }
  return b64(new Uint8Array(await crypto.subtle.sign(SIGN[dev.alg], dev.priv, enc.encode(msg))));
};
async function verifyOwner(key, sig, msg, alg = "ed25519") {
  try {
    const a = normalizeOwnerAlg(alg);
    const raw = unb64(key), s = unb64(sig);
    if (isSLHDSAAlg(a)) return slhVerify(a, raw, s, msg, SLH_ID_CTX);
    if (a !== "ed25519" || raw.length !== 32 || s.length !== 64) return false;
    const k = await crypto.subtle.importKey("raw", raw, KEYGEN.ed25519, false, ["verify"]);
    return await crypto.subtle.verify(SIGN.ed25519, k, s, enc.encode(msg));
  } catch { return false; }
}
const accountID = async (alg, key) => hex((await sha256(alg + "\n" + key)).slice(0, 16));
const shortID = id => String(id || "").slice(0, 16);

// ---------------------------------------------------------------- the URL fragment
// Invites arrive after '#' and are wiped before the first await:
//   - v3 guest invite (0x01 in person, 0x02 copied link; 65 bytes)
//   - v4 post-quantum guest invite / re-seed (0x11 qr, 0x12 link, 0x13 reseed; 81 bytes, 32 B secret S)
//   - v4 32-byte add-device vouch QR (0x14; 2 + 32 + keyLen + 1 + labelLen bytes)
//   - v4 Mode 2C (0x15, 81 bytes, distinct from Mode 1)
//   - passkey enrollment (0x03; 56 bytes)
// The fragment is never sent to a server; parsing here only checks lengths and tags.
const QR_CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
let fragmentInvite = null;
function parseFragmentInvite(hash) {
  const s = String(hash || "").replace(/^#/, "");
  if (!s) return null;
  const raw = unb64u(s);
  if (raw.length === 65 && (raw[0] === 1 || raw[0] === 2)) {
    return { v: 3, type: raw[0] === 1 ? "qr" : "link", tag: raw[0], projectID: hex(raw.slice(1, 17)),
      secret: b64(raw.slice(17, 33)), ownerAlg: "ed25519", ownerKey: b64(raw.slice(33, 65)) };
  }
  if (raw.length === 81 && (raw[0] === 0x11 || raw[0] === 0x12 || raw[0] === 0x13)) {
    const type = raw[0] === 0x11 ? "qr" : raw[0] === 0x12 ? "link" : "reseed";
    return { v: 4, type, tag: raw[0], projectID: hex(raw.slice(1, 17)),
      secret: b64(raw.slice(17, 49)), ownerAlg: "ed25519", ownerKey: b64(raw.slice(49, 81)) };
  }
  if ((raw.length === 82 || raw.length === 98 || raw.length === 114) && (raw[0] === 0x11 || raw[0] === 0x12 || raw[0] === 0x13)) {
    const ownerAlg = V4_PQ_OWNER_BYTE_TO_ALG[raw[49]];
    if (!ownerAlg || 50 + KEYLEN[ownerAlg] !== raw.length) throw new Error("this invite link is damaged");
    const type = raw[0] === 0x11 ? "qr" : raw[0] === 0x12 ? "link" : "reseed";
    return { v: 4, type, tag: raw[0], projectID: hex(raw.slice(1, 17)),
      secret: b64(raw.slice(17, 49)), ownerAlg, ownerKey: b64(raw.slice(50)) };
  }
  // Mode 2 Profile 2C invite (tag 0x15, 81 B): strictly disjoint from Mode 1 0x11/0x12/0x13 (DS-6).
  if (raw.length === 81 && raw[0] === 0x15) {
    const inviteUUID = raw.slice(17, 33), ownerUUID = raw.slice(33, 49), sAuth = raw.slice(49, 81);
    const nonZero = a => a.some(b => b !== 0);
    if (!nonZero(inviteUUID) || !nonZero(ownerUUID) || !nonZero(sAuth))
      throw new Error("this Mode 2 invite link is damaged");
    const invite = { v: 4, type: "mode2-sauth", tag: 0x15, pqMode: "kem", authMode: "sauth",
      projectID: hex(raw.slice(1, 17)), inviteUUID: hex(inviteUUID), ownerUUID: hex(ownerUUID), sAuth: b64(sAuth) };
    zeroBytes(raw); zeroBytes(sAuth);
    return invite;
  }
  if (raw.length >= 2 + 32 + 32 + 1 && raw[0] === 0x14) {
    return { v: 4, type: "vouch", tag: 0x14, raw: s };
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
function checkedOwnerAlg(alg, key) {
  const a = normalizeOwnerAlg(alg);
  if ((a !== "ed25519" && !isSLHDSAAlg(a)) || unb64(key).length !== KEYLEN[a])
    throw new Error("invalid owner algorithm or key");
  return a;
}
async function safetyCode(ownerKey, alg, key, ownerAlg) {
  const a = checkedOwnerAlg(ownerAlg, ownerKey);
  const d = await sha256(a === "ed25519" ? join("bashboard-safety-v3", ownerKey, alg, key)
    : join("bashboard-safety-v4", a, ownerKey, alg, key));
  return (BigInt("0x" + hex(d.slice(0, 8))) % 1000000000000n).toString().padStart(12, "0");
}
async function ownerFingerprint(key, ownerAlg) {
  const a = checkedOwnerAlg(ownerAlg, key), raw = unb64(key);
  const input = a === "ed25519" ? raw : concat(enc.encode(a + "\n"), raw);
  return group(hex((await sha256(input)).slice(0, 16)), 4);
}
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
  const ownerAlg = normalizeOwnerAlg(seal.ownerAlg);
  if (ownerAlg !== "ed25519") plain.owner_alg = ownerAlg;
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
    const ownerAlg = normalizeOwnerAlg(s.owner_alg);
    if ((ownerAlg !== "ed25519" && !isSLHDSAAlg(ownerAlg)) || typeof s.owner_key !== "string" || unb64(s.owner_key).length !== KEYLEN[ownerAlg] || await accountID(ownerAlg, s.owner_key) !== ownerID) return null;
    if (typeof s.owner_name !== "string" || !s.owner_name || typeof s.project_name !== "string" || !s.project_name) return null;
    if (typeof s.nonce !== "string" || unb64(s.nonce).length !== 16) return null;
    if (!["code", "qr", "vouch"].includes(s.via)) return null;
    if (s.via !== "vouch" && s.vouch_from) return null;
    return { ...s, owner_alg: ownerAlg, guest_id: guestID };
  } catch { return null; }
}

// ---------------------------------------------------------------- Unified FSR-v4 Mode 1 (WebCrypto, zero deps)
// Matches link/proto/v4.go, link/proto/v4_qr.go, and link/proto/testdata/unified-fsr-v4-kat.json byte-for-byte.
const V4_VERSION = 4, V4_WIRE_VERSION = 0x04, V4_FLAG_DATA = 0x00, V4_SECRET_BYTES = 32;
const V4_HEADER_BYTES = 14, V4_TAG_BYTES = 16, V4_FRAME_OVERHEAD = 30, V4_MAX_CHANNEL_ID = 256;
const V4_KEY_GEN_LIMIT = 1 << 23, V4_SEQ_LIMIT = 4294967296;
const V4_DIR_O2G = 0x01, V4_DIR_G2O = 0x02;
const V4_PQ_MODE_PSK = "psk", V4_PQ_SUITE_PSK_V1 = "psk-v1";
const V4_PQ_MODE_KEM = "kem", V4_PQ_SUITE_FHQC5_AES_V1 = "fhqc5-aes-v1", V4_PQ_SUITE_FHQC5_SHAKE_V1 = "fhqc5-shake-v1";
const V4_AUTH_MODE_SAS = "sas", V4_AUTH_MODE_SLHDSA = "slhdsa", V4_AUTH_MODE_SAUTH = "sauth";
const V4_REKEY_INTERVAL_MS = 15 * 60 * 1000, V4_REKEY_BYTES = 10 * 1024 * 1024, V4_REKEY_FRAMES = 10000;

function zeroBytes(b) { if (b && typeof b.fill === "function") b.fill(0); }
function ctEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0;
}
function be16(n) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n, false); return b; }
function be24(n) { return new Uint8Array([(n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]); }
function be32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; }
function be64(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), false); return b; }
function lp16(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > V4_MAX_CHANNEL_ID)
    throw new Error("length-prefixed field length out of range");
  return concat(be16(bytes.length), bytes);
}
async function hmacSha256(keyBytes, dataBytes) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, dataBytes));
}
async function hkdfExtract(saltBytes, ikmBytes) { return hmacSha256(saltBytes, ikmBytes); }
async function hkdfExpand32(prkBytes, infoBytes) { return hmacSha256(prkBytes, concat(infoBytes, Uint8Array.of(0x01))); }
async function hkdfSha256(ikmBytes, saltBytes, infoBytes, len = 32) {
  const k = await crypto.subtle.importKey("raw", ikmBytes, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: infoBytes }, k, len * 8));
}
function v4ValidateCipherSuite(pqMode, pqSuite) {
  if (pqMode === V4_PQ_MODE_PSK) return pqSuite === V4_PQ_SUITE_PSK_V1;
  if (pqMode === V4_PQ_MODE_KEM) return pqSuite === V4_PQ_SUITE_FHQC5_AES_V1 || pqSuite === V4_PQ_SUITE_FHQC5_SHAKE_V1;
  return false;
}
function v4ValidateHello(v, pqMode, pqSuite, authMode) {
  if (v !== V4_VERSION) return false;
  if (pqMode === V4_PQ_MODE_PSK) return pqSuite === V4_PQ_SUITE_PSK_V1 && (!authMode || authMode === "");
  if (pqMode === V4_PQ_MODE_KEM) {
    return (pqSuite === V4_PQ_SUITE_FHQC5_AES_V1 || pqSuite === V4_PQ_SUITE_FHQC5_SHAKE_V1) &&
      (authMode === V4_AUTH_MODE_SAS || authMode === V4_AUTH_MODE_SLHDSA || authMode === V4_AUTH_MODE_SAUTH);
  }
  return false;
}
function validV4Control(f) {
  if (f.t !== "hello" && f.pending_epoch !== undefined) return false;
  if (f.t !== "ratchet_prepare")
    return f.kind === undefined && (f.reseed === undefined || (f.t === "hello" && typeof f.reseed === "boolean"));
  if (f.reseed === true) return f.kind === undefined || f.kind === "qr_reseed" || f.kind === "kem_rekey";
  return (f.reseed === undefined || f.reseed === false) && (f.kind === undefined || f.kind === "symmetric");
}
function v4CheckTranscriptField(name, val, allowSpace) {
  const s = String(val ?? ""), min = allowSpace ? 0x20 : 0x21;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < min || c > 0x7e) throw new Error(`v4 transcript field ${name} contains disallowed byte`);
  }
}
function v4ChannelID(ownerID, deviceID) {
  if (typeof ownerID !== "string" || typeof deviceID !== "string" || /[\r\n]/.test(ownerID + deviceID))
    throw new Error("invalid channel identifier");
  if (!ownerID || !deviceID) throw new Error("owner_id and device_id must be non-empty");
  const cid = ownerID + "\n" + deviceID;
  const n = enc.encode(cid).length;
  if (n < 1 || n > V4_MAX_CHANNEL_ID) throw new Error("channel_id length out of range");
  return cid;
}
async function v4InviteID(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== V4_SECRET_BYTES) throw new Error("v4 secret must be 32 bytes");
  return hex((await sha256(concat(enc.encode("bashboard-guest-qr-id-v4\n"), secretBytes))).slice(0, 16));
}
async function v4DeriveClaimKey(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== V4_SECRET_BYTES) throw new Error("v4 secret must be 32 bytes");
  return hkdfSha256(secretBytes, enc.encode("bashboard-guest-qr-v4"), enc.encode("claim"), 32);
}
async function v4DeriveInviteSealKey(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== V4_SECRET_BYTES) throw new Error("v4 secret must be 32 bytes");
  return hkdfSha256(secretBytes, enc.encode("bashboard-invite-seal-v4"), enc.encode("seal"), 32);
}
async function v4DeriveCK0(secretBytes, channelID) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== V4_SECRET_BYTES) throw new Error("v4 secret must be 32 bytes");
  return hkdfSha256(secretBytes, enc.encode("bashboard-psk-root-v4"), lp16(enc.encode(channelID)), 32);
}
async function v4TranscriptHash(channelID, projectID, ownerFP, guestFP, ownerNonce, guestNonce, pqMode, pqSuite, epoch) {
  // BB-8: reject CR/LF/control/non-ASCII in newline-delimited fields while allowing '\n' in lp(channelID) and ' ' in FPs.
  v4CheckTranscriptField("project_id", projectID, false);
  v4CheckTranscriptField("owner_fp", ownerFP, true);
  v4CheckTranscriptField("guest_fp", guestFP, true);
  v4CheckTranscriptField("owner_nonce", ownerNonce, false);
  v4CheckTranscriptField("guest_nonce", guestNonce, false);
  v4CheckTranscriptField("pq_mode", pqMode, false);
  v4CheckTranscriptField("pq_suite", pqSuite, false);
  return sha256(concat(
    enc.encode("bashboard-v4-transcript\n"),
    lp16(enc.encode(channelID)), enc.encode("\n"),
    enc.encode(projectID), enc.encode("\n"),
    enc.encode(ownerFP), enc.encode("\n"),
    enc.encode(guestFP), enc.encode("\n"),
    enc.encode(ownerNonce), enc.encode("\n"),
    enc.encode(guestNonce), enc.encode("\n"),
    enc.encode(pqMode), enc.encode("\n"),
    enc.encode(pqSuite), enc.encode("\n"),
    be64(epoch),
  ));
}
async function v4DeriveTrafficKey(tk, dirByte, keyGen) {
  const prefix = dirByte === V4_DIR_O2G ? "bashboard-v4-o2g-key" : dirByte === V4_DIR_G2O ? "bashboard-v4-g2o-key" : null;
  if (!prefix) throw new Error("invalid v4 direction byte");
  return hkdfExpand32(tk, concat(enc.encode(prefix), be32(keyGen)));
}
async function v4DeriveChannelRoots(ck, transcriptHash) {
  const prk = await hkdfExtract(transcriptHash, ck);
  const tkO2G = await hkdfExpand32(prk, enc.encode("bashboard-v4-o2g-root"));
  const tkG2O = await hkdfExpand32(prk, enc.encode("bashboard-v4-g2o-root"));
  const kO2G = await v4DeriveTrafficKey(tkO2G, V4_DIR_O2G, 0);
  const kG2O = await v4DeriveTrafficKey(tkG2O, V4_DIR_G2O, 0);
  return { prk, tkO2G, tkG2O, kO2G, kG2O };
}
async function v4DeriveRekey(tk, dirByte, transcriptHash, nextKeyGen) {
  const dirStr = dirByte === V4_DIR_O2G ? "o2g" : dirByte === V4_DIR_G2O ? "g2o" : null;
  if (!dirStr) throw new Error("invalid v4 direction byte");
  return hkdfSha256(tk, enc.encode("bashboard-v4-rekey"), concat(enc.encode(dirStr), transcriptHash, be32(nextKeyGen)), 32);
}
async function v4DeriveNextEpochCK(ck, channelID, nextEpoch) {
  return hkdfSha256(ck, enc.encode("bashboard-v4-epoch"), concat(lp16(enc.encode(channelID)), be64(nextEpoch)), 32);
}
async function v4DeriveReseedCK(ck, sNew, channelID, nextEpoch) {
  if (!(sNew instanceof Uint8Array) || sNew.length !== V4_SECRET_BYTES) throw new Error("reseed secret must be 32 bytes");
  const ikm = concat(ck, sNew);
  try { return await hkdfSha256(ikm, enc.encode("bashboard-v4-reseed"), concat(lp16(enc.encode(channelID)), be64(nextEpoch)), 32); }
  finally { zeroBytes(ikm); }
}
async function v4DeriveConfirmKey(nextCK, channelID, nextEpoch) {
  return hkdfExpand32(nextCK, concat(enc.encode("bashboard-v4-confirm"), lp16(enc.encode(channelID)), be64(nextEpoch)));
}
async function v4ComputeRatchetProofP(kConf, transcriptHash, nextEpoch) {
  return hmacSha256(kConf, concat(enc.encode("ACK"), transcriptHash, be64(nextEpoch)));
}
async function v4ComputeRatchetProofO(kConf, transcriptHash, nextEpoch, proofP) {
  return hmacSha256(kConf, concat(enc.encode("COMMIT"), transcriptHash, be64(nextEpoch), proofP));
}
async function v4DeriveEpochMix(tk, nextCK, dirByte, transcriptHash, nextEpoch, nextKeyGen) {
  const dirStr = dirByte === V4_DIR_O2G ? "o2g" : dirByte === V4_DIR_G2O ? "g2o" : null;
  if (!dirStr) throw new Error("invalid v4 direction byte");
  const ikm = concat(tk, nextCK);
  try {
    return await hkdfSha256(ikm, enc.encode("bashboard-v4-epoch-mix"),
      concat(enc.encode(dirStr), transcriptHash, be64(nextEpoch), be32(nextKeyGen)), 32);
  } finally { zeroBytes(ikm); }
}
function v4Nonce(dirByte, keyGen, seqNo) {
  if (dirByte !== V4_DIR_O2G && dirByte !== V4_DIR_G2O) throw new Error("invalid v4 direction byte");
  if (!Number.isSafeInteger(keyGen) || keyGen < 0 || keyGen >= V4_KEY_GEN_LIMIT) throw new Error("v4 key_gen limit reached");
  if (!Number.isSafeInteger(seqNo) || seqNo < 0 || seqNo >= V4_SEQ_LIMIT) throw new Error("v4 seq_no limit reached");
  return concat(Uint8Array.of(dirByte), be24(keyGen), be64(seqNo));
}
function v4FrameAAD(version, flags, dirByte, epoch, keyGen, seqNo, channelID, transcriptHash) {
  if (dirByte !== V4_DIR_O2G && dirByte !== V4_DIR_G2O) throw new Error("invalid v4 direction byte");
  if (keyGen < 0 || keyGen >= V4_KEY_GEN_LIMIT || seqNo < 0 || seqNo >= V4_SEQ_LIMIT) throw new Error("v4 counter limit reached");
  return concat(
    enc.encode("FSR-V4/data"),
    Uint8Array.of(version, flags, dirByte),
    be64(epoch),
    be24(keyGen),
    be64(seqNo),
    lp16(enc.encode(channelID)),
    transcriptHash,
  );
}
function v4ParseHeader(wire) {
  if (!(wire instanceof Uint8Array) || wire.length < V4_FRAME_OVERHEAD) return null;
  const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  const seqNoBig = dv.getBigUint64(6, false);
  return { version: wire[0], flags: wire[1], keyGen: dv.getUint32(2, false), seqNo: Number(seqNoBig), seqNoBig };
}

class V4DirCipher {
  constructor(dir, channelID, transcriptHash, epoch, tk, keyBytes, cryptoKey, keyGen, now) {
    Object.assign(this, { dir, channelID, transcriptHash, epoch, tk, keyBytes, cryptoKey, keyGen,
      seqNo: 0, poisoned: false, bytesInGen: 0, framesInGen: 0, genStarted: now });
  }
  static async create(dir, channelID, transcriptHash, epoch, tk, keyGen, now = Date.now()) {
    if (keyGen < 0 || keyGen >= V4_KEY_GEN_LIMIT) throw new Error("v4 key_gen limit reached");
    const tkCopy = new Uint8Array(tk);
    const keyBytes = await v4DeriveTrafficKey(tkCopy, dir, keyGen);
    try {
      const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);
      return new V4DirCipher(dir, channelID, new Uint8Array(transcriptHash), epoch, tkCopy, keyBytes, cryptoKey, keyGen, now);
    } catch (e) {
      zeroBytes(tkCopy); zeroBytes(keyBytes); throw e;
    }
  }
  poison() {
    this.wipe();
    if (this.sibling) this.sibling.wipe();
  }
  wipe() {
    this.poisoned = true;
    this.cryptoKey = null;
    zeroBytes(this.tk);
    zeroBytes(this.keyBytes);
  }
  needsRekey(now = Date.now(), maxIntervalMs = V4_REKEY_INTERVAL_MS, maxBytes = V4_REKEY_BYTES, maxFrames = V4_REKEY_FRAMES) {
    if (this.poisoned) return false;
    if (maxBytes > 0 && this.bytesInGen >= maxBytes) return true;
    if (maxFrames > 0 && this.framesInGen >= maxFrames) return true;
    if (maxIntervalMs > 0 && this.framesInGen > 0 && now - this.genStarted >= maxIntervalMs) return true;
    return false;
  }
  // CRITICAL (Finding F2): check counter limits and increment seqNo strictly BEFORE crypto.subtle.encrypt.
  async seal(flags, plaintextBytes) {
    if (this.poisoned || !this.cryptoKey) throw new Error("v4 channel poisoned");
    if (this.keyGen >= V4_KEY_GEN_LIMIT || this.seqNo >= V4_SEQ_LIMIT) {
      this.poison();
      throw new Error("v4 counter limit reached");
    }
    const useGen = this.keyGen, useSeq = this.seqNo, useEpoch = this.epoch;
    this.seqNo++; // STRICTLY BEFORE encrypt (Finding F2)
    let nonce, aad, ct;
    try {
      nonce = v4Nonce(this.dir, useGen, useSeq);
      aad = v4FrameAAD(V4_WIRE_VERSION, flags, this.dir, useEpoch, useGen, useSeq, this.channelID, this.transcriptHash);
      ct = new Uint8Array(await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, this.cryptoKey, plaintextBytes));
    } catch (e) {
      this.poison();
      throw e;
    }
    if (this.poisoned) throw new Error("v4 channel poisoned");
    const header = concat(Uint8Array.of(V4_WIRE_VERSION, flags), be32(useGen), be64(useSeq));
    this.bytesInGen += plaintextBytes.length;
    this.framesInGen++;
    return concat(header, ct);
  }
  async open(wire) {
    if (this.poisoned || !this.cryptoKey) throw new Error("v4 channel poisoned");
    const hdr = v4ParseHeader(wire);
    if (!hdr || hdr.version !== V4_WIRE_VERSION || hdr.keyGen !== this.keyGen || hdr.seqNoBig !== BigInt(this.seqNo) ||
        hdr.keyGen >= V4_KEY_GEN_LIMIT || hdr.seqNoBig >= BigInt(V4_SEQ_LIMIT)) {
      this.poison();
      throw new Error("v4 frame malformed or out of order");
    }
    let pt;
    try {
      const nonce = v4Nonce(this.dir, hdr.keyGen, hdr.seqNo);
      const aad = v4FrameAAD(hdr.version, hdr.flags, this.dir, this.epoch, hdr.keyGen, hdr.seqNo, this.channelID, this.transcriptHash);
      pt = new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, this.cryptoKey, wire.subarray(V4_HEADER_BYTES)));
    } catch (e) {
      this.poison();
      throw new Error("v4 frame authentication failed");
    }
    if (this.poisoned) { zeroBytes(pt); throw new Error("v4 channel poisoned"); }
    this.seqNo++;
    this.bytesInGen += pt.length;
    this.framesInGen++;
    return { flags: hdr.flags, plaintext: pt };
  }
  async rekey(now = Date.now()) {
    if (this.poisoned) throw new Error("v4 channel poisoned");
    const nextGen = this.keyGen + 1;
    if (nextGen >= V4_KEY_GEN_LIMIT) { this.poison(); throw new Error("v4 key_gen limit reached"); }
    let nextTK = null, nextK = null;
    try {
      nextTK = await v4DeriveRekey(this.tk, this.dir, this.transcriptHash, nextGen);
      nextK = await v4DeriveTrafficKey(nextTK, this.dir, nextGen);
      const nextCK = await crypto.subtle.importKey("raw", nextK, "AES-GCM", false, ["encrypt", "decrypt"]);
      if (this.poisoned) throw new Error("v4 channel poisoned");
      zeroBytes(this.tk); zeroBytes(this.keyBytes);
      this.tk = nextTK; this.keyBytes = nextK; this.cryptoKey = nextCK;
      this.keyGen = nextGen; this.seqNo = 0; this.bytesInGen = 0; this.framesInGen = 0; this.genStarted = now;
      return nextGen;
    } catch (e) {
      zeroBytes(nextTK); zeroBytes(nextK); this.poison(); throw e;
    }
  }
  async mixEpoch(nextEpoch, nextCK, now = Date.now()) {
    if (this.poisoned) throw new Error("v4 channel poisoned");
    if (nextEpoch !== this.epoch + 1) { this.poison(); throw new Error("v4 epoch mismatch"); }
    const nextGen = this.keyGen + 1;
    if (nextGen >= V4_KEY_GEN_LIMIT) { this.poison(); throw new Error("v4 key_gen limit reached"); }
    let nextTK = null, nextK = null;
    try {
      nextTK = await v4DeriveEpochMix(this.tk, nextCK, this.dir, this.transcriptHash, nextEpoch, nextGen);
      nextK = await v4DeriveTrafficKey(nextTK, this.dir, nextGen);
      const nextKey = await crypto.subtle.importKey("raw", nextK, "AES-GCM", false, ["encrypt", "decrypt"]);
      if (this.poisoned) throw new Error("v4 channel poisoned");
      zeroBytes(this.tk); zeroBytes(this.keyBytes);
      this.tk = nextTK; this.keyBytes = nextK; this.cryptoKey = nextKey;
      this.epoch = nextEpoch; this.keyGen = nextGen; this.seqNo = 0; this.bytesInGen = 0; this.framesInGen = 0; this.genStarted = now;
      return nextGen;
    } catch (e) {
      zeroBytes(nextTK); zeroBytes(nextK); this.poison(); throw e;
    }
  }
  // Seam 3 / Finding F5 safe: creates a candidate mixed cipher WITHOUT mutating this instance.
  async cloneAndMixEpoch(nextEpoch, nextCK, now = Date.now()) {
    if (this.poisoned) throw new Error("v4 channel poisoned");
    if (nextEpoch !== this.epoch + 1) throw new Error("v4 epoch mismatch");
    const nextGen = this.keyGen + 1;
    if (nextGen >= V4_KEY_GEN_LIMIT) throw new Error("v4 key_gen limit reached");
    const nextTK = await v4DeriveEpochMix(this.tk, nextCK, this.dir, this.transcriptHash, nextEpoch, nextGen);
    try {
      return await V4DirCipher.create(this.dir, this.channelID, this.transcriptHash, nextEpoch, nextTK, nextGen, now);
    } finally {
      zeroBytes(nextTK);
    }
  }
}

class V4ChannelCipher {
  constructor(role, channelID, transcriptHash, send, recv) {
    Object.assign(this, { role, channelID, transcriptHash, send, recv });
    send.sibling = recv; recv.sibling = send;
  }
  adoptRecv(candidate) {
    if (this.recv.poisoned || candidate.poisoned) { candidate.poison(); throw new Error("v4 channel poisoned"); }
    this.recv.sibling = null;
    this.recv.poison();
    this.recv = this.send.sibling = candidate;
    candidate.sibling = this.send;
  }
  static async create(role, channelID, projectID, ownerFP, guestFP, ownerNonce, guestNonce, pqMode, pqSuite, epoch, ck, now = Date.now()) {
    if (role !== "owner" && role !== "guest") throw new Error("invalid v4 role");
    if (!v4ValidateCipherSuite(pqMode, pqSuite)) throw new Error("unsupported pq_mode or pq_suite");
    const th = await v4TranscriptHash(channelID, projectID, ownerFP, guestFP, ownerNonce, guestNonce, pqMode, pqSuite, epoch);
    const roots = await v4DeriveChannelRoots(ck, th);
    try {
      const isOwner = role === "owner";
      const sendDir = isOwner ? V4_DIR_O2G : V4_DIR_G2O, recvDir = isOwner ? V4_DIR_G2O : V4_DIR_O2G;
      const sendTK = isOwner ? roots.tkO2G : roots.tkG2O, recvTK = isOwner ? roots.tkG2O : roots.tkO2G;
      const sc = await V4DirCipher.create(sendDir, channelID, th, epoch, sendTK, 0, now);
      let rc;
      try { rc = await V4DirCipher.create(recvDir, channelID, th, epoch, recvTK, 0, now); }
      catch (e) { sc.poison(); throw e; }
      return new V4ChannelCipher(role, channelID, th, sc, rc);
    } finally {
      zeroBytes(roots.prk); zeroBytes(roots.tkO2G); zeroBytes(roots.tkG2O); zeroBytes(roots.kO2G); zeroBytes(roots.kG2O);
    }
  }
  poison() {
    if (this.send) this.send.poison();
    if (this.recv) this.recv.poison();
  }
}

// ---------------------------------------------------------------- Unified FSR-v4 Mode 2 (Optional Lazy pq-kem.wasm, ABI v3)
// Mode 1 NEVER calls into this section and NEVER fetches, compiles, or instantiates pq-kem.wasm.
// Mode 2 (pq_mode === "kem") lazily fetches pq-kem.wasm, verifies its pinned SHA-256 BEFORE
// WebAssembly.compile, checks 0 imports and abi_version() === 3, instantiates a fresh
// single-use WebAssembly.Instance per handshake (GD-2), and unconditionally calls kem_wipe().
const MODE2_WASM_URL = "pq-kem.wasm";
// Pinned SHA-256 of Gandalf ba5f88d dual-suite pq-kem.wasm (FrodoKEM-1344-AES/SHAKE + HQC-5, ABI v3).
const MODE2_WASM_SHA256 = "1559dcae872bbd5e5c4ea45a4755576cba61fc1b2bd11a3e35ea28c09ab09dd0";
const MODE2_WASM_ABI_VERSION = 3;
const MODE2_CHUNK_BYTES = 16384;
const MODE2_MAX_BOOTSTRAP_BYTES = 131072; // 128 KiB
const MODE2_SAS_TIMEOUT_MS = 120000;      // DS-4: <= 120 s
const MODE2_SUITE_IDS = Object.freeze({ [V4_PQ_SUITE_FHQC5_AES_V1]: 0x03, [V4_PQ_SUITE_FHQC5_SHAKE_V1]: 0x04 });
const MODE2_AUTH_IDS = Object.freeze({ [V4_AUTH_MODE_SAS]: 0x01, [V4_AUTH_MODE_SLHDSA]: 0x02, [V4_AUTH_MODE_SAUTH]: 0x03 });
const MODE2_FRODO1344_EK = 21520, MODE2_HQC5_EK = 7237, MODE2_FRODO1344_CT = 21696, MODE2_HQC5_CT = 14421;
const MODE2_TOTAL_EK = MODE2_FRODO1344_EK + MODE2_HQC5_EK;   // 28,757 B
const MODE2_TOTAL_CT = MODE2_FRODO1344_CT + MODE2_HQC5_CT;   // 36,117 B
const MODE2_MSG1_LEN = 3 + 32 + MODE2_TOTAL_EK;              // 28,792 B (ver=0x01 || suite_id || auth_mode || init_token || ek1 || ek2)
const MODE2_MSG2_BASE_LEN = 32 + MODE2_TOTAL_CT + 32;        // 36,181 B
const MODE2_TAG_SAUTH_INVITE = 0x15;
const MODE2_SAUTH_INVITE_BYTES = 1 + 16 + 16 + 16 + 32;      // 81 B

function mode2IsAllZero(b) {
  if (!(b instanceof Uint8Array) || b.length === 0) return true;
  let acc = 0; for (let i = 0; i < b.length; i++) acc |= b[i]; return acc === 0;
}
function mode2CheckUUIDBytes(u, label = "uuid") {
  if (!(u instanceof Uint8Array) || u.length !== 16 || mode2IsAllZero(u))
    throw new Error(`mode2 invalid 128-bit ${label}`);
}
function mode2ParseUUIDHex(s, label = "uuid") {
  if (typeof s !== "string" || !/^[0-9a-f]{32}$/.test(s)) throw new Error(`mode2 invalid ${label} hex`);
  const out = hexBytes(s);
  if (mode2IsAllZero(out)) throw new Error(`mode2 all-zero ${label}`);
  return out;
}
function mode2NewUUID() {
  for (let i = 0; i < 4; i++) {
    const u = crypto.getRandomValues(new Uint8Array(16));
    if (!mode2IsAllZero(u)) return u;
  }
  throw new Error("mode2 CSPRNG returned all-zero UUID");
}
// DS-6: Mode 2 Profile 2C invite (tag 0x15) — strictly disjoint from Mode 1 tags 0x11/0x12/0x13.
function isMode2SAuthInvitePayload(payload) {
  try {
    const s = String(payload || "").trim().replace(/^[^#]*#/, "");
    const raw = unb64u(s);
    return raw.length === MODE2_SAUTH_INVITE_BYTES && raw[0] === MODE2_TAG_SAUTH_INVITE;
  } catch { return false; }
}
function packMode2SAuthInvite({ projectID, inviteUUID, ownerUUID, sAuth }) {
  const proj = hexBytes(projectID);
  const inv = inviteUUID instanceof Uint8Array ? inviteUUID : mode2ParseUUIDHex(inviteUUID, "invite_uuid");
  const own = ownerUUID instanceof Uint8Array ? ownerUUID : mode2ParseUUIDHex(ownerUUID, "owner_uuid");
  mode2CheckUUIDBytes(inv, "invite_uuid");
  mode2CheckUUIDBytes(own, "owner_uuid");
  if (!(sAuth instanceof Uint8Array) || sAuth.length !== 32 || mode2IsAllZero(sAuth))
    throw new Error("mode2 2C S_auth must be non-zero 32 bytes");
  const raw = concat(Uint8Array.of(MODE2_TAG_SAUTH_INVITE), proj, inv, own, sAuth);
  try { return b64u(raw); } finally { zeroBytes(raw); }
}
function parseMode2SAuthInvite(payload) {
  const s = String(payload || "").trim().replace(/^[^#]*#/, "");
  const raw = unb64u(s);
  try {
    if (raw.length !== MODE2_SAUTH_INVITE_BYTES || raw[0] !== MODE2_TAG_SAUTH_INVITE)
      throw new Error("not a Mode 2 Profile 2C invite (tag 0x15)");
    const projectID = hex(raw.slice(1, 17));
    const inviteUUID = raw.slice(17, 33);
    const ownerUUID = raw.slice(33, 49);
    const sAuth = raw.slice(49, 81);
    mode2CheckUUIDBytes(inviteUUID, "invite_uuid");
    mode2CheckUUIDBytes(ownerUUID, "owner_uuid");
    if (mode2IsAllZero(sAuth)) throw new Error("mode2 2C S_auth must be non-zero");
    return { tag: MODE2_TAG_SAUTH_INVITE, projectID, inviteUUID, ownerUUID, sAuth };
  } finally { zeroBytes(raw); }
}
// DS-5: Local-record Mode 2 channel_id (107 ASCII bytes, matches Go BuildMode2ChannelID).
function mode2BuildChannelID(ownerUUID, peerUUID, slotOrInviteUUID) {
  const o = ownerUUID instanceof Uint8Array ? (mode2CheckUUIDBytes(ownerUUID, "owner_uuid"), hex(ownerUUID)) : hex(mode2ParseUUIDHex(ownerUUID, "owner_uuid"));
  const p = peerUUID instanceof Uint8Array ? (mode2CheckUUIDBytes(peerUUID, "peer_uuid"), hex(peerUUID)) : hex(mode2ParseUUIDHex(peerUUID, "peer_uuid"));
  const sl = slotOrInviteUUID instanceof Uint8Array ? (mode2CheckUUIDBytes(slotOrInviteUUID, "slot_uuid"), hex(slotOrInviteUUID)) : hex(mode2ParseUUIDHex(slotOrInviteUUID, "slot_uuid"));
  if (o === p) throw new Error("mode2 self-reflection rejected (uuid_I == uuid_R)");
  return `bb-m2-v1:${o}:${p}:${sl}`;
}
// DS-5 + DS-9(a): Role-ordered Profile 2A auth_ctx binding (uuid_I, uuid_R) + optional pinned pubkeys.
function mode2BuildAuthCtx2A(peerUUID, ownerUUID, extraPinnedPubKeys = []) {
  const p = peerUUID instanceof Uint8Array ? peerUUID : mode2ParseUUIDHex(peerUUID, "peer_uuid");
  const o = ownerUUID instanceof Uint8Array ? ownerUUID : mode2ParseUUIDHex(ownerUUID, "owner_uuid");
  mode2CheckUUIDBytes(p, "peer_uuid");
  mode2CheckUUIDBytes(o, "owner_uuid");
  if (ctEqual(p, o)) throw new Error("mode2 self-reflection rejected (uuid_I == uuid_R)");
  const parts = [enc.encode("bb-m2-2a-v1"), p, o];
  let total = 11 + 32;
  for (const pk of extraPinnedPubKeys) {
    if (!(pk instanceof Uint8Array) || pk.length === 0 || pk.length > 0xffff) throw new Error("invalid pinned pubkey");
    parts.push(be16(pk.length), pk);
    total += 2 + pk.length;
  }
  if (total > 65535) throw new Error("mode2 auth_ctx exceeds 65535 bytes");
  return concat(...parts);
}
// DS-2(a): Paired/2B fresh HMAC-SHA-256 gate token (matches Go DeriveMode2GateKey & ComputeMode2GateToken).
async function mode2DeriveGateKey(secret, ownerUUID, peerUUID) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32 || mode2IsAllZero(secret))
    throw new Error("mode2 gate secret must be non-zero 32 bytes");
  const o = ownerUUID instanceof Uint8Array ? ownerUUID : mode2ParseUUIDHex(ownerUUID, "owner_uuid");
  const p = peerUUID instanceof Uint8Array ? peerUUID : mode2ParseUUIDHex(peerUUID, "peer_uuid");
  mode2CheckUUIDBytes(o, "owner_uuid");
  mode2CheckUUIDBytes(p, "peer_uuid");
  return hkdfSha256(secret, enc.encode("bb-m2-gate-key"), concat(o, p), 32);
}
async function mode2ComputeGateToken(kGate, role, uuidI, uuidR, unixMinute, nonce16) {
  if (role !== "initiator" && role !== "responder") throw new Error("invalid mode2 gate role");
  if (!(kGate instanceof Uint8Array) || kGate.length !== 32) throw new Error("invalid K_gate");
  if (!(nonce16 instanceof Uint8Array) || nonce16.length !== 16) throw new Error("invalid gate nonce");
  const i = uuidI instanceof Uint8Array ? uuidI : mode2ParseUUIDHex(uuidI, "uuid_I");
  const r = uuidR instanceof Uint8Array ? uuidR : mode2ParseUUIDHex(uuidR, "uuid_R");
  const msg = concat(enc.encode("bb-m2-gate-v1"), enc.encode(role), i, r, be64(unixMinute), nonce16);
  return hmacSha256(kGate, msg);
}
async function mode2BuildHelloGateToken(secret, role, ownerUUID, peerUUID, uuidI, uuidR, nowMs = Date.now(), nonce16 = null) {
  const o = ownerUUID instanceof Uint8Array ? ownerUUID : mode2ParseUUIDHex(ownerUUID, "owner_uuid");
  const p = peerUUID instanceof Uint8Array ? peerUUID : mode2ParseUUIDHex(peerUUID, "peer_uuid");
  const i = uuidI instanceof Uint8Array ? uuidI : mode2ParseUUIDHex(uuidI, "uuid_I");
  const r = uuidR instanceof Uint8Array ? uuidR : mode2ParseUUIDHex(uuidR, "uuid_R");
  if (ctEqual(i, r)) throw new Error("mode2 self-reflection rejected");
  const kGate = await mode2DeriveGateKey(secret, o, p);
  try {
    const nonce = nonce16 || crypto.getRandomValues(new Uint8Array(16));
    const minute = Math.floor(nowMs / 60000);
    const tok = await mode2ComputeGateToken(kGate, role, i, r, minute, nonce);
    return { peer_uuid: hex(i), owner_uuid: hex(r), role, minute, nonce: hex(nonce), token: hex(tok) };
  } finally { zeroBytes(kGate); }
}
// DS-8: Rotating per-epoch pair address (matches Go DeriveMode2PairAddr).
async function mode2DerivePairAddr(ck, epoch) {
  if (!(ck instanceof Uint8Array) || ck.length !== 32 || mode2IsAllZero(ck))
    throw new Error("mode2 pair addr requires non-zero 32-byte CK");
  return hkdfSha256(ck, enc.encode("bb-m2-addr"), be64(epoch), 16);
}
// Mode 2 16 KiB chunked WebRTC framing & 128 KiB pre-allocation-checked reassembler (matches Go mode2_framing.go).
function mode2EncodeWebRTCChunks(payload) {
  if (!(payload instanceof Uint8Array) || payload.length === 0) throw new Error("mode2 frame empty");
  if (payload.length > MODE2_MAX_BOOTSTRAP_BYTES) throw new Error("mode2 frame exceeds 128 KiB ceiling");
  const framed = concat(be32(payload.length), payload);
  const chunks = [];
  for (let off = 0; off < framed.length; off += MODE2_CHUNK_BYTES) {
    chunks.push(framed.slice(off, Math.min(off + MODE2_CHUNK_BYTES, framed.length)));
  }
  return chunks;
}
class Mode2BootstrapReassembler {
  constructor(maxLen = MODE2_MAX_BOOTSTRAP_BYTES) {
    this.maxLen = maxLen;
    this.header = new Uint8Array(4);
    this.headerPos = 0;
    this.declaredLen = 0;
    this.buf = null;
    this.bufPos = 0;
    this.complete = false;
    this.poisoned = false;
  }
  _poison(msg) {
    this.poisoned = true;
    if (this.buf) { zeroBytes(this.buf); this.buf = null; }
    throw new Error(msg);
  }
  pushChunk(chunk) {
    if (this.poisoned) throw new Error("mode2 reassembler poisoned");
    if (!(chunk instanceof Uint8Array) || chunk.length === 0) this._poison("mode2 chunk empty");
    if (chunk.length > MODE2_CHUNK_BYTES) this._poison("mode2 chunk exceeds 16 KiB");
    if (this.complete) this._poison("mode2 post-complete chunk rejected");
    let off = 0;
    if (this.headerPos < 4) {
      const need = Math.min(4 - this.headerPos, chunk.length);
      this.header.set(chunk.subarray(0, need), this.headerPos);
      this.headerPos += need;
      off += need;
      if (this.headerPos === 4) {
        // Unsigned uint32 check BEFORE allocating buffer (guards against 0x80000001 / oversized headers).
        const declared = new DataView(this.header.buffer, this.header.byteOffset, 4).getUint32(0, false);
        if (declared === 0) this._poison("mode2 frame empty (declared length 0)");
        if (declared > this.maxLen) this._poison(`mode2 frame exceeds max ${this.maxLen} bytes`);
        this.declaredLen = declared;
        this.buf = new Uint8Array(declared);
        this.bufPos = 0;
      }
    }
    if (off < chunk.length) {
      const rem = chunk.length - off;
      if (this.bufPos + rem > this.declaredLen) this._poison("mode2 trailing bytes beyond declared length");
      this.buf.set(chunk.subarray(off), this.bufPos);
      this.bufPos += rem;
    }
    if (this.headerPos === 4 && this.bufPos === this.declaredLen) {
      this.complete = true;
      const out = this.buf;
      this.buf = null;
      return out;
    }
    return null;
  }
  reset() {
    if (this.poisoned) throw new Error("mode2 reassembler poisoned");
    this.header.fill(0);
    this.headerPos = 0;
    this.declaredLen = 0;
    if (this.buf) { zeroBytes(this.buf); this.buf = null; }
    this.bufPos = 0;
    this.complete = false;
  }
  finish() {
    if (this.poisoned) throw new Error("mode2 reassembler poisoned");
    if (this.headerPos > 0 && !this.complete) this._poison("mode2 truncated frame");
  }
}
function mode2EncodeMsg1(suiteID, authID, initToken, ek1, ek2) {
  if (suiteID !== 0x03 && suiteID !== 0x04) throw new Error("mode2 unsupported suite id");
  if (authID !== 0x01 && authID !== 0x02 && authID !== 0x03) throw new Error("mode2 unsupported auth_mode id");
  if (!(initToken instanceof Uint8Array) || initToken.length !== 32) throw new Error("mode2 invalid init_token");
  if (!(ek1 instanceof Uint8Array) || ek1.length !== MODE2_FRODO1344_EK) throw new Error("mode2 invalid ek1 length");
  if (!(ek2 instanceof Uint8Array) || ek2.length !== MODE2_HQC5_EK) throw new Error("mode2 invalid ek2 length");
  return concat(Uint8Array.of(0x01, suiteID, authID), initToken, ek1, ek2);
}
function mode2DecodeMsg2(suiteID, raw) {
  if (suiteID !== 0x03 && suiteID !== 0x04) throw new Error("mode2 unsupported suite id");
  if (!(raw instanceof Uint8Array) || raw.length !== MODE2_MSG2_BASE_LEN)
    throw new Error(`mode2 Msg2 length ${raw?.length} != ${MODE2_MSG2_BASE_LEN}`);
  let off = 0;
  const nonceR = raw.slice(off, off + 32); off += 32;
  const ct1 = raw.slice(off, off + MODE2_FRODO1344_CT); off += MODE2_FRODO1344_CT;
  const ct2 = raw.slice(off, off + MODE2_HQC5_CT); off += MODE2_HQC5_CT;
  const tagR = raw.slice(off, off + 32);
  return { nonceR, ct1, ct2, tagR };
}
function mode2EncodeMsg3Profile2A(nonceI, tagI) {
  if (!(nonceI instanceof Uint8Array) || nonceI.length !== 32 || !(tagI instanceof Uint8Array) || tagI.length !== 32)
    throw new Error("mode2 invalid Msg3(2A) inputs");
  return concat(nonceI, tagI);
}
function mode2EncodeMsg3Profile2C(tagI) {
  if (!(tagI instanceof Uint8Array) || tagI.length !== 32) throw new Error("mode2 invalid Msg3(2C) tag_I");
  return tagI.slice();
}
// DS-5 & DS-9(b): Per-session BB-SAS-v4 presentation distinct from static SafetyCodeV2.
function formatMode2SASBanner(sas12, slotLabel) {
  const safeLabel = String(slotLabel || "peer").trim() || "peer";
  return {
    heading: `Pairing as: ${safeLabel}`,
    code: String(sas12 || ""),
    note: "One-time session code (BB-SAS-v4) — compare out-of-band (in person or on an independent call), not over this board.",
    perSession: true,
  };
}
// Lazy pq-kem.wasm loader: NEVER invoked by Mode 1. Verifies pinned SHA-256 BEFORE WebAssembly.compile,
// enforces 0 imports and abi_version() === 3, and instantiates a fresh WebAssembly.Instance per handshake (GD-2).
class Mode2WasmLoader {
  constructor({ url = MODE2_WASM_URL, expectedSha256 = MODE2_WASM_SHA256, fetchFn = null } = {}) {
    this.url = url;
    this.expectedSha256 = String(expectedSha256 || "").toLowerCase();
    this.fetchFn = fetchFn;
    this._compiledModule = null;
    this._loadingPromise = null;
  }
  get loaded() { return this._compiledModule !== null; }
  async loadModule() {
    if (this._compiledModule) return this._compiledModule;
    if (this._loadingPromise) return this._loadingPromise;
    this._loadingPromise = (async () => {
      const f = this.fetchFn || (typeof fetch === "function" ? fetch : null);
      if (!f) throw new Error("mode2-wasm-fetch-unavailable");
      const resp = await f(this.url);
      if (!resp || !resp.ok) throw new Error(`mode2-wasm-fetch-failed:${resp?.status ?? "unknown"}`);
      const bytes = new Uint8Array(await resp.arrayBuffer());
      const digestHex = hex(await sha256(bytes));
      if (!ctEqual(enc.encode(digestHex), enc.encode(this.expectedSha256))) {
        throw new Error(`mode2-wasm-hash-mismatch: got ${digestHex}, expected ${this.expectedSha256}`);
      }
      const mod = await WebAssembly.compile(bytes);
      const imports = WebAssembly.Module.imports(mod);
      if (!Array.isArray(imports) || imports.length !== 0) {
        throw new Error(`mode2-wasm-imports-forbidden: expected 0 imports, got ${imports.length}`);
      }
      this._compiledModule = mod;
      return mod;
    })().catch(e => {
      this._loadingPromise = null;
      throw e;
    });
    return this._loadingPromise;
  }
  // GD-2: Always instantiate a fresh single-use WebAssembly.Instance per handshake!
  async newInstance() {
    const mod = await this.loadModule();
    const inst = await WebAssembly.instantiate(mod, {});
    const ex = inst.exports || {};
    if (typeof ex.abi_version !== "function" || (ex.abi_version() >>> 0) !== MODE2_WASM_ABI_VERSION) {
      try { if (typeof ex.kem_wipe === "function") ex.kem_wipe(); } catch {}
      throw new Error(`mode2-wasm-abi-mismatch: expected ${MODE2_WASM_ABI_VERSION}, got ${typeof ex.abi_version === "function" ? ex.abi_version() : "missing"}`);
    }
    return inst;
  }
}
const mode2WasmLoader = new Mode2WasmLoader();

// Fresh single-use Mode 2 initiator session over one pq-kem.wasm ABI v3 instance (Profiles 2A & 2C).
class Mode2InitiatorSession {
  constructor(inst, { suiteName, authMode, channelID, authCtxOrSAuth, slotLabel = "", sasTimeoutMs = MODE2_SAS_TIMEOUT_MS }) {
    const suiteID = MODE2_SUITE_IDS[suiteName];
    const authID = MODE2_AUTH_IDS[authMode];
    if (!suiteID) throw new Error(`mode2 unsupported suite ${suiteName}`);
    if (authID !== 0x01 && authID !== 0x03) throw new Error(`mode2 loader supports Profile 2A/2C, got ${authMode}`);
    this.inst = inst;
    this.ex = inst.exports;
    this.suiteName = suiteName;
    this.suiteID = suiteID;
    this.authMode = authMode;
    this.authID = authID;
    this.channelIDBytes = enc.encode(channelID);
    this.authCtxOrSAuth = authCtxOrSAuth instanceof Uint8Array ? authCtxOrSAuth.slice() : new Uint8Array(0);
    this.slotLabel = slotLabel;
    this.sasTimeoutMs = Math.min(Math.max(1, sasTimeoutMs | 0), 600000);
    this.nonceI = null;
    this.pendingSAS = null;
    this._sasTimer = null;
    this.wiped = false;
  }
  _mem() { return new Uint8Array(this.ex.memory.buffer); }
  _writeIn(bytes) {
    const cap = this.ex.in_buf_cap() >>> 0;
    if (bytes.length > cap) throw new Error("mode2 wasm IN_BUF overflow");
    const ptr = this.ex.in_buf_ptr() >>> 0;
    this._mem().set(bytes, ptr);
  }
  _readOut(len) {
    const ptr = this.ex.out_buf_ptr() >>> 0;
    return this._mem().slice(ptr, ptr + len);
  }
  wipe() {
    if (this._sasTimer) { clearTimeout(this._sasTimer); this._sasTimer = null; }
    if (this.nonceI) { zeroBytes(this.nonceI); this.nonceI = null; }
    if (this.authCtxOrSAuth) { zeroBytes(this.authCtxOrSAuth); }
    this.pendingSAS = null;
    if (!this.wiped) {
      this.wiped = true;
      try { if (typeof this.ex.out_buf_clear === "function") this.ex.out_buf_clear(); } catch {}
      try { if (typeof this.ex.kem_wipe === "function") this.ex.kem_wipe(); } catch {}
    }
  }
  startMsg1(seed64 = null, nonceI32 = null) {
    if (this.wiped) throw new Error("mode2 session wiped");
    const seed = seed64 ? seed64.slice() : crypto.getRandomValues(new Uint8Array(64));
    const nonceI = nonceI32 ? nonceI32.slice() : crypto.getRandomValues(new Uint8Array(32));
    try {
      if (seed.length !== 64 || mode2IsAllZero(seed)) throw new Error("mode2 invalid 64-byte keygen seed");
      if (nonceI.length !== 32 || mode2IsAllZero(nonceI)) throw new Error("mode2 invalid 32-byte nonce_I");
      this._writeIn(seed);
      const ekLen = this.ex.kem_keygen(this.suiteID, 64);
      if (ekLen !== MODE2_TOTAL_EK) throw new Error(`mode2 kem_keygen failed: rc=${ekLen} err=${this.ex.last_err_code?.()}`);
      const ekBoth = this._readOut(ekLen);
      if (typeof this.ex.out_buf_clear === "function") this.ex.out_buf_clear();
      const ek1 = ekBoth.subarray(0, MODE2_FRODO1344_EK);
      const ek2 = ekBoth.subarray(MODE2_FRODO1344_EK);
      let initToken = nonceI;
      if (this.authID === 0x01) {
        this._writeIn(nonceI);
        const cLen = this.ex.fhqc2_commit_nonce(32);
        if (cLen !== 32) throw new Error(`mode2 fhqc2_commit_nonce failed: rc=${cLen}`);
        initToken = this._readOut(32);
        if (typeof this.ex.out_buf_clear === "function") this.ex.out_buf_clear();
      }
      this.nonceI = nonceI;
      const msg1 = mode2EncodeMsg1(this.suiteID, this.authID, initToken, ek1, ek2);
      return { msg1, chunks: mode2EncodeWebRTCChunks(msg1) };
    } catch (e) {
      zeroBytes(nonceI);
      this.wipe();
      throw e;
    } finally {
      zeroBytes(seed);
    }
  }
  handleMsg2(msg2Raw, onTimeout = null) {
    if (this.wiped || !this.nonceI) { this.wipe(); throw new Error("mode2 session not awaiting Msg2"); }
    try {
      const { nonceR, ct1, ct2, tagR } = mode2DecodeMsg2(this.suiteID, msg2Raw);
      const input = concat(
        be16(this.channelIDBytes.length), this.channelIDBytes,
        be16(this.authCtxOrSAuth.length), this.authCtxOrSAuth,
        this.nonceI, nonceR, ct1, ct2, tagR,
      );
      try {
        this._writeIn(input);
        const outLen = this.ex.fhqc2_initiator_decap_and_derive(this.suiteID, this.authID, input.length);
        if (outLen < 0) throw new Error(`mode2 decap/verify failed: rc=${outLen} err=${this.ex.last_err_code?.()}`);
        const out = this._readOut(outLen);
        if (typeof this.ex.out_buf_clear === "function") this.ex.out_buf_clear();
        if (this.authID === 0x01) {
          // Profile 2A: tag_I(32) || session_id(32) || th_full(64) || sas_12(12) = 140 B
          // (Gandalf pq-kem.wasm ABI v3 emits 12 ASCII digits without hyphens).
          // PRK stays strictly inside WASM until confirmSAS() calls fhqc2_finalize_2a()!
          if (out.length !== 140) throw new Error(`mode2 unexpected 2A output len ${out.length}`);
          const tagI = out.slice(0, 32);
          const sessionID = out.slice(32, 64);
          const thFull = out.slice(64, 128);
          const sas12 = dec.decode(out.slice(128, 140));
          const msg3 = mode2EncodeMsg3Profile2A(this.nonceI, tagI);
          zeroBytes(this.nonceI); this.nonceI = null;
          this.pendingSAS = { sas12, sessionID, thFull };
          this._sasTimer = setTimeout(() => {
            this.wipe();
            if (typeof onTimeout === "function") onTimeout();
          }, this.sasTimeoutMs);
          return {
            msg3,
            chunks: mode2EncodeWebRTCChunks(msg3),
            sas12,
            sessionID,
            thFull,
            banner: formatMode2SASBanner(sas12, this.slotLabel),
          };
        }
        // Profile 2C: tag_I(32) || session_id(32) || th(64) || ck0(32) = 160 B.
        if (out.length !== 160) throw new Error(`mode2 unexpected 2C output len ${out.length}`);
        const tagI = out.slice(0, 32);
        const sessionID = out.slice(32, 64);
        const th = out.slice(64, 128);
        const ck0 = out.slice(128, 160);
        const msg3 = mode2EncodeMsg3Profile2C(tagI);
        zeroBytes(out);
        this.wipe();
        return { msg3, chunks: mode2EncodeWebRTCChunks(msg3), sessionID, th, ck0 };
      } finally {
        zeroBytes(input);
      }
    } catch (e) {
      this.wipe();
      throw e;
    }
  }
  // GD-2 / R-01: Verify BOTH expectedSAS12 and expectedSessionID before releasing CK_0;
  // unconditionally call kem_wipe() strictly AFTER fhqc2_finalize_2a() (or on mismatch).
  confirmSAS(expectedSAS12, expectedSessionID) {
    if (this.wiped || !this.pendingSAS) { this.wipe(); throw new Error("mode2 SAS gate closed"); }
    try {
      const sasMatch = typeof expectedSAS12 === "string" &&
        ctEqual(enc.encode(expectedSAS12), enc.encode(this.pendingSAS.sas12));
      const sidMatch = expectedSessionID instanceof Uint8Array &&
        ctEqual(expectedSessionID, this.pendingSAS.sessionID);
      if (!sasMatch || !sidMatch) throw new Error("mode2 SAS confirmation mismatch");
      const outLen = this.ex.fhqc2_finalize_2a();
      if (outLen !== 128) throw new Error(`mode2 fhqc2_finalize_2a failed: rc=${outLen}`);
      const out = this._readOut(128);
      const sessionID = out.slice(0, 32);
      const thFull = out.slice(32, 96);
      const ck0 = out.slice(96, 128);
      zeroBytes(out);
      return { sessionID, thFull, ck0 };
    } finally {
      this.wipe();
    }
  }
  rejectSAS() { this.wipe(); }
}

// v4 sealed invite (K_invite_seal derived from 32-byte S) & 32-byte vouch QR (0x14)
async function inviteAADV4(guestID, ownerID, projectID) {
  const label = enc.encode("bashboard-invite-seal-v4\n");
  return concat(label, Uint8Array.of(1), hexBytes(guestID), hexBytes(ownerID), hexBytes(projectID));
}
async function sealInviteV4(secret, seal, nonce) {
  nonce = nonce || crypto.getRandomValues(new Uint8Array(12));
  const aad = await inviteAADV4(seal.guestID, seal.ownerID, seal.projectID);
  const plain = { v: 4, owner_id: seal.ownerID, owner_key: seal.ownerKey, owner_name: seal.ownerName,
    project_id: seal.projectID, project_name: seal.projectName, nonce: seal.nonce, via: seal.via };
  const ownerAlg = normalizeOwnerAlg(seal.ownerAlg);
  if (ownerAlg !== "ed25519") plain.owner_alg = ownerAlg;
  if (seal.vouchFrom) plain.vouch_from = seal.vouchFrom;
  const keyBytes = await v4DeriveInviteSealKey(secret);
  try {
    const k = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, enc.encode(JSON.stringify(plain))));
    return b64(concat(nonce, ct));
  } finally { zeroBytes(keyBytes); }
}
async function openInviteV4(secret, blob, guestID, ownerID, projectID) {
  let keyBytes = null;
  try {
    if (!(secret instanceof Uint8Array) || secret.length !== V4_SECRET_BYTES) return null;
    const raw = unb64(blob);
    if (raw.length < 12 + 16) return null;
    const aad = await inviteAADV4(guestID, ownerID, projectID);
    keyBytes = await v4DeriveInviteSealKey(secret);
    const k = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    const plain = dec.decode(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: aad, tagLength: 128 }, k, raw.slice(12))));
    const s = JSON.parse(plain);
    if (!s || s.v !== 4 || s.owner_id !== ownerID || s.project_id !== projectID) return null;
    const ownerAlg = normalizeOwnerAlg(s.owner_alg);
    if ((ownerAlg !== "ed25519" && !isSLHDSAAlg(ownerAlg)) || typeof s.owner_key !== "string" || unb64(s.owner_key).length !== KEYLEN[ownerAlg] || await accountID(ownerAlg, s.owner_key) !== ownerID) return null;
    if (typeof s.owner_name !== "string" || !s.owner_name || typeof s.project_name !== "string" || !s.project_name) return null;
    if (typeof s.nonce !== "string" || unb64(s.nonce).length !== 16) return null;
    if (!["code", "qr", "vouch", "reseed"].includes(s.via)) return null;
    if (s.via !== "vouch" && s.vouch_from) return null;
    return { ...s, owner_alg: ownerAlg, guest_id: guestID };
  } catch { return null; }
  finally { zeroBytes(keyBytes); }
}
function packVouchQRV4({ alg, key, secret, label = "" }) {
  const algByte = V4_ALG_TO_BYTE[alg] || 0;
  if (!algByte) throw new Error("unsupported vouch algorithm");
  const rawKey = unb64(key);
  if (rawKey.length !== KEYLEN[alg]) throw new Error("bad vouch key length");
  if (!(secret instanceof Uint8Array) || secret.length !== V4_SECRET_BYTES) throw new Error("vouch secret must be 32 bytes");
  const cleanLabel = String(label || "").trim();
  if (cleanLabel && !validLabel(cleanLabel)) throw new Error("invalid vouch label");
  const labelBytes = enc.encode(cleanLabel);
  if (labelBytes.length > 160) throw new Error("vouch label too long");
  return b64u(concat(Uint8Array.of(0x14, algByte), secret, rawKey, Uint8Array.of(labelBytes.length), labelBytes));
}
async function parseVouchQRV4(payload) {
  let s = String(payload || "").trim();
  const hashIdx = s.indexOf("#");
  if (hashIdx >= 0) s = s.slice(hashIdx + 1);
  const raw = unb64u(s);
  if (raw.length < 2 + V4_SECRET_BYTES + 32 + 1 || raw[0] !== 0x14) throw new Error("not a v4 vouch QR");
  const alg = V4_BYTE_TO_ALG[raw[1]] || null;
  if (!alg) throw new Error("unknown vouch key algorithm");
  const keyLen = KEYLEN[alg], minLen = 2 + V4_SECRET_BYTES + keyLen + 1;
  if (raw.length < minLen) throw new Error("v4 vouch QR too short");
  const labelLen = raw[2 + V4_SECRET_BYTES + keyLen];
  if (raw.length !== minLen + labelLen) throw new Error("v4 vouch QR label length mismatch");
  const secret = raw.slice(2, 2 + V4_SECRET_BYTES);
  const key = b64(raw.slice(2 + V4_SECRET_BYTES, 2 + V4_SECRET_BYTES + keyLen));
  const label = labelLen ? dec.decode(raw.slice(minLen)) : "";
  if (label && !validLabel(label)) throw new Error("invalid vouch label");
  const deviceID = await accountID(alg, key);
  const hash = await codeHash(secret);
  return { alg, key, deviceID, secret, label, codeHash: hash };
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

// ---------------------------------------------------------------- storage (IndexedDB v3 + multi-tab PSK & bounded artifact cache)
let dbp;
function openDB() {
  dbp ||= new Promise((ok, no) => {
    const r = indexedDB.open("bashboard-loader", 3);
    r.onupgradeneeded = () => {
      const db = r.result;
      if (!db.objectStoreNames.contains("kv")) db.createObjectStore("kv");
      if (!db.objectStoreNames.contains("pins")) db.createObjectStore("pins");
      if (!db.objectStoreNames.contains("psks")) db.createObjectStore("psks");
      if (!db.objectStoreNames.contains("artifactCache")) {
        const ac = db.createObjectStore("artifactCache", { keyPath: "key" });
        ac.createIndex("ownerID", "ownerID", { unique: false });
        ac.createIndex("lastUsedAt", "lastUsedAt", { unique: false });
      }
    };
    r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
  });
  return dbp;
}
function openIdbTx(db, store, mode) {
  // BB-11: request durability:"strict" on readwrite transactions touching psks or pins,
  // with safe feature-detection fallback for older browsers.
  if (mode === "readwrite" && (store === "psks" || store === "pins")) {
    try { return db.transaction(store, mode, { durability: "strict" }); } catch {}
  }
  return db.transaction(store, mode);
}
function idb(store, mode, f) {
  return openDB().then(db => new Promise((ok, no) => {
    const t = openIdbTx(db, store, mode), r = f(t.objectStore(store));
    t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => no(t.error || new Error("idb-abort"));
  }));
}
function idbTx(store, mode, f) {
  return openDB().then(db => new Promise((ok, no) => {
    const t = openIdbTx(db, store, mode);
    let result;
    t.oncomplete = () => ok(result);
    t.onerror = () => no(t.error || new Error("idb-error"));
    t.onabort = () => no(t.error || new Error("idb-cas-conflict"));
    try { f(t.objectStore(store), t, v => { result = v; }); }
    catch (e) { try { t.abort(); } catch {} no(e); }
  }));
}
const dbGet = (s, k) => idb(s, "readonly", o => o.get(k));
const dbPut = (s, k, v) => idb(s, "readwrite", o => o.put(v, k));
const dbDel = (s, k) => idb(s, "readwrite", o => o.delete(k));
const dbAll = s => idb(s, "readonly", o => o.getAll());

// Bounded on-device cache for immutable attachment /b64 responses (7-day TTL, 50 MiB LRU cap,
// max 5 MiB per item, default-ON, strictly scoped by (ownerID, projectID, thread, attID)).
const ARTIFACT_CACHE_TTL_MS = 7 * 86400 * 1000;
const ARTIFACT_CACHE_MAX_BYTES = 50 * 1024 * 1024;
const ARTIFACT_CACHE_MAX_ITEM_BYTES = MAX_DOWNLOAD;
const ARTIFACT_CACHE_SWEEP_MS = 10 * 60 * 1000;
const ARTIFACT_CACHE_PREF_KEY = "artifactCacheEnabled";
const ATT_ID_HEX_RE = /^[0-9a-f]{24}$/;
const CACHE_SEG_RE = /^[A-Za-z0-9_-]{1,64}$/;
const artifactCacheConfig = {
  ttlMs: ARTIFACT_CACHE_TTL_MS,
  maxBytes: ARTIFACT_CACHE_MAX_BYTES,
  maxItemBytes: ARTIFACT_CACHE_MAX_ITEM_BYTES,
};
let artifactCacheEnabled = true;
let artifactCacheEpoch = 0;
let artifactCacheStatsData = { count: 0, bytes: 0 };
let artifactCacheBC = null;
try {
  if (typeof BroadcastChannel !== "undefined") {
    artifactCacheBC = new BroadcastChannel("bb-art-cache");
    artifactCacheBC.onmessage = e => {
      const m = e && e.data;
      if (!m || typeof m !== "object") return;
      if (m.t === "pref") {
        artifactCacheEnabled = Boolean(m.enabled);
        artifactCacheEpoch++;
        refreshArtifactCacheUI().catch(() => {});
      } else if (m.t === "changed") {
        artifactCacheEpoch++;
        refreshArtifactCacheUI().catch(() => {});
      }
    };
  }
} catch {}
function artifactCacheNotify(msg) {
  if (artifactCacheBC) { try { artifactCacheBC.postMessage(msg); } catch {} }
}
function parseArtifactCachePath(path) {
  if (typeof path !== "string" || /[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return null;
  const p = path.slice(1).split("/");
  if (p.length === 6 && p[0] === "api" && p[1] === "all" && p[2] === "chat" && p[3] === "files" && p[5] === "b64") {
    if (!ATT_ID_HEX_RE.test(p[4])) return null;
    return { projectID: "_all", thread: "_all", attID: p[4] };
  }
  if (p.length === 8 && p[0] === "api" && p[1] === "p" && p[3] === "chat" && p[5] === "files" && p[7] === "b64") {
    if (!CACHE_SEG_RE.test(p[2]) || !CACHE_SEG_RE.test(p[4]) || !ATT_ID_HEX_RE.test(p[6])) return null;
    return { projectID: p[2], thread: p[4], attID: p[6] };
  }
  return null;
}
function parseChatClearPath(method, path) {
  if (typeof path !== "string" || /[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return null;
  const p = path.slice(1).split("/");
  if (method === "POST") {
    if (p.length === 4 && p[0] === "api" && p[1] === "all" && p[2] === "chat" && p[3] === "clear")
      return { projectID: "_all", thread: "_all" };
    if (p.length === 6 && p[0] === "api" && p[1] === "p" && p[3] === "chat" && p[5] === "clear"
        && CACHE_SEG_RE.test(p[2]) && CACHE_SEG_RE.test(p[4]))
      return { projectID: p[2], thread: p[4] };
  }
  if (method === "DELETE") {
    if (p.length === 3 && p[0] === "api" && p[1] === "all" && p[2] === "chat")
      return { projectID: "_all", thread: "_all" };
    if (p.length === 5 && p[0] === "api" && p[1] === "p" && p[3] === "chat"
        && CACHE_SEG_RE.test(p[2]) && CACHE_SEG_RE.test(p[4]))
      return { projectID: p[2], thread: p[4] };
  }
  return null;
}
function artifactCacheKey(ownerID, projectID, thread, attID) {
  return `${ownerID}/${projectID}/${thread}/${attID}`;
}
function formatCacheBytes(n) {
  const v = Math.max(0, Number(n) || 0);
  if (v < 1024) return `${Math.round(v)} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(1)} MB`;
}
function artifactCachePayloadInfo(attID, res, opts = null) {
  if (!res || res.status !== 200 || typeof res.body !== "string") return null;
  const ctype = String(res.type || "").toLowerCase();
  if (!ctype.startsWith("application/json")) return null;
  const bodyBytes = enc.encode(res.body).byteLength;
  if (bodyBytes < 2 || bodyBytes > MAX_BODY) return null;
  let parsed;
  try { parsed = JSON.parse(res.body); } catch { return null; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (parsed.id !== attID || typeof parsed.data !== "string") return null;
  if (typeof parsed.size !== "number" || !Number.isFinite(parsed.size) || parsed.size < 0) return null;
  const cleanB64 = parsed.data.replace(/=+$/, "");
  const decodedBytes = Math.floor(cleanB64.length * 3 / 4);
  const itemBytes = Math.max(parsed.size, decodedBytes);
  const maxItem = (opts && opts.maxItemBytes != null) ? opts.maxItemBytes : artifactCacheConfig.maxItemBytes;
  const maxTotal = (opts && opts.maxBytes != null) ? opts.maxBytes : artifactCacheConfig.maxBytes;
  if (itemBytes > maxItem || bodyBytes > maxTotal) return null;
  return { itemBytes, bodyBytes };
}
async function artifactCacheGet(key, opts = null) {
  if (!artifactCacheEnabled && !(opts && opts.force)) return null;
  const now = (opts && opts.now != null) ? opts.now : Date.now();
  const ttl = (opts && opts.ttlMs != null) ? opts.ttlMs : artifactCacheConfig.ttlMs;
  let expired = false;
  const hit = await idbTx("artifactCache", "readwrite", (os, _tx, done) => {
    const r = os.get(key);
    r.onsuccess = () => {
      const rec = r.result;
      if (!rec) { done(null); return; }
      if (!Number.isFinite(rec.savedAt) || now - rec.savedAt > ttl) {
        expired = true;
        os.delete(key);
        done(null);
        return;
      }
      rec.lastUsedAt = now;
      os.put(rec);
      done({ status: rec.status, type: rec.type, body: rec.body });
    };
  }).catch(() => null);
  if (expired) {
    artifactCacheNotify({ t: "changed" });
    refreshArtifactCacheUI().catch(() => {});
  }
  return hit;
}
async function artifactCachePut(meta, res, opts = null) {
  if (!artifactCacheEnabled && !(opts && opts.force)) return false;
  if (!meta || !meta.ownerID || !meta.projectID || !meta.thread || !ATT_ID_HEX_RE.test(meta.attID || "")) return false;
  if (opts && opts.epoch != null && opts.epoch !== artifactCacheEpoch) return false;
  const info = artifactCachePayloadInfo(meta.attID, res, opts);
  if (!info) return false;
  const now = (opts && opts.now != null) ? opts.now : Date.now();
  const ttl = (opts && opts.ttlMs != null) ? opts.ttlMs : artifactCacheConfig.ttlMs;
  const maxBytes = (opts && opts.maxBytes != null) ? opts.maxBytes : artifactCacheConfig.maxBytes;
  const key = meta.key || artifactCacheKey(meta.ownerID, meta.projectID, meta.thread, meta.attID);
  const record = {
    key,
    ownerID: String(meta.ownerID),
    projectID: String(meta.projectID),
    boardProjectID: String(meta.boardProjectID || meta.projectID),
    thread: String(meta.thread),
    attID: String(meta.attID),
    status: 200,
    type: String(res.type || "application/json"),
    body: res.body,
    bytes: info.bodyBytes,
    savedAt: now,
    lastUsedAt: now,
  };
  const wrote = await idbTx("artifactCache", "readwrite", (os, _tx, done) => {
    const req = os.getAll();
    req.onsuccess = () => {
      if ((!artifactCacheEnabled && !(opts && opts.force)) || (opts && opts.epoch != null && opts.epoch !== artifactCacheEpoch)) {
        done(false);
        return;
      }
      const all = req.result || [];
      const live = [];
      for (const r of all) {
        if (!r || !r.key || r.key === key) continue;
        if (!Number.isFinite(r.savedAt) || now - r.savedAt > ttl) {
          os.delete(r.key);
          continue;
        }
        live.push(r);
      }
      live.sort((a, b) => (a.lastUsedAt - b.lastUsedAt) || (a.savedAt - b.savedAt) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      let total = live.reduce((sum, r) => sum + (Number(r.bytes) || 0), 0);
      while (total + record.bytes > maxBytes && live.length > 0) {
        const victim = live.shift();
        os.delete(victim.key);
        total -= (Number(victim.bytes) || 0);
      }
      if (total + record.bytes <= maxBytes) {
        os.put(record);
        done(true);
      } else {
        done(false);
      }
    };
  }).catch(() => false);
  if (wrote) {
    artifactCacheNotify({ t: "changed" });
    refreshArtifactCacheUI().catch(() => {});
  }
  return wrote;
}
async function artifactCacheSweep(opts = null) {
  const now = (opts && opts.now != null) ? opts.now : Date.now();
  const ttl = (opts && opts.ttlMs != null) ? opts.ttlMs : artifactCacheConfig.ttlMs;
  const maxBytes = (opts && opts.maxBytes != null) ? opts.maxBytes : artifactCacheConfig.maxBytes;
  const removed = await idbTx("artifactCache", "readwrite", (os, _tx, done) => {
    const req = os.getAll();
    req.onsuccess = () => {
      const all = req.result || [];
      const live = [];
      let del = 0;
      for (const r of all) {
        if (!r || !r.key || !Number.isFinite(r.savedAt) || now - r.savedAt > ttl) {
          if (r && r.key) { os.delete(r.key); del++; }
          continue;
        }
        live.push(r);
      }
      live.sort((a, b) => (a.lastUsedAt - b.lastUsedAt) || (a.savedAt - b.savedAt) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      let total = live.reduce((sum, r) => sum + (Number(r.bytes) || 0), 0);
      while (total > maxBytes && live.length > 0) {
        const victim = live.shift();
        os.delete(victim.key);
        total -= (Number(victim.bytes) || 0);
        del++;
      }
      done(del);
    };
  }).catch(() => 0);
  if (removed > 0) {
    artifactCacheNotify({ t: "changed" });
    refreshArtifactCacheUI().catch(() => {});
  }
  return removed;
}
async function artifactCachePurge(predicate) {
  artifactCacheEpoch++;
  const removed = await idbTx("artifactCache", "readwrite", (os, _tx, done) => {
    const req = os.getAll();
    req.onsuccess = () => {
      let del = 0;
      for (const r of (req.result || [])) {
        if (r && r.key && predicate(r)) {
          os.delete(r.key);
          del++;
        }
      }
      done(del);
    };
  }).catch(() => 0);
  if (removed > 0) {
    artifactCacheNotify({ t: "changed" });
    refreshArtifactCacheUI().catch(() => {});
  }
  return removed;
}
async function artifactCachePurgeAll() {
  artifactCacheEpoch++;
  await idb("artifactCache", "readwrite", o => o.clear()).catch(() => {});
  artifactCacheNotify({ t: "changed" });
  refreshArtifactCacheUI().catch(() => {});
}
const artifactCachePurgeOwner = ownerID => ownerID ? artifactCachePurge(r => r.ownerID === ownerID) : Promise.resolve(0);
const artifactCachePurgeBoard = (ownerID, boardProjectID, boardSlug = "", isAll = false) => {
  if (!ownerID) return Promise.resolve(0);
  if (isAll) return artifactCachePurgeOwner(ownerID);
  return artifactCachePurge(r => r.ownerID === ownerID && (r.boardProjectID === boardProjectID || (boardSlug && r.projectID === boardSlug)));
};
const artifactCachePurgeThread = (ownerID, projectID, thread) => {
  if (!ownerID || !projectID || !thread) return Promise.resolve(0);
  return artifactCachePurge(r => r.ownerID === ownerID && r.projectID === projectID && r.thread === thread);
};
async function artifactCachePruneMissing(ownerID, projectID, liveIds, thread = null) {
  if (!ownerID || !projectID || !(liveIds instanceof Set)) return 0;
  const staleKeys = await idbTx("artifactCache", "readonly", (os, _tx, done) => {
    const req = os.index("ownerID").getAll(ownerID);
    req.onsuccess = () => {
      const keys = [];
      for (const r of (req.result || [])) {
        if (!r || !r.key || r.projectID !== projectID) continue;
        if (thread !== null && r.thread !== thread) continue;
        if (!liveIds.has(r.attID)) keys.push(r.key);
      }
      done(keys);
    };
  }).catch(() => []);
  if (!staleKeys.length) return 0;
  const staleSet = new Set(staleKeys);
  return artifactCachePurge(r => staleSet.has(r.key));
}
async function artifactCacheStats() {
  const all = await dbAll("artifactCache").catch(() => []);
  let count = 0, bytes = 0;
  for (const r of all) {
    if (r && r.key) { count++; bytes += Number(r.bytes) || 0; }
  }
  artifactCacheStatsData = { count, bytes };
  return artifactCacheStatsData;
}
function renderArtifactCacheUI(stats = artifactCacheStatsData) {
  const sumVal = $("#cacheSummaryVal");
  const statusEl = $("#cacheStatus");
  const toggleEl = $("#cacheEnabled");
  const sizeStr = formatCacheBytes(stats.bytes);
  const label = `${stats.count} (${sizeStr})`;
  if (toggleEl) toggleEl.checked = artifactCacheEnabled;
  if (sumVal) sumVal.textContent = artifactCacheEnabled ? label : "Off";
  if (statusEl) statusEl.textContent = artifactCacheEnabled
    ? `Cached files: ${label}`
    : `Cached files: Off · ${label}`;
}
async function refreshArtifactCacheUI() {
  const stats = await artifactCacheStats();
  renderArtifactCacheUI(stats);
  return stats;
}
async function loadArtifactCachePref() {
  const saved = await dbGet("kv", ARTIFACT_CACHE_PREF_KEY).catch(() => undefined);
  artifactCacheEnabled = saved !== false;
  return artifactCacheEnabled;
}
async function setArtifactCacheEnabled(enabled) {
  const next = Boolean(enabled);
  artifactCacheEnabled = next;
  artifactCacheEpoch++;
  try { await dbPut("kv", ARTIFACT_CACHE_PREF_KEY, next); } catch {}
  if (!next) {
    await artifactCachePurgeAll();
    artifactCacheNotify({ t: "pref", enabled: false });
  } else {
    artifactCacheNotify({ t: "pref", enabled: true });
    await refreshArtifactCacheUI();
  }
}

// Multi-tab / multi-board safe PSK coordination:
//   1. navigator.locks.request("bb-psk-" + ownerID, ...) (with in-process async mutex fallback)
//   2. Single-transaction IndexedDB Compare-And-Swap (aborts if stored epoch !== expectedEpoch)
//   3. BroadcastChannel("bb-psk") so sibling tabs refresh metadata without clobbering CK_{e+1}.
const pskLocalLocks = new Map();
const pskMeta = new Map(); // ownerID -> { epoch, authTier, pqMode, pqSuite }
let pskBC = null;
try {
  if (typeof BroadcastChannel !== "undefined") {
    pskBC = new BroadcastChannel("bb-psk");
    pskBC.onmessage = e => {
      const m = e && e.data;
      if (!m || !m.ownerID) return;
      if (m.t === "psk-updated") {
        pskMeta.set(m.ownerID, { epoch: m.epoch, authTier: m.authTier || "", pqMode: m.pqMode || V4_PQ_MODE_PSK, pqSuite: m.pqSuite || V4_PQ_SUITE_PSK_V1 });
        if (typeof renderBoards === "function" && session) renderBoards();
      } else if (m.t === "psk-deleted") {
        pskMeta.delete(m.ownerID);
        if (typeof renderBoards === "function" && session) renderBoards();
      }
    };
  }
} catch {}

function withPskLock(ownerID, fn) {
  const lockName = "bb-psk-" + ownerID;
  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    return navigator.locks.request(lockName, fn);
  }
  const prev = pskLocalLocks.get(lockName) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  pskLocalLocks.set(lockName, next.catch(() => {}));
  return next;
}
function pskNotify(msg) {
  if (msg.t === "psk-updated") pskMeta.set(msg.ownerID, { epoch: msg.epoch, authTier: msg.authTier || "", pqMode: msg.pqMode || V4_PQ_MODE_PSK, pqSuite: msg.pqSuite || V4_PQ_SUITE_PSK_V1 });
  else if (msg.t === "psk-deleted") pskMeta.delete(msg.ownerID);
  if (pskBC) try { pskBC.postMessage(msg); } catch {}
}
async function loadPskMeta() {
  const rows = await dbAll("psks").catch(() => null);
  if (!Array.isArray(rows)) return;
  const next = new Map();
  for (const r of rows) {
    if (r && r.ownerID) next.set(r.ownerID, { epoch: r.epoch, authTier: r.authTier || "", pqMode: r.pqMode || V4_PQ_MODE_PSK, pqSuite: r.pqSuite || V4_PQ_SUITE_PSK_V1 });
  }
  // Atomically replace pskMeta synchronously after the await so shields never flash Legacy v3.
  for (const k of [...pskMeta.keys()]) if (!next.has(k)) pskMeta.delete(k);
  for (const [k, v] of next) pskMeta.set(k, v);
}
async function pskGet(ownerID) {
  return withPskLock(ownerID, () => dbGet("psks", ownerID));
}
async function pskPutCAS(ownerID, expectedEpoch, nextRecord, expected = null) {
  return idbTx("psks", "readwrite", (os, tx, setRes) => {
    const req = os.get(ownerID);
    req.onsuccess = () => {
      const cur = req.result || null;
      const curEp = cur ? cur.epoch : null;
      if (curEp !== expectedEpoch || (expected && (!cur || cur.ck !== expected.ck ||
          cur.pending?.ck !== expected.pending?.ck || cur.pending?.epoch !== expected.pending?.epoch ||
          cur.pending?.kind !== expected.pending?.kind))) { tx.abort(); return; }
      os.put(nextRecord, ownerID);
      setRes(nextRecord);
    };
  });
}
// The authenticated bind installs the identity and KEM root in one durable
// transaction. Recheck both records inside the transaction for sibling tabs.
async function commitMode2Bind(pin, rec, base) {
  const id = rec.ownerID;
  await withPskLock(id, async () => {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(["psks", "pins"], "readwrite", { durability: "strict" });
      tx.oncomplete = resolve;
      tx.onerror = tx.onabort = () => reject(tx.error || new Failure("epoch-mismatch"));
      const psks = tx.objectStore("psks"), pins = tx.objectStore("pins");
      const getPsk = psks.get(id), getPin = pins.get(pinKey(id));
      getPin.onsuccess = () => {
        const cur = getPsk.result, old = getPin.result;
        if (base ? !cur || !old || cur.pending || cur.ck !== base.ck || cur.epoch !== base.epoch ||
            cur.deviceID !== rec.deviceID || cur.pqMode !== "kem" || cur.pqSuite !== rec.pqSuite ||
            cur.authMode !== rec.authMode : cur || old?.pqMode || old?.minV >= 4) return tx.abort();
        if (old && (old.key !== pin.key || normalizeOwnerAlg(old.ownerAlg) !== pin.ownerAlg)) return tx.abort();
        psks.put(rec, id);
        pins.put({ ...old, ...pin }, pinKey(id));
      };
    });
  });
  pskNotify({ t: "psk-updated", ownerID: id, epoch: rec.epoch, authTier: rec.authTier, pqMode: "kem", pqSuite: rec.pqSuite });
}
async function pskInstallOrReseed(ownerID, deviceID, secretBytes, mode) {
  return withPskLock(ownerID, async () => {
    const cid = v4ChannelID(ownerID, deviceID);
    const cur = await dbGet("psks", ownerID);
    if (!cur) {
      const ck0 = await v4DeriveCK0(secretBytes, cid);
      const authTier = mode === "link" ? "link" : mode === "vouch" ? "vouch" : mode === "reseed" ? "reseed" : "qr";
      const rec = { ownerID, deviceID, pqMode: V4_PQ_MODE_PSK, pqSuite: V4_PQ_SUITE_PSK_V1,
        authTier, epoch: 0, ck: b64(ck0), updatedAt: new Date().toISOString() };
      zeroBytes(ck0);
      await pskPutCAS(ownerID, null, rec);
      pskNotify({ t: "psk-updated", ownerID, epoch: 0, authTier, pqMode: rec.pqMode, pqSuite: rec.pqSuite });
      return { epoch: 0, authTier, reseeded: false };
    }
    if (cur.pqMode !== V4_PQ_MODE_PSK) throw new Failure("pq-downgrade");
    const nextEp = cur.epoch + 1;
    const curCK = unb64(cur.ck);
    let nextCK = null;
    try {
      nextCK = await v4DeriveReseedCK(curCK, secretBytes, cid, nextEp);
      const authTier = (mode === "qr" || mode === "reseed") ? "reseed" : (cur.authTier || mode || "qr");
      const rec = { ownerID, deviceID, pqMode: cur.pqMode || V4_PQ_MODE_PSK, pqSuite: cur.pqSuite || V4_PQ_SUITE_PSK_V1,
        authTier, epoch: nextEp, ck: b64(nextCK), updatedAt: new Date().toISOString() };
      await pskPutCAS(ownerID, cur.epoch, rec);
      pskNotify({ t: "psk-updated", ownerID, epoch: nextEp, authTier, pqMode: rec.pqMode, pqSuite: rec.pqSuite });
      return { epoch: nextEp, authTier, reseeded: true };
    } finally {
      zeroBytes(curCK); zeroBytes(nextCK);
    }
  });
}
async function pskAdvanceEpoch(ownerID, deviceID, expectedEpoch, sNew = null, stage = false) {
  return withPskLock(ownerID, async () => {
    const cid = v4ChannelID(ownerID, deviceID);
    const cur = await dbGet("psks", ownerID);
    if (!cur || cur.epoch !== expectedEpoch) throw new Failure("epoch-mismatch");
    const nextEp = expectedEpoch + 1;
    const curCK = unb64(cur.ck);
    let nextCK = null;
    try {
      nextCK = sNew
        ? await v4DeriveReseedCK(curCK, sNew, cid, nextEp)
        : await v4DeriveNextEpochCK(curCK, cid, nextEp);
      const authTier = sNew ? "reseed" : (cur.authTier || "qr");
      const update = { epoch: nextEp, ck: b64(nextCK) };
      if (cur.pending && (cur.pending.kind !== "symmetric" || cur.pending.epoch !== nextEp || cur.pending.ck !== update.ck))
        throw new Failure("epoch-mismatch");
      const rec = stage ? { ...cur, pending: { ...update, kind: "symmetric" } }
        : { ...cur, ...update, authTier, pending: undefined };
      rec.updatedAt = new Date().toISOString();
      await pskPutCAS(ownerID, expectedEpoch, rec, cur);
      if (!stage) pskNotify({ t: "psk-updated", ownerID, epoch: nextEp, authTier, pqMode: rec.pqMode, pqSuite: rec.pqSuite });
      return { epoch: nextEp, nextCK: new Uint8Array(nextCK), authTier };
    } finally {
      zeroBytes(curCK); zeroBytes(nextCK);
    }
  });
}
async function pskConfirmEpoch(ownerID, epoch, ck, snapshot = null) {
  return withPskLock(ownerID, async () => {
    const cur = await dbGet("psks", ownerID), key = b64(ck);
    if (cur && cur.epoch === epoch && cur.ck === key) return;
    if (!cur || cur.epoch + 1 !== epoch || (snapshot && cur.ck !== snapshot.ck) ||
        (cur.pending ? cur.pending.epoch !== epoch || cur.pending.ck !== key : !snapshot || snapshot.pending))
      throw new Failure("epoch-mismatch");
    const rec = { ...cur, epoch, ck: key, updatedAt: new Date().toISOString() };
    delete rec.pending;
    await pskPutCAS(ownerID, cur.epoch, rec, cur);
    pskNotify({ t: "psk-updated", ownerID, epoch, authTier: rec.authTier, pqMode: rec.pqMode, pqSuite: rec.pqSuite });
  });
}
async function pskInstallVouchCK0(ownerID, deviceID, secretBytes) {
  return withPskLock(ownerID, async () => {
    const cur = await dbGet("psks", ownerID);
    if (cur) return { epoch: cur.epoch, authTier: cur.authTier || "vouch", existed: true };
    const cid = v4ChannelID(ownerID, deviceID);
    const ck0 = await v4DeriveCK0(secretBytes, cid);
    const rec = { ownerID, deviceID, pqMode: V4_PQ_MODE_PSK, pqSuite: V4_PQ_SUITE_PSK_V1,
      authTier: "vouch", epoch: 0, ck: b64(ck0), updatedAt: new Date().toISOString() };
    zeroBytes(ck0);
    await pskPutCAS(ownerID, null, rec);
    pskNotify({ t: "psk-updated", ownerID, epoch: 0, authTier: "vouch", pqMode: rec.pqMode, pqSuite: rec.pqSuite });
    return { epoch: 0, authTier: "vouch", existed: false };
  });
}
function pqTierLabel(meta) {
  if (!meta) return "Legacy v3";
  if (meta.authTier === "qr" || meta.authTier === "reseed") return "In-person PQ verified";
  if (meta.authTier === "vouch") return "PQ vouched";
  if (meta.authTier === "link") return "Link-paired (re-seed in person for full PQ)";
  return "Post-quantum v4";
}
async function pskDelete(ownerID) {
  return withPskLock(ownerID, async () => {
    await dbDel("psks", ownerID);
    pskNotify({ t: "psk-deleted", ownerID });
  });
}
async function isOwnerPQPinned(ownerID) {
  const [pin, psk] = await Promise.all([dbGet("pins", pinKey(ownerID)), dbGet("psks", ownerID)]);
  return !!(psk || (pin && (pin.pqMode || (pin.minV && pin.minV >= 4))));
}

let session = null, device = null, name = ""; // session {id, token, expires}; device {alg,key,priv,label,id}
let activeCode = null, spentCodes = [], activeVouch = null, spentVouches = [], freshLine = "";
function validateStoredDevice(d) {
  if (!d || typeof d !== "object" || typeof d.alg !== "string" || typeof d.key !== "string") {
    throw new Error("corrupted device key record");
  }
  if (isSLHDSAAlg(d.alg)) {
    const sp = SLH_PARAMS[d.alg];
    const sk = d.sk instanceof Uint8Array ? d.sk : (typeof d.sk === "string" ? unb64(d.sk) : null);
    try {
      if (!sk || sk.length !== sp.skLen) throw new Error("corrupted SLH-DSA device key length");
      const root = slhRoot(sp, sk.subarray(0, sp.n), sk.subarray(2 * sp.n, 3 * sp.n));
      if (!ctEqual(root, sk.subarray(3 * sp.n)) || b64(sk.subarray(2 * sp.n)) !== d.key)
        throw new Error("corrupted SLH-DSA device public key mismatch");
    } finally {
      if (sk !== d.sk) zeroBytes(sk);
      wipeSlhScratch();
    }
  }
  return d;
}
async function loadDevice() {
  device = await dbGet("kv", "device");
  if (!device) { device = { ...(await newDeviceKey()), label: defaultLabel() }; await dbPut("kv", "device", device); }
  validateStoredDevice(device);
  device.id = await accountID(device.alg, device.key);
}
function defaultLabel() {
  const ua = navigator.userAgent, os = /Android|iPhone|iPad|Mac|Windows|CrOS|Linux/.exec(ua), br = /Firefox|Edg|Chrome|Safari/.exec(ua);
  return [os && os[0].replace("CrOS", "Chromebook"), br && br[0].replace("Edg", "Edge")].filter(Boolean).join(" ") || "Browser";
}
async function certificate() { // ephemeral per-call DTLS certificate (no static fingerprint linkability)
  if (!certificate._cleaned) { certificate._cleaned = true; dbDel("kv", "cert").catch(() => {}); }
  return RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" });
}
const pinKey = ownerID => ownerID;
async function newCode(shared = false) {
  return { secret: b64(crypto.getRandomValues(new Uint8Array(16))), shared, createdAt: new Date().toISOString() };
}
async function newVouchSecret() {
  return { secret: b64(crypto.getRandomValues(new Uint8Array(V4_SECRET_BYTES))), createdAt: new Date().toISOString() };
}
async function ensureCode() {
  activeCode = await dbGet("kv", "activeCode");
  if (!activeCode) { activeCode = await newCode(); await dbPut("kv", "activeCode", activeCode); }
  spentCodes = (await dbGet("kv", "spentCodes")) || [];
  activeVouch = await dbGet("kv", "activeVouch");
  if (!activeVouch || !activeVouch.secret || unb64(activeVouch.secret).length !== V4_SECRET_BYTES) {
    activeVouch = await newVouchSecret();
    await dbPut("kv", "activeVouch", activeVouch);
  }
  spentVouches = (await dbGet("kv", "spentVouches")) || [];
  return activeCode;
}
async function rotateVouchSecret() {
  if (!activeVouch) await ensureCode();
  spentVouches = [{ secret: activeVouch.secret, accepted: [], createdAt: activeVouch.createdAt || new Date().toISOString() }, ...spentVouches].slice(0, 10);
  await dbPut("kv", "spentVouches", spentVouches);
  activeVouch = await newVouchSecret();
  await dbPut("kv", "activeVouch", activeVouch);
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
      const oldB = prevBoards.get(bk) || prev.boards.find(pb => pb.owner_id === src.ownerID && pb.project_id === src.projectID && pb.access_tier !== "all_lease");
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
  // A pending invite can survive an upgrade from the pre-v4 safety formula.
  for (const p of qrPending) {
    p.code12 = await safetyCode(p.ownerKey, device.alg, device.key, p.ownerAlg);
  }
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
async function qrSealClaimV4(secretB64, aad, plain, nonceB64) {
  const raw = unb64(secretB64);
  let key = null;
  try {
    key = await v4DeriveClaimKey(raw);
    const ck = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
    const nonce = unb64(nonceB64);
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: enc.encode(aad), tagLength: 128 }, ck, enc.encode(JSON.stringify(plain))));
    return b64(concat(nonce, ct));
  } finally { zeroBytes(raw); zeroBytes(key); }
}
function maybeRouteFragment() {
  if (!fragmentInvite) return;
  if (fragmentInvite.type === "bad") { note("This invite link is damaged. Ask for a new one.", true); fragmentInvite = null; return; }
  if (!session || !device) return;  // the welcome runs first; home() calls this again
  const f = fragmentInvite; fragmentInvite = null;
  routeFragment(f).catch(e => note(say(e.code || "network"), true));
}
async function routeFragment(f) {
  if (f.type === "mode2-sauth") return handleMode2SAuth(f);
  if (f.type === "enroll") return handleEnroll(f);
  if (f.type === "vouch") return handleVouchFragment(f);
  return handleGuestQR(f);
}
// 0x15 has a random responder UUID, not a signaling account or a public key.
// Resolve only an authorized project route. Never send S_auth to the rendezvous.
async function handleMode2SAuth(f) {
  if (f.tag !== MODE2_TAG_SAUTH_INVITE || f.v !== 4 || f.pqMode !== "kem" || f.authMode !== "sauth" ||
      !/^[0-9a-f]{32}$/.test(f.projectID)) throw new Failure("mode2-invite");
  mode2ParseUUIDHex(f.ownerUUID);
  mode2ParseUUIDHex(f.inviteUUID);
  const secret = unb64(f.sAuth);
  try {
    if (secret.length !== 32 || mode2IsAllZero(secret)) throw new Failure("mode2-invite");
    const { received } = await rv("GET", "/v2/invites");
    const routes = (received || []).filter(r => r.state === "accepted" && r.project_id === f.projectID &&
      /^[0-9a-f]{32}$/.test(r.owner_id));
    if (routes.length !== 1) throw new Failure("mode2-route");
    const ownerID = routes[0].owner_id;
    const saved = accepted[ownerID + "/" + f.projectID];
    return startMode2Board({ owner_id: ownerID, project_id: f.projectID, seal: {
      owner_name: saved?.owner || shortID(ownerID), project_name: saved?.project || shortID(f.projectID), via: "kem",
    } }, { projectID: f.projectID, ownerUUID: f.ownerUUID, inviteUUID: f.inviteUUID, pqMode: "kem",
      authMode: "sauth", peerUUID: hex(mode2NewUUID()), sAuth: secret.slice() });
  } finally { zeroBytes(secret); }
}

// Trusted provisioning can also supply a 2A invite or paired PCS parameters.
// The configuration is consumed once and never serialized by saveOpen().
function startMode2Board(invite, config) {
  const key = invite.owner_id + "/" + invite.project_id;
  const b = boards.get(key) || new Board(invite);
  if (b.mode2 || (b.ch && !b.ch.over)) {
    zeroBytes(config.sAuth); zeroBytes(config.gateSecret);
    throw new Failure("busy");
  }
  b.mode2 = config;
  b.requireKEM = true;
  show(b);
  b.reconnect(true);
  return b;
}
async function handleVouchFragment(f) {
  setPane(true);
  const det = $("#device-panel");
  if (det) det.open = true;
  const box = $("#add-code");
  if (box) box.value = f.raw || "";
  await addDevice();
}
async function handleGuestQR(f) {
  const ownerAlg = normalizeOwnerAlg(f.ownerAlg);
  const ownerID = await accountID(ownerAlg, f.ownerKey);
  const pin = await dbGet("pins", pinKey(ownerID));
  if (pin && (pin.key !== f.ownerKey || normalizeOwnerAlg(pin.ownerAlg) !== ownerAlg)) { note(say("key-changed", pin.ownerName || ""), true); return; }
  const isV4 = f.v === 4;
  const key = ownerID + "/" + f.projectID;
  const a = accepted[key];
  const existingPsk = isV4 ? await pskGet(ownerID) : null;
  // Short-circuit only when the guest is already accepted AND this invite would neither
  // re-seed (0x13), nor upgrade an unmigrated v3 board to v4, nor upgrade a link-tier PSK to in-person.
  const needsV4Claim = isV4 && (f.type === "reseed" || !existingPsk || (f.type === "qr" && existingPsk.authTier === "link"));
  if (a && !needsV4Claim) {
    openBoard({ owner_id: ownerID, project_id: f.projectID, shared: true, twice: false, all: !!a.all,
      seal: { owner_id: ownerID, project_id: f.projectID, owner_name: a.owner, project_name: a.project, via: a.via || "code", vouch_from: a.vouchFrom } }, true);
    note(`You are already a guest of ${a.project}.`, false);
    return;
  }
  const id = isV4 ? await v4InviteID(unb64(f.secret)) : await qrInviteID(f.secret);
  let p = qrFind(id);
  if (!p) {
    p = { inviteID: id, v: isV4 ? 4 : 3, mode: f.type, ownerID, projectID: f.projectID, ownerAlg, ownerKey: f.ownerKey,
      secret: f.secret, created: Date.now(), expires: Date.now() + QR_TTL_MS, state: "asking", sentAt: 0 };
    qrPending.push(p);
  }
  if (!p.code12) {
    // Shown while the owner still has the claim: they compare the same digits before
    // they tap Let in, for a copied link.
    p.code12 = await safetyCode(f.ownerKey, device.alg, device.key, ownerAlg);
  }
  await saveQrInvites();
  if (!p.reply) note(f.type === "reseed" ? "Refreshing post-quantum key…" : "A board invite is waiting. Asking to join…", false);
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
    const isV4 = p.v === 4;
    const msg = join(isV4 ? "bashboard-guest-qr-claim-v4" : "bashboard-guest-qr-claim-v3",
      p.mode, p.ownerID, p.projectID, p.inviteID, session.id, device.alg, device.key, name, device.label);
    const sig = await sign(device, msg);
    const plain = { v: isV4 ? 4 : 1, mode: p.mode, owner_id: p.ownerID, project_id: p.projectID, invite_id: p.inviteID,
      guest_id: session.id, alg: device.alg, key: device.key, name, label: device.label, nonce, sig };
    const aad = join(isV4 ? "bashboard-guest-qr-v4\nclaim" : "bashboard-guest-qr-v3\nclaim",
      p.mode, p.ownerID, p.projectID, p.inviteID, session.id);
    const blob = isV4 ? await qrSealClaimV4(p.secret, aad, plain, nonce) : await qrSealClaim(p.secret, aad, plain, nonce);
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
  const sealAlg = normalizeOwnerAlg(seal.owner_alg);
  if (!p.ownerKey || seal.owner_key !== p.ownerKey || sealAlg !== normalizeOwnerAlg(p.ownerAlg)) {
    note(say("key-changed", seal.owner_name), true);
    p.state = "done"; await saveQrInvites(); renderBoards(); return;
  }
  const pin = await dbGet("pins", pinKey(p.ownerID));
  if (pin && (pin.key !== seal.owner_key || normalizeOwnerAlg(pin.ownerAlg) !== sealAlg)) {
    note(say("key-changed", pin.ownerName || seal.owner_name), true);
    p.state = "done"; await saveQrInvites(); renderBoards(); return;
  }
  if (pin) { await qrAccept(p, inv, seal); return; }
  const pins = (await dbAll("pins")).filter(x => x.ownerID);
  const other = pins.find(x => x.ownerName && x.ownerName.toLowerCase() === seal.owner_name.toLowerCase());
  p.reply = { invite: { owner_id: inv.owner_id, project_id: inv.project_id }, seal };
  p.code12 = await safetyCode(seal.owner_key, device.alg, device.key, sealAlg);
  const inPerson = p.mode === "qr" || p.mode === "reseed";
  p.warn = other ? (inPerson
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
    let pqPin = null, reseeded = false;
    if (p.v === 4) {
      const sBytes = unb64(p.secret);
      try {
        const res = await pskInstallOrReseed(inv.owner_id, device.id, sBytes, p.mode);
        pqPin = { pqMode: V4_PQ_MODE_PSK, pqSuite: V4_PQ_SUITE_PSK_V1, minV: 4, authTier: res.authTier };
        reseeded = res.reseeded;
      } finally { zeroBytes(sBytes); p.secret = ""; }
    }
    await pinOwner(seal, pqPin);
    await rememberBoard({ invite: { owner_id: inv.owner_id, project_id: inv.project_id }, seal, shared: false, twice: false });
    qrPending = qrPending.filter(x => x !== p);
    await saveQrInvites();
    const key = inv.owner_id + "/" + inv.project_id;
    const existing = boards.get(key);
    if (p.v === 4 && (reseeded || p.mode === "reseed" || existing)) reseedGrace.set(key, Date.now() + 5000);
    if (p.v === 4 && existing && existing.ch && !existing.ch.over) {
      // Reconnect this board cleanly so the host promotes pending CK_{e+1} (or starts v4);
      // active channels on OTHER boards of the same owner keep running uninterrupted.
      existing.ch.end("reseed");
      show(existing);
      existing.reconnect(true);
    } else {
      openBoard({ owner_id: inv.owner_id, project_id: inv.project_id, seal, shared: false, twice: false });
    }
    note(p.v === 4 ? (reseeded ? "Post-quantum key refreshed." : "Post-quantum security active.") : "", false);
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
    const secBytes = unb64(p.secret);
    let seal = null;
    try {
      seal = p.v === 4
        ? await openInviteV4(secBytes, inv.blob, session.id, inv.owner_id, inv.project_id)
        : await openInvite(secBytes, inv.blob, session.id, inv.owner_id, inv.project_id);
    } finally { zeroBytes(secBytes); }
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
const BG_GRACE_MS = 45000;
const BG_WEBAUTHN_GRACE_MS = 120000;
const WAKE_PING_TIMEOUT_MS = 3000;
const ICE_EMPTY_TIMEOUT_MS = 8000;
const SETUP_TIMEOUT_MS = 25000;
const AUTO_RELOAD_KEY = "bb-auto-reload";
const AUTO_RELOAD_SHORT_MS = 5 * 60 * 1000;
const AUTO_RELOAD_LONG_MS = 30 * 60 * 1000;
const AUTO_RELOAD_LONG_MAX = 2;
const ICE_WEDGED_CODES = new Set(["ice-empty", "no-route"]);
const isHidden = () => typeof document !== "undefined" && document.visibilityState === "hidden";

function parseRetryAfter(headerVal, bodyRetryAfter, now = Date.now()) {
  if (typeof bodyRetryAfter === "number" && Number.isFinite(bodyRetryAfter) && bodyRetryAfter > 0) {
    return Math.min(300, Math.max(1, Math.ceil(bodyRetryAfter)));
  }
  if (typeof headerVal === "string" && headerVal.trim()) {
    const trimmed = headerVal.trim();
    if (/^\d+$/.test(trimmed)) {
      const sec = Number(trimmed);
      if (sec > 0) return Math.min(300, Math.max(1, sec));
    }
    const dateMs = Date.parse(trimmed);
    if (Number.isFinite(dateMs)) {
      const diff = Math.ceil((dateMs - now) / 1000);
      if (diff > 0) return Math.min(300, Math.max(1, diff));
    }
  }
  return 0;
}

function jitterMs(ms, factor = 0.25, randFn = Math.random) {
  const base = Math.max(0, Number(ms) || 0);
  const delta = (randFn() * 2 - 1) * factor;
  return Math.max(0, Math.round(base * (1 + delta)));
}

function isTransientAuthError(e) {
  if (!e) return true;
  if (e.transient) return true;
  const st = Number(e.status || 0);
  if (st === 429 || st === 408 || st >= 500) return true;
  const c = String(e.code || "");
  return c === "rate-limited" || c === "network" || c === "busy" || c === "store" || c === "unavailable"
    || /^http-5\d\d$/.test(c) || c === "http-429";
}

class Failure extends Error {
  constructor(code, rv, extra = null) {
    super(code);
    this.code = code;
    this.rv = !!rv;
    if (extra && typeof extra === "object") {
      if (extra.status !== undefined) this.status = extra.status;
      if (extra.retryAfter !== undefined) this.retryAfter = extra.retryAfter;
      if (extra.transient !== undefined) this.transient = !!extra.transient;
    }
  }
}

function httpFailure(res, json, fallbackCode = "network") {
  const status = res ? Number(res.status || 0) : 0;
  const retryAfter = parseRetryAfter(res && res.headers && typeof res.headers.get === "function" ? res.headers.get("Retry-After") : null, json && json.retry_after);
  const code = (json && json.error)
    || (status === 429 ? "rate-limited" : status >= 500 ? "store" : status === 401 ? "unauthorized" : fallbackCode || ("http-" + status));
  const transient = status === 0 || status === 429 || status === 408 || status >= 500
    || code === "rate-limited" || code === "busy" || code === "store" || code === "network";
  return new Failure(code, status > 0, { status, retryAfter, transient });
}

let sessionRefreshLocalLock = Promise.resolve();
function withSessionRefreshLock(fn) {
  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    return navigator.locks.request("bb-session-refresh", fn);
  }
  const next = sessionRefreshLocalLock.catch(() => {}).then(fn);
  sessionRefreshLocalLock = next.catch(() => {});
  return next;
}

async function refreshSession(staleToken = session && session.token) {
  if (!session) throw new Failure("unauthorized");
  return withSessionRefreshLock(async () => {
    if (!session) throw new Failure("unauthorized");
    const latest = await dbGet("kv", "session").catch(() => null);
    if (latest && latest.id === session.id && latest.token && latest.token !== staleToken &&
        latest.expires && Date.parse(latest.expires) > Date.now() + 60000) {
      session = latest;
      return session;
    }
    if (!device) {
      const savedDev = await dbGet("kv", "device").catch(() => null);
      if (!savedDev) throw new Failure("unauthorized", false, { status: 401, transient: false });
      validateStoredDevice(savedDev);
      device = savedDev;
      device.id = await accountID(device.alg, device.key);
    }
    let ch;
    try {
      ch = await fetch(DASH + "/v2/auth/challenge", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: session.id }), credentials: "omit", cache: "no-store" });
    } catch {
      throw new Failure("network", false, { status: 0, transient: true });
    }
    const j = await ch.json().catch(() => ({}));
    if (!ch.ok || !j.challenge) throw httpFailure(ch, j, "network");
    const sig = await sign(device, join("bashboard-signin-v3", session.id, j.challenge));
    let r;
    try {
      r = await fetch(DASH + "/v2/auth", { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "omit", cache: "no-store",
        body: JSON.stringify({ id: session.id, alg: device.alg, key: device.key, challenge: j.challenge, sig }) });
    } catch {
      throw new Failure("network", false, { status: 0, transient: true });
    }
    const out = await r.json().catch(() => ({}));
    if (!r.ok || !out.token) throw httpFailure(r, out, "unauthorized");
    session = { id: out.id, token: out.token, expires: out.expires };
    await dbPut("kv", "session", session);
    return session;
  });
}

async function rv(method, path, body, retry = true) {
  const headers = { "Content-Type": "application/json" };
  const sentToken = session ? session.token : null;
  if (session) headers.Authorization = "Bearer " + session.token;
  let r;
  try { r = await fetch(DASH + path, { method, headers, body: body && JSON.stringify(body), credentials: "omit", cache: "no-store" }); }
  catch { throw new Failure("network", false, { status: 0, transient: true }); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && retry && session) {
    try { await refreshSession(sentToken); }
    catch (e) {
      if (isTransientAuthError(e)) throw e;
      signedOut();
      throw new Failure("unauthorized");
    }
    return rv(method, path, body, false);
  }
  if (r.status === 401 && j.error === "unauthorized" && session) signedOut();
  if (!r.ok) throw httpFailure(r, j);
  return j;
}

let ws = null, wsReady = null, wsWait = 1000, wsNext = 0, offerSeq = 0;
let lastWsPongAt = 0, wakeSeq = 0, wakePingPending = null;
let bgPaused = false, bgGraceTimer = null, hiddenAt = 0, deferredStartOnline = false;
let wakeStaggerTimer = null, lastPeerWakeAt = 0;
const calls = new Map(), offers = new Map(), late = new Set();

function clearWakePing() {
  if (wakePingPending) { clearTimeout(wakePingPending.timer); wakePingPending = null; }
}
function wsHealthyRecently(now = Date.now()) {
  return Boolean(lineConnected && ws && ws.readyState === 1 && lastWsPongAt > 0 && now - lastWsPongAt < 30000);
}
function forceReopenWs(reason = "wake-ping-timeout") {
  clearWakePing();
  const s = ws;
  ws = wsReady = null;
  wsNext = 0;
  if (s) {
    try { s.onclose = s.onmessage = s.onopen = null; } catch {}
    try { s.close(1000, reason); } catch {}
  }
  if (!session) return;
  lineUp(false);
  for (const o of offers.values()) o.no(new Failure("signaling"));
  for (const ch of [...calls.values()]) ch.lineDropped();
  if (!isHidden() && !bgPaused) signal().catch(() => {});
}
function probeWsLiveness(timeoutMs = WAKE_PING_TIMEOUT_MS) {
  const s = ws;
  if (!s || s.readyState !== 1) return false;
  if (wakePingPending && wakePingPending.ws === s) return true;
  clearWakePing();
  const id = "wake-" + ++wakeSeq;
  try {
    s.send(JSON.stringify({ type: "ping", id }));
  } catch {
    forceReopenWs("wake-ping-send-failed");
    return false;
  }
  const timer = setTimeout(() => {
    if (wakePingPending && wakePingPending.id === id && ws === s) {
      forceReopenWs("wake-ping-timeout");
    }
  }, timeoutMs);
  wakePingPending = { id, timer, ws: s };
  return true;
}

function signal(opts = null) {
  const allowHidden = Boolean(opts && opts.allowHidden);
  if (!allowHidden && (isHidden() || bgPaused)) return Promise.reject(new Failure("background"));
  const mine = session;
  wsReady ||= new Promise(ok => setTimeout(ok, Math.max(0, wsNext - Date.now())))
    .then(() => {
      if (!mine || session !== mine) return Promise.reject(new Failure("network"));
      if (!allowHidden && (isHidden() || bgPaused)) { wsReady = null; return Promise.reject(new Failure("background")); }
      return socket();
    });
  return wsReady;
}
function socket() {
  return new Promise((ok, no) => {
    const s = ws = new WebSocket(DASH.replace(/^http/, "ws") + "/v2/ws");
    let full = false, rateLimitedSec = 0;
    s.onopen = () => s.send(JSON.stringify({ type: "hello", v: 2, token: session.token, role: "guest" }));
    s.onmessage = e => {
      let m; try { m = JSON.parse(e.data); } catch { return; }
      lastWsPongAt = Date.now();
      if (m.type === "ready") { wsWait = 1000; lineUp(true); ok(s); showInvites(); queue.pump(); }
      else if (m.type === "pong") {
        if (wakePingPending && wakePingPending.ws === s && (!m.id || wakePingPending.id === m.id)) clearWakePing();
      }
      else if (m.type === "invite" || m.type === "routing-removed") { qrNoteSignal(m); showInvites(); }
      else if (m.type === "offer-sent" && offers.has(m.id)) offers.get(m.id).ok(m.call);
      else if (m.type === "offer-sent" && late.delete(m.id)) s.send(JSON.stringify({ type: "bye", call: m.call, reason: "hangup" }));
      else if (m.type === "error" && offers.has(m.id)) {
        const ra = parseRetryAfter(null, m.retry_after);
        if (m.code === "rate-limited" && ra > rateLimitedSec) rateLimitedSec = ra;
        offers.get(m.id).no(new Failure(m.code, true, { retryAfter: ra }));
      }
      else if (m.type === "error" && m.code === "too-many-sockets") {
        full = true;
        const ra = parseRetryAfter(null, m.retry_after);
        if (ra > rateLimitedSec) rateLimitedSec = ra;
      }
      else if (m.type === "error" && m.code === "rate-limited") {
        const ra = parseRetryAfter(null, m.retry_after);
        if (ra > rateLimitedSec) rateLimitedSec = ra;
      }
      else if (calls.has(m.call)) calls.get(m.call).signaled(m);
    };
    s.onclose = e => {
      if (wakePingPending && wakePingPending.ws === s) clearWakePing();
      if (ws !== s) return no(new Failure("network"));
      ws = wsReady = null;
      no(new Failure("network"));
      if ([4001, 4003].includes(e.code)) return signedOut();
      if (!session) return;
      lineUp(false);
      for (const o of offers.values()) o.no(new Failure("signaling"));
      for (const ch of [...calls.values()]) ch.lineDropped();
      const wasRateLimited = e.code === 1008 || rateLimitedSec > 0;
      wsWait = Math.min(wsWait * 2, 60000);
      if (wasRateLimited) wsWait = Math.max(wsWait, 5000, rateLimitedSec * 1000);
      if (full) wsWait = Math.max(wsWait, 30000, rateLimitedSec * 1000);
      let delay = jitterMs(wsWait, 0.25);
      if (wasRateLimited) delay = Math.max(5000, rateLimitedSec * 1000, delay);
      if (full) delay = Math.max(30000, rateLimitedSec * 1000, delay);
      wsNext = Date.now() + delay;
      if (!isHidden() && !bgPaused) signal().catch(() => {});
    };
  });
}
const sendSignal = m => ws && ws.readyState === 1 && ws.send(JSON.stringify(m));

// ---------------------------------------------------------------- one channel to an owner
function classifyIceCandidate(cand) {
  const s = typeof cand === "string" ? cand : (cand && typeof cand.candidate === "string" ? cand.candidate : "");
  if (!s || !s.trim()) return { empty: true, usable: false, mdns: false, relay: false, type: "" };
  const typMatch = /\btyp\s+([a-z0-9]+)/i.exec(s);
  const type = typMatch ? typMatch[1].toLowerCase() : "";
  const parts = s.trim().split(/\s+/);
  const host = parts.length >= 5 ? parts[4].toLowerCase() : "";
  const mdns = host.endsWith(".local");
  const relay = type === "relay";
  const usable = Boolean(host && !mdns);
  return { empty: false, usable, mdns, relay, type };
}

function readAutoReloadLog(storage = typeof sessionStorage !== "undefined" ? sessionStorage : null, now = Date.now()) {
  if (!storage) return [];
  try {
    const raw = storage.getItem(AUTO_RELOAD_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    return arr.filter(t => typeof t === "number" && Number.isFinite(t) && t <= now + 60000 && now - t < AUTO_RELOAD_LONG_MS);
  } catch { return []; }
}
function canAutoReload(storage = typeof sessionStorage !== "undefined" ? sessionStorage : null, now = Date.now()) {
  const log = readAutoReloadLog(storage, now);
  if (log.length >= AUTO_RELOAD_LONG_MAX) return false;
  if (log.some(t => now - t < AUTO_RELOAD_SHORT_MS)) return false;
  return true;
}
function recordAutoReload(storage = typeof sessionStorage !== "undefined" ? sessionStorage : null, now = Date.now()) {
  const log = readAutoReloadLog(storage, now);
  log.push(now);
  try { if (storage) storage.setItem(AUTO_RELOAD_KEY, JSON.stringify(log)); } catch {}
  return log;
}
function shouldTriggerAutoReload({ code, relayOnly, gotAnswer, visible, online, wsHealthy, ownerPendingActive, iceStreak, storage, now }) {
  if (!visible || !online || !wsHealthy || ownerPendingActive) return { ok: false, reason: "env" };
  if (!ICE_WEDGED_CODES.has(code)) return { ok: false, reason: "code" };
  if (code === "no-route" && !gotAnswer) return { ok: false, reason: "no-answer" };
  if (!relayOnly || iceStreak < 2) return { ok: false, reason: "streak" };
  if (!canAutoReload(storage, now)) return { ok: false, reason: "budget" };
  return { ok: true, reason: "reload" };
}
function performSafeReload() {
  location.replace(location.pathname + location.search);
}

const KNOWN = new Set(["hello", "bind", "ready", "pending", "error", "res", "cont", "device-added", "all",
  "rekey", "ratchet_prepare", "ratchet_commit",
  "term-opened", "term-data", "term-close", "term-err"]);
const ALARM_CODES = new Set(["owner-key", "key-changed", "pq-downgrade", "unsupported-pq", "no-psk"]);
const LOST = { rendezvous: "signaling", answer: "no-answer", route: "no-route", handshake: "handshake", up: "dropped" };
const ENDS = new Set(["removed", "hangup", "too-many-calls", "superseded"]);
class Channel {
  constructor(board) {
    Object.assign(this, {
      board, next: 1, wait: new Map(), queue: [], ctrlOut: [], dataOut: [], parts: new Map(), terms: new Map(),
      early: [], ice: [], chain: Promise.resolve(), phase: "rendezvous",
      isV4: false, v4: null, pskEpoch: 0, pqMode: "", pqSuite: "", _initCK: null,
      sending: false, sendPaused: false, pendingRatchet: null,
      rekeyIntervalMs: V4_REKEY_INTERVAL_MS, rekeyBytes: V4_REKEY_BYTES, rekeyFrames: V4_REKEY_FRAMES,
      iceStats: { total: 0, usable: 0, relay: 0, mdns: 0 }, relayOnly: false, gotAnswer: false, iceEmptyTimer: null,
    });
    this.settled = new Promise(ok => this.settle = ok);
  }
  async prepareSecurity(mode2) {
    const { ownerID } = this.board;
    const [pin, psk] = await Promise.all([dbGet("pins", pinKey(ownerID)), pskGet(ownerID)]);
    if (this.over) return;
    const pinnedPQ = !!(pin && (pin.pqMode || (pin.minV && pin.minV >= 4)));
    if (pinnedPQ && !psk) return this.end("no-psk");
    if (psk) {
      this.isV4 = true;
      this.psk = psk;
      this.pskEpoch = psk.epoch;
      this.authMode = psk.authMode || "";
      this.pqMode = psk.pqMode || V4_PQ_MODE_PSK;
      this.pqSuite = psk.pqSuite || V4_PQ_SUITE_PSK_V1;
      if (!v4ValidateHello(4, this.pqMode, this.pqSuite, this.authMode) ||
          (pin?.pqMode && pin.pqMode !== this.pqMode) || (pin?.pqSuite && pin.pqSuite !== this.pqSuite) ||
          (pin?.authMode && pin.authMode !== this.authMode) || psk.deviceID !== device.id ||
          !Number.isSafeInteger(psk.epoch) || psk.epoch < 0 || (psk.pending &&
          (!Number.isSafeInteger(psk.pending.epoch) || psk.pending.epoch !== psk.epoch + 1)))
        return this.end("pq-downgrade");
      try {
        this._initCK = unb64(psk.ck);
        if (this._initCK.length !== V4_SECRET_BYTES) throw new Error("bad ck length");
      } catch {
        zeroBytes(this._initCK); this._initCK = null;
        return this.end("no-psk");
      }
    }
    if (mode2) await this.configureMode2(mode2, psk);
    if ((this.board.requireKEM || this.board.via === "kem") && this.pqMode !== "kem") return this.end("pq-downgrade");
  }
  async open(opts = null) {
    const { ownerID, projectID } = this.board;
    const allowHidden = Boolean(opts && opts.allowHidden);
    try { await this.prepareSecurity(opts?.mode2); }
    finally { zeroBytes(opts?.mode2?.sAuth); zeroBytes(opts?.mode2?.gateSecret); }
    if (this.over) return;
    const [s, turn, cert] = await Promise.all([signal({ allowHidden }), rv("POST", "/v2/turn", { owner_id: ownerID, project_id: projectID }), certificate()]);
    if (this.over) return;
    this.relayOnly = Boolean(this.board._nextRelayOnly);
    const pc = this.pc = this.relayOnly
      ? new RTCPeerConnection({ iceServers: turn.ice_servers, certificates: [cert], iceTransportPolicy: "relay" })
      : new RTCPeerConnection({ iceServers: turn.ice_servers, certificates: [cert] });
    const dc = this.dc = pc.createDataChannel(this.isV4 ? "bashboard-v4" : "bashboard-v3");
    if (this.isV4) dc.binaryType = "arraybuffer";
    this.nonce = b64(crypto.getRandomValues(new Uint8Array(32)));
    const checkIceEmpty = () => {
      if (!this.over && !this.dcOpen && this.iceStats.usable === 0) this.end("ice-empty");
    };
    pc.onicecandidate = e => {
      if (e.candidate) {
        const cls = classifyIceCandidate(e.candidate);
        if (!cls.empty) {
          this.iceStats.total++;
          if (cls.usable) {
            this.iceStats.usable++;
            if (this.iceEmptyTimer) { clearTimeout(this.iceEmptyTimer); this.iceEmptyTimer = null; }
          }
          if (cls.relay) this.iceStats.relay++;
          if (cls.mdns) this.iceStats.mdns++;
        }
      }
      this.sig({ type: "ice", candidate: e.candidate ? e.candidate.toJSON() : null });
      if (!e.candidate) checkIceEmpty();
    };
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") checkIceEmpty();
    };
    pc.oniceconnectionstatechange = () => {
      if (/connected|completed/.test(pc.iceConnectionState) && this.phase === "route") this.phase = "handshake";
      else if (pc.iceConnectionState === "failed") this.lost();
    };
    pc.onconnectionstatechange = () => pc.connectionState === "failed" && this.lost();
    pc.ondatachannel = e => { e.channel.close(); this.end("bad-frame", true); };
    dc.bufferedAmountLowThreshold = LOW_WATER;
    dc.onbufferedamountlow = () => this.drainOut();
    dc.onopen = () => {
      this.dcOpen = true;
      if (this.iceEmptyTimer) { clearTimeout(this.iceEmptyTimer); this.iceEmptyTimer = null; }
      this.hello(); this.drainOut();
    };
    const then = f => { this.chain = this.chain.then(f).catch(() => this.end("bad-frame", true)); };
    dc.onclose = () => then(() => this.lost());
    dc.onmessage = e => then(() => this.frame(e.data));
    this.later = then;
    await pc.setLocalDescription(await pc.createOffer());
    if (this.over) return;
    if (this.iceStats.usable === 0) {
      this.iceEmptyTimer = setTimeout(() => { this.iceEmptyTimer = null; checkIceEmpty(); }, ICE_EMPTY_TIMEOUT_MS);
    }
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
    this.timer = setTimeout(() => this.state || this.lost(), SETUP_TIMEOUT_MS);
  }
  sig(m) { if (this.call) this.forgot || sendSignal({ ...m, call: this.call }); else this.early.push(m); }
  lost() { this.end(LOST[this.phase]); }
  forget() { calls.delete(this.call); this.forgot = true; }
  lineDropped() { this.forget(); if (!this.dcOpen) this.end("signaling"); }
  async signaled(m) {
    if (m.type === "answer" && !this.pc.remoteDescription) {
      this.gotAnswer = true;
      this.phase = "route";
      await this.pc.setRemoteDescription(m.sdp).catch(() => this.end("handshake"));
      this.ice.splice(0).forEach(c => this.pc.addIceCandidate(c).catch(() => {}));
    } else if (m.type === "ice" && m.candidate) {
      if (this.pc.remoteDescription) this.pc.addIceCandidate(m.candidate).catch(() => {}); else this.ice.push(m.candidate);
    } else if (m.type === "bye") {
      this.forget();
      if (this.dcOpen && !ENDS.has(m.reason)) return;
      const code = ["removed", "too-many-calls", "superseded"].includes(m.reason) ? m.reason : this.dcOpen ? "dropped"
        : m.reason === "peer-gone" ? "owner-gone" : m.reason === "hangup" ? "owner-refused" : LOST[this.phase];
      if (code === "superseded" || !this.dcOpen) {
        if (this.later) this.later(() => this.end(code));
        else this.end(code);
      } else setTimeout(() => (this.later ? this.later(() => this.end(code)) : this.end(code)), 1000);
    } else if (m.type === "error" && !this.dcOpen) {
      const ra = parseRetryAfter(null, m.retry_after);
      if (ra && this.board) this.board._lastRetryAfter = ra;
      this.end(m.code, false, true);
    }
  }
  sendControl(f, opts = {}) {
    if (this.over) return;
    const item = {
      json: typeof f === "string" ? f : (f ? JSON.stringify(f) : ""),
      makeJson: opts.makeJson || null,
      plain: !!opts.plain,
      afterSend: opts.afterSend || null,
    };
    this.ctrlOut.push(item);
    this.drainOut();
  }
  send(f) { this.sendControl(f, { plain: !this.isV4 || !this.v4 }); }
  flush() { this.drainOut(); }
  async drainOut() {
    if (this.sending || this.over) return;
    this.sending = true;
    try {
      while (!this.over && this.dc && this.dc.readyState === "open") {
        let item = null, isControl = false;
        if (this.ctrlOut.length) { item = this.ctrlOut.shift(); isControl = true; }
        else if (!this.sendPaused && this.dataOut.length && this.dc.bufferedAmount <= HIGH_WATER) {
          item = { json: this.dataOut.shift(), plain: !this.isV4 };
        } else break;
        const text = item.makeJson ? item.makeJson() : item.json;
        if (!this.isV4 || item.plain) {
          try { this.dc.send(text); } catch { this.end("dropped"); return; }
          if (item.afterSend) {
            try { await item.afterSend(); } catch { if (this.v4) this.v4.poison(); this.end("crypto-error"); return; }
          }
        } else {
          if (!this.v4) { this.end("crypto-error"); return; }
          let wire;
          try {
            wire = await this.v4.send.seal(V4_FLAG_DATA, enc.encode(text));
          } catch {
            this.v4.poison();
            this.end("crypto-error");
            return;
          }
          if (this.over || !this.dc || this.dc.readyState !== "open") {
            this.v4.poison();
            this.end("dropped");
            return;
          }
          try {
            this.dc.send(wire);
          } catch {
            // CRITICAL (Finding F2): ANY dc.send() error poisons cipher and closes channel immediately.
            this.v4.poison();
            this.end("dropped");
            return;
          }
          if (item.afterSend) {
            try { await item.afterSend(); } catch { this.v4.poison(); this.end("crypto-error"); return; }
          }
          // Layer A guest-initiated outbound RAM-only rekey (never while paused or for control frames).
          if (!isControl && !this.sendPaused && this.v4 &&
              this.v4.send.needsRekey(Date.now(), this.rekeyIntervalMs, this.rekeyBytes, this.rekeyFrames)) {
            await this._sendOutboundRekeyInline();
          }
        }
      }
    } finally {
      this.sending = false;
    }
  }
  async _sendOutboundRekeyInline() {
    if (!this.v4 || this.over || !this.dc || this.dc.readyState !== "open") return;
    const nextGen = this.v4.send.keyGen + 1;
    let wire;
    try {
      wire = await this.v4.send.seal(V4_FLAG_DATA, enc.encode(JSON.stringify({ t: "rekey", key_gen: nextGen })));
    } catch { this.v4.poison(); this.end("crypto-error"); return; }
    try { this.dc.send(wire); } catch { this.v4.poison(); this.end("dropped"); return; }
    try { await this.v4.send.rekey(); } catch { this.v4.poison(); this.end("crypto-error"); }
  }
  triggerRekey() {
    if (!this.isV4 || !this.v4 || this.over || this.sendPaused) return;
    this.sendControl(null, {
      makeJson: () => JSON.stringify({ t: "rekey", key_gen: this.v4.send.keyGen + 1 }),
      afterSend: async () => { if (this.v4) await this.v4.send.rekey(); },
    });
  }
  hello() {
    if (this.said) return;
    this.said = true;
    if (this.isV4) {
      const h = { t: "hello", v: V4_VERSION, nonce: this.nonce, pq_mode: this.pqMode, pq_suite: this.pqSuite, epoch: this.pskEpoch };
      if (this.authMode) h.auth_mode = this.authMode;
      if (this.psk?.pending) h.pending_epoch = this.psk.pending.epoch;
      if (this.m2) {
        h.gate = this.m2.gate;
        h.pq_suites = this.m2.offered;
        if (this.m2.rekey) h.reseed = true;
      }
      this.sendControl(h, { plain: true });
    } else {
      this.sendControl({ t: "hello", v: 3, nonce: this.nonce }, { plain: true });
    }
  }
  async configureMode2(cfg, psk) {
    const { peerUUID, ownerUUID, inviteUUID, authMode, rekey = false } = cfg;
    // Production ABI v3 does not verify Profile 2B signatures.
    if (!["sas", "sauth"].includes(authMode) || cfg.pqMode !== "kem" ||
        (authMode === "sauth" && !inviteUUID && !rekey) ||
        cfg.projectID !== this.board.projectID || !!psk !== rekey ||
        (rekey && (psk.pending || psk.pqMode !== "kem" || psk.authMode !== authMode ||
          psk.epoch >= Number.MAX_SAFE_INTEGER || inviteUUID ||
          (psk.ownerUUID && psk.ownerUUID !== ownerUUID) || (psk.peerUUID && psk.peerUUID !== peerUUID))))
      throw new Failure("pq-downgrade");
    const channelID = mode2BuildChannelID(ownerUUID, peerUUID, inviteUUID || cfg.slotID || peerUUID);
    const offered = rekey ? [psk.pqSuite] : [V4_PQ_SUITE_FHQC5_AES_V1, V4_PQ_SUITE_FHQC5_SHAKE_V1];
    if (inviteUUID) mode2ParseUUIDHex(inviteUUID, "invite_uuid");
    const gate = inviteUUID ? { role: "initiator", peer_uuid: peerUUID, owner_uuid: ownerUUID, invite_uuid: inviteUUID }
      : await mode2BuildHelloGateToken(cfg.gateSecret, "initiator", ownerUUID, peerUUID, peerUUID, ownerUUID);
    const input = authMode === "sas" ? mode2BuildAuthCtx2A(peerUUID, ownerUUID) : cfg.sAuth;
    if (!(input instanceof Uint8Array) || (authMode === "sauth" && (input.length !== 32 || mode2IsAllZero(input))))
      throw new Failure("mode2-invite");
    if (this.over) return;
    this.m2 = { channelID, offered, gate, rekey, input: input.slice(), confirmSAS: cfg.confirmSAS };
    this.isV4 = true;
    this.pqMode = "kem"; this.pqSuite = offered[0]; this.authMode = authMode;
  }
  async startMode2(f) {
    const m = this.m2;
    if (f.epoch !== this.pskEpoch || f.pending_epoch !== undefined) return this.end("bad-epoch");
    this.pqSuite = f.pq_suite;
    let inst;
    try { inst = await mode2WasmLoader.newInstance(); }
    catch { return this.end("mode2-wasm"); }
    if (this.over) { inst.exports.kem_wipe(); return; }
    m.session = new Mode2InitiatorSession(inst, { suiteName: this.pqSuite, authMode: this.authMode,
      channelID: m.channelID, authCtxOrSAuth: m.input, slotLabel: this.board.owner });
    zeroBytes(m.input);
    m.rx = new Mode2BootstrapReassembler();
    for (const chunk of m.session.startMsg1().chunks) this.dc.send(chunk);
  }
  async receiveMode2(data) {
    const m = this.m2;
    const chunk = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
    if (!m.rx || !(chunk instanceof Uint8Array)) return this.end("bad-frame");
    if (m.waiting) {
      if (m.early || !chunk.length || chunk.length > MAX_SIGNED_FRAME + V4_FRAME_OVERHEAD) return this.end("bad-frame");
      m.early = chunk.slice();
      return;
    }
    const msg = m.rx.pushChunk(chunk);
    if (!msg) return;
    const result = m.session.handleMsg2(msg, () => this.end("sas-rejected"));
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.end("bind-timeout"), MODE2_SAS_TIMEOUT_MS + SETUP_TIMEOUT_MS);
    if (this.authMode === "sas") {
      m.waiting = true;
      for (const part of result.chunks) this.dc.send(part);
      // Serialize confirmation with incoming frames. Only one early encrypted
      // owner bind may arrive while the human compares the two codes.
      const { sas12, sessionID, banner } = result;
      const confirm = m.confirmSAS || (b => new Promise(resolve => {
        this.board.box.replaceChildren(h("h3", {}, b.heading), h("p", { className: "code" }, group(b.code, 4)),
          h("p", {}, b.note), h("button", { onclick: () => resolve(true) }, "Codes match"),
          h("button", { onclick: () => resolve(false) }, "Cancel"));
      }));
      Promise.resolve(confirm(banner, sessionID.slice())).then(ok => this.later(async () => {
        if (this.over) return;
        if (ok !== true) return this.end("sas-rejected");
        const { ck0 } = m.session.confirmSAS(sas12, sessionID);
        await this.installMode2Cipher(ck0);
        if (m.early) await this.frame(m.early);
      })).catch(() => this.end("sas-rejected"));
      return;
    }
    await this.installMode2Cipher(result.ck0);
    if (!this.over) for (const part of result.chunks) this.dc.send(part);
  }
  async installMode2Cipher(ck0) {
    const { ownerID, projectID } = this.board, m = this.m2;
    const cid = v4ChannelID(ownerID, device.id);
    let ck = ck0;
    try {
      if (m.rekey) {
        const ikm = concat(this._initCK, ck0);
        this.pskEpoch++;
        try { ck = await hkdfSha256(ikm, enc.encode("bashboard-v4-kem-rekey"),
          concat(lp16(enc.encode(cid)), be64(this.pskEpoch)), 32); }
        finally { zeroBytes(ikm); }
      }
      const cipher = await V4ChannelCipher.create("guest", cid, projectID, this.fps[1], this.fps[0],
        this.ownerNonce, this.nonce, "kem", this.pqSuite, this.pskEpoch, ck);
      if (this.over) { cipher.poison(); return; }
      this.v4 = cipher;
      this.mode2Pending = { ck: ck.slice(), peerUUID: m.gate.peer_uuid, ownerUUID: m.gate.owner_uuid };
      this.m2 = null;
    } finally {
      zeroBytes(this._initCK); this._initCK = null;
      zeroBytes(ck0); zeroBytes(ck); m.session.wipe();
    }
  }
  async decryptV4Inbound(wire) {
    // Seam 3 implicit commit promotion (Finding F5 safe: candidate never mutates recv or clears pendingRatchet on failure).
    const pr = this.pendingRatchet;
    if (pr) {
      const hdr = v4ParseHeader(wire);
      if (hdr && hdr.version === V4_WIRE_VERSION && hdr.keyGen === this.v4.recv.keyGen + 1 && hdr.seqNoBig === 0n) {
        const cand = await this.v4.recv.cloneAndMixEpoch(pr.epoch, pr.nextCK);
        let opened;
        try {
          opened = await cand.open(wire);
        } catch (e) {
          cand.poison();
          this.v4.poison();
          throw e;
        }
        try {
          await pskConfirmEpoch(this.board.ownerID, pr.epoch, pr.nextCK);
          this.v4.adoptRecv(cand);
        } catch (e) { cand.poison(); this.v4.poison(); throw e; }
        zeroBytes(pr.nextCK);
        this.pendingRatchet = null;
        this.pskEpoch = pr.epoch;
        this.sendPaused = false;
        this.drainOut();
        return opened.plaintext;
      }
    }
    const opened = await this.v4.recv.open(wire);
    return opened.plaintext;
  }
  async frame(data) {
    if (this.over) return;
    if (this.m2 && typeof data !== "string") {
      try { await this.receiveMode2(data); } catch { this.end("crypto-error"); }
      return;
    }
    let text = null, frameBytes = 0;
    if (!this.isV4 || !this.v4) {
      if (typeof data !== "string") return this.end("bad-frame", true);
      frameBytes = enc.encode(data).length;
      if (frameBytes > MAX_SIGNED_FRAME) return this.end("bad-frame", true);
      text = data;
    } else if (!this.bound && typeof data === "string" && enc.encode(data).length <= MAX_FRAME) {
      // Pre-bind cleartext error frame from owner if owner's ResolveHello failed before switching to binary.
      let errObj = null;
      try { errObj = JSON.parse(data); } catch {}
      if (!errObj || typeof errObj !== "object" || errObj.t !== "error") {
        this.v4.poison();
        return this.end("bad-frame", true);
      }
      frameBytes = enc.encode(data).length;
      text = data;
    } else {
      // Post-hello in v4: EVERY frame MUST be binary AES-256-GCM.
      let wire = null;
      if (data instanceof ArrayBuffer) wire = new Uint8Array(data);
      else if (data instanceof Uint8Array) wire = data;
      else if (typeof Blob !== "undefined" && data instanceof Blob) wire = new Uint8Array(await data.arrayBuffer());
      else {
        this.v4.poison();
        return this.end("bad-frame", true);
      }
      if (wire.length > MAX_SIGNED_FRAME + V4_FRAME_OVERHEAD + 1024) {
        this.v4.poison();
        return this.end("bad-frame", true);
      }
      let pt;
      try { pt = await this.decryptV4Inbound(wire); }
      catch {
        if (this.v4) this.v4.poison();
        return this.end("crypto-error");
      }
      frameBytes = pt.length;
      try { text = dec.decode(pt); } catch { this.v4.poison(); return this.end("bad-frame"); }
    }
    let f = null;
    try { f = JSON.parse(text); } catch {}
    if (!f || typeof f !== "object" || Array.isArray(f) || !KNOWN.has(f.t)) return this.end("bad-frame", true);
    if (!validV4Control(f)) return this.end("bad-ratchet", true);
    const frameCap = (f.t === "bind" || f.t === "add-device") ? MAX_SIGNED_FRAME : MAX_FRAME;
    if (frameBytes > frameCap) {
      if (this.v4) this.v4.poison();
      return this.end("bad-frame", true);
    }
    const { ownerID, projectID } = this.board;
    if (this.isV4 && !this.v4 && f.t !== "hello" && f.t !== "error") return this.end("bad-frame");
    if (f.t === "hello" && this.isV4 && (frameBytes > 4096 || f.pq_suites !== undefined ||
        f.gate !== undefined || f.reseed !== undefined)) return this.end("bad-frame");
    if (f.t === "hello") {
      if (this.ownerNonce) return this.end("bad-frame", true);
      if (!this.isV4) {
        if (await isOwnerPQPinned(ownerID)) return this.end("pq-downgrade", true);
        if (f.v !== 3) return this.end("version", true);
        if (typeof f.nonce !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(f.nonce)) return this.end("bad-frame", true);
        this.ownerNonce = f.nonce;
        this.hello();
        const own = sdpFingerprint(this.pc.currentLocalDescription?.sdp), peer = sdpFingerprint(this.pc.currentRemoteDescription?.sdp);
        if (!own || !peer) return this.end("owner-key");
        this.fps = [own, peer];
        this.sendControl({ t: "bind", id: device.id, alg: device.alg, key: device.key, label: device.label,
          sig: await sign(device, bindMessage("guest", ownerID, device.id, projectID, own, peer, f.nonce)) }, { plain: true });
      } else {
        // Unified FSR-v4 hello validation (Seam 1 + DS-6 fail-closed mode/suite/auth_mode pinning).
        if (typeof f.v !== "number" || f.v < V4_VERSION || !f.pq_mode) return this.end("pq-downgrade", true);
        if (!v4ValidateHello(f.v, f.pq_mode, f.pq_suite, f.auth_mode)) return this.end("unsupported-pq", true);
        if (f.pq_mode !== this.pqMode || (this.m2 ? !this.m2.offered.includes(f.pq_suite) : f.pq_suite !== this.pqSuite) || (this.authMode && f.auth_mode !== this.authMode))
          return this.end("pq-downgrade", true);
        if (typeof f.nonce !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(f.nonce)) return this.end("bad-frame", true);
        if (!Number.isSafeInteger(f.epoch) || f.epoch < 0 || (f.pending_epoch !== undefined &&
            (!Number.isSafeInteger(f.pending_epoch) || f.pending_epoch !== f.epoch + 1))) return this.end("bad-epoch");
        if (!this.m2 && f.epoch > this.pskEpoch && !this.board._epochStaleRetried) {
          const fresh = await pskGet(ownerID);
          if (fresh?.epoch > this.pskEpoch) {
            this.board._epochStaleRetried = true;
            return this.end("epoch-stale-retry");
          }
        }
        if (Math.abs(f.epoch - this.pskEpoch) > 1) return this.end("bad-epoch");
        this.cancelStale = f.epoch === this.pskEpoch && this.psk?.pending?.kind === "symmetric";
        this.ownerNonce = f.nonce;
        this.hello();
        const own = sdpFingerprint(this.pc.currentLocalDescription?.sdp), peer = sdpFingerprint(this.pc.currentRemoteDescription?.sdp);
        if (!own || !peer) return this.end("owner-key");
        this.fps = [own, peer];
        if (this.m2) return this.startMode2(f);
        if (!this._initCK) return this.end("no-psk");
        const ck = this._initCK; this._initCK = null;
        try {
          const cid = v4ChannelID(ownerID, device.id);
          if (f.epoch > this.pskEpoch) {
            this.nextBindCK = this.psk.pending ? unb64(this.psk.pending.ck) : await v4DeriveNextEpochCK(ck, cid, f.epoch);
            this.pskEpoch = f.epoch;
          }
          if (this.over) { zeroBytes(ck); zeroBytes(this.nextBindCK); return; }
          const cipher = await V4ChannelCipher.create("guest", cid, projectID, peer, own, f.nonce, this.nonce,
            this.pqMode, this.pqSuite, this.pskEpoch, this.nextBindCK || ck);
          if (this.over) { cipher.poison(); zeroBytes(ck); return; }
          this.v4 = cipher;
        } catch {
          zeroBytes(ck);
          return this.end("crypto-error", true);
        }
        zeroBytes(ck);
        // Immediately encrypt guest's bind frame under K_g2o(0)!
        this.sendControl({ t: "bind", id: device.id, alg: device.alg, key: device.key, label: device.label,
          sig: await sign(device, bindMessage("guest", ownerID, device.id, projectID, own, peer, f.nonce)) });
      }
    } else if (f.t === "bind") {
      if (!this.fps || this.bound) return this.end("bad-frame", true);
      let pin = await dbGet("pins", pinKey(ownerID));
      if (pin) this.board.seen = f.key;
      this.board.seenAlg = f.alg;
      const bindAlg = normalizeOwnerAlg(f.alg);
      if ((!pin && (!this.mode2Pending || this.psk)) ||
          (pin && (f.key !== pin.key || bindAlg !== normalizeOwnerAlg(pin.ownerAlg))) ||
          await accountID(bindAlg, f.key) !== ownerID ||
          !await verifyOwner(f.key, f.sig, bindMessage("owner", ownerID, device.id, projectID, this.fps[1], this.fps[0], this.nonce), bindAlg))
        return this.end("key-changed", true);
      if (this.over) return;
      if (this.mode2Pending) {
        const { ck, peerUUID, ownerUUID } = this.mode2Pending;
        const pq = { pqMode: "kem", pqSuite: this.pqSuite, authMode: this.authMode, authTier: this.authMode };
        const at = new Date().toISOString();
        pin = { ownerID, ownerName: this.board.owner, at, ...pin, ...pq, key: f.key, ownerAlg: bindAlg, matched: true, minV: 4 };
        try {
          await commitMode2Bind(pin, { ownerID, deviceID: device.id, peerUUID, ownerUUID, ...pq,
            epoch: this.pskEpoch, ck: b64(ck), updatedAt: at }, this.psk);
        } catch { return this.end("unavailable"); }
        finally { zeroBytes(ck); this.mode2Pending = null; }
        if (this.over) return;
        this.board.pin = pin;
        this.board.requireKEM = true;
        this.sendControl({ t: "bind", id: device.id, alg: device.alg, key: device.key, label: device.label,
          sig: await sign(device, bindMessage("guest", ownerID, device.id, projectID, this.fps[0], this.fps[1], this.ownerNonce)) });
      }
      if (this.nextBindCK) {
        try { await pskConfirmEpoch(ownerID, this.pskEpoch, this.nextBindCK, this.psk); }
        catch { return this.end("bad-epoch"); }
        finally { zeroBytes(this.nextBindCK); this.nextBindCK = null; }
      } else if (this.cancelStale) {
        // The verified owner stayed at e after a lost ACK. Discard only the
        // symmetric prepare present in the exact snapshot used for this dial.
        const snapshot = this.psk, rec = { ...snapshot };
        delete rec.pending;
        try { await withPskLock(ownerID, () => pskPutCAS(ownerID, snapshot.epoch, rec, snapshot)); }
        catch { return this.end("bad-epoch"); }
      }
      this.psk = null;
      this.bound = true;
      if (this.isV4 && (!pin.pqMode || (pin.minV || 0) < 4)) {
        pin.pqMode = this.pqMode; pin.pqSuite = this.pqSuite; pin.minV = 4;
        await dbPut("pins", pinKey(ownerID), pin).catch(() => {});
      }
    } else if (!this.bound) {
      if (f.t !== "error") return this.end("bad-frame", true);
      // Pre-bind epoch-stale recovery: if a sibling tab advanced psks[ownerID], re-read and retry once cleanly!
      if (this.isV4 && f.code === "epoch-stale" && !this.board._epochStaleRetried) {
        const fresh = await pskGet(ownerID).catch(() => null);
        if (fresh && fresh.epoch > this.pskEpoch) {
          this.board._epochStaleRetried = true;
          return this.end("epoch-stale-retry");
        }
      }
      if (f.code === "superseded") return this.end("superseded");
      if (ALARM_CODES.has(f.code) || f.code === "epoch-stale" || f.code === "bad-epoch" || f.code === "crypto-error")
        return this.end(f.code);
      return this.end(f.code === "version" ? "version" : "unproven");
    } else if (f.t === "pending" || f.t === "ready") {
      this.state = f.t; this.phase = "up"; clearTimeout(this.timer);
      if (this.iceEmptyTimer) { clearTimeout(this.iceEmptyTimer); this.iceEmptyTimer = null; }
      if (f.t === "ready") {
        this.board._epochStaleRetried = false;
        this.board._nextRelayOnly = false;
        this.board._iceFailStreak = 0;
        this.board._reloadBudgetSpent = false;
        this.board.bgPaused = false;
        this.board.bgDeferred = false;
        reseedGrace.delete(this.board.key);
        broadcastTabClaim(this.board);
      }
      this.settle();
      this.board.update(); this.pump();
    } else if (f.t === "all" && typeof f.project_id === "string" && /^[0-9a-f]{32}$/.test(f.project_id)) {
      this.board.upgradeToAll(f.project_id, typeof f.owner_name === "string" && f.owner_name ? f.owner_name : this.board.owner);
    } else if (f.t === "rekey") {
      if (!this.isV4 || !this.v4) return this.end("bad-frame", true);
      await this.handleRekey(f);
    } else if (f.t === "ratchet_prepare") {
      if (!this.isV4 || !this.v4) return this.end("bad-frame", true);
      await this.handleRatchetPrepare(f);
    } else if (f.t === "ratchet_commit") {
      if (!this.isV4 || !this.v4) return this.end("bad-frame", true);
      await this.handleRatchetCommit(f);
    } else if (f.t === "term-opened" || f.t === "term-data" || f.t === "term-close" || f.t === "term-err") {
      this.onTermFrame(f);
    } else if (f.t === "error" && f.id === undefined) this.end(f.code);
    else if (f.t === "res" || f.t === "cont") this.piece(f);
    else this.deliver(f.id, f);
  }
  async handleRekey(f) {
    if (!Number.isSafeInteger(f.key_gen) || f.key_gen !== this.v4.recv.keyGen + 1) {
      this.v4.poison();
      return this.end("bad-ratchet", true);
    }
    try { await this.v4.recv.rekey(); }
    catch { this.v4.poison(); return this.end("crypto-error"); }
    // Outbound rotation is independent and driven by drainOut().
  }
  async handleRatchetPrepare(f) {
    if (!validV4Control(f) || this.pendingRatchet || !Number.isSafeInteger(f.epoch) || f.epoch !== this.v4.recv.epoch + 1 || f.reseed) {
      this.v4.poison();
      return this.end("bad-ratchet", true);
    }
    this.sendPaused = true;
    const expectedEpoch = f.epoch - 1;
    let adv;
    try {
      adv = await pskAdvanceEpoch(this.board.ownerID, device.id, expectedEpoch, null, true);
    } catch (e) {
      this.sendPaused = false;
      this.v4.poison();
      if (e && e.code === "epoch-mismatch" && !this.board._epochStaleRetried) {
        const cur = await pskGet(this.board.ownerID).catch(() => null);
        if (cur && cur.epoch > expectedEpoch) {
          this.board._epochStaleRetried = true;
          return this.end("epoch-stale-retry");
        }
      }
      return this.end("bad-ratchet", true);
    }
    const nextEp = adv.epoch;
    const nextCKForSend = new Uint8Array(adv.nextCK);
    let kConf = null;
    try {
      kConf = await v4DeriveConfirmKey(adv.nextCK, this.v4.channelID, nextEp);
      const proofP = await v4ComputeRatchetProofP(kConf, this.v4.transcriptHash, nextEp);
      const expectedProofO = await v4ComputeRatchetProofO(kConf, this.v4.transcriptHash, nextEp, proofP);
      zeroBytes(kConf); kConf = null;
      this.pendingRatchet = { epoch: nextEp, nextCK: adv.nextCK, expectedProofO };
      this.sendControl({ t: "ratchet_ack", epoch: nextEp, proof: b64(proofP) }, {
        afterSend: async () => {
          try { if (this.v4) await this.v4.send.mixEpoch(nextEp, nextCKForSend); }
          finally { zeroBytes(nextCKForSend); }
        },
      });
    } catch {
      zeroBytes(kConf); zeroBytes(nextCKForSend); zeroBytes(adv.nextCK);
      this.pendingRatchet = null;
      this.sendPaused = false;
      this.v4.poison();
      this.end("crypto-error");
    }
  }
  async handleRatchetCommit(f) {
    const pr = this.pendingRatchet;
    if (!pr || !Number.isSafeInteger(f.epoch) || f.epoch !== pr.epoch || typeof f.proof !== "string") {
      this.v4.poison();
      return this.end("bad-ratchet", true);
    }
    let got;
    try { got = unb64(f.proof); } catch { this.v4.poison(); return this.end("bad-ratchet", true); }
    if (!ctEqual(got, pr.expectedProofO)) {
      this.v4.poison();
      return this.end("bad-ratchet", true);
    }
    try { await pskConfirmEpoch(this.board.ownerID, pr.epoch, pr.nextCK); }
    catch { return this.end("bad-ratchet"); }
    this.pendingRatchet = null;
    try { await this.v4.recv.mixEpoch(pr.epoch, pr.nextCK); }
    catch { zeroBytes(pr.nextCK); this.v4.poison(); return this.end("crypto-error"); }
    zeroBytes(pr.nextCK);
    this.pskEpoch = pr.epoch;
    this.sendPaused = false;
    this.drainOut();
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
      this.dataOut.push(...pieces({ ...q.f, id }, q.body));
      this.drainOut();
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
  onTermFrame(f) {
    const sid = typeof f.sid === "string" ? f.sid : "";
    if (!sid) return;
    const cb = this.terms.get(sid);
    if (f.t === "term-close" || f.t === "term-err") this.terms.delete(sid);
    if (cb) try { cb(f); } catch {}
  }
  termOpen(sid, path, cols, rows, cb) {
    if (this.over || this.state !== "ready") {
      try { cb({ t: "term-err", sid, code: this.code || "reconnecting", message: "channel not ready" }); } catch {}
      return;
    }
    this.terms.set(sid, cb);
    this.dataOut.push(JSON.stringify({ t: "term-open", sid, path, cols, rows }));
    this.drainOut();
  }
  termSend(sid, data, bin) {
    if (this.over || !this.terms.has(sid)) return;
    this.dataOut.push(JSON.stringify({ t: "term-data", sid, data, bin: !!bin }));
    this.drainOut();
  }
  termResize(sid, cols, rows) {
    if (this.over || !this.terms.has(sid)) return;
    this.dataOut.push(JSON.stringify({ t: "term-resize", sid, cols, rows }));
    this.drainOut();
  }
  termAck(sid, ack) {
    if (this.over || !this.terms.has(sid) || !(ack > 0)) return;
    this.dataOut.push(JSON.stringify({ t: "term-ack", sid, ack }));
    this.drainOut();
  }
  termClose(sid, code, reason) {
    this.terms.delete(sid);
    if (this.over) return;
    this.dataOut.push(JSON.stringify({ t: "term-close", sid, close_code: code || 1000, message: reason || "" }));
    this.drainOut();
  }
  end(code, tell, rv, opts = null) {
    if (this.over) return;
    this.over = true; this.code = code; clearTimeout(this.timer);
    if (this.m2) { this.m2.session?.wipe(); zeroBytes(this.m2.input); this.m2 = null; }
    zeroBytes(this.mode2Pending?.ck); this.mode2Pending = null;
    zeroBytes(this.nextBindCK); this.nextBindCK = this.psk = null;
    if (this.iceEmptyTimer) { clearTimeout(this.iceEmptyTimer); this.iceEmptyTimer = null; }
    this.ctrlOut = []; this.dataOut = []; this.sendPaused = false;
    for (const [sid, cb] of this.terms) {
      try { cb({ t: "term-close", sid, close_code: 1006, message: code || "closed" }); } catch {}
    }
    this.terms.clear();
    if (this._initCK) { zeroBytes(this._initCK); this._initCK = null; }
    if (this.pendingRatchet) { zeroBytes(this.pendingRatchet.nextCK); this.pendingRatchet = null; }
    if (tell && this.dc && this.dc.readyState === "open") {
      if (this.isV4 && this.v4) {
        if (!this.sending && !this.v4.send.poisoned) {
          const v4 = this.v4, dc = this.dc;
          v4.send.seal(V4_FLAG_DATA, enc.encode(JSON.stringify({ t: "error", code, message: "" })))
            .then(w => { try { if (dc.readyState === "open") dc.send(w); } catch {} })
            .catch(() => {})
            .finally(() => v4.poison());
        } else {
          this.v4.poison();
        }
      } else {
        try { this.dc.send(JSON.stringify({ t: "error", code, message: "" })); } catch {}
      }
    } else if (this.v4) {
      this.v4.poison();
    }
    if (this.call && !this.forgot) { calls.delete(this.call); sendSignal({ type: "bye", call: this.call, reason: "hangup" }); }
    const syncClose = Boolean(opts && opts.sync) || !tell;
    if (syncClose) {
      try { if (this.pc) this.pc.close(); } catch {}
    } else {
      setTimeout(() => { try { if (this.pc) this.pc.close(); } catch {} }, 300);
    }
    [...this.wait.values(), ...this.queue].forEach(q => q.no(new Failure(code)));
    this.settle();
    this.board.gone(code, rv, this);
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
  "mode2-route": "This Mode 2 invite needs one accepted route to the board. Ask the owner to check access.",
  "mode2-invite": "This Mode 2 invite is damaged or expired. Ask the owner for a new one.",
  "mode2-wasm": "The verified Mode 2 module could not be loaded.",
  "sas-rejected": "Pairing cancelled. The session code was declined or expired.",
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
  "pq-downgrade": "Stop: this connection tried to downgrade from post-quantum security (v4) to classical v3. The board will not load. Tell @ (by phone or in person) before you do anything else.",
  "unsupported-pq": "Stop: @'s machine requested an unsupported post-quantum mode or suite. The board will not load. Update the loader or tell @ before continuing.",
  "no-psk": "Stop: this device is pinned to post-quantum security for @, but its post-quantum root key is missing. Do not fall back to classical security; scan a fresh in-person QR from @ to re-pair.",
  "epoch-stale": "This tab's post-quantum ratchet key is behind @'s machine. Reload or scan a fresh in-person QR from @.",
  "epoch-stale-retry": "Refreshing post-quantum ratchet state from another tab…",
  "bad-epoch": "This device's post-quantum ratchet state doesn't match @'s machine. Scan a fresh in-person QR from @ to re-seed.",
  "bad-ratchet": "Post-quantum ratchet confirmation failed. Reconnect; if this keeps happening, scan a fresh in-person QR from @.",
  "ratchet-timeout": "The post-quantum key checkpoint timed out. Reconnect.",
  "crypto-error": "Post-quantum frame encryption or authentication failed. Reconnect; if this keeps happening, tell @.",
  "pq-required": "Adding a post-quantum device requires an open post-quantum (v4) board connection.",
  superseded: "Connected in another tab.",
  background: "Paused while in the background.",
  "ice-empty": "No network path gathered for @'s machine.",
};
const say = (code, owner = "") => (SAY[code] || `Something went wrong (${code}).`).replaceAll("@", owner);
const boards = new Map();
const reseedGrace = new Map();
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
  "owner-offline", "shutdown", "too-many-calls", "rate-limited", "busy", "too-many-sockets", "bind-timeout", "unavailable", "store",
  "epoch-stale-retry", "ratchet-timeout", "ice-empty"]);
const TRIES = 6;
let autoReloading = false;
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
    if (this.busy || this.timer || !this.list.length || autoReloading) return;
    const nextB = this.list[0];
    if ((isHidden() || bgPaused) && !nextB._manual) return;
    const b = this.busy = this.list.shift();
    const wasManual = Boolean(b._manual);
    b._manual = false;
    const code = await b.attempt(wasManual).catch(e => {
      if (e && e.retryAfter) b._lastRetryAfter = e.retryAfter;
      return (e && e.code) || "network";
    });
    this.busy = null;
    if (autoReloading) return;
    let pause = 0;
    if (!code) { this.wait = b.tries = 0; b._lastRetryAfter = 0; }
    else if (AGAIN.has(code) && !b.closed && !b.hibernated && !b.bgPaused && !b._reloadBudgetSpent && code !== "superseded") {
      this.wait = Math.min(Math.max(this.wait * 2, this.base), 30 * this.base);
      pause = jitterMs(this.wait, 0.25);
      if (code === "rate-limited") pause = Math.max(5000, (b._lastRetryAfter || 0) * 1000, pause);
      else if (b._lastRetryAfter) pause = Math.max(b._lastRetryAfter * 1000, pause);
      if ((b.tries = (b.tries || 0) + 1) < TRIES) {
        if (isHidden() || bgPaused) { b.bgDeferred = true; }
        else { this.list.push(b); b.retrying(pause); }
      } else b.stuck();
    }
    if (this.list.length && (!isHidden() || this.list[0]._manual) && !bgPaused) {
      this.timer = setTimeout(() => { this.timer = null; this.pump(); }, pause);
    }
  }
}
const queue = new Queue();

// Multi-tab lease & wake coordination: ends 2-tab superseded ping-pong and staggers visible sibling wakes.
const TAB_ID = hex(crypto.getRandomValues(new Uint8Array(8)));
let tabBC = null;
function handleTabLeaseMessage(m) {
  if (!m || typeof m !== "object" || m.tab === TAB_ID) return;
  if (m.t === "wake") {
    lastPeerWakeAt = Date.now();
    return;
  }
  if (m.t === "claim" && typeof m.key === "string") {
    const b = boards.get(m.key);
    if (b && !b.closed && !b.hibernated && b.code !== "superseded") {
      b.markSuperseded();
    }
  }
}
try {
  if (typeof BroadcastChannel !== "undefined") {
    tabBC = new BroadcastChannel("bb-tab-lease");
    tabBC.onmessage = e => handleTabLeaseMessage(e && e.data);
  }
} catch {}
function broadcastTabClaim(board) {
  if (!tabBC || !board) return;
  try { tabBC.postMessage({ t: "claim", tab: TAB_ID, key: board.key, ownerID: board.ownerID, projectID: board.projectID, ts: Date.now() }); } catch {}
}
function broadcastTabWake() {
  if (!tabBC) return;
  try { tabBC.postMessage({ t: "wake", tab: TAB_ID, ts: Date.now() }); } catch {}
}

// Forget all sibling per-board entries for ownerID when upgrading to All boards,
// preserving entries for other owners and the target All-boards entry itself.
function pruneOwnerSiblingBoards(accMap, boardsMap, ownerID, allKey) {
  const removedAcceptedKeys = [];
  if (accMap && typeof accMap === "object") {
    for (const [k, entry] of Object.entries(accMap)) {
      if (k === allKey) continue;
      const entryOwner = (entry && entry.ownerID) || (typeof k === "string" && k.includes("/") ? k.split("/")[0] : "");
      const isAll = !!(entry && (entry.all || entry.project === "All boards"));
      if (entryOwner === ownerID && !isAll) {
        delete accMap[k];
        removedAcceptedKeys.push(k);
      }
    }
  }
  const siblingBoards = [];
  if (boardsMap && typeof boardsMap.values === "function") {
    for (const sb of [...boardsMap.values()]) {
      if (!sb || sb.key === allKey || sb.all) continue;
      if (sb.ownerID === ownerID) siblingBoards.push(sb);
    }
  }
  return { removedAcceptedKeys, siblingBoards };
}

// Detect a LOADER_ONE board rename from a 200 GET /api/projects JSON response.
// Matches strictly on single-project payload, matching project_id, and valid slug.
function detectRenamedProject(body, { all, project, projectID }) {
  if (all || typeof body !== "string" || typeof projectID !== "string" || !projectID) return null;
  let j;
  try { j = JSON.parse(body); } catch { return null; }
  if (!j || !Array.isArray(j.projects) || j.projects.length !== 1) return null;
  const p = j.projects[0];
  if (!p || typeof p.project_id !== "string" || p.project_id !== projectID) return null;
  if (typeof p.name !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(p.name)) return null;
  if (p.name === project) return null;
  return p.name;
}

class Board {
  constructor(invite) {
    Object.assign(this, { ownerID: invite.owner_id, projectID: invite.project_id, owner: invite.seal.owner_name,
      project: invite.seal.project_name, via: invite.seal.via, shared: invite.shared, vouchFrom: invite.seal.vouch_from || "", twice: invite.twice });
    this.all = !!(invite.all || invite.seal.project_name === "All boards");
    this.unified = false;
    this._wasUnified = false;
    this._nextRelayOnly = false;
    this._iceFailStreak = 0;
    this._reloadBudgetSpent = false;
    this._lastRetryAfter = 0;
    this.bgPaused = false;
    this.bgDeferred = false;
    this._manual = false;
    this.accessTier = this.all ? "all_lease" : ((accepted[invite.owner_id + "/" + invite.project_id] && accepted[invite.owner_id + "/" + invite.project_id].accessTier) || "guest");
    this.hibernated = false;
    this.lastSeen = null;
    this.termSids = new Set();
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
    if (first) {
      this.tries = 0;
      this._manual = true;
      this._nextRelayOnly = false;
      this._iceFailStreak = 0;
      this._reloadBudgetSpent = false;
      this._lastRetryAfter = 0;
      this.bgPaused = false;
      this.bgDeferred = false;
      if (this.code === "superseded") {
        this.code = null;
        broadcastTabClaim(this);
      }
    }
    this.status.className = "status";
    if (!this.html && !queue.has(this)) { this.box.replaceChildren(); this.status.textContent = `Waiting to connect to ${this.owner}'s machine…`; }
    else if (this.html) { this.status.textContent = `Reconnecting to ${this.owner}'s machine…`; }
    queue.add(this, first); renderBoards();
  }
  takeOver() {
    this.code = null;
    this.status.className = "status";
    this.status.textContent = "";
    this.box.replaceChildren();
    broadcastTabClaim(this);
    this.reconnect(true);
  }
  markSuperseded() {
    if (this.closed) return;
    queue.drop(this);
    if (this.ch && !this.ch.over) {
      this.ch.end("superseded", false, false, { sync: true });
      return;
    }
    this.ch = null;
    this.code = "superseded";
    this.bgPaused = false;
    this.bgDeferred = false;
    this.renderSuperseded();
    renderBoards();
    syncUnified();
    notifyPlane();
  }
  renderSuperseded() {
    this.el.classList.remove("alarm");
    if (this.html) {
      this.box.replaceChildren();
      this.status.className = "status calm";
      this.status.replaceChildren(
        h("span", { className: "status-msg" }, "Connected in another tab — "),
        h("button", { type: "button", className: "status-act", "data-use-here": "", onclick: () => this.takeOver() }, "Tap to use here"),
      );
    } else {
      this.status.className = "status";
      this.status.textContent = "";
      this.box.replaceChildren(
        h("p", { className: "calm-msg" }, "Connected in another tab"),
        h("p", { className: "hint" }, "This board is active in another tab of this browser."),
        h("div", { className: "codebox-acts" },
          h("button", { type: "button", className: "pill primary", "data-use-here": "", onclick: () => this.takeOver() }, "Tap to use here")),
      );
    }
  }
  async attempt(allowHidden = false) {
    if (this.closed) return null;
    if (this !== current && channelPool.size >= channelPool.max && !channelPool.has(this.key)) {
      this.hibernate();
      return null;
    }
    this.hibernated = false;
    this.bgPaused = false;
    this.bgDeferred = false;
    this._lastRetryAfter = 0;
    const evicted = channelPool.admit(this.key, current ? current.key : this.key);
    for (const ek of evicted) {
      const eb = boards.get(ek);
      if (eb && eb !== this && eb !== current) eb.hibernate();
    }
    this.status.className = "status";
    if (!this.html) { this.box.replaceChildren(); this.el.classList.remove("alarm"); this.status.textContent = `Connecting to ${this.owner}'s machine…`; }
    renderBoards();
    this.pin = await dbGet("pins", pinKey(this.ownerID));
    if (!this.pin && !this.mode2) { this.gone("owner-key"); return "owner-key"; }
    const ch = this.ch = new Channel(this);
    const mode2 = this.mode2;
    this.mode2 = null;
    ch.open({ allowHidden, mode2 }).catch(e => {
      if (e && e.retryAfter) this._lastRetryAfter = e.retryAfter;
      ch.end((e && e.code) || "network", false, e && e.rv);
    });
    await ch.settled;
    return ch.over ? ch.code : null;
  }
  async update() {
    const ch = this.ch;
    renderBoards();
    if (ch.state === "ready") {
      if (this.requireKEM && !accepted[this.key]) {
        await rememberBoard({ invite: { owner_id: this.ownerID, project_id: this.projectID },
          seal: { owner_name: this.owner, project_name: this.project, via: "kem" } });
        if (ch.over) return;
      }
      channelPool.touch(this.key);
      this.lastSeen = new Date().toISOString();
      if (!this.pin.matched) { this.pin.matched = true; await dbPut("pins", pinKey(this.ownerID), this.pin); }
      syncDirectory().catch(() => {});
      retryVouches(this);
      return this.load();
    }
    if (ch.state === "pending") {
      this.frameDrop(); this.html = null;
      const code = await safetyCode(this.pin.key, device.alg, device.key, this.pin.ownerAlg);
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
    if (this.html) {
      this.status.className = "status"; this.status.textContent = ""; notifyPlane(); renderBoards();
      if (!this.all) this.syncProjectName();
      return;
    }
    this.status.className = "status";
    this.status.textContent = "Loading the board…";
    const ch = this.ch;
    let timer;
    const late = new Promise((_, no) => timer = setTimeout(() => no(new Failure("no-page")), wait));
    const loadPath = this.all && this.path && this.path !== "/" ? this.path : "/";
    const r = await Promise.race([ch.request("GET", loadPath), late]).catch(e => { ch.end(e.code || "no-page"); return null; }).finally(() => clearTimeout(timer));
    if (!r || ch.over) return;
    if (r.status !== 200 || !/^text\/html/.test(r.type || "")) return ch.end("internal");
    this.html = r.body; this.status.textContent = ""; this.box.replaceChildren(); this.frame(); renderBoards();
    artifactCacheSweep().catch(() => {});
    if (this.all) this.discoverProjects();
    else if (this.requireKEM) this.syncProjectName();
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
  async syncProjectName() {
    const ch = this.ch;
    if (this.all || !ch || ch.over || ch.state !== "ready") return false;
    const r = await ch.request("GET", "/api/projects").catch(() => null);
    if (!r || ch.over || this.closed || r.status !== 200 || typeof r.body !== "string") return false;
    return this.applyRenamedProjectFromProjectsBody(r.body);
  }
  applyRenamedProjectFromProjectsBody(body) {
    const newName = detectRenamedProject(body, { all: this.all, project: this.project, projectID: this.projectID });
    if (!newName) return false;
    this.project = newName;
    this.pageProject = newName;
    if (accepted[this.key]) accepted[this.key].project = newName;
    dbPut("kv", "acceptedBoards", accepted).catch(() => {});
    try { saveOpen(); } catch {}
    if (current === this) {
      const t = $("#title");
      if (t) t.textContent = `${this.project} · ${this.owner}`;
    }
    syncDirectory().catch(() => {});
    renderBoards();
    notifyPlane();
    if (this.html) this.frame();
    return true;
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
  frameDrop() {
    if (ownerPending && ownerPending.board === this) ownerCancel(this, ownerPending.id);
    if (artState && artState.board === this) closeArtifact();
    if (this.termSids && this.termSids.size) {
      for (const sid of this.termSids) { if (this.ch) this.ch.termClose(sid, 1000, "frame-closed"); }
      this.termSids.clear();
    }
    if (this.port) { this.port.onmessage = null; this.port.close(); }
    if (this.iframe) this.iframe.remove();
    this.port = this.iframe = null; this.band = false; this.unified = false;
    if (current === this) { root.classList.remove("band"); syncUnified(); }
  }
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
    const owner = ownerName || this.owner;
    const key = this.ownerID + "/" + projectID;
    const wasOwnerCurrent = !current || current === this || (!current.all && current.ownerID === this.ownerID);
    this._upgradingToAll = true;
    await rv("POST", "/v2/invites/accept", { owner_id: this.ownerID, project_id: projectID }).catch(() => {});
    accepted[key] = {
      ownerID: this.ownerID, projectID, owner,
      project: "All boards", via: "upgrade", vouchFrom: "", all: true, accessTier: "all_lease",
    };
    const { siblingBoards } = pruneOwnerSiblingBoards(accepted, boards, this.ownerID, key);
    if (!this.all && this.key !== key && !siblingBoards.includes(this)) siblingBoards.push(this);
    const existing = boards.get(key);
    const b = existing || new Board({
      owner_id: this.ownerID, project_id: projectID, shared: true, twice: false, all: true,
      seal: { owner_id: this.ownerID, project_id: projectID, owner_name: owner, project_name: "All boards", via: "upgrade" },
    });
    if (!existing) b.reconnect(true);
    const activeWasSibling = wasOwnerCurrent || !current || current === this || siblingBoards.includes(current);
    if (activeWasSibling && current !== b) show(b);
    for (const sb of siblingBoards) {
      if (!sb.closed) sb.close();
    }
    try { await dbPut("kv", "acceptedBoards", accepted); } catch {}
    try { await saveOpen(); } catch {}
    await syncDirectory();
    renderBoards();
    notifyPlane();
  }
  tell() {
    if (!this.port || !this.band) return;
    const unified = isUnifiedNow() && current === this;
    this.port.postMessage({ v: 1, t: "ui", look: lookNow(), rail: !unified && paneOpen() && !isPhone(), unified });
  }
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
    if (d && d.v === 1 && d.t === "band") {
      this.band = true;
      this.unified = !!d.unified;
      this._wasUnified = !!d.unified;
      if (current === this) root.classList.add("band");
      syncUnified();
      this.tell();
      this.sendEnroll();
      return;
    }
    if (d && d.v === 1 && d.t === "open-security") {
      if (this !== current) return;
      if (isUnifiedNow()) setSecurityOpen(true);
      else setPane(true);
      return;
    }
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
    if (d && d.v === 1 && typeof d.t === "string" && d.t.startsWith("term-")) {
      const sid = typeof d.sid === "string" ? d.sid : "";
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(sid)) return;
      if (d.t === "term-open") {
        const fail = (code, message) => this.port === port && !this.closed && port.postMessage({ v: 1, t: "term-event", event: { t: "term-err", sid, code, message } });
        if (this !== current) return fail("not-active", "board frame is not active");
        if (this.termSids.has(sid)) return fail("duplicate-id", "terminal stream id already open");
        if (!allowedTermWS(this.all, this.project, d.path)) return fail("not-allowed", "terminal path not allowed");
        if (!ch || ch.over || ch.state !== "ready") return fail((ch && ch.code) || "reconnecting", "channel not ready");
        channelPool.touch(this.key);
        this.termSids.add(sid);
        const cols = Number.isFinite(d.cols) ? Math.max(10, Math.min(400, Math.round(d.cols))) : 80;
        const rows = Number.isFinite(d.rows) ? Math.max(4, Math.min(200, Math.round(d.rows))) : 24;
        ch.termOpen(sid, d.path, cols, rows, ev => {
          if (ev && (ev.t === "term-close" || ev.t === "term-err")) this.termSids.delete(sid);
          if (this.port === port && !this.closed) port.postMessage({ v: 1, t: "term-event", event: ev });
        });
        return;
      }
      if (!this.termSids.has(sid) || !ch) return;
      if (d.t === "term-data" && typeof d.data === "string") {
        channelPool.touch(this.key);
        ch.termSend(sid, d.data, !!d.bin);
      } else if (d.t === "term-resize" && Number.isFinite(d.cols) && Number.isFinite(d.rows)) {
        ch.termResize(sid, Math.max(10, Math.min(400, Math.round(d.cols))), Math.max(4, Math.min(200, Math.round(d.rows))));
      } else if (d.t === "term-ack" && Number.isFinite(d.ack) && d.ack > 0) {
        ch.termAck(sid, Math.round(d.ack));
      } else if (d.t === "term-close") {
        this.termSids.delete(sid);
        ch.termClose(sid, Number.isFinite(d.close_code) ? Math.round(d.close_code) : 1000, typeof d.message === "string" ? d.message : "");
      }
      return;
    }
    if (!d || d.v !== 1 || d.t !== "req" || !Number.isInteger(d.id)) return;
    const artMeta = d.method === "GET" ? parseArtifactCachePath(d.path) : null;
    const clearMeta = parseChatClearPath(d.method, d.path);
    const stateMatch = d.method === "GET" ? /^\/api\/p\/([A-Za-z0-9_-]{1,64})\/state$/.exec(d.path) : null;
    const chatMatch = d.method === "GET" ? /^\/api\/p\/([A-Za-z0-9_-]{1,64})\/chat\/([A-Za-z0-9_-]{1,64})$/.exec(d.path) : null;
    const allChatMatch = d.method === "GET" && d.path === "/api/all/chat";
    const reply = r => {
      if (this.port !== port || this.closed) return;
      if (r && r.status === 403) {
        let errJson = null;
        if (typeof r.body === "string") { try { errJson = JSON.parse(r.body); } catch {} }
        if ((this.all && typeof d.path === "string" && d.path.startsWith("/api/all/")) || (errJson && errJson.lease_ended)) {
          if (this.all) artifactCachePurgeOwner(this.ownerID).catch(() => {});
          else artifactCachePurgeBoard(this.ownerID, this.projectID, this.project, false).catch(() => {});
        }
      }
      if (clearMeta && r && r.status >= 200 && r.status < 300) {
        artifactCachePurgeThread(this.ownerID, clearMeta.projectID, clearMeta.thread).catch(() => {});
      }
      if (r && r.status === 200 && typeof r.body === "string") {
        if (!this.all && d.method === "GET" && d.path === "/api/projects") {
          if (this.applyRenamedProjectFromProjectsBody(r.body)) return;
        } else if (stateMatch) {
          try {
            const st = JSON.parse(r.body);
            if (!this.all && stateMatch[1] === this.project) {
              const tier = st && st.viewer && st.viewer.leased ? "board_lease" : "guest";
              if (this.accessTier !== tier) {
                this.accessTier = tier;
                if (accepted[this.key]) { accepted[this.key].accessTier = tier; dbPut("kv", "acceptedBoards", accepted).catch(() => {}); }
                syncDirectory().catch(() => {});
              }
            }
            if (st && st.viewer && st.viewer.lease_ended) {
              const leTok = JSON.stringify(st.viewer.lease_ended);
              if (this._lastLeaseEnded !== leTok) {
                this._lastLeaseEnded = leTok;
                artifactCachePurgeBoard(this.ownerID, this.projectID, this.project, this.all).catch(() => {});
              }
            }
            if (st && Array.isArray(st.artifacts)) {
              const liveIds = new Set(st.artifacts.map(a => a && typeof a.id === "string" ? a.id : "").filter(Boolean));
              artifactCachePruneMissing(this.ownerID, stateMatch[1], liveIds).catch(() => {});
            }
          } catch {}
        } else if (chatMatch) {
          try {
            const j = JSON.parse(r.body);
            if (j && Array.isArray(j.messages)) {
              const liveIds = new Set();
              for (const m of j.messages) {
                for (const a of (m && Array.isArray(m.attachments) ? m.attachments : [])) {
                  if (a && typeof a.id === "string") liveIds.add(a.id);
                }
              }
              artifactCachePruneMissing(this.ownerID, chatMatch[1], liveIds, chatMatch[2]).catch(() => {});
            }
          } catch {}
        } else if (allChatMatch) {
          try {
            const j = JSON.parse(r.body);
            if (j && Array.isArray(j.messages)) {
              const liveIds = new Set();
              for (const m of j.messages) {
                for (const a of (m && Array.isArray(m.attachments) ? m.attachments : [])) {
                  if (a && typeof a.id === "string") liveIds.add(a.id);
                }
              }
              artifactCachePruneMissing(this.ownerID, "_all", liveIds, "_all").catch(() => {});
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
    if (artMeta) {
      const cacheKey = artifactCacheKey(this.ownerID, artMeta.projectID, artMeta.thread, artMeta.attID);
      const cacheMeta = {
        key: cacheKey,
        ownerID: this.ownerID,
        projectID: artMeta.projectID,
        boardProjectID: this.projectID,
        thread: artMeta.thread,
        attID: artMeta.attID,
      };
      const epoch = artifactCacheEpoch;
      artifactCacheGet(cacheKey).then(hit => {
        if (this.port !== port || this.closed) return;
        if (hit) return reply(hit);
        ch.request(d.method, d.path, d.body).then(r => {
          if (this.port !== port || this.closed) return;
          if (r && r.status === 200) {
            artifactCachePut(cacheMeta, r, { epoch }).catch(() => {});
          } else if (r && r.status === 404) {
            artifactCachePurge(rec => rec.key === cacheKey).catch(() => {});
          }
          reply(r);
        }, e => this.port === port && !this.closed && port.postMessage({ v: 1, t: "gone", id: d.id, code: e.code }));
      });
      return;
    }
    ch.request(d.method, d.path, d.body).then(reply, e => this.port === port && !this.closed && port.postMessage({ v: 1, t: "gone", id: d.id, code: e.code }));
  }
  gone(code, rv, ch = null) {
    if (ch && this.ch && this.ch !== ch) return;
    channelPool.remove(this.key);
    this.boots = 0;
    // Replacing an accepted rendezvous invite during a v4 QR re-seed/upgrade emits a
    // transient bye(removed) on the old call; never forget the board during an active v4 re-seed.
    if (code === "removed" && (Date.now() < (reseedGrace.get(this.key) || 0) ||
        qrPending.some(p => p.v === 4 && p.ownerID === this.ownerID && p.projectID === this.projectID && p.state !== "done"))) {
      code = "reseed";
    }
    this.code = code; this.rv = rv && code !== "network";
    if (code === "background") {
      // Preserve rendered iframe/DOM and unified shell across background grace teardown.
      this.ch = null;
      this.bgPaused = true;
      queue.drop(this);
      this.status.className = "status";
      this.status.textContent = "";
      renderBoards();
      notifyPlane();
      return;
    }
    if (code === "superseded") {
      // Calm non-alarming pause: never auto-reconnect, never drop board, keep unified shell.
      this.ch = null;
      this.bgPaused = false;
      this.bgDeferred = false;
      queue.drop(this);
      this.renderSuperseded();
      renderBoards();
      syncUnified();
      notifyPlane();
      return;
    }
    if (code === "idle" || code === "reseed") {
      this.ch = null;
      this.frameDrop();
      this.html = null;
      this.status.className = "status";
      this.status.textContent = "";
      this.box.replaceChildren();
      renderBoards();
      notifyPlane();
      return;
    }
    if (code === "device-removed") {
      artifactCachePurgeOwner(this.ownerID).catch(() => {});
      return this.forget(true);
    }
    if (code === "removed") return this.forget(true);
    if (code === "upgraded") {
      if (this._upgradingToAll) return;
      return this.forget(false);
    }
    if (code === "not-allowed" || code === "not-found" || code === "owner-refused" || code === "unknown-device"
        || code === "wrong-user" || ALARM_CODES.has(code)) {
      artifactCachePurgeBoard(this.ownerID, this.projectID, this.project, this.all).catch(() => {});
    }
    if (this.closed) return this.frameDrop();
    if (code === "owner-refused" && Date.now() - lastRefusedInvites > 15000) {
      lastRefusedInvites = Date.now();
      showInvites();
    }
    const iceCh = ch || this.ch;
    const isIceRouteFail = code === "ice-empty" || (code === "no-route" && Boolean(iceCh && iceCh.gotAnswer));
    const wsOpen = Boolean(lineConnected && ws && ws.readyState === 1);
    if (isIceRouteFail && !isHidden()) {
      if (!iceCh || !iceCh.relayOnly) {
        if (wsOpen) {
          this._nextRelayOnly = true;
          this._iceFailStreak = Math.max(1, (this._iceFailStreak || 0) + 1);
          if (!wsHealthyRecently()) probeWsLiveness();
        }
      } else {
        this._nextRelayOnly = false;
        this._iceFailStreak = Math.max(2, (this._iceFailStreak || 0) + 1);
        const decision = shouldTriggerAutoReload({
          code,
          relayOnly: true,
          gotAnswer: Boolean(iceCh && iceCh.gotAnswer),
          visible: !isHidden(),
          online: typeof navigator === "undefined" || navigator.onLine !== false,
          wsHealthy: wsHealthyRecently(),
          ownerPendingActive: Boolean(ownerPending),
          iceStreak: this._iceFailStreak,
        });
        if (decision.ok) {
          autoReloading = true;
          recordAutoReload();
          queue.drop(this);
          this.status.className = "status";
          this.status.textContent = "Refreshing connection…";
          note("Refreshing connection…", false);
          renderBoards();
          setTimeout(() => { teardownForBackground("reload"); performSafeReload(); }, 450);
          return;
        }
        if (decision.reason === "budget") {
          this._reloadBudgetSpent = true;
          queue.drop(this);
          this.say();
          renderBoards();
          notifyPlane();
          return;
        }
      }
    } else if (!isIceRouteFail) {
      this._nextRelayOnly = false;
      this._iceFailStreak = 0;
    }
    const again = AGAIN.has(code);
    if (again && (isHidden() || bgPaused)) {
      this.bgDeferred = true;
      renderBoards();
      notifyPlane();
      return;
    }
    this.status.className = "status";
    if (again && this.html) this.status.textContent = `${say(code, this.owner)} Reconnecting…`;
    else if (!again || queue.busy !== this) this.say();
    if (again && !queue.has(this)) queue.add(this);
    renderBoards();
    notifyPlane();
  }
  retrying(ms) {
    const s = Math.round(ms / 1000), full = this.code === "too-many-calls";
    if (!this.html) { this.frameDrop(); this.box.replaceChildren(); this.el.classList.remove("alarm"); }
    this.status.className = "status";
    this.status.textContent = full ? `Waiting for ${this.owner}'s machine to free a slot… (trying again in ${s} s)` : `${say(this.code, this.owner)} Trying again in ${s} s.`;
    renderBoards();
  }
  stuck() { this.say(); renderBoards(); }
  say() {
    const code = this.code, alarm = ALARM_CODES.has(code);
    this.frameDrop(); this.html = null;
    this.status.className = "status";
    this.status.textContent = "";
    this.el.classList.toggle("alarm", alarm);
    if (this._reloadBudgetSpent && !alarm) {
      this.box.replaceChildren(
        h("p", { className: "calm-msg" }, "Browser connection stuck"),
        h("p", { className: "hint" }, "WebRTC couldn't establish a route even over the relay. Refresh the page to reset the browser connection, or try reconnecting."),
        h("div", { className: "codebox-acts" },
          h("button", { type: "button", className: "pill primary", "data-refresh-page": "", onclick: () => { teardownForBackground("manual-reload"); performSafeReload(); } }, "Refresh page"),
          h("button", { type: "button", className: "pill", onclick: () => this.reconnect(true) }, "Reconnect")),
      );
      syncUnified();
      return;
    }
    this.box.replaceChildren(...[
      h("p", { className: alarm ? "loud" : "error" }, say(code, this.owner)),
      this.rv ? h("p", { className: "hint" }, "The rendezvous refused the connection: ", h("code", {}, code), ".") : null,
      alarm && this.seen ? h("p", { className: "hint" }, "This device pinned ", h("span", { className: "fp", id: "pinned-fp" }), "; the machine answering says ", h("span", { className: "fp", id: "seen-fp" }), ".") : null,
      h("button", { onclick: () => this.reconnect(true) }, "Reconnect"),
    ].filter(Boolean));
    if (alarm && this.seen) { ownerFingerprint(this.pin.key, this.pin.ownerAlg).then(f => { const e = this.box.querySelector("#pinned-fp"); if (e) e.textContent = f; }); ownerFingerprint(this.seen, this.seenAlg).then(f => { const e = this.box.querySelector("#seen-fp"); if (e) e.textContent = f; }).catch(() => {}); }
    syncUnified();
  }
  async forget(removed = false) {
    const ownerID = this.ownerID;
    const projectID = this.projectID;
    const project = this.project;
    const isAll = this.all;
    delete accepted[this.key];
    try { await dbPut("kv", "acceptedBoards", accepted); } catch {}
    this.close();
    try { await artifactCachePurgeBoard(ownerID, projectID, project, isAll); } catch {}
    if (removed) {
      const hasOther = Object.keys(accepted).some(k => k.startsWith(ownerID + "/"))
        || [...boards.values()].some(b => b.ownerID === ownerID);
      if (!hasOther) {
        try { await pskDelete(ownerID); } catch {}
        try { await artifactCachePurgeOwner(ownerID); } catch {}
      }
    }
    await syncDirectory();
  }
  close() {
    this.closed = true; queue.drop(this); channelPool.remove(this.key);
    artifactCachePurgeBoard(this.ownerID, this.projectID, this.project, this.all).catch(() => {});
    if (this.ch) this.ch.end("closed");
    this.frameDrop(); this.el.remove(); boards.delete(this.key); saveOpen();
    if (current === this) show([...boards.values()][0] || null); else { renderBoards(); notifyPlane(); }
  }
  get word() {
    const ch = this.ch, up = ch && !ch.over;
    if (this.code === "superseded") return ["", "other tab"];
    if (this.bgPaused || this.code === "background") return ["", "paused"];
    if (this.html) return up && ch.state === "ready" ? ["on", "open"] : ["", "reconnecting"];
    if (up) return ch.state ? ["you", this.pin && this.pin.matched ? "waiting on " + this.owner : "compare the code"] : ["", "connecting"];
    if (this.hibernated) return ["", "idle"];
    if (queue.has(this)) return ["", "waiting"];
    return this.code ? ["bad", ALARM_CODES.has(this.code) ? "stop" : "not connected"] : ["", ""];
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
  root.classList.remove("sec-open");
  root.classList.toggle("board-open", !!b); root.classList.toggle("band", !!(b && b.band));
  syncUnified();
  renderBoards();
  if (b) { b.tell(); b.notifyPlane(); }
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
function clearBgGraceTimer() {
  if (bgGraceTimer) { clearTimeout(bgGraceTimer); bgGraceTimer = null; }
}
function armBgGraceTimer(graceMs = BG_GRACE_MS, webauthnGraceMs = BG_WEBAUTHN_GRACE_MS) {
  clearBgGraceTimer();
  const delay = ownerPending ? webauthnGraceMs : graceMs;
  bgGraceTimer = setTimeout(() => {
    bgGraceTimer = null;
    if (!isHidden()) return;
    if (ownerPending) {
      const elapsed = hiddenAt ? Date.now() - hiddenAt : delay;
      if (elapsed < webauthnGraceMs) {
        armBgGraceTimer(Math.max(1000, webauthnGraceMs - elapsed), webauthnGraceMs);
        return;
      }
    }
    teardownForBackground("background");
  }, delay);
}
function teardownForBackground(reason = "background") {
  clearBgGraceTimer();
  clearWakePing();
  if (wakeStaggerTimer) { clearTimeout(wakeStaggerTimer); wakeStaggerTimer = null; }
  bgPaused = true;
  queue.clear();
  for (const b of boards.values()) {
    if (b.closed) continue;
    if (b.ch && !b.ch.over) {
      b.ch.end("background", false, false, { sync: true });
    }
  }
  const s = ws;
  ws = wsReady = null;
  wsNext = 0;
  if (s) {
    try { s.onclose = s.onmessage = s.onopen = null; } catch {}
    try { s.close(1000, reason); } catch {}
  }
  for (const o of offers.values()) o.no(new Failure("background"));
  offers.clear();
  calls.clear();
  if (session) lineUp(false);
}
function checkBoards(strictWake = false) {
  if (!session || isHidden() || bgPaused) return;
  sweepIdleChannels();
  if (!wsReady && (!ws || ws.readyState !== 1)) signal().catch(() => {});
  for (const b of boards.values()) {
    if (b.closed || b.hibernated || b.code === "superseded" || ALARM_CODES.has(b.code) || b._reloadBudgetSpent) continue;
    const ch = b.ch;
    const deadPC = Boolean(ch && !ch.over && ch.pc && (
      ["failed", "closed"].includes(ch.pc.connectionState)
      || ["failed", "closed"].includes(ch.pc.iceConnectionState)
      || (strictWake && (ch.pc.connectionState === "disconnected" || ch.pc.iceConnectionState === "disconnected"))
      || (ch.dcOpen && (!ch.dc || ch.dc.readyState !== "open"))
    ));
    if (deadPC) ch.lost();
    else if ((!ch || ch.over) && (b.bgPaused || b.bgDeferred || b.code === "background")) {
      b.bgPaused = false;
      b.bgDeferred = false;
      if (b === current || !current) b.reconnect(true);
    } else if ((!ch || ch.over) && AGAIN.has(b.code) && !queue.has(b)) {
      b.reconnect();
    }
  }
  queue.pump();
}
function onWake(source = "visibility") {
  if (isHidden()) return;
  clearBgGraceTimer();
  const wasHiddenMs = hiddenAt ? Date.now() - hiddenAt : 0;
  const wasBgPaused = bgPaused;
  if (source === "visibility" || source === "pageshow" || wasBgPaused) {
    hiddenAt = 0;
    bgPaused = false;
  }
  if (startupRetryState) {
    if (!startupRetryState.running && (source === "online" || Date.now() >= startupRetryState.targetAt)) {
      startupRetryState.retryFn();
    }
    return;
  }
  if (!session) return;
  const runWake = () => {
    if (isHidden() || !session) return;
    if (deferredStartOnline) {
      deferredStartOnline = false;
      signal().catch(() => {});
      showInvites();
      const target = current || [...boards.values()][0] || null;
      if (target && (!target.ch || target.ch.over) && target.code !== "superseded") {
        target.hibernated = false;
        target.reconnect(true);
      }
      return;
    }
    if (ws && ws.readyState === 1 && (wasHiddenMs >= 1000 || source === "online" || source === "pageshow")) {
      probeWsLiveness();
    }
    checkBoards(wasBgPaused || wasHiddenMs >= 3000 || source === "online" || source === "pageshow");
    if (wasBgPaused) showInvites();
  };
  if (wasBgPaused || wasHiddenMs > 0 || source === "online" || source === "pageshow") {
    const peerJustWoke = Date.now() - lastPeerWakeAt < 1200;
    broadcastTabWake();
    if (peerJustWoke) {
      if (wakeStaggerTimer) clearTimeout(wakeStaggerTimer);
      const stagger = 200 + Math.floor(Math.random() * 1000);
      wakeStaggerTimer = setTimeout(() => { wakeStaggerTimer = null; runWake(); }, stagger);
      return;
    }
  }
  runWake();
}
function onHidden() {
  if (!hiddenAt) hiddenAt = Date.now();
  clearWakePing();
  if (wakeStaggerTimer) { clearTimeout(wakeStaggerTimer); wakeStaggerTimer = null; }
  armBgGraceTimer();
}
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") onHidden();
  else if (document.visibilityState === "visible") onWake("visibility");
});
addEventListener("pagehide", () => teardownForBackground("pagehide"));
addEventListener("pageshow", e => { if (e.persisted || bgPaused) onWake("pageshow"); });
addEventListener("focus", () => onWake("focus"));
addEventListener("online", () => onWake("online"));

async function pinOwner(seal, pq = null) {
  const sealAlg = normalizeOwnerAlg(seal.owner_alg);
  const old = await dbGet("pins", pinKey(seal.owner_id));
  if (!old) {
    const rec = { ownerID: seal.owner_id, ownerName: seal.owner_name, key: seal.owner_key, matched: true, at: new Date().toISOString() };
    if (sealAlg !== "ed25519") rec.ownerAlg = sealAlg;
    if (pq && pq.pqMode) Object.assign(rec, { pqMode: pq.pqMode, pqSuite: pq.pqSuite || V4_PQ_SUITE_PSK_V1, minV: pq.minV || 4, authTier: pq.authTier || "" });
    return dbPut("pins", pinKey(seal.owner_id), rec);
  }
  if (old.key !== seal.owner_key || normalizeOwnerAlg(old.ownerAlg) !== sealAlg) { note(`The rendezvous handed out a different key for ${old.ownerName} than the one this device pinned. The pinned key stays; if ${old.ownerName} really changed it, see About.`, true); return old; }
  let dirty = false;
  if (!old.matched || old.ownerName !== seal.owner_name) { old.matched = true; old.ownerName = seal.owner_name; dirty = true; }
  if (pq && pq.pqMode && (old.pqMode !== pq.pqMode || old.pqSuite !== (pq.pqSuite || V4_PQ_SUITE_PSK_V1) || (old.minV || 0) < (pq.minV || 4) || (pq.authTier && old.authTier !== pq.authTier))) {
    old.pqMode = pq.pqMode; old.pqSuite = pq.pqSuite || V4_PQ_SUITE_PSK_V1; old.minV = Math.max(old.minV || 0, pq.minV || 4);
    if (pq.authTier) old.authTier = pq.authTier;
    dirty = true;
  }
  if (dirty) await dbPut("pins", pinKey(seal.owner_id), old);
  return old;
}
let lineConnected = true;
function note(text, loud) { $("#note").textContent = text; $("#note").className = loud ? "loud" : "error"; $("#note").hidden = !text; syncUnified(); }
const lineUp = up => { lineConnected = !!up; document.querySelectorAll(".line").forEach(e => e.hidden = up); syncShield(); };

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
  if (device && activeVouch && $("#my-vouch")) {
    const vSec = unb64(activeVouch.secret);
    try {
      const payload = packVouchQRV4({ alg: device.alg, key: device.key, secret: vSec, label: device.label });
      const vouchURL = location.origin + location.pathname + "#" + payload;
      $("#my-vouch").value = payload;
      const vqr = $("#my-vouch-qr");
      if (vqr) { try { vqr.innerHTML = qrSvg(vouchURL); } catch { try { vqr.innerHTML = qrSvg(payload); } catch { vqr.textContent = "QR too long"; } } }
    } catch {} finally { zeroBytes(vSec); }
  }
}
async function copyVouch() {
  const el = $("#my-vouch");
  if (!el || !el.value) return;
  try { await navigator.clipboard.writeText(el.value); note("Copied post-quantum vouch payload. Paste it under Add a device on your known device."); }
  catch { note("Copy it by hand from the post-quantum vouch box."); }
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
  for (const k of Object.keys(accepted)) if (!accepted[k]?.all && !qrKeys.has(k) && !acceptedNow.some(i => i.owner_id + "/" + i.project_id === k)) { delete accepted[k]; changed = true; }
  if (changed) { await dbPut("kv", "acceptedBoards", accepted); await syncDirectory(); }
  await ensureCode();
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  const out = [];
  const v4VouchHits = [];
  let rotatedVouch = false;
  for (const inv of j.received || []) {
    if (inv.state !== "pending") continue;
    if (qrKeys.has(inv.owner_id + "/" + inv.project_id)) continue;
    // First check v4 32-byte vouch invites (openInviteV4 with activeVouch / spentVouches).
    let vHit = null;
    if (activeVouch && activeVouch.secret) {
      const s4 = await openInviteV4(unb64(activeVouch.secret), inv.blob, session.id, inv.owner_id, inv.project_id);
      if (s4 && s4.via === "vouch") vHit = { seal: s4, secret: activeVouch.secret, active: true, spent: null };
    }
    if (!vHit) for (const sv of spentVouches) {
      const s4 = await openInviteV4(unb64(sv.secret), inv.blob, session.id, inv.owner_id, inv.project_id);
      if (s4 && s4.via === "vouch") { vHit = { seal: s4, secret: sv.secret, active: false, spent: sv }; break; }
    }
    if (vHit) {
      if (vHit.spent && vHit.spent.accepted.some(([o, p]) => o === inv.owner_id && p === inv.project_id)) continue;
      const sameName = pins.find(p => p.ownerID !== inv.owner_id && p.ownerName && p.ownerName.toLowerCase() === vHit.seal.owner_name.toLowerCase());
      v4VouchHits.push({ invite: inv, seal: vHit.seal, secret: vHit.secret, active: vHit.active, shared: false, spent: vHit.spent,
        twice: false, requiresCompare: !!sameName, sameName: !!sameName, v4Vouch: true });
      if (vHit.active) rotatedVouch = true;
      continue;
    }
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
  if (rotatedVouch) {
    await rotateVouchSecret();
    for (const x of v4VouchHits) if (x.active) { x.active = false; x.spent = spentVouches[0]; }
  }
  for (const x of v4VouchHits) {
    if (x.requiresCompare) x.code = group(await safetyCode(x.seal.owner_key, device.alg, device.key, x.seal.owner_alg), 4);
    else await autoAccept(x);
  }
  const pendingV4Vouches = v4VouchHits.filter(x => x.requiresCompare);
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
  for (const x of out) if (x.requiresCompare) x.code = group(await safetyCode(x.seal.owner_key, device.alg, device.key, x.seal.owner_alg), 4);
  const auto = out.filter(x => x.seal.via === "vouch" && !x.shared && !x.twice && !x.sameName);
  for (const x of auto) await autoAccept(x);
  invites = [...pendingV4Vouches, ...out.filter(x => !auto.includes(x))];
  renderBoards();
}
async function markVouchAccepted(secret, ownerID, projectID) {
  const s = spentVouches.find(x => x.secret === secret);
  if (s && !s.accepted.some(([o, p]) => o === ownerID && p === projectID)) { s.accepted.push([ownerID, projectID]); await dbPut("kv", "spentVouches", spentVouches); }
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
    let pqPin = null;
    if (x.v4Vouch) {
      const sBytes = unb64(x.secret);
      try {
        await pskInstallVouchCK0(x.invite.owner_id, device.id, sBytes);
        pqPin = { pqMode: V4_PQ_MODE_PSK, pqSuite: V4_PQ_SUITE_PSK_V1, minV: 4, authTier: "vouch" };
      } finally { zeroBytes(sBytes); }
    }
    await pinOwner(x.seal, pqPin);
    if (x.v4Vouch) await markVouchAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
    else await markAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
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
    let pqPin = null;
    if (x.v4Vouch) {
      const sBytes = unb64(x.secret);
      try {
        await pskInstallVouchCK0(x.invite.owner_id, device.id, sBytes);
        pqPin = { pqMode: V4_PQ_MODE_PSK, pqSuite: V4_PQ_SUITE_PSK_V1, minV: 4, authTier: "vouch" };
      } finally { zeroBytes(sBytes); }
    }
    await pinOwner(x.seal, pqPin);
    if (x.v4Vouch) await markVouchAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
    else await markAccepted(x.secret, x.invite.owner_id, x.invite.project_id);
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
  const inPerson = p.mode === "qr" || p.mode === "reseed";
  return h("div", { className: "inv" + (p.warn ? " flag" : "") },
    h("div", { className: "bname" }, s.project_name),
    h("div", { className: "bline" }, s.owner_name + (inPerson ? " · you scanned this in person" : " · let you in")),
    p.warn ? h("div", { className: "flagline" }, p.warn) : null,
    inPerson
      ? h("p", { className: "small hint" }, p.mode === "reseed"
        ? `Refresh post-quantum key from ${s.owner_name}'s screen in person?`
        : `You scanned this from ${s.owner_name}'s screen in person?`)
      : h("div", { className: "cmp" }, h("p", { className: "small hint" }, `The owner let you in. Compare these digits with ${s.owner_name}:`),
        h("div", { className: "code" }, group(p.code12 || "", 4))),
    h("div", { className: "bacts" }, h("button", { className: "primary", onclick: () => qrAccept(p) },
      p.mode === "reseed" ? "Refresh PQ key" : inPerson ? "Open board" : "Accept"), h("button", { onclick: () => qrForget(p) }, "Not now")));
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
  for (const [k, a] of Object.entries(accepted)) rows.set(k, { ownerID: a.ownerID, projectID: a.projectID, owner: a.owner, project: a.project, all: !!(a.all || a.project === "All boards"), accepted: true });
  for (const b of boards.values()) rows.set(b.key, { ownerID: b.ownerID, projectID: b.projectID, owner: b.owner, project: b.project, all: !!b.all, local: true });
  for (const x of invites) rows.set(x.invite.owner_id + "/" + x.invite.project_id, { ownerID: x.invite.owner_id, projectID: x.invite.project_id, owner: x.seal.owner_name, project: x.seal.project_name, all: x.seal.project_name === "All boards" });
  const rowTitle = i => (i.all || i.project === "All boards") ? `${i.owner} · All boards` : i.project;
  const line = (o, p, b) => { const [cls, word] = b ? b.word : ["", ""]; return h("span", { className: "bline" }, h("span", { className: "bowner" }, o + "'s"), b && b.vouchFrom ? h("span", { className: "chip on" }, `added by your ${b.vouchFrom}`) : null, word ? h("span", { className: "chip " + cls }, word) : null); };
  const pick = (o, p) => () => {
    const x = invites.find(i => i.invite.owner_id === o && i.invite.project_id === p);
    if (x) return;
    const b = boards.get(o + "/" + p);
    if (b) { show(b); if (!b.ch || b.ch.over) b.reconnect(true); if (isPhone() || root.classList.contains("unified")) closePane(); return; }
    const a = accepted[o + "/" + p];
    if (a) {
      openBoard({ owner_id: a.ownerID, project_id: a.projectID, shared: true, twice: false,
        seal: { owner_id: a.ownerID, project_id: a.projectID, owner_name: a.owner, project_name: a.project, via: a.via, vouch_from: a.vouchFrom || undefined } });
      if (isPhone() || root.classList.contains("unified")) closePane();
    }
  };
  $("#blist").replaceChildren(...[...rows.values()].map(i => {
    const b = boards.get(i.ownerID + "/" + i.projectID), cur = !!b && b === current;
    return h("li", { className: cur ? "current" : "" }, h("button", { className: "brow", ariaCurrent: cur ? "page" : null, onclick: pick(i.ownerID, i.projectID) },
      icon("board"), h("span", { className: "bname" }, rowTitle(i)), line(i.owner, i.project, b)));
  }), ...qrRows.map(p => h("li", {}, h("div", { className: "brow" }, icon("board"),
    h("span", { className: "bname" }, p.reply ? p.reply.seal.project_name : "A board invite"),
    h("span", { className: "bline" }, p.state === "confirm" ? "ready to open" : "asking to join…")))),
    ...(rows.size || invites.length || qrRows.length ? [] : [h("li", { className: "hint" }, "No boards yet. Send your code to someone who wants to share a board with you.")]));
  const yc = $("#yoursCount"); if (yc) yc.textContent = String(rows.size);
  $("#elist").replaceChildren(...[...rows.values()].map(i => h("li", {}, h("button", { className: "brow", onclick: pick(i.ownerID, i.projectID) },
    h("span", { className: "tile" }, icon("board")), h("span", { className: "bname" }, rowTitle(i)), line(i.owner, i.project, boards.get(i.ownerID + "/" + i.projectID)), icon("chev")))),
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
  const pqLine = $("#pq-status-line"), pqUp = $("#pq-upgrade-prompt");
  if (pqLine && pqUp) {
    if (cur) {
      const meta = pskMeta.get(cur.ownerID) || null;
      const isV4 = !!(meta || (cur.ch && cur.ch.isV4));
      pqLine.textContent = isV4 ? pqTierLabel(meta) : "Legacy v3 connection";
      pqLine.hidden = false;
      pqUp.hidden = isV4;
    } else {
      pqLine.hidden = true;
      pqUp.hidden = true;
    }
  }
  const hasInv = !!(invites.length || hasQrCards);
  const ig = $("#invitesGroup"); if (ig) ig.hidden = !hasInv;
  $("#invites-h").hidden = !hasInv;
  $("#invites").replaceChildren(...qrCardsFor(), ...invites.map(inviteCard));
  syncUnified();
  syncShield();
  $("#homeCode").replaceChildren(codeCard());
  const dlg = $("#codeDialogCard"); if (dlg) dlg.replaceChildren(codeCard());
  renderCode().catch(() => {});
}

// ---------------------------------------------------------------- the pane & unified shield
const root = document.documentElement, PHONE = matchMedia("(max-width: 799px)");
const isPhone = () => PHONE.matches;
function loudAlarmActive() {
  const n = $("#note");
  if (n && !n.hidden && n.classList.contains("loud")) return true;
  if (current && current.el.classList.contains("alarm")) return true;
  if (current && current.ch && !current.ch.over && current.ch.state === "pending") return true;
  return false;
}
function isUnifiedNow() {
  if (!session || !current || loudAlarmActive()) return false;
  if (current.band && current.unified) return true;
  return Boolean(current._wasUnified && !ALARM_CODES.has(current.code));
}
function setSecurityOpen(open) {
  if (!root.classList.contains("unified")) { root.classList.remove("sec-open"); return; }
  root.classList.toggle("sec-open", !!open);
  paneShown();
}
function syncUnified() {
  const next = isUnifiedNow();
  const was = root.classList.contains("unified");
  if (!next) root.classList.remove("sec-open");
  root.classList.toggle("unified", next);
  const sb = $("#shieldBtn");
  if (sb) sb.hidden = !next;
  if (next !== was) {
    const yp = $("#yours-panel");
    if (yp) yp.open = !next;
    const p = $("#pane");
    if (p) p.setAttribute("aria-label", next ? "Device and security" : "Your boards and settings");
    paneShown();
  }
  syncShield();
}
let shieldFpSeq = 0;
function syncShield() {
  const btn = $("#shieldBtn");
  const cur = current;
  const unified = root.classList.contains("unified");
  const th = $("#thisboard-h");
  if (th) th.textContent = unified && cur ? `Connection security · ${cur.owner}` : "This board";
  const fpEl = $("#thisboard-fp");
  if (fpEl) {
    if (unified && cur && cur.pin && cur.pin.key) {
      const seq = ++shieldFpSeq;
      ownerFingerprint(cur.pin.key, cur.pin.ownerAlg).then(fp => {
        if (seq !== shieldFpSeq || current !== cur || !root.classList.contains("unified")) return;
        fpEl.textContent = `Pinned key: ${fp}`;
        fpEl.hidden = false;
      }).catch(() => { if (seq === shieldFpSeq) fpEl.hidden = true; });
    } else {
      ++shieldFpSeq;
      fpEl.textContent = "";
      fpEl.hidden = true;
    }
  }
  if (!btn) return;
  if (!cur) {
    btn.hidden = true;
    root.classList.remove("sec-legacy");
    return;
  }
  const meta = pskMeta.get(cur.ownerID) || null;
  const isV4 = !!(meta || (cur.ch && cur.ch.isV4));
  btn.classList.toggle("legacy", !isV4);
  root.classList.toggle("sec-legacy", unified && !isV4);
  const qrCount = qrPending.filter(p => p.state !== "done" && ((p.mode === "link" && (p.state === "asking" || p.state === "asked")) || (p.state === "confirm" && !!p.reply))).length;
  const invCount = invites.length + qrCount;
  const badge = $("#shieldBadge");
  if (badge) {
    badge.hidden = invCount === 0;
    badge.textContent = invCount > 9 ? "9+" : String(invCount);
  }
  const reconn = $("#shieldReconn");
  if (reconn) reconn.hidden = lineConnected;
  const parts = [];
  if (invCount > 0) parts.push(`${invCount} pending ${invCount === 1 ? "invite" : "invites"}`);
  if (!lineConnected) parts.push("Reconnecting rendezvous");
  parts.push(isV4 ? `PQ v4 verified · ${cur.owner}` : `Legacy v3 · ${cur.owner} — Upgrade to post-quantum security`);
  const label = `${parts.join(" · ")} — Device & Security`;
  btn.setAttribute("aria-label", label);
  btn.title = label;
}
const paneOpen = () => root.classList.contains("unified")
  ? root.classList.contains("sec-open")
  : (isPhone() ? root.classList.contains("drawer") : !root.classList.contains("fold"));
function setPane(open) {
  if (root.classList.contains("unified")) { setSecurityOpen(open); return; }
  if (isPhone()) { root.classList.toggle("drawer", open); if (open && !(history.state && history.state.pane)) history.pushState({ pane: true }, ""); }
  else { root.classList.toggle("fold", !open); try { localStorage.setItem("loader-pane", open ? "1" : "0"); } catch {} }
  paneShown();
}
function closePane() {
  if (root.classList.contains("unified")) { setSecurityOpen(false); return; }
  if (!paneOpen()) return;
  if (isPhone() && history.state && history.state.pane) history.back(); else setPane(false);
}
function paneShown() {
  const unified = root.classList.contains("unified");
  const open = paneOpen();
  $("#pane").inert = (unified || isPhone()) && !open;
  $("#shade").hidden = !((unified || isPhone()) && open);
  for (const b of [$("#menu"), $("#fold")]) b.ariaExpanded = String(!unified && open);
  const sb = $("#shieldBtn");
  if (sb) sb.ariaExpanded = String(unified && open);
  if (open) refreshArtifactCacheUI().catch(() => {});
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
const STARTUP_BACKOFF_SEC = [5, 15, 30];
let startupRetryState = null;
function clearStartupRetry() {
  if (startupRetryState) {
    clearTimeout(startupRetryState.timer);
    clearInterval(startupRetryState.tickTimer);
    startupRetryState = null;
  }
  const el = $("#startupRetry");
  if (el) { el.hidden = true; el.replaceChildren(); }
}
function showCalmStartupRetry(err, retryFn) {
  const prevAttempt = startupRetryState ? startupRetryState.attempt : 0;
  clearStartupRetry();
  const el = $("#startupRetry");
  if (!el) return;
  const is429 = Boolean(err && (err.status === 429 || err.code === "rate-limited" || err.code === "http-429"));
  const hintSec = (err && err.retryAfter) || 0;
  const baseSec = STARTUP_BACKOFF_SEC[Math.min(prevAttempt, STARTUP_BACKOFF_SEC.length - 1)];
  const jitteredSec = Math.max(is429 ? 5 : 3, Math.round(jitterMs(baseSec * 1000, 0.25) / 1000));
  const waitSec = hintSec > 0 ? hintSec : jitteredSec;
  const targetAt = Date.now() + waitSec * 1000;
  $("#account").hidden = true;
  $("#gone").hidden = true;
  $("#empty").hidden = true;
  $("#boards").hidden = true;
  el.hidden = false;
  const brandWrap = h("h1", {});
  brandWrap.innerHTML = BRAND_HTML;
  const countEl = h("p", { className: "retry-count" }, "");
  const btn = h("button", { type: "button", className: "pill primary", id: "retryNow", onclick: () => runNow() }, "Try again now");
  el.replaceChildren(
    brandWrap,
    h("h2", {}, is429 ? "Temporarily rate-limited" : "Can't reach the relay right now"),
    h("p", { className: "retry-msg" }, is429
      ? "Too many requests right now. Your saved boards and device key are safe."
      : "The rendezvous isn't responding right now. Your saved boards and device key are safe."),
    countEl,
    h("div", { className: "acts" }, btn),
  );
  const st = startupRetryState = { attempt: prevAttempt + 1, timer: null, tickTimer: null, targetAt, retryFn, running: false, waitSec };
  const updateLabel = () => {
    if (startupRetryState !== st) return;
    if (st.running) { countEl.textContent = "Trying again…"; return; }
    const left = Math.max(0, Math.ceil((st.targetAt - Date.now()) / 1000));
    countEl.textContent = left > 0 ? `Retrying automatically in ${left} s…` : "Retrying now…";
  };
  const runNow = () => {
    if (startupRetryState !== st || st.running) return;
    st.running = true;
    btn.disabled = true;
    clearTimeout(st.timer);
    clearInterval(st.tickTimer);
    updateLabel();
    Promise.resolve().then(() => retryFn()).catch(() => {});
  };
  updateLabel();
  st.tickTimer = setInterval(updateLabel, 500);
  st.timer = setTimeout(() => {
    if (startupRetryState !== st) return;
    if (isHidden()) {
      clearInterval(st.tickTimer);
      countEl.textContent = "Paused in background — will retry when you return.";
      return;
    }
    runNow();
  }, waitSec * 1000);
}

function signedOut() {
  clearStartupRetry();
  clearBgGraceTimer();
  clearWakePing();
  if (wakeStaggerTimer) { clearTimeout(wakeStaggerTimer); wakeStaggerTimer = null; }
  bgPaused = false;
  deferredStartOnline = false;
  autoReloading = false;
  if (!session) { showWelcome(); return; }
  queue.clear(); channelPool.clear(); discoveredProjects.clear();
  for (const b of [...boards.values()]) { b.closed = true; b.ch && b.ch.end("closed"); b.frameDrop(); b.el.remove(); }
  boards.clear(); session = null; invites = []; current = null;
  qrPending = []; clearPendingEnroll(); dbDel("kv", "qrInvites");
  const s = ws; ws = wsReady = null; wsWait = 1000; wsNext = 0; lastWsPongAt = 0;
  if (s) { try { s.onclose = s.onmessage = s.onopen = null; } catch {} s.close(); }
  dbDel("kv", "session");
  artifactCachePurgeAll().catch(() => {});
  root.classList.remove("in", "drawer", "board-open", "band", "unified", "sec-open", "sec-legacy"); syncUnified(); paneShown(); lineUp(true);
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
  clearStartupRetry();
  $("#account").hidden = false; $("#empty").hidden = true; $("#boards").hidden = true;
  const pins = await dbAll("pins").catch(() => []);
  const gone = pins.length > 0 || ((await dbGet("kv", "spentCodes").catch(() => [])) || []).length > 0;
  $("#gone").hidden = !gone;
  const saved = await dbGet("kv", "name").catch(() => "");
  if (saved) $("#name").value = saved;
}
async function home() {
  clearStartupRetry();
  root.classList.add("in"); paneShown();
  $("#account").hidden = true; $("#who").textContent = $("#whoOut").textContent = name; note("");
  await loadDevice();
  await loadPskMeta();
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
  const hiddenBoot = isHidden() && !fragmentInvite;
  if (hiddenBoot) {
    deferredStartOnline = true;
  } else {
    deferredStartOnline = false;
    signal({ allowHidden: Boolean(fragmentInvite) }).catch(() => {});
    showInvites();
  }
  let restored = 0;
  for (const s of (await dbGet("kv", "open")) || []) {
    if (!Array.isArray(s) || s.length < 4) continue;
    const [o, p, on, pn, via, vf] = s;
    if (boards.has(o + "/" + p)) continue;
    const accEntry = accepted[o + "/" + p];
    const projName = (accEntry && typeof accEntry.project === "string" && accEntry.project) ? accEntry.project : pn;
    const inv = { owner_id: o, project_id: p, shared: true, twice: false, all: !!(accEntry && accEntry.all),
      seal: { owner_id: o, project_id: p, owner_name: on, project_name: projName, via: via || "code", vouch_from: vf || undefined } };
    // Do not race the explicit KEM dial with an automatic legacy reconnect.
    if (fragmentInvite?.type === "mode2-sauth" && fragmentInvite.projectID === p) continue;
    if (restored === 0 && !hiddenBoot) { openBoard(inv, false); restored++; }
    else {
      const b = new Board(inv);
      if (restored === 0 && hiddenBoot) { b.hibernated = false; b.bgDeferred = true; restored++; }
      else b.hibernated = true;
    }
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
  const rawInput = $("#add-code").value.trim();
  let pqVouch = null, d = null, key = null, hash = "";
  try {
    pqVouch = await parseVouchQRV4(rawInput);
  } catch { pqVouch = null; }
  if (pqVouch) {
    try { key = await rv("GET", "/v2/accounts/" + pqVouch.deviceID + "/key"); } catch (e) { return out.textContent = say(e.code); }
    if (key.alg !== pqVouch.alg || key.key !== pqVouch.key || await accountID(key.alg, key.key) !== pqVouch.deviceID)
      return out.textContent = "That key doesn't check out: don't add this device.";
    d = { guestID: pqVouch.deviceID, secret: pqVouch.secret, name: pqVouch.label || "device", pqVouch: true };
    hash = pqVouch.codeHash;
  } else {
    try { d = await decodeCode(rawInput); } catch { return out.textContent = "That isn't a post-quantum vouch payload or BB1 code, or it has a typo. Copy it again from the new device."; }
    try { key = await rv("GET", "/v2/accounts/" + d.guestID + "/key"); } catch (e) { return out.textContent = say(e.code); }
    if (await accountID(key.alg, key.key) !== d.guestID) return out.textContent = "That key doesn't check out: don't add this device.";
    hash = await codeHash(d.secret);
  }
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  if (!pins.length) return out.textContent = "Open one of your boards first: the new device is added over its connection.";
  const tierNote = d.pqVouch
    ? " (post-quantum 256-bit vouch over encrypted v4 channel)"
    : " (legacy classical-tier BB1 code — re-seed in person for full post-quantum security)";
  out.replaceChildren(`Add “${d.name}”, device ${shortID(d.guestID)}${tierNote}, to every owner's machine you have boards with? Only for a device of yours that shows this code.`);
  const go = h("button", { className: "primary", onclick: async () => { await addConfirmed(d, key, hash, pins); } }, "Yes, add it");
  out.append(go);
}
async function addConfirmed(d, key, hash, pins) {
  const out = $("#add-result");
  out.replaceChildren();
  for (const pin of pins) {
    const readyForOwner = [...boards.values()].filter(x => x.ownerID === pin.ownerID && x.ch && x.ch.state === "ready" && !x.ch.over);
    const b = readyForOwner.find(x => !x.all) || readyForOwner[0];
    if (!b) {
      await dbPut("kv", "vouch:" + pin.ownerID, { ownerID: pin.ownerID, alg: key.alg, key: key.key, label: d.name, secret: b64(d.secret), hash, pqVouch: !!d.pqVouch });
      out.append(h("p", {}, `… ${pin.ownerName}'s machine isn't reachable now. This device adds it there the next time you open ${pin.ownerName}'s board.`));
      continue;
    }
    if (d.pqVouch && !b.ch.isV4) {
      out.append(h("p", { className: "error" }, `${pin.ownerName}'s machine: ${say("pq-required", pin.ownerName)}`));
      continue;
    }
    const r = await b.ch.addDevice({ alg: key.alg, key: key.key, label: d.name, secret: b64(d.secret) }, hash).catch(e => ({ t: "error", code: e.code }));
    out.append(h("p", { className: r.t === "device-added" ? "okline" : "error" }, r.t === "device-added"
      ? `✓ ${pin.ownerName}'s machine: added${d.pqVouch ? " (post-quantum v4)" : ""}.` : `${pin.ownerName}'s machine: ${say(r.code, pin.ownerName)}`));
  }
  out.append(h("button", { className: "pill", onclick: () => { $("#add-code").value = ""; } }, "Done"));
}
async function retryVouches(b) {
  const v = await dbGet("kv", "vouch:" + b.ownerID);
  if (!v || !b.ch || b.ch.state !== "ready" || b.ch.over) return;
  if (v.pqVouch && !b.ch.isV4) return;
  const r = await b.ch.addDevice({ alg: v.alg, key: v.key, label: v.label, secret: v.secret }, v.hash).catch(e => ({ t: "error", code: e.code }));
  if (r.t === "device-added") await dbDel("kv", "vouch:" + b.ownerID);
}
async function about() {
  const rows = await Promise.all(FILES.map(async f => {
    try { return [f, hex(await sha256(new Uint8Array(await (await fetch(f)).arrayBuffer())))]; } catch { return [f, "can't read"]; }
  }));
  $("#hashes").replaceChildren(...rows.map(([f, x]) => h("tr", {}, h("td", {}, f), h("td", { className: "mono" }, x))));
  await loadPskMeta();
  const pins = (await dbAll("pins")).filter(p => p.ownerID);
  $("#ownersN").textContent = String(pins.length);
  $("#owners").replaceChildren(...(pins.length ? await Promise.all(pins.map(async p => {
    const typed = h("input", { placeholder: `type ${p.ownerName} to forget`, autocomplete: "off" });
    const forget = h("button", { disabled: true, onclick: async () => { await dbDel("pins", pinKey(p.ownerID)); await pskDelete(p.ownerID); await artifactCachePurgeOwner(p.ownerID); about(); } }, "Forget this key");
    typed.oninput = () => forget.disabled = typed.value !== p.ownerName;
    const meta = pskMeta.get(p.ownerID) || null;
    const pqText = meta ? `${pqTierLabel(meta)} (epoch ${meta.epoch})` : "Legacy v3 — upgrade to post-quantum security (scan a fresh in-person QR)";
    return h("li", {}, h("b", {}, p.ownerName), " ", h("span", { className: "fp" }, await ownerFingerprint(p.key, p.ownerAlg)),
      p.matched ? " (codes compared)" : " (codes not compared yet)", " · ", h("span", { className: "hint" }, pqText),
      h("div", { className: "forget" }, typed, forget));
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

// Static vendored xterm assets (server still enforces owner lease + remote_terminal opt-in).
function isStaticXterm(p) {
  return p.length === 3 && p[0] === "static" && p[1] === "xterm"
    && (p[2] === "xterm.js" || p[2] === "xterm.css" || p[2] === "addon-fit.js");
}

// Strict terminal WebSocket path+query allowlist matching link/terminal.go.
function allowedTermWS(allScope, project, path) {
  if (typeof path !== "string" || path[0] !== "/" || /[\r\n#%\\]/.test(path) || path.includes("//")) return false;
  const qi = path.indexOf("?");
  if (qi < 0) return false;
  const base = path.slice(0, qi), qs = path.slice(qi + 1);
  if (!qs) return false;
  const p = base.slice(1).split("/");
  if (p.some(s => s === "" || s === "." || s === "..")) return false;
  const seg = s => /^[A-Za-z0-9_-]{1,64}$/.test(s);
  const okBase = (allScope && p.length === 5 && p[0] === "api" && p[1] === "all" && p[2] === "terminal" && seg(p[3]) && p[4] === "ws")
    || (p.length === 6 && p[0] === "api" && p[1] === "p" && seg(p[2]) && p[3] === "terminal" && seg(p[4]) && p[5] === "ws" && (allScope || p[2] === project));
  if (!okBase) return false;
  const params = new URLSearchParams(qs);
  const seen = new Set();
  for (const [k] of params) {
    if (seen.has(k) || (k !== "ticket" && k !== "cols" && k !== "rows")) return false;
    seen.add(k);
  }
  const ticket = params.get("ticket") || "";
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(ticket)) return false;
  const cols = params.get("cols"), rows = params.get("rows");
  if (cols !== null && (!/^\d{1,3}$/.test(cols) || Number(cols) < 10 || Number(cols) > 400)) return false;
  if (rows !== null && (!/^\d{1,3}$/.test(rows) || Number(rows) < 4 || Number(rows) > 200)) return false;
  return true;
}

// The board's requests: link/PROTOCOL.md v3, for its own project only.
function allowed(project, method, path) {
  if (typeof path !== "string" || /[?#%\\]/.test(path) || path[0] !== "/" || path.includes("//")) return false;
  const p = path === "/" ? [] : path.slice(1).split("/");
  if (p.some(s => s === "" || s === "." || s === "..")) return false;
  const is = (...w) => p.length === w.length && w.every((x, i) => x === "*" ? /^[A-Za-z0-9_-]{1,64}$/.test(p[i]) : p[i] === x);
  if (method === "GET") return !p.length || is("index.html") || is("p", project) || is("api", "projects") || isStaticXterm(p)
    || is("api", "p", project, "state") || is("api", "p", project, "chat", "*") || is("api", "p", project, "chat", "*", "files", "*", "b64")
    || is("api", "p", project, "changes", "*") || is("api", "p", project, "terminal", "*", "history");
  if (method === "POST") return is("api", "p", project, "notes") || is("api", "p", project, "notes", "*") || is("api", "p", project, "chat")
    || is("api", "p", project, "kickoff") || is("api", "p", project, "land") || is("api", "p", project, "merge")
    || is("api", "p", project, "manager") || is("api", "p", project, "lander") || is("api", "p", project, "skip")
    || is("api", "p", project, "pause") || is("api", "p", project, "continue")
    || is("api", "p", project, "owner", "challenge") || is("api", "p", project, "owner", "stepup")
    || is("api", "p", project, "owner", "lock")
    || is("api", "p", project, "owner", "enroll", "challenge") || is("api", "p", project, "owner", "enroll")
    || is("api", "p", project, "terminal", "*", "ticket");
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
  if (method === "GET") return !p.length || is("index.html") || is("p", "*") || is("api", "projects") || isStaticXterm(p)
    || is("api", "all", "state") || is("api", "all", "chat") || is("api", "all", "chat", "files", "*", "b64")
    || is("api", "all", "owner", "tempo") || is("api", "all", "owner", "terminal")
    || is("api", "all", "terminal", "*", "history")
    || is("api", "all", "trajectory") || is("api", "all", "trajectory", "episodes", "*", "*")
    || is("api", "p", "*", "state") || is("api", "p", "*", "chat", "*") || is("api", "p", "*", "chat", "*", "files", "*", "b64") || is("api", "p", "*", "changes", "*")
    || is("api", "p", "*", "terminal", "*", "history")
    || is("api", "p", "*", "trajectory") || is("api", "p", "*", "trajectory", "episodes", "*")
    || is("api", "plane") || is("api", "plane", "drafts")
    || is("api", "plane", "servers", "*", "all", "state") || is("api", "plane", "servers", "*", "all", "chat")
    || is("api", "plane", "servers", "*", "all", "chat", "files", "*", "b64")
    || is("api", "plane", "servers", "*", "trajectory") || is("api", "plane", "servers", "*", "trajectory", "episodes", "*", "*")
    || is("api", "plane", "boards", "*", "state") || is("api", "plane", "boards", "*", "chat", "*")
    || is("api", "plane", "boards", "*", "chat", "*", "files", "*", "b64");
  if (method === "POST") return is("api", "all", "chat") || is("api", "all", "manager")
    || is("api", "all", "owner", "challenge") || is("api", "all", "owner", "stepup")
    || is("api", "all", "owner", "lock") || is("api", "all", "owner", "tempo")
    || is("api", "all", "owner", "enroll") || is("api", "all", "owner", "enroll", "challenge")
    || is("api", "all", "terminal", "*", "ticket")
    || is("api", "p", "*", "notes") || is("api", "p", "*", "notes", "*") || is("api", "p", "*", "chat")
    || is("api", "p", "*", "kickoff") || is("api", "p", "*", "land") || is("api", "p", "*", "merge")
    || is("api", "p", "*", "manager") || is("api", "p", "*", "lander") || is("api", "p", "*", "skip")
    || is("api", "p", "*", "pause") || is("api", "p", "*", "continue")
    || is("api", "p", "*", "owner", "challenge") || is("api", "p", "*", "owner", "stepup")
    || is("api", "p", "*", "owner", "lock")
    || is("api", "p", "*", "terminal", "*", "ticket")
    || is("api", "plane", "drafts", "*", "approve")
    || is("api", "plane", "servers", "*", "all", "chat")
    || is("api", "plane", "servers", "*", "all", "manager")
    || is("api", "plane", "boards", "*", "chat")
    || is("api", "plane", "boards", "*", "manager")
    || is("api", "plane", "boards", "*", "kickoff")
    || is("api", "plane", "boards", "*", "land")
    || is("api", "plane", "boards", "*", "pause")
    || is("api", "plane", "boards", "*", "continue")
    || is("api", "plane", "boards", "*", "skip")
    || is("api", "plane", "servers", "*", "all", "owner", "stepup") || is("api", "plane", "boards", "*", "owner", "stepup");
  return method === "DELETE" && (is("api", "p", "*", "notes", "*") || is("api", "plane", "drafts", "*"));
}

// ---------------------------------------------------------------- signed release manifest & SW update gate
const RELEASE_SIG_DOMAIN = "bashboard-loader-release-v1";
const RELEASE_SIG_PREFIX = enc.encode(RELEASE_SIG_DOMAIN + "\0");
const RELEASE_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const RELEASE_HEX64_RE = /^[0-9a-f]{64}$/;
const RELEASE_HEX40_RE = /^[0-9a-f]{40}$/;
const RELEASE_BUILT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RELEASE_MAX_MANIFEST = 256 * 1024;
const RELEASE_MAX_ASSET = 1024 * 1024;

function parseSemver(v) {
  if (typeof v !== "string") return null;
  const m = RELEASE_SEMVER_RE.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function compareSemver(a, b) {
  const pa = parseSemver(a), pb = parseSemver(b);
  if (!pa || !pb) throw new Error("bad semver");
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

function isSafeManifestFile(name) {
  if (typeof name !== "string" || !name || name.startsWith("/") || /[\\?#\0\r\n]/.test(name)) return false;
  return name.split("/").every(seg => seg !== "" && seg !== "." && seg !== "..");
}

async function verifyReleaseManifest(manifestBytes, sigObj, trustedPubKeys, currentVersion) {
  try {
    if (!Array.isArray(trustedPubKeys) || trustedPubKeys.length === 0) {
      return { ok: false, error: "no-trusted-pubkeys" };
    }
    const trusted = new Set();
    for (const pk of trustedPubKeys) {
      if (typeof pk !== "string") return { ok: false, error: "bad-trusted-pubkey" };
      if (unb64(pk).length !== 32) return { ok: false, error: "bad-trusted-pubkey" };
      trusted.add(pk);
    }
    let raw;
    if (manifestBytes instanceof Uint8Array) raw = manifestBytes;
    else if (manifestBytes instanceof ArrayBuffer) raw = new Uint8Array(manifestBytes);
    else if (typeof manifestBytes === "string") raw = enc.encode(manifestBytes);
    else return { ok: false, error: "bad-manifest-bytes" };
    if (raw.byteLength === 0 || raw.byteLength > RELEASE_MAX_MANIFEST) {
      return { ok: false, error: "manifest-size" };
    }
    if (!sigObj || typeof sigObj !== "object" || Array.isArray(sigObj)) {
      return { ok: false, error: "bad-sig-object" };
    }
    if (sigObj.schema !== 1 || sigObj.alg !== "ed25519" || sigObj.domain !== RELEASE_SIG_DOMAIN) {
      return { ok: false, error: "bad-sig-metadata" };
    }
    if (typeof sigObj.manifest_sha256 !== "string" || !RELEASE_HEX64_RE.test(sigObj.manifest_sha256)) {
      return { ok: false, error: "bad-sig-digest" };
    }
    const gotManifestSha = hex(await sha256(raw));
    if (gotManifestSha !== sigObj.manifest_sha256) {
      return { ok: false, error: "manifest-sha256-mismatch" };
    }
    if (typeof sigObj.pubkey !== "string" || !trusted.has(sigObj.pubkey)) {
      return { ok: false, error: "untrusted-pubkey" };
    }
    if (typeof sigObj.sig !== "string") {
      return { ok: false, error: "bad-sig" };
    }
    const pkBytes = unb64(sigObj.pubkey), sigBytes = unb64(sigObj.sig);
    if (pkBytes.length !== 32 || sigBytes.length !== 64) {
      return { ok: false, error: "bad-key-or-sig-length" };
    }
    const keyId = hex(await sha256(pkBytes)).slice(0, 16);
    if (sigObj.key_id !== keyId) {
      return { ok: false, error: "key-id-mismatch" };
    }
    const key = await crypto.subtle.importKey("raw", pkBytes, KEYGEN.ed25519, false, ["verify"]);
    const valid = await crypto.subtle.verify(SIGN.ed25519, key, sigBytes, concat(RELEASE_SIG_PREFIX, raw));
    if (!valid) {
      return { ok: false, error: "invalid-signature" };
    }
    const manifest = JSON.parse(dec.decode(raw));
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
      return { ok: false, error: "bad-manifest-json" };
    }
    if (manifest.schema !== 1 || !parseSemver(manifest.version)) {
      return { ok: false, error: "bad-manifest-version" };
    }
    if (manifest.versioned_path !== "/v/" + manifest.version) {
      return { ok: false, error: "bad-versioned-path" };
    }
    if (typeof manifest.commit !== "string" || !RELEASE_HEX40_RE.test(manifest.commit)) {
      return { ok: false, error: "bad-manifest-commit" };
    }
    if (typeof manifest.built !== "string" || !RELEASE_BUILT_RE.test(manifest.built)) {
      return { ok: false, error: "bad-manifest-built" };
    }
    if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
      return { ok: false, error: "missing-manifest-files" };
    }
    for (const [fname, fhash] of Object.entries(manifest.files)) {
      if (!isSafeManifestFile(fname) || typeof fhash !== "string" || !RELEASE_HEX64_RE.test(fhash)) {
        return { ok: false, error: "bad-manifest-file-entry" };
      }
    }
    for (const reqFile of FILES) {
      if (!Object.prototype.hasOwnProperty.call(manifest.files, reqFile)) {
        return { ok: false, error: "missing-live-file:" + reqFile };
      }
    }
    if (currentVersion !== undefined && currentVersion !== null) {
      if (compareSemver(manifest.version, currentVersion) <= 0) {
        return { ok: false, error: "not-an-upgrade" };
      }
    }
    return { ok: true, version: manifest.version, manifest, manifestSha256: gotManifestSha, keyId };
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e || "verify-error") };
  }
}

async function verifyWaitingUpdate() {
  try {
    const [mRes, sRes] = await Promise.all([
      fetch("release.json", { cache: "no-store" }),
      fetch("release.json.sig", { cache: "no-store" }),
    ]);
    if (!mRes.ok || !sRes.ok) return { ok: false, error: "manifest-fetch-failed" };
    const mBytes = new Uint8Array(await mRes.arrayBuffer());
    const sText = await sRes.text();
    if (sText.length > 65536) return { ok: false, error: "sig-too-large" };
    const verified = await verifyReleaseManifest(mBytes, JSON.parse(sText), RELEASE_ED25519_PUBKEYS, VERSION);
    if (!verified.ok) return verified;
    // Verify the live served sw.js and every live file against the signed manifest before allowing activation.
    // Query-string bypasses the active SW's cache so we inspect the origin's incoming release bytes.
    for (const f of FILES) {
      const url = f === "sw.js" ? "sw.js" : (f + "?update-check=" + encodeURIComponent(verified.version));
      const res = await fetch(url, { cache: "no-store" });
      if (!res.ok) return { ok: false, error: "asset-fetch-failed:" + f };
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength > RELEASE_MAX_ASSET) return { ok: false, error: "asset-too-large:" + f };
      if (hex(await sha256(buf)) !== verified.manifest.files[f]) {
        return { ok: false, error: "asset-hash-mismatch:" + f };
      }
    }
    // Also verify what the waiting worker actually stored in its versioned Cache Storage
    // during install, preventing a time-based split-view or poisoned waiting cache from activating.
    if ("caches" in self) {
      const waitCacheName = "bashboard-loader-" + verified.version;
      const cacheNames = await caches.keys();
      if (!cacheNames.includes(waitCacheName)) {
        return { ok: false, error: "waiting-cache-missing" };
      }
      const waitCache = await caches.open(waitCacheName);
      for (const f of FILES) {
        if (f === "sw.js") continue;
        const cachedRes = await waitCache.match(new URL(f, location.href).href);
        if (!cachedRes || !cachedRes.ok) return { ok: false, error: "waiting-cache-missing:" + f };
        const cBuf = new Uint8Array(await cachedRes.arrayBuffer());
        if (cBuf.byteLength > RELEASE_MAX_ASSET) return { ok: false, error: "waiting-cache-too-large:" + f };
        if (hex(await sha256(cBuf)) !== verified.manifest.files[f]) {
          return { ok: false, error: "waiting-cache-mismatch:" + f };
        }
      }
    }
    return verified;
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e || "update-verify-error") };
  }
}

function initServiceWorkerUpdateGate() {
  if (!("serviceWorker" in navigator)) return;
  let checkedWaiting = null;
  let reloading = false;
  navigator.serviceWorker.addEventListener("message", e => {
    const d = e.data;
    if (d && d.t === "cache-integrity-error") {
      note(`Loader integrity check failed for ${String(d.file || "an asset")}. Do not continue until the origin is checked.`, true);
    }
  });
  function showUpdatePrompt(waiting, res) {
    const banner = $("#updateBanner"), text = $("#updateText"), nowBtn = $("#updateNow"), laterBtn = $("#updateLater");
    if (!banner || !text || !nowBtn || !laterBtn) return;
    const showFailure = msg => {
      banner.classList.add("warn");
      text.textContent = msg;
      nowBtn.hidden = true;
      nowBtn.onclick = null;
      laterBtn.textContent = "Dismiss";
      laterBtn.onclick = () => { banner.hidden = true; };
    };
    if (res.ok) {
      banner.classList.remove("warn");
      text.textContent = `Loader ${res.version} is available (signature verified)`;
      nowBtn.hidden = false;
      nowBtn.disabled = false;
      laterBtn.textContent = "Later";
      nowBtn.onclick = async () => {
        nowBtn.disabled = true;
        if (waiting.state !== "installed") {
          showFailure(`Waiting loader update is no longer ready — staying on ${VERSION}`);
          return;
        }
        // Re-verify manifest, live assets, and waiting cache right before activation (TOCTOU guard).
        const recheck = await verifyWaitingUpdate();
        if (!recheck.ok || recheck.version !== res.version || waiting.state !== "installed") {
          showFailure(`Waiting loader update failed verification — staying on ${VERSION}`);
          return;
        }
        const onCtrlChange = () => location.reload();
        if (!reloading) {
          reloading = true;
          navigator.serviceWorker.addEventListener("controllerchange", onCtrlChange, { once: true });
        }
        const ch = new MessageChannel();
        ch.port1.onmessage = ev => {
          if (!ev.data || !ev.data.ok) {
            reloading = false;
            navigator.serviceWorker.removeEventListener("controllerchange", onCtrlChange);
            showFailure(`Waiting loader update refused activation — staying on ${VERSION}`);
          }
        };
        try {
          waiting.postMessage({ t: "activate-update", version: res.version }, [ch.port2]);
        } catch {
          reloading = false;
          navigator.serviceWorker.removeEventListener("controllerchange", onCtrlChange);
          showFailure(`Waiting loader update refused activation — staying on ${VERSION}`);
        }
      };
      laterBtn.onclick = () => { banner.hidden = true; };
    } else {
      showFailure(`Waiting loader update failed verification — staying on ${VERSION}`);
    }
    banner.hidden = false;
  }
  async function inspectWaiting(waiting) {
    if (!waiting || waiting === checkedWaiting) return;
    checkedWaiting = waiting;
    const res = await verifyWaitingUpdate();
    showUpdatePrompt(waiting, res);
  }
  navigator.serviceWorker.register("sw.js", { updateViaCache: "none" }).then(reg => {
    if (reg.waiting && navigator.serviceWorker.controller) inspectWaiting(reg.waiting);
    reg.addEventListener("updatefound", () => {
      const installing = reg.installing;
      if (!installing) return;
      installing.addEventListener("statechange", () => {
        if (installing.state === "installed" && navigator.serviceWorker.controller) inspectWaiting(installing);
      });
    });
  }).catch(() => {});
}

async function start() {
  if (top !== self) { document.body.textContent = "The loader doesn't run inside another page."; return; }
  initServiceWorkerUpdateGate();
  $("#version").textContent = VERSION;
  $("#make").onclick = makeAccount;
  $("#signout").onclick = signOut;
  try { if (localStorage.getItem("loader-pane") === "0") root.classList.add("fold"); } catch {}
  $("#menu").onclick = () => setPane(!paneOpen());
  $("#fold").onclick = () => setPane(!paneOpen());
  const sb = $("#shieldBtn");
  if (sb) sb.onclick = () => setSecurityOpen(!root.classList.contains("sec-open"));
  const toggler = () => root.classList.contains("unified") ? $("#shieldBtn") : (isPhone() ? $("#menu") : $("#fold"));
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
    if (e.key !== "Escape") return;
    if (root.classList.contains("unified")) {
      if (root.classList.contains("sec-open")) { e.preventDefault(); setSecurityOpen(false); $("#shieldBtn").focus(); }
      return;
    }
    if (paneOpen() && (isPhone() || $("#pane").contains(document.activeElement))) { e.preventDefault(); closePane(); toggler().focus(); }
  });
  let sw = null;
  $("#pane").addEventListener("touchstart", e => { sw = isPhone() && !root.classList.contains("unified") && e.touches.length === 1 && !e.target.closest("input, textarea") ? [e.touches[0].clientX, e.touches[0].clientY] : null; }, { passive: true });
  $("#pane").addEventListener("touchmove", e => {
    if (!sw) return;
    const dx = e.touches[0].clientX - sw[0], dy = e.touches[0].clientY - sw[1];
    if (dx < -60 && Math.abs(dx) > 2 * Math.abs(dy)) { sw = null; closePane(); }
  }, { passive: true });
  paneShown();
  $("#label").onchange = saveLabel;
  $("#copy").onclick = copyCode;
  if ($("#copy-vouch")) $("#copy-vouch").onclick = copyVouch;
  $("#add").onclick = addDevice;
  $("#about").ontoggle = () => $("#about").open && about();
  $("#owners-panel").ontoggle = () => $("#owners-panel").open && about();
  const cachePanel = $("#cache-panel"), cacheEnabledEl = $("#cacheEnabled"), cacheClearEl = $("#cacheClear");
  if (cachePanel) cachePanel.ontoggle = () => cachePanel.open && refreshArtifactCacheUI().catch(() => {});
  if (cacheEnabledEl) cacheEnabledEl.onchange = e => { setArtifactCacheEnabled(e.target.checked).catch(() => {}); };
  if (cacheClearEl) cacheClearEl.onclick = () => { artifactCachePurgeAll().catch(() => {}); };
  try { session = await dbGet("kv", "session"); name = (await dbGet("kv", "name")) || ""; } catch { return note("This browser keeps no storage for this page (a private window?), so the loader can't keep your keys.", true); }
  await loadArtifactCachePref();
  await artifactCacheSweep().catch(() => {});
  await refreshArtifactCacheUI().catch(() => {});
  if (fragmentInvite && fragmentInvite.type === "bad") { note("This invite link is damaged. Ask for a new one.", true); fragmentInvite = null; }
  else if (fragmentInvite && !session) note(fragmentInvite.type === "enroll"
    ? "Sign in on the leased device to add this passkey."
    : "A board invite is waiting. Pick a name to join.", false);
  setInterval(() => qrTick().catch(() => {}), 15000);
  setInterval(() => sweepIdleChannels(), 30000);
  setInterval(() => artifactCacheSweep().catch(() => {}), ARTIFACT_CACHE_SWEEP_MS);
  addEventListener("online", () => { qrTick().catch(() => {}); });
  async function bootWithSession() {
    if (!session) { clearStartupRetry(); $("#account").hidden = false; showWelcome(); return; }
    const savedDev = await dbGet("kv", "device").catch(() => null);
    if (!savedDev) { signedOut(); return; }
    try { validateStoredDevice(savedDev); } catch { signedOut(); note("This browser's saved device key was damaged.", true); return; }
    device = savedDev;
    device.id = await accountID(device.alg, device.key);
    if (!session.expires || Date.parse(session.expires) < Date.now() + 60000) {
      try {
        await refreshSession(session.token);
      } catch (e) {
        if (isTransientAuthError(e)) { showCalmStartupRetry(e, bootWithSession); return; }
        signedOut();
        return;
      }
    }
    clearStartupRetry();
    try {
      await home();
    } catch (e) {
      if (isTransientAuthError(e)) { showCalmStartupRetry(e, bootWithSession); return; }
      signedOut();
      note(say((e && e.code) || "network"), true);
    }
  }
  if (session) await bootWithSession();
  else { $("#account").hidden = false; showWelcome(); }
}
if (document.getElementById("app")) start();
